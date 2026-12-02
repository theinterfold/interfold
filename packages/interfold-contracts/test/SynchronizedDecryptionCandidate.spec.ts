// SPDX-License-Identifier: LGPL-3.0-only
import { expect } from "chai";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { CIRCUIT_DIMENSIONS, COMMITTEES } from "../bfv";
import { ethers } from "./fixtures/connection";
import { decryptionCandidate } from "./fixtures/synchronizedCandidate";
import {
  compileSynchronized,
  deployCompiled,
} from "./fixtures/synchronizedSolidity";

const fixture = process.env.E3_SYNC_CANDIDATE_FIXTURE;
(fixture ? describe : describe.skip)(
  "Synchronized decryption candidate",
  function () {
    it("verifies the manifest-pinned fields in the generated EVM verifier", async () => {
      const candidate = join(fixture!, "candidate");
      const profile = process.env.E3_SYNC_CANDIDATE_PROFILE;
      if (profile !== "sync-secure-8192" && profile !== "sync-insecure-64")
        throw new Error("Select the expected candidate profile");
      const size = process.env.E3_SYNC_CANDIDATE_COMMITTEE ?? "minimum";
      if (size !== "minimum" && size !== "micro" && size !== "small")
        throw new Error("Select the expected candidate committee");
      const manifest = decryptionCandidate(candidate, profile, size);
      const [c6, c7, outer] = manifest.circuits;
      const source = "SynchronizedHonk.sol";
      const solidity = readFileSync(
        join(candidate, outer.path, source),
        "utf8",
      );
      expect(createHash("sha256").update(solidity).digest("hex")).to.equal(
        outer.soliditySha256,
      );
      const verifier = await deployCompiled(
        compileSynchronized({ [source]: { content: solidity } }),
        (await ethers.getSigners())[0]!,
      )(source, "DecryptionAggregatorVerifier");
      const proof = readFileSync(join(fixture!, "proof"));
      const { h, t } = COMMITTEES[size];
      const messageStart = 2 + (t + 1) * (10 + h);
      const fieldCount = messageStart + CIRCUIT_DIMENSIONS.messageCoeffsCount;
      const encoded = readFileSync(join(fixture!, "public_inputs"));
      expect(encoded.length).to.equal(fieldCount * 32);
      const fields = encoded
        .toString("hex")
        .match(/.{64}/g)!
        .map((x) => "0x" + x);
      expect(fields.slice(0, 2)).to.deep.equal([c6.vkHash, c7.vkHash]);
      if (size !== "minimum") {
        expect(fields.slice(messageStart).map(BigInt)).to.deep.equal([
          37n,
          ...Array(CIRCUIT_DIMENSIONS.messageCoeffsCount - 1).fill(0n),
        ]);
      }
      const verify = () =>
        verifier.getFunction("verify").staticCall(proof, fields);
      expect(await verify()).to.equal(true);
      const control = process.env.E3_SYNC_OTHER_PROFILE_EXPORT;
      if (control) {
        const other = readFileSync(join(control, "proof"));
        await expect(
          verifier.getFunction("verify").staticCall(other, fields),
        ).to.be.revert(ethers);
      }
      fields[messageStart] = ethers.toBeHex(
        BigInt(fields[messageStart]!) ^ 1n,
        32,
      );
      await expect(verify()).to.be.revert(ethers);
    });
  },
);
