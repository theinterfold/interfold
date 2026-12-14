// SPDX-License-Identifier: LGPL-3.0-only
import { expect } from "chai";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { CIRCUIT_DIMENSIONS, COMMITTEES } from "../bfv";
import { decodeBenchmarkProof } from "../scripts/benchmarkProof";
import { ethers } from "./fixtures/connection";
import {
  compileSynchronized,
  deployCompiled,
} from "./fixtures/synchronizedSolidity";

const fixture = process.env.E3_MICRO_X3_EXPORT;
(fixture ? describe : describe.skip)(
  "Offline Micro x3 decryption",
  function () {
    it("verifies the sum and rejects a substituted legacy C6 pin or plaintext", async () => {
      const profile = process.env.E3_SYNC_CANDIDATE_PROFILE;
      if (profile !== "sync-insecure-64" && profile !== "sync-secure-8192")
        throw new Error("Select the expected synchronized profile");
      const manifest = JSON.parse(
        readFileSync(
          `../../circuits/qualification/${profile}/micro/manifest.json`,
          "utf8",
        ),
      );
      const byPath = (path: string) => {
        const matches = manifest.circuits.filter(
          (entry: { path: string }) => entry.path === path,
        );
        expect(matches, path).to.have.length(1);
        return matches[0];
      };
      const legacyC6 = byPath("recursive/threshold/share_decryption");
      const c7 = byPath("recursive/threshold/decrypted_shares_aggregation");
      const outer = byPath("evm/recursive_aggregation/decryption_aggregator");
      const source = "SynchronizedHonk.sol";
      const solidity = readFileSync(join(fixture!, source), "utf8");
      expect(createHash("sha256").update(solidity).digest("hex")).to.equal(
        outer.soliditySha256,
      );
      const verifier = await deployCompiled(
        compileSynchronized({ [source]: { content: solidity } }),
        (await ethers.getSigners())[0]!,
      )(source, "DecryptionAggregatorVerifier");

      const saved = JSON.parse(
        readFileSync(join(fixture!, "outer.json"), "utf8"),
      );
      const { proof, fields } = decodeBenchmarkProof(
        saved.data,
        saved.public_signals,
      );
      const { h, t } = COMMITTEES.micro;
      const messageStart = 2 + (t + 1) * (10 + h);
      const width = CIRCUIT_DIMENSIONS.messageCoeffsCount;
      expect(fields).to.have.length(messageStart + width);
      expect(fields.slice(messageStart).map(BigInt)).to.deep.equal([
        37n,
        ...Array(width - 1).fill(0n),
      ]);
      expect(fields[0]).not.to.equal(legacyC6.vkHash);
      expect(fields[1]).to.equal(c7.vkHash);
      const verify = (inputs: string[]) =>
        verifier.getFunction("verify").staticCall(proof, inputs);
      expect(await verify(fields)).to.equal(true);
      await expect(verify(fields.with(0, legacyC6.vkHash))).to.be.revert(
        ethers,
      );
      await expect(
        verify(fields.with(messageStart, ethers.toBeHex(38, 32))),
      ).to.be.revert(ethers);
    });
  },
);
