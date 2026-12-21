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

const fixture = process.env.E3_X3_EXPORT ?? process.env.E3_MICRO_X3_EXPORT;
const committee = process.env.E3_SYNC_CANDIDATE_COMMITTEE ?? "micro";
(fixture ? describe : describe.skip)(
  `Offline ${committee} x3 decryption`,
  function () {
    it("verifies the sum and rejects a substituted legacy C6 pin or plaintext", async () => {
      const profile = process.env.E3_SYNC_CANDIDATE_PROFILE;
      if (
        profile !== "sync-x3-insecure-64" &&
        profile !== "sync-x3-secure-8192" &&
        profile !== "sync-insecure-64" &&
        profile !== "sync-secure-8192"
      )
        throw new Error("Select the expected synchronized profile");
      if (
        committee !== "micro" &&
        committee !== "small" &&
        committee !== "medium"
      )
        throw new Error("Select Micro, Small or Medium");
      const masked = profile.startsWith("sync-x3-") && committee !== "micro";
      if (committee === "medium" && !masked)
        throw new Error("Medium requires x3");
      // Medium has no legacy graph. Use the archived Small pins as substitution controls.
      const secure = profile.endsWith("secure-8192");
      const legacyProfile =
        secure && committee === "micro"
          ? "sync-secure-8192"
          : "sync-insecure-64";
      const manifest = JSON.parse(
        readFileSync(
          `../../circuits/qualification/${legacyProfile}/${committee === "medium" ? "small" : committee}/manifest.json`,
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
      // The outer depends on the public layout; the request pins below bind the degree.
      const expectedSource = masked
        ? committee === "small"
          ? "eca9965489c6b3f4f458fa0e89a8d1da9ae7edb562c3137695c1d464907bf065"
          : "4fbb693641a18ab8d01a19fe01fa282003fd85597957e8a36f9e437c0cba22d1"
        : outer.soliditySha256;
      expect(createHash("sha256").update(solidity).digest("hex")).to.equal(
        expectedSource,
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
      const { h, t } = COMMITTEES[committee];
      const messageStart = 2 + (t + 1) * ((masked ? 11 : 10) + h);
      const width = CIRCUIT_DIMENSIONS.messageCoeffsCount;
      expect(fields).to.have.length(messageStart + width);
      expect(fields.slice(messageStart).map(BigInt)).to.deep.equal([
        37n,
        ...Array(width - 1).fill(0n),
      ]);
      expect(fields[0]).not.to.equal(legacyC6.vkHash);
      if (profile.startsWith("sync-x3-")) {
        const name = secure ? committee : `insecure-64-${committee}`;
        const pins = JSON.parse(
          readFileSync(
            `../../circuits/experiments/sync-prf-x3/request-pins/${name}.json`,
            "utf8",
          ),
        );
        expect([pins.profile, pins.committee]).to.deep.equal([
          profile,
          committee,
        ]);
        expect(fields.slice(0, 2)).to.deep.equal([pins.c6, pins.c7]);
      }
      const verify = (inputs: string[]) =>
        verifier.getFunction("verify").staticCall(proof, inputs);
      expect(await verify(fields)).to.equal(true);
      if (masked) {
        await expect(verify(fields.with(10 + h, ethers.ZeroHash))).to.be.revert(
          ethers,
        );
        await expect(verify(fields.with(1, c7.vkHash))).to.be.revert(ethers);
      } else if (!secure || committee === "micro") {
        expect(fields[1]).to.equal(c7.vkHash);
      } else {
        await expect(verify(fields.with(1, c7.vkHash))).to.be.revert(ethers);
      }
      await expect(verify(fields.with(0, legacyC6.vkHash))).to.be.revert(
        ethers,
      );
      await expect(
        verify(fields.with(messageStart, ethers.toBeHex(38, 32))),
      ).to.be.revert(ethers);
    });
  },
);
