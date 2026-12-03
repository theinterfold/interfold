// SPDX-License-Identifier: LGPL-3.0-only
import { expect } from "chai";

import { BFV_ENCRYPTION_SCHEME_ID, BFV_PROFILES } from "../bfv";
import {
  BFV_PARAMS_SECURE,
  deployInterfoldSystem,
  ethers,
  networkHelpers,
} from "./fixtures";
import { installBenchmarkRoutes } from "./fixtures/synchronizedBenchmarkRoutes";
import { synchronizedDkgCandidate } from "./fixtures/synchronizedCandidate";

describe("Private synchronized benchmark request", function () {
  for (const profile of ["sync-insecure-64", "sync-secure-8192"] as const) {
    it(`freezes only the two deployed ${profile} verifiers`, async function () {
      const system = await deployInterfoldSystem({
        committeeThresholds: [[0, [2, 3]]],
        deployCircuitVerifier: true,
      });
      const { interfold, mocks, ciphernodeRegistry } = system;
      const {
        cryptoConfigId: config,
        setupTreeHash,
        c5KeyHash,
      } = synchronizedDkgCandidate(profile);
      const { paramSet } = BFV_PROFILES[profile];
      if (profile === "sync-secure-8192") {
        await interfold.setParamSet(paramSet, BFV_PARAMS_SECURE);
      }
      const honk = await mocks.circuitVerifier!.getAddress();
      const wrapperArgs: [string, string, string] = [
        honk,
        await ciphernodeRegistry.getAddress(),
        config,
      ];
      const decryption = await ethers.deployContract(
        "SynchronizedDecryptionVerifier",
        wrapperArgs,
      );
      const controller = await interfold.getAddress();
      const deployPk = () =>
        ethers.deployContract("SynchronizedDkgPublicationVerifier", [
          honk,
          controller,
          config,
          setupTreeHash,
          c5KeyHash,
          3,
          2,
        ]);
      const pk = await (await deployPk()).getAddress();
      await installBenchmarkRoutes(
        system,
        config,
        pk,
        await decryption.getAddress(),
      );
      expect(await interfold.getPkVerifier(BFV_ENCRYPTION_SCHEME_ID)).to.equal(
        await mocks.pkVerifier.getAddress(),
      );
      expect(
        await interfold.getDecryptionVerifier(BFV_ENCRYPTION_SCHEME_ID),
      ).to.equal(await mocks.decryptionVerifier.getAddress());
      await system.usdcToken.approve(controller, ethers.MaxUint256);
      const now = await networkHelpers.time.latest();
      const request = {
        ...system.request,
        paramSet,
        inputWindow: [now + 300, now + 600] as [number, number],
        expectedCryptoConfigId: config,
      };
      const id = await interfold.nexte3Id();
      await expect(interfold.request(request)).to.emit(
        interfold,
        "E3Requested",
      );
      const snapshot = await interfold.getE3(id);
      expect(snapshot.pkVerifier).to.equal(pk);
      expect(snapshot.decryptionVerifier).to.equal(
        await decryption.getAddress(),
      );
      const balance = await system.usdcToken.balanceOf(controller);

      await interfold.setPkVerifier(
        config,
        await (await deployPk()).getAddress(),
      );
      await expect(interfold.request(request)).to.be.revertedWithCustomError(
        interfold,
        "UnsupportedCryptoConfig",
      );
      await interfold.setPkVerifier(config, pk);
      const otherDecryption = await ethers.deployContract(
        "SynchronizedDecryptionVerifier",
        wrapperArgs,
      );
      await interfold.setDecryptionVerifier(
        config,
        await otherDecryption.getAddress(),
      );
      await expect(interfold.request(request)).to.be.revertedWithCustomError(
        interfold,
        "UnsupportedCryptoConfig",
      );
      expect(await interfold.nexte3Id()).to.equal(id + 1n);
      expect(await system.usdcToken.balanceOf(controller)).to.equal(balance);
      const frozen = await interfold.getE3(id);
      expect(frozen.pkVerifier).to.equal(pk);
      expect(frozen.decryptionVerifier).to.equal(await decryption.getAddress());
    });
  }
});
