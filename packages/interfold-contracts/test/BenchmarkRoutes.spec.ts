// SPDX-License-Identifier: LGPL-3.0-only
import { expect } from "chai";

import { BFV_ENCRYPTION_SCHEME_ID, BFV_PROFILES, COMMITTEES } from "../bfv";
import {
  BFV_PARAMS_SECURE,
  deployInterfoldSystem,
  ethers,
  networkHelpers,
} from "./fixtures";
import { setupOperatorForSortition } from "./fixtures/operators";
import { installBenchmarkRoutes } from "./fixtures/synchronizedBenchmarkRoutes";
import { synchronizedDkgCandidate } from "./fixtures/synchronizedCandidate";

describe("Private synchronized benchmark request", function () {
  for (const [profile, size] of [
    ["sync-insecure-64", "minimum"],
    ["sync-secure-8192", "minimum"],
    ["sync-insecure-64", "micro"],
    ["sync-secure-8192", "micro"],
    ["sync-insecure-64", "small"],
  ] as const) {
    it(`freezes only the two deployed ${profile}/${size} verifiers`, async function () {
      const { committeeSize, n, h, t } = COMMITTEES[size];
      const system = await deployInterfoldSystem({
        committeeThresholds: [[committeeSize, [h, n]]],
        deployCircuitVerifier: true,
        setupOperators: 0,
      });
      const { interfold, mocks, ciphernodeRegistry } = system;
      // Small uses every non-deployer signer on Hardhat's 20-account chain.
      const operators = (await ethers.getSigners()).slice(1, n + 1);
      expect(operators).to.have.length(n);
      for (const operator of operators) {
        await setupOperatorForSortition(
          operator,
          operator,
          system.bondingRegistry,
          system.ciphernodeBondToken,
          system.usdcToken,
          system.ticketToken,
          ciphernodeRegistry,
          system.nodeReleaseRegistry,
        );
      }
      const {
        cryptoConfigId: config,
        setupTreeHash,
        c5KeyHash,
      } = synchronizedDkgCandidate(profile, size);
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
      expect(await decryption.threshold()).to.equal(t);
      const controller = await interfold.getAddress();
      const deployPk = () =>
        ethers.deployContract("SynchronizedDkgPublicationVerifier", [
          honk,
          controller,
          config,
          setupTreeHash,
          c5KeyHash,
          n,
          h,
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
        committeeSize,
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
