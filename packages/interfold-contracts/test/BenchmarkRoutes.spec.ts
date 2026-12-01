// SPDX-License-Identifier: LGPL-3.0-only
import { expect } from "chai";

import { BFV_ENCRYPTION_SCHEME_ID, BFV_PROFILES } from "../bfv";
import { deployInterfoldSystem, ethers, networkHelpers } from "./fixtures";
import { installBenchmarkRoutes } from "./fixtures/synchronizedBenchmarkRoutes";

describe("Private synchronized benchmark request", function () {
  it("accepts only the two deployed verifier addresses when taking the request snapshot", async function () {
    const system = await deployInterfoldSystem({
      committeeThresholds: [[0, [2, 3]]],
      deployCircuitVerifier: true,
    });
    const { interfold, mocks, ciphernodeRegistry } = system;
    const config =
      BFV_PROFILES["sync-insecure-64"].configurations[0]!.cryptoConfigId;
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
        ethers.toBeHex(1, 32),
        ethers.toBeHex(2, 32),
        3,
        2,
      ]);
    const pk = await (await deployPk()).getAddress();
    await installBenchmarkRoutes(system, pk, await decryption.getAddress());
    await system.usdcToken.approve(controller, ethers.MaxUint256);
    const now = await networkHelpers.time.latest();
    const request = {
      ...system.request,
      inputWindow: [now + 300, now + 600] as [number, number],
      expectedCryptoConfigId: config,
    };
    const id = await interfold.nexte3Id();
    await expect(interfold.request(request)).to.emit(interfold, "E3Requested");
    const snapshot = await interfold.getE3(id);
    expect(snapshot.pkVerifier).to.equal(pk);
    expect(snapshot.decryptionVerifier).to.equal(await decryption.getAddress());
    const balance = await system.usdcToken.balanceOf(controller);

    await interfold.setPkVerifier(
      BFV_ENCRYPTION_SCHEME_ID,
      await (await deployPk()).getAddress(),
    );
    await expect(interfold.request(request)).to.be.revertedWithCustomError(
      interfold,
      "UnsupportedCryptoConfig",
    );
    await interfold.setPkVerifier(BFV_ENCRYPTION_SCHEME_ID, pk);
    const otherDecryption = await ethers.deployContract(
      "SynchronizedDecryptionVerifier",
      wrapperArgs,
    );
    await interfold.setDecryptionVerifier(
      BFV_ENCRYPTION_SCHEME_ID,
      await otherDecryption.getAddress(),
    );
    await expect(interfold.request(request)).to.be.revertedWithCustomError(
      interfold,
      "UnsupportedCryptoConfig",
    );
    expect(await interfold.nexte3Id()).to.equal(id + 1n);
    expect(await system.usdcToken.balanceOf(controller)).to.equal(balance);
  });
});
