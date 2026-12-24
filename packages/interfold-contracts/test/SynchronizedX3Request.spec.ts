// SPDX-License-Identifier: LGPL-3.0-only
import { expect } from "chai";
import { network } from "hardhat";
import { readFileSync } from "node:fs";

import {
  BFV_ENCRYPTION_SCHEME_ID,
  BFV_PROFILES,
  CIRCUIT_DIMENSIONS,
  COMMITTEES,
  bfvConfiguration,
} from "../bfv";
import {
  BFV_PARAMS_SECURE,
  deployInterfoldSystem,
  ethers,
  networkHelpers,
} from "./fixtures";

const sizes = ["minimum", "micro", "small", "medium"] as const;
function pinsFor(size: (typeof sizes)[number]) {
  return JSON.parse(
    readFileSync(
      new URL(
        `../../../circuits/experiments/sync-prf-x3/request-pins/${size}.json`,
        import.meta.url,
      ),
      "utf8",
    ),
  ) as {
    cryptoConfigId: string;
    c6: string;
    c7: string;
    dkg: { tree: string; c5: string };
  };
}
const field = (value: number) => ethers.toBeHex(value, 32);
const profile = BFV_PROFILES["sync-x3-secure-8192"];

describe("Secure x3 request definitions below admission", function () {
  for (const chainId of [31337, 1]) {
    it(`checks x3 verifier routing on simulated chain ${chainId}`, async function () {
      const connection = await network.connect({
        network: "hardhat",
        override: { chainId },
      });
      try {
        const evm = connection.ethers;
        expect((await evm.provider.getNetwork()).chainId).to.equal(
          BigInt(chainId),
        );
        const lifecycle = await evm.deployContract("InterfoldLifecycle");
        const route = await evm.deployContract("SynchronizedRouteHarness", [], {
          libraries: { InterfoldLifecycle: await lifecycle.getAddress() },
        });
        const controller = await route.getAddress();
        const errors = await evm.getContractAt("IInterfold", controller);
        const verifier = await evm.deployContract("MockCircuitVerifier");
        const registry = await verifier.getAddress();
        const { cryptoConfigId: id, dkg } = pinsFor("micro");
        const pk = await evm.deployContract(
          "SynchronizedDkgPublicationVerifier",
          [
            registry,
            controller,
            id,
            dkg.tree,
            dkg.c5,
            COMMITTEES.micro.n,
            COMMITTEES.micro.h,
          ],
        );
        const dec = await evm.deployContract("SynchronizedDecryptionVerifier", [
          registry,
          registry,
          id,
        ]);
        const pkAddress = await pk.getAddress();
        const decAddress = await dec.getAddress();
        const bind = (requestRegistry: string) =>
          route.bind.staticCall(BFV_ENCRYPTION_SCHEME_ID, id, requestRegistry);
        if (chainId === 31337) {
          await route.setPk(id, pkAddress);
          await route.setDecryption(id, decAddress, registry);
          expect(await bind(registry)).to.deep.equal([pkAddress, decAddress]);
          await expect(bind(controller)).to.be.revertedWithCustomError(
            errors,
            "UnsupportedCryptoConfig",
          );
        } else {
          await expect(
            route.setPk(id, pkAddress),
          ).to.be.revertedWithCustomError(errors, "UnsupportedCryptoConfig");
          await expect(
            route.setDecryption(id, decAddress, registry),
          ).to.be.revertedWithCustomError(errors, "UnsupportedCryptoConfig");
          await expect(bind(registry)).to.be.revertedWithCustomError(
            errors,
            "UnsupportedCryptoConfig",
          );
        }
      } finally {
        await connection.close();
      }
    });
  }

  for (const size of ["small", "medium"] as const) {
    it(`requires ${size} attempt timing at route installation and request binding`, async () => {
      const lifecycle = await ethers.deployContract("InterfoldLifecycle");
      const route = await ethers.deployContract(
        "SynchronizedTimedRouteHarness",
        [],
        {
          libraries: { InterfoldLifecycle: await lifecycle.getAddress() },
        },
      );
      const controller = await route.getAddress();
      const errors = await ethers.getContractAt("IInterfold", controller);
      const circuit = await ethers.deployContract("MockCircuitVerifier");
      const registry = await circuit.getAddress();
      const { cryptoConfigId: id, dkg } = pinsFor(size);
      const { n, h } = COMMITTEES[size];
      const pk = await ethers.deployContract(
        "SynchronizedDkgPublicationVerifier",
        [registry, controller, id, dkg.tree, dkg.c5, n, h],
      );
      const untimed = await ethers.deployContract(
        "SynchronizedDecryptionVerifier",
        [registry, registry, id],
      );
      const timed = await ethers.deployContract(
        "SynchronizedFailoverVerifier",
        [registry, registry, id, 30, 60, 120, 0, 120],
      );
      const dec = await timed.getAddress();
      const bind = () =>
        route.bind.staticCall(BFV_ENCRYPTION_SCHEME_ID, id, registry);
      await route.setPk(id, await pk.getAddress());
      await expect(
        route.setDecryption(id, await untimed.getAddress(), registry),
      ).to.be.revertedWithCustomError(errors, "UnsupportedCryptoConfig");
      await route.setDecryption(id, dec, registry);
      expect(await bind()).to.deep.equal([await pk.getAddress(), dec]);
      // One successor must still be possible after the initial proof cutoff.
      // Leave distinct seconds for READY, submission and exclusive expiry.
      await route.setDecryptionWindow(2 * (30 + 60) + 120 + 2);
      await expect(bind()).to.be.revertedWithCustomError(
        errors,
        "UnsupportedCryptoConfig",
      );
      await route.setDecryptionWindow(2 * (30 + 60) + 120 + 3);
      expect(await bind()).to.deep.equal([await pk.getAddress(), dec]);
      const tooShort = await ethers.deployContract(
        "SynchronizedFailoverVerifier",
        [registry, registry, id, 30, 60, 1, 0, 120],
      );
      await expect(
        route.setDecryption(id, await tooShort.getAddress(), registry),
      ).to.be.revertedWithCustomError(errors, "UnsupportedCryptoConfig");

      // Simulate a route installed before the timing requirement, with matching keys.
      await ethers.provider.send("hardhat_setCode", [
        dec,
        await ethers.provider.getCode(await untimed.getAddress()),
      ]);
      await expect(bind()).to.be.revertedWithCustomError(
        errors,
        "UnsupportedCryptoConfig",
      );
    });
  }

  it("quotes the committee fee but rejects an inactive x3 ID at request admission", async function () {
    const { interfold, request } = await deployInterfoldSystem({
      committeeThresholds: sizes.map((size) => {
        const { committeeSize, h, n } = COMMITTEES[size];
        return [committeeSize, [h, n]];
      }),
    });
    await interfold.setParamSet(profile.paramSet, BFV_PARAMS_SECURE);
    const now = await networkHelpers.time.latest();
    for (const size of sizes) {
      const { committeeSize } = COMMITTEES[size];
      const quote = {
        ...request,
        paramSet: profile.paramSet,
        committeeSize,
        inputWindow: [now + 300, now + 600] as [number, number],
        expectedCryptoConfigId: bfvConfiguration(
          "ss-secure-8192",
          committeeSize,
        ).configId,
      };
      const fee = await interfold.getE3Quote(quote);
      expect(fee).to.be.greaterThan(0n);
      const x3 = {
        ...quote,
        expectedCryptoConfigId: pinsFor(size).cryptoConfigId,
      };
      expect(await interfold.getE3Quote(x3)).to.equal(fee);
      await expect(
        interfold.request.staticCall(x3),
      ).to.be.revertedWithCustomError(interfold, "CryptoConfigChanged");
    }
  });

  it("registers the local Micro pair only for its own identity, apart from SS", async () => {
    const { interfold, ciphernodeRegistry, mocks } =
      await deployInterfoldSystem({ deployCircuitVerifier: true });
    const { cryptoConfigId, dkg } = pinsFor("micro");
    const other = pinsFor("small").cryptoConfigId;
    const honk = await mocks.circuitVerifier!.getAddress();
    const pk = await ethers.deployContract(
      "SynchronizedDkgPublicationVerifier",
      [
        honk,
        await interfold.getAddress(),
        cryptoConfigId,
        dkg.tree,
        dkg.c5,
        COMMITTEES.micro.n,
        COMMITTEES.micro.h,
      ],
    );
    const dec = await ethers.deployContract("SynchronizedDecryptionVerifier", [
      honk,
      await ciphernodeRegistry.getAddress(),
      cryptoConfigId,
    ]);
    const pkAddress = await pk.getAddress();
    const decAddress = await dec.getAddress();
    await interfold.setPkVerifier(cryptoConfigId, pkAddress);
    await interfold.setDecryptionVerifier(cryptoConfigId, decAddress);
    expect(await interfold.getPkVerifier(cryptoConfigId)).to.equal(pkAddress);
    expect(await interfold.getDecryptionVerifier(cryptoConfigId)).to.equal(
      decAddress,
    );
    await expect(
      interfold.setPkVerifier(other, pkAddress),
    ).to.be.revertedWithCustomError(
      ciphernodeRegistry,
      "InvalidSynchronizedDkgPublication",
    );
    await expect(
      interfold.setDecryptionVerifier(other, decAddress),
    ).to.be.revertedWithCustomError(interfold, "UnsupportedCryptoConfig");
    await expect(
      interfold.setPkVerifier(BFV_ENCRYPTION_SCHEME_ID, pkAddress),
    ).to.be.revertedWithCustomError(interfold, "UnsupportedCryptoConfig");
    await expect(
      interfold.setDecryptionVerifier(BFV_ENCRYPTION_SCHEME_ID, decAddress),
    ).to.be.revertedWithCustomError(interfold, "UnsupportedCryptoConfig");
    expect(await interfold.getPkVerifier(BFV_ENCRYPTION_SCHEME_ID)).to.equal(
      await mocks.pkVerifier.getAddress(),
    );
    expect(
      await interfold.getDecryptionVerifier(BFV_ENCRYPTION_SCHEME_ID),
    ).to.equal(await mocks.decryptionVerifier.getAddress());
  });

  for (const size of sizes) {
    it(`binds the ${size} wrappers to the request, its designated rows and ciphertext`, async function () {
      const { h, t, n } = COMMITTEES[size];
      const pins = pinsFor(size);
      expect(pins.dkg, `${size} signed-DKG pins`).to.exist;
      const other = pinsFor(size === "micro" ? "minimum" : "micro");
      const { cryptoConfigId } = profile.configurations.find(
        (entry) => entry.committee === size,
      )!;
      expect(pins.cryptoConfigId).to.equal(cryptoConfigId);
      const mock = await ethers.deployContract("MockCircuitVerifier");
      await mock.setReturnValue(true);
      const honk = await mock.getAddress();
      const wrapper = await ethers.getContractFactory(
        "SynchronizedDkgPublicationVerifier",
      );
      const deployDkg = (tree: string, c5: string, parties: number) =>
        wrapper.deploy(honk, honk, cryptoConfigId, tree, c5, parties, h);
      const dkg = await deployDkg(pins.dkg.tree, pins.dkg.c5, n);
      expect(await dkg.N()).to.equal(n);
      expect(await dkg.H()).to.equal(h);
      await expect(
        deployDkg(other.dkg.tree, pins.dkg.c5, n),
      ).to.be.revertedWithCustomError(wrapper, "InvalidConfiguration");
      await expect(
        deployDkg(pins.dkg.tree, other.dkg.c5, n),
      ).to.be.revertedWithCustomError(wrapper, "InvalidConfiguration");
      await expect(
        deployDkg(pins.dkg.tree, pins.dkg.c5, n + 1),
      ).to.be.revertedWithCustomError(wrapper, "InvalidConfiguration");

      const ids = Array.from({ length: h }, (_, i) => n - h + i);
      const sk = ids.map((id) => field(100 + id));
      const bundles = ids.map((id) => field(200 + id));
      const registry = await ethers.deployContract(
        "BenchmarkSynchronizedAuthority",
        [
          1,
          field(2),
          {
            version: 1,
            verifier: honk,
            cryptoConfigId,
            setupBinding: field(3),
            dealerBatch: field(4),
            pkCommitment: field(5),
            partyIds: ids,
            thresholdPkCommits: ids.map(field),
            skAggCommits: sk,
            keyBundleCommits: bundles,
          },
        ],
      );
      const dec = await ethers.deployContract(
        "SynchronizedDecryptionVerifier",
        [honk, await registry.getAddress(), cryptoConfigId],
      );
      expect(await dec.threshold()).to.equal(t);
      const mask = h > t + 1 ? [field(2 ** (t + 1) - 1)] : [];
      const rows = ids
        .slice(0, t + 1)
        .flatMap((owner, i) => [
          field(0),
          field(3),
          field(owner),
          ...ids.map(field),
          field(0),
          field(6),
          sk[i]!,
          bundles[i]!,
          field(7),
          ...mask,
          field(8),
          field(9),
        ]);
      const width = CIRCUIT_DIMENSIONS.messageCoeffsCount;
      const fields = [
        pins.c6,
        pins.c7,
        ...rows,
        field(37),
        ...Array<string>(width - 1).fill(field(0)),
      ];
      const plaintext = new Uint8Array(CIRCUIT_DIMENSIONS.plaintextByteLen);
      plaintext[0] = 37;
      const verify = (inputs: string[]) =>
        dec.verify(
          1,
          field(6),
          ethers.keccak256(plaintext),
          field(2),
          field(7),
          ethers.AbiCoder.defaultAbiCoder().encode(
            ["bytes", "bytes32[]"],
            ["0x", inputs],
          ),
        );
      expect(await verify(fields)).to.equal(true);
      await expect(
        verify(fields.with(0, other.c6)),
      ).to.be.revertedWithCustomError(dec, "VkHashMismatch");
      await expect(
        verify(fields.with(1, other.c7)),
      ).to.be.revertedWithCustomError(dec, "VkHashMismatch");
      const lastRow = 2 + t * (10 + h + mask.length);
      if (mask.length) {
        await expect(
          verify(fields.with(lastRow + h + 8, field(2 ** (t + 2) - 2))),
        ).to.be.revertedWithCustomError(dec, "InvalidSynchronizedAuthority");
        await expect(
          verify(fields.filter((_, i) => i !== lastRow + h + 8)),
        ).to.be.revertedWithCustomError(dec, "InvalidPublicInputsLength");
      }
      await expect(
        verify(fields.with(lastRow + 2, field(ids[0]!))),
      ).to.be.revertedWithCustomError(dec, "DkgAnchorMismatch");
      await expect(
        verify(fields.with(lastRow + h + 5, field(1))),
      ).to.be.revertedWithCustomError(dec, "DkgAnchorMismatch");
      await expect(
        verify(fields.with(lastRow + h + 7, field(1))),
      ).to.be.revertedWithCustomError(dec, "CiphertextCommitmentMismatch");
    });
  }
});
