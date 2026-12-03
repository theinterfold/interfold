// SPDX-License-Identifier: LGPL-3.0-only
import { expect } from "chai";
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

type Size = "minimum" | "micro" | "small";
function pinsFor(size: Size) {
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
    dkg?: { tree: string; c5: string };
  };
}
const field = (value: number) => ethers.toBeHex(value, 32);
const profile = BFV_PROFILES["sync-x3-secure-8192"];

describe("Secure x3 request definitions below admission", function () {
  it("rejects x3 at the public quote and request entry points", async function () {
    const sizes = ["minimum", "micro", "small"] as const;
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
      expect(await interfold.getE3Quote(quote)).to.be.greaterThan(0n);
      const x3 = {
        ...quote,
        expectedCryptoConfigId: pinsFor(size).cryptoConfigId,
      };
      await expect(interfold.getE3Quote(x3)).to.be.revertedWithCustomError(
        interfold,
        "UnsupportedCryptoConfig",
      );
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
        dkg!.tree,
        dkg!.c5,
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

  for (const size of ["minimum", "micro", "small"] as const) {
    it(`binds the ${size} wrappers to the request, its designated rows and ciphertext`, async function () {
      const { h, t, n } = COMMITTEES[size];
      const pins = pinsFor(size);
      expect(pins.dkg !== undefined).to.equal(size !== "small");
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
      if (pins.dkg) {
        const dkg = await deployDkg(pins.dkg.tree, pins.dkg.c5, n);
        expect(await dkg.N()).to.equal(n);
        expect(await dkg.H()).to.equal(h);
        await expect(
          deployDkg(other.dkg!.tree, pins.dkg.c5, n),
        ).to.be.revertedWithCustomError(wrapper, "InvalidConfiguration");
        await expect(
          deployDkg(pins.dkg.tree, other.dkg!.c5, n),
        ).to.be.revertedWithCustomError(wrapper, "InvalidConfiguration");
        await expect(
          deployDkg(pins.dkg.tree, pins.dkg.c5, n + 1),
        ).to.be.revertedWithCustomError(wrapper, "InvalidConfiguration");
      } else {
        expect(size).to.equal("small");
        await expect(
          deployDkg(other.dkg!.tree, other.dkg!.c5, n),
        ).to.be.revertedWithCustomError(wrapper, "InvalidConfiguration");
      }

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
      const lastRow = 2 + t * (10 + h);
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
