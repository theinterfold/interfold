// SPDX-License-Identifier: LGPL-3.0-only
import { expect } from "chai";
import type {
  BaseContract,
  ContractTransactionReceipt,
  LogDescription,
  TypedDataDomain,
} from "ethers";
import { readFileSync } from "node:fs";

import {
  CIRCUIT_DIMENSIONS,
  COMMITTEES,
  bfvConfiguration,
  bfvRequestDefinition,
} from "../../bfv";
import {
  BFV_PARAMS_SECURE,
  buildRequestParams,
  deployInterfoldSystem,
  ethers,
  networkHelpers,
} from "../fixtures";
import { synchronizedDkgCandidate } from "../fixtures/synchronizedCandidate";
import {
  synchronizedDkgAttestationDomain,
  synchronizedDkgAttestationTypes,
} from "../fixtures/synchronizedDkgAttestation";

const coder = ethers.AbiCoder.defaultAbiCoder();
const field = (value: number | bigint) => ethers.toBeHex(value, 32);
const candidate = (profile: string) =>
  JSON.parse(
    readFileSync(
      `../../circuits/qualification/${profile}/minimum/manifest.json`,
      "utf8",
    ),
  ) as {
    cryptoConfigId: string;
    circuits: { role: string; vkHash: string }[];
  };
const insecure = candidate("sync-insecure-64");
const secure = candidate("sync-secure-8192");
const insecureDkg = synchronizedDkgCandidate("sync-insecure-64");
const secureDkg = synchronizedDkgCandidate("sync-secure-8192");
const config = insecure.cryptoConfigId;
const pins = (m: typeof insecure) =>
  ["share_decryption", "decrypted_shares_aggregation"].map(
    (role) => m.circuits.find((c) => c.role === role)!.vkHash,
  );

function x3Pins(name: string) {
  return JSON.parse(
    readFileSync(
      `../../circuits/experiments/sync-prf-x3/request-pins/${name}.json`,
      "utf8",
    ),
  ) as {
    cryptoConfigId: string;
    c6: string;
    c7: string;
    dkg: { tree: string; c5: string };
  };
}

describe("Synchronized DKG registry authority", function () {
  async function setup() {
    return setupProfile(config);
  }

  const micro = x3Pins("micro");
  const small = x3Pins("insecure-64-small");
  const medium = x3Pins("insecure-64-medium");
  const attemptTiming = [30, 60, 120, 1, 120] as const;
  async function setupProfile(config: string, seedNodeCount?: number) {
    const size =
      config === micro.cryptoConfigId
        ? "micro"
        : config === small.cryptoConfigId
          ? "small"
          : config === medium.cryptoConfigId
            ? "medium"
            : "minimum";
    const { n, h, t } = COMMITTEES[size];
    const legacy = config === secure.cryptoConfigId ? secureDkg : insecureDkg;
    const dkg =
      size === "minimum"
        ? { tree: legacy.setupTreeHash, c5: legacy.c5KeyHash }
        : { micro, small, medium }[size].dkg;
    const circuit = await ethers.deployContract("MockCircuitVerifier");
    await circuit.setReturnValue(true);
    const lifecycle = await ethers.deployContract("InterfoldLifecycle");
    const controller = await ethers.deployContract(
      "SynchronizedDecryptionControllerHarness",
      [],
      {
        libraries: { InterfoldLifecycle: await lifecycle.getAddress() },
      },
    );
    const libraries: Record<string, string> = {};
    for (const name of [
      "PoseidonT3",
      "RegistrySortitionLib",
      "DkgPublicationLib",
    ]) {
      const library = await ethers.deployContract(name);
      libraries[name] = await library.getAddress();
    }
    const seed = await ethers.deployContract("SynchronizedDkgSeedLib", [], {
      libraries: { DkgPublicationLib: libraries.DkgPublicationLib! },
    });
    libraries.SynchronizedDkgSeedLib = await seed.getAddress();
    const factory = await ethers.getContractFactory(
      "SynchronizedDkgRegistryHarness",
      { libraries },
    );
    const registry = await factory.deploy();
    const wrapper = await ethers.deployContract(
      "SynchronizedDkgPublicationVerifier",
      [
        await circuit.getAddress(),
        await controller.getAddress(),
        config,
        dkg.tree,
        dkg.c5,
        n,
        h,
      ],
    );
    const available = await ethers.getSigners();
    const signers = (
      available.length >= n
        ? available
        : Array.from({ length: n }, () => ethers.Wallet.createRandom())
    )
      .slice(0, n)
      .sort((a, b) =>
        a.address.toLowerCase().localeCompare(b.address.toLowerCase()),
      );
    const nodes = signers.map((signer) => signer.address);
    const e3Id = (1n << 200n) + 8n;
    await controller.configure(
      e3Id,
      await registry.getAddress(),
      await wrapper.getAddress(),
      config,
    );
    const contextReceipt: ContractTransactionReceipt | null = await (
      await registry.seed(
        e3Id,
        await controller.getAddress(),
        nodes.slice(0, seedNodeCount),
      )
    ).wait();
    const { chainId } = await ethers.provider.getNetwork();
    const binding = await wrapper.setupBinding(e3Id, nodes);
    const ids = Array.from({ length: h }, (_, row) =>
      h > t + 1 ? row + 1 : 2 * row,
    );
    const dealerBatch = field(71);
    const pkCommitment = field(70);
    const thresholdPkCommits = ids.map((_, row) => field(20 + row));
    const skAggCommits = ids.map((_, row) => field(30 + row));
    const keyBundleCommits = ids.map((_, row) => field(40 + row));
    // Synthetic public fields and a mock circuit outcome test authority, not proof validity.
    const fields = [
      dkg.tree,
      dkg.c5,
      field(BigInt(binding) >> 128n),
      field(BigInt(binding) & ((1n << 128n) - 1n)),
      ...ids.map(field),
      dealerBatch,
      ...thresholdPkCommits,
      ...skAggCommits,
      ...keyBundleCommits,
      pkCommitment,
    ];
    return {
      registry,
      config,
      circuit,
      controller,
      wrapper,
      signers,
      nodes,
      chainId,
      binding,
      e3Id,
      ids,
      fields,
      dealerBatch,
      pkCommitment,
      thresholdPkCommits,
      skAggCommits,
      keyBundleCommits,
      contextReceipt,
    };
  }

  type Fixture = Awaited<ReturnType<typeof setup>>;

  it("establishes the distinct request-frozen synchronized signing domain", async () => {
    const f = await networkHelpers.loadFixture(setup);
    const events = f.contextReceipt!.logs.map((log): LogDescription | null => {
      try {
        return f.registry.interface.parseLog(log);
      } catch {
        return null;
      }
    });
    const context = events.find(
      (event) => event?.name === "SynchronizedDkgContextEstablished",
    )!;
    expect(context.args).to.deep.equal([
      f.e3Id,
      await f.registry.getAddress(),
      await f.wrapper.getAddress(),
      config,
    ]);
    expect(
      events.some(
        (event) => event?.name === "DkgFoldAttestationContextEstablished",
      ),
    ).to.equal(false);
  });

  async function publication(
    f: Fixture,
    changes: Record<string, unknown> = {},
    domainChanges: Partial<TypedDataDomain> = {},
  ) {
    const signatures: string[] = [];
    const { pkCommitment, dealerBatch } = f;
    for (let row = 0; row < f.ids.length; ++row) {
      const partyId = f.ids[row]!;
      signatures.push(
        await f.signers[partyId]!.signTypedData(
          {
            ...synchronizedDkgAttestationDomain(
              f.chainId,
              await f.wrapper.getAddress(),
            ),
            ...domainChanges,
          },
          synchronizedDkgAttestationTypes,
          {
            registry: await f.registry.getAddress(),
            e3Id: f.e3Id,
            cryptoConfigId: f.config,
            setupBinding: f.binding,
            rosterHash: ethers.keccak256(coder.encode(["uint256[]"], [f.ids])),
            dealerBatch,
            pkCommitment,
            partyId,
            skAggCommit: f.skAggCommits[row],
            keyBundleCommit: f.keyBundleCommits[row],
            ...changes,
          },
        ),
      );
    }
    return {
      pkCommitment,
      dealerBatch,
      partyIds: f.ids,
      proof: coder.encode(["bytes", "bytes32[]"], ["0x01", f.fields]),
      signatures,
    };
  }

  async function unchanged(f: Fixture) {
    expect(
      (await f.registry.getSynchronizedDkgAuthority(f.e3Id)).version,
    ).to.equal(0);
    expect(await f.registry.publicKeyHashes(f.e3Id)).to.equal(ethers.ZeroHash);
    await expect(
      f.registry.committeePublicKey(f.e3Id),
    ).to.be.revertedWithCustomError(f.registry, "CommitteeNotPublished");
    expect((await f.controller.getE3(f.e3Id)).committeePublicKey).to.equal(
      ethers.ZeroHash,
    );
  }

  for (const size of ["small", "medium"] as const) {
    it(`authorizes at most H-T ${size} sets and accepts a late historical result exactly once`, async function () {
      this.timeout(60_000);
      const { h, t } = COMMITTEES[size];
      const pins = { small, medium }[size];
      const f = await setupProfile(pins.cryptoConfigId);
      const { registry, controller, e3Id, ids, chainId } = f;
      const verifyingContract = await registry.getAddress();
      await registry.publishSynchronizedCommittee(e3Id, await publication(f));
      const dec = await ethers.deployContract("SynchronizedFailoverVerifier", [
        await f.circuit.getAddress(),
        verifyingContract,
        f.config,
        ...attemptTiming,
      ]);
      const content = field(80);
      const ct = field(81);
      await controller.seedCiphertext(
        e3Id,
        content,
        ct,
        await dec.getAddress(),
      );
      let start = BigInt(await networkHelpers.time.latest());
      const scope = ethers.keccak256(
        coder.encode(Array(5).fill("bytes32"), [
          f.binding,
          f.dealerBatch,
          ethers.keccak256(coder.encode(["uint256[]"], [ids])),
          content,
          ct,
        ]),
      );
      const bit = (i: number) => 1n << BigInt(i);
      const prefix = bit(t + 1) - 1n;
      const committeeHash = await registry.getCommitteeHash(e3Id);
      const domain = BigInt(
        ethers.keccak256(
          coder.encode(
            ["uint256", "address", "uint256", "bytes32", "bytes32", "bytes32"],
            [
              chainId,
              await controller.getAddress(),
              e3Id,
              committeeHash,
              content,
              f.pkCommitment,
            ],
          ),
        ),
      );
      const output = new Uint8Array(CIRCUIT_DIMENSIONS.plaintextByteLen);
      output[0] = 37;
      const result = (mask: bigint) =>
        coder.encode(
          ["bytes", "bytes32[]"],
          [
            "0x01",
            [
              pins.c6,
              pins.c7,
              ...ids.flatMap((id, i) =>
                mask & bit(i)
                  ? [
                      ...f.fields.slice(2, 4),
                      field(id),
                      ...ids.map(field),
                      field(domain >> 128n),
                      field(domain & (bit(128) - 1n)),
                      f.skAggCommits[i],
                      f.keyBundleCommits[i],
                      ct,
                      field(mask),
                      field(82 + i),
                      field(83),
                    ]
                  : [],
              ),
              field(37),
              ...Array(CIRCUIT_DIMENSIONS.messageCoeffsCount - 1).fill(
                field(0),
              ),
            ],
          ],
        );
      const publish = (mask: bigint) =>
        controller.publishPlaintextOutput(e3Id, output, result(mask));
      await expect(publish(prefix << 1n)).to.be.revertedWithCustomError(
        dec,
        "InvalidSynchronizedAuthority",
      );
      for (let k = 0; k < h - t; ++k) {
        const parent = prefix << BigInt(k);
        const next = parent << 1n;
        const phase = k % 2;
        const expiry = start + 115n;
        const signReady = (validUntil: bigint) =>
          Promise.all(
            ids.slice(k + 1, k + t + 2).map((partyId) =>
              f.signers[partyId]!.signTypedData(
                {
                  name: "InterfoldSynchronizedDecryption",
                  version: "1",
                  chainId,
                  verifyingContract,
                },
                {
                  DecryptionReady: [
                    { name: "e3Id", type: "uint256" },
                    { name: "scope", type: "bytes32" },
                    { name: "parentAttempt", type: "uint32" },
                    { name: "designatedMask", type: "uint64" },
                    { name: "phase", type: "uint8" },
                    { name: "removedMask", type: "uint64" },
                    { name: "validUntil", type: "uint64" },
                    { name: "partyId", type: "uint256" },
                  ],
                },
                {
                  e3Id,
                  scope,
                  parentAttempt: k,
                  designatedMask: parent,
                  phase,
                  removedMask: bit(k),
                  validUntil,
                  partyId,
                },
              ),
            ),
          );
        const signed = await signReady(expiry);
        const certificate = (
          designated = next,
          removed = bit(k),
          signatures = signed,
          validUntil = expiry,
          stage = phase,
        ) =>
          coder.encode(
            ["tuple(uint32,uint64,uint64,uint8,uint64,bytes[])"],
            [[k, removed, designated, stage, validUntil, signatures]],
          );
        const advance = (...args: Parameters<typeof certificate>) =>
          registry.advanceDecryptionAttempt.staticCall(
            e3Id,
            certificate(...args),
          );
        if (k === h - t - 1) {
          await expect(advance()).to.be.revertedWithCustomError(
            registry,
            "InvalidDecryptionAttempt",
          );
          break;
        }
        const cutoff = start + (phase ? 90n : 30n);
        await networkHelpers.time.increaseTo(cutoff);
        await expect(advance()).to.be.revertedWithCustomError(
          registry,
          "InvalidDecryptionAttempt",
        );
        // A reverted estimate need not mine a block. Check signatures strictly after cutoff.
        await networkHelpers.time.increaseTo(cutoff + 1n);
        if (k === 0) {
          for (const invalid of [
            () => advance(parent),
            () => advance(next, 0n),
            () => advance(next, bit(h)),
            () => advance(next, bit(k), signed.slice(1)),
            () => advance(next, bit(k), signed, start + 1n),
            () => advance(next, bit(k), signed, expiry, 2),
          ])
            await expect(invalid()).to.be.revertedWithCustomError(
              registry,
              "InvalidDecryptionAttempt",
            );
          await expect(
            advance(next, bit(k), signed.toReversed()),
          ).to.be.revertedWithCustomError(registry, "InvalidDecryptionReady");
          await expect(
            advance(next, bit(k), signed, expiry - 1n),
          ).to.be.revertedWithCustomError(registry, "InvalidDecryptionReady");
          const checkpoint = await networkHelpers.takeSnapshot();
          await controller.setDecryptionDeadline(e3Id, 3599n);
          await expect(advance()).to.be.revertedWithCustomError(
            registry,
            "InvalidDecryptionAttempt",
          );
          await checkpoint.restore();
          for (const malformed of ["0x01", "0x" + "00".repeat(65)]) {
            await expect(
              advance(next, bit(k), [malformed, ...signed.slice(1)]),
            ).to.be.revertedWithCustomError(registry, "InvalidDecryptionReady");
          }
          await networkHelpers.time.increaseTo(expiry);
          await expect(advance()).to.be.revertedWithCustomError(
            registry,
            "InvalidDecryptionAttempt",
          );
          const { decryptionDeadline } = await controller.getDeadlines(e3Id);
          const last = decryptionDeadline - 30n - 60n - 120n;
          await networkHelpers.time.increaseTo(last - 1n);
          await advance(next, bit(k), await signReady(last), last);
          await expect(
            advance(next, bit(k), await signReady(last + 1n), last + 1n),
          ).to.be.revertedWithCustomError(registry, "InvalidDecryptionAttempt");
          await checkpoint.restore();

          // Signing before expulsion does not entitle a spare to join the successor.
          await registry.exclude(e3Id, f.nodes[ids[t + 1]!]!);
          await expect(advance()).to.be.revertedWithCustomError(
            registry,
            "InvalidDecryptionReady",
          );
          await checkpoint.restore();
          // A missing parent can be expelled without changing any roster positions.
          await registry.exclude(e3Id, f.nodes[ids[0]!]!);
        } else {
          await expect(
            advance((next ^ bit(k + 1)) | 1n),
          ).to.be.revertedWithCustomError(registry, "InvalidDecryptionAttempt");
        }
        await expect(
          registry.advanceDecryptionAttempt(e3Id, certificate()),
        ).to.emit(registry, "SynchronizedDecryptionAttemptAuthorized");
        start = BigInt(await networkHelpers.time.latest());
        expect(await registry.isAuthorizedDecryptionSet(e3Id, next)).to.equal(
          true,
        );
        await expect(advance()).to.be.revertedWithCustomError(
          registry,
          "StaleDecryptionAttempt",
        );
      }
      await publish(prefix << 1n);
      expect((await controller.getE3(e3Id)).plaintextOutput).to.equal(
        ethers.hexlify(output),
      );
      await expect(publish(prefix)).to.be.revertedWithoutReason(ethers);
    });
  }

  it("checks decryption authority before consulting the circuit verifier", async () => {
    const f = await networkHelpers.loadFixture(setup);
    await f.registry.publishSynchronizedCommittee(f.e3Id, await publication(f));
    const wrapper = await ethers.deployContract(
      "SynchronizedDecryptionVerifier",
      [await f.circuit.getAddress(), await f.registry.getAddress(), f.config],
    );
    const committee = await f.registry.getCommitteeHash(f.e3Id);
    const domain = field(83);
    const ct = field(19);
    const plaintext = ethers.keccak256(new Uint8Array(50 * 8));
    const rows = f.ids.flatMap((owner, i) => [
      ...f.fields.slice(2, 4),
      field(owner),
      ...f.ids.map(field),
      field(0),
      domain,
      f.skAggCommits[i]!,
      f.keyBundleCommits[i]!,
      ct,
      field(23),
      field(24),
    ]);
    const fields = [
      ...pins(insecure),
      ...rows,
      ...Array<string>(50).fill(field(0)),
    ];
    const call = (
      inputs = fields,
      id = f.e3Id,
      d = domain,
      p = plaintext,
      c = committee,
      cipher = ct,
    ) =>
      wrapper.verify(
        id,
        d,
        p,
        c,
        cipher,
        coder.encode(["bytes", "bytes32[]"], ["0x", inputs]),
      );
    await checkDecryptionAuthority(wrapper, fields, f.e3Id, call);
    await f.circuit.setReturnValue(false);
    await expect(call()).to.be.revertedWithCustomError(wrapper, "InvalidProof");
  });

  it("only constructs a verifier for a known synchronized profile and committee", async () => {
    const f = await networkHelpers.loadFixture(setup);
    const factory = await ethers.getContractFactory(
      "SynchronizedDecryptionVerifier",
    );
    const honk = await f.circuit.getAddress();
    const registry = await f.registry.getAddress();
    for (const [h, r, id] of [
      [ethers.ZeroAddress, registry, config],
      [honk, ethers.ZeroAddress, config],
      [honk, registry, ethers.ZeroHash],
      [honk, registry, field(123)],
      [honk, registry, bfvConfiguration("ss-secure-8192", 0).configId],
    ] as const) {
      await expect(factory.deploy(h, r, id)).to.be.revertedWithCustomError(
        factory,
        "InvalidConfiguration",
      );
    }
  });

  it("binds the rehearsal x3 wrappers to the exact degree and committee", async () => {
    const { interfold, ciphernodeRegistry, mocks } =
      await deployInterfoldSystem({ deployCircuitVerifier: true });
    const circuit = await mocks.circuitVerifier!.getAddress();
    const controller = await interfold.getAddress();
    const registry = await ciphernodeRegistry.getAddress();
    const wrapper = await ethers.getContractFactory(
      "SynchronizedDkgPublicationVerifier",
    );
    for (const size of ["minimum", "micro", "small", "medium"] as const) {
      const { committeeSize, n, h, t } = COMMITTEES[size];
      const cfg = bfvRequestDefinition("sync-insecure-64", committeeSize);
      const local = x3Pins(`insecure-64-${size}`);
      expect(cfg.configId).to.equal(local.cryptoConfigId);
      const deploy = (tree: string, c5: string) =>
        wrapper.deploy(circuit, controller, cfg.configId, tree, c5, n, h);
      const dkg = await deploy(local.dkg.tree, local.dkg.c5);
      expect(await dkg.CRYPTO_CONFIG_ID()).to.equal(cfg.configId);
      const args = [circuit, registry, cfg.configId] as const;
      const dec =
        h > t + 1
          ? await ethers.deployContract("SynchronizedFailoverVerifier", [
              ...args,
              ...attemptTiming,
            ])
          : await ethers.deployContract("SynchronizedDecryptionVerifier", [
              ...args,
            ]);
      expect(await dec.C6_KEY_HASH()).to.equal(local.c6);
      expect(await dec.C7_KEY_HASH()).to.equal(local.c7);
      const pkAddress = await dkg.getAddress();
      const decAddress = await dec.getAddress();
      await interfold.setPkVerifier(cfg.configId, pkAddress);
      await interfold.setDecryptionVerifier(cfg.configId, decAddress);
      expect(await interfold.getPkVerifier(cfg.configId)).to.equal(pkAddress);
      expect(await interfold.getDecryptionVerifier(cfg.configId)).to.equal(
        decAddress,
      );
      const rows = Array<string>(
        (t + 1) * ((h > t + 1 ? 11 : 10) + h) +
          CIRCUIT_DIMENSIONS.messageCoeffsCount,
      ).fill(ethers.ZeroHash);
      const verify = (c6: string, c7: string) =>
        dec.verify(
          1,
          field(0),
          field(0),
          field(0),
          field(0),
          coder.encode(["bytes", "bytes32[]"], ["0x", [c6, c7, ...rows]]),
        );
      for (const other of [
        x3Pins(size),
        x3Pins(`insecure-64-${size === "micro" ? "small" : "micro"}`),
      ]) {
        await expect(
          deploy(other.dkg.tree, local.dkg.c5),
        ).to.be.revertedWithCustomError(wrapper, "InvalidConfiguration");
        await expect(
          deploy(local.dkg.tree, other.dkg.c5),
        ).to.be.revertedWithCustomError(wrapper, "InvalidConfiguration");
        await expect(verify(other.c6, local.c7)).to.be.revertedWithCustomError(
          dec,
          "VkHashMismatch",
        );
        await expect(verify(local.c6, other.c7)).to.be.revertedWithCustomError(
          dec,
          "VkHashMismatch",
        );
      }
    }
  });

  it("rejects x3 at request admission for both parameter slots at every size", async () => {
    const sizes = Object.values(COMMITTEES);
    const { interfold, request } = await deployInterfoldSystem({
      committeeThresholds: sizes.map(({ committeeSize, h, n }) => [
        committeeSize,
        [h, n],
      ]),
    });
    await interfold.setParamSet(3, BFV_PARAMS_SECURE);
    const now = await networkHelpers.time.latest();
    for (const { committeeSize } of sizes) {
      for (const tier of ["insecure-64", "secure-8192"] as const) {
        const x3 = bfvRequestDefinition(`sync-${tier}`, committeeSize);
        const params = {
          ...request,
          committeeSize,
          paramSet: x3.paramSet,
          expectedCryptoConfigId: x3.configId,
          inputWindow: [now + 300, now + 600] as [number, number],
        };
        const ss = bfvConfiguration(`ss-${tier}`, committeeSize);
        expect(await interfold.getE3Quote(params)).to.equal(
          await interfold.getE3Quote({
            ...params,
            expectedCryptoConfigId: ss.configId,
          }),
        );
        await expect(
          interfold.request.staticCall(params),
        ).to.be.revertedWithCustomError(interfold, "CryptoConfigChanged");
      }
    }
  });

  it("registers secure Medium verifiers under their own ID without admitting requests", async () => {
    const { committeeSize, n, h } = COMMITTEES.medium;
    const { interfold, ciphernodeRegistry, mocks, request } =
      await deployInterfoldSystem({
        deployCircuitVerifier: true,
        committeeThresholds: [[committeeSize, [h, n]]],
      });
    const honk = await mocks.circuitVerifier!.getAddress();
    const { configId, paramSet } = bfvRequestDefinition(
      "sync-secure-8192",
      committeeSize,
    );
    const securePins = x3Pins("medium");
    const rehearsal = x3Pins("insecure-64-medium");
    expect(securePins.cryptoConfigId).to.equal(configId);
    const publication = await ethers.deployContract(
      "SynchronizedDkgPublicationVerifier",
      [
        honk,
        await interfold.getAddress(),
        configId,
        securePins.dkg.tree,
        securePins.dkg.c5,
        n,
        h,
      ],
    );
    const decryption = await ethers.deployContract(
      "SynchronizedFailoverVerifier",
      [honk, await ciphernodeRegistry.getAddress(), configId, ...attemptTiming],
    );
    expect(await decryption.C6_KEY_HASH()).to.equal(securePins.c6);
    expect(await decryption.C7_KEY_HASH()).to.equal(securePins.c7);
    const pk = await publication.getAddress();
    const dec = await decryption.getAddress();
    await interfold.setPkVerifier(configId, pk);
    await interfold.setDecryptionVerifier(configId, dec);
    expect(await interfold.getPkVerifier(configId)).to.equal(pk);
    expect(await interfold.getDecryptionVerifier(configId)).to.equal(dec);
    await expect(
      interfold.setPkVerifier(rehearsal.cryptoConfigId, pk),
    ).to.be.revertedWithCustomError(
      ciphernodeRegistry,
      "InvalidSynchronizedDkgPublication",
    );
    await expect(
      interfold.setDecryptionVerifier(rehearsal.cryptoConfigId, dec),
    ).to.be.revertedWithCustomError(interfold, "UnsupportedCryptoConfig");
    await interfold.setParamSet(paramSet, BFV_PARAMS_SECURE);
    const now = await networkHelpers.time.latest();
    await expect(
      interfold.request.staticCall({
        ...request,
        paramSet,
        committeeSize,
        expectedCryptoConfigId: configId,
        inputWindow: [now + 300, now + 600],
      }),
    ).to.be.revertedWithCustomError(interfold, "CryptoConfigChanged");
  });

  it("selects both qualified keys from the frozen Minimum identity", async () => {
    const f = await setupProfile(secure.cryptoConfigId);
    await f.registry.publishSynchronizedCommittee(f.e3Id, await publication(f));
    const registry = await f.registry.getAddress();
    const honk = await f.circuit.getAddress();
    for (const manifest of [insecure, secure]) {
      const wrapper = await ethers.deployContract(
        "SynchronizedDecryptionVerifier",
        [honk, registry, manifest.cryptoConfigId],
      );
      expect([
        await wrapper.C6_KEY_HASH(),
        await wrapper.C7_KEY_HASH(),
      ]).to.deep.equal(pins(manifest));
      const committee = await f.registry.getCommitteeHash(f.e3Id);
      const verify = (children: string[]) =>
        wrapper.verify(
          f.e3Id,
          field(1),
          field(1),
          committee,
          field(1),
          coder.encode(
            ["bytes", "bytes32[]"],
            ["0x", [...children, ...Array(74).fill(field(0))]],
          ),
        );
      const expected = pins(manifest);
      const foreign = pins(manifest === secure ? insecure : secure);
      for (const children of [
        [expected[0]!, foreign[1]!],
        [foreign[0]!, expected[1]!],
        foreign,
      ]) {
        await expect(verify(children)).to.be.revertedWithCustomError(
          wrapper,
          "VkHashMismatch",
        );
      }
      await expect(verify(expected)).to.be.revertedWithCustomError(
        wrapper,
        manifest === secure
          ? "DomainBindingMismatch"
          : "InvalidSynchronizedAuthority",
      );
    }
  });

  async function checkDecryptionAuthority(
    wrapper: BaseContract,
    fields: string[],
    id: bigint,
    call: (
      fields?: string[],
      id?: bigint,
      domain?: string,
      plaintext?: string,
      committee?: string,
      ciphertext?: string,
    ) => Promise<boolean>,
  ) {
    expect(await call()).to.equal(true);
    await expect(call(undefined, id + 1n)).to.be.revertedWithCustomError(
      wrapper,
      "InvalidSynchronizedAuthority",
    );
    await expect(
      call(undefined, undefined, field(1)),
    ).to.be.revertedWithCustomError(wrapper, "DomainBindingMismatch");
    await expect(
      call(undefined, undefined, undefined, field(1)),
    ).to.be.revertedWithCustomError(wrapper, "PlaintextHashMismatch");
    await expect(
      call(undefined, undefined, undefined, undefined, field(1)),
    ).to.be.revertedWithCustomError(wrapper, "DomainBindingMismatch");
    await expect(
      call(undefined, undefined, undefined, undefined, undefined, field(1)),
    ).to.be.revertedWithCustomError(wrapper, "CiphertextCommitmentMismatch");
    await expect(call(fields.slice(0, -1))).to.be.revertedWithCustomError(
      wrapper,
      "InvalidPublicInputsLength",
    );
    const changed = (idx: number, value: bigint = BigInt(fields[idx]!) ^ 1n) =>
      fields.map((v, i) => (i === idx ? field(value) : v));
    for (const idx of [0, 1]) {
      await expect(call(changed(idx))).to.be.revertedWithCustomError(
        wrapper,
        "VkHashMismatch",
      );
    }
    // Each 12-field row is checked against the published authority before Honk.
    for (const start of [2, 14]) {
      for (const [offset, error] of [
        [0, "DomainBindingMismatch"],
        [1, "DomainBindingMismatch"],
        [2, "DkgAnchorMismatch"],
        [3, "DkgAnchorMismatch"],
        [4, "DkgAnchorMismatch"],
        [5, "DomainBindingMismatch"],
        [6, "DomainBindingMismatch"],
        [7, "DkgAnchorMismatch"],
        [8, "DkgAnchorMismatch"],
        [9, "CiphertextCommitmentMismatch"],
      ] as const) {
        await expect(
          call(changed(start + offset)),
        ).to.be.revertedWithCustomError(wrapper, error);
      }
    }
    await expect(call(changed(12, 1n << 255n))).to.be.revertedWithCustomError(
      wrapper,
      "NonCanonicalPublicInput",
    );
    await expect(call(changed(26, 1n << 64n))).to.be.revertedWithCustomError(
      wrapper,
      "MessageCoefficientOutOfRange",
    );
  }

  it("requires the full Micro committee and exactly H rows for registry authority", async () => {
    const { n, h } = COMMITTEES.micro;
    const short = await setupProfile(micro.cryptoConfigId, n - 1);
    await expect(
      short.registry.publishSynchronizedCommittee(
        short.e3Id,
        await publication(short),
      ),
    ).to.be.revertedWithCustomError(
      short.registry,
      "InvalidSynchronizedDkgPublication",
    );
    await unchanged(short);

    const f = await setupProfile(micro.cryptoConfigId);
    const candidate = await publication(f);
    await expect(
      f.registry.publishSynchronizedCommittee(f.e3Id, {
        ...candidate,
        partyIds: candidate.partyIds.slice(1),
        signatures: candidate.signatures.slice(1),
      }),
    ).to.be.revertedWithCustomError(
      f.registry,
      "InvalidSynchronizedDkgPublication",
    );
    await unchanged(f);
    await f.registry.publishSynchronizedCommittee(f.e3Id, candidate);
    const authority = await f.registry.getSynchronizedDkgAuthority(f.e3Id);
    expect(authority.cryptoConfigId).to.equal(micro.cryptoConfigId);
    expect(authority.partyIds).to.have.length(h);
    expect([...authority.partyIds]).to.deep.equal(f.ids.map(BigInt));
    expect([...authority.thresholdPkCommits]).to.deep.equal(
      f.thresholdPkCommits,
    );
    expect([...authority.skAggCommits]).to.deep.equal(f.skAggCommits);
    expect([...authority.keyBundleCommits]).to.deep.equal(f.keyBundleCommits);
  });

  it("publishes distinct immutable anchors with consent of every selected recipient", async () => {
    const f = await networkHelpers.loadFixture(setup);
    // Frozen pre-extension ICiphernodeRegistry ERC-165 ID.
    expect(await f.registry.supportsInterface("0xe921dc0e")).to.equal(true);
    const candidate = await publication(f);
    await expect(
      f.registry.publishSynchronizedCommittee(f.e3Id, candidate),
    ).to.emit(f.registry, "SynchronizedDkgAuthorityPublished");
    const authority = await f.registry.getSynchronizedDkgAuthority(f.e3Id);
    expect(authority.version).to.equal(1);
    expect(authority.verifier).to.equal(await f.wrapper.getAddress());
    expect(authority.cryptoConfigId).to.equal(config);
    expect(authority.setupBinding).to.equal(f.binding);
    expect(authority.dealerBatch).to.equal(candidate.dealerBatch);
    expect(authority.pkCommitment).to.equal(candidate.pkCommitment);
    expect([...authority.partyIds]).to.deep.equal([0n, 2n]);
    expect([...authority.thresholdPkCommits]).to.deep.equal([
      field(20),
      field(21),
    ]);
    expect([...authority.skAggCommits]).to.deep.equal([field(30), field(31)]);
    expect([...authority.keyBundleCommits]).to.deep.equal([
      field(40),
      field(41),
    ]);
    expect(
      (await f.registry.getDkgAnchors(f.e3Id)).map(
        (column: readonly unknown[]) => [...column],
      ),
    ).to.deep.equal([[], [], []]);
    await expect(
      f.registry.publishSynchronizedCommittee(f.e3Id, candidate),
    ).to.be.revertedWithCustomError(f.registry, "CommitteeAlreadyPublished");
  });

  for (const [name, value] of [
    ["registry", "0x1212121212121212121212121212121212121212"],
    ["e3Id", 9n],
    ["cryptoConfigId", field(1)],
    ["setupBinding", field(2)],
    ["rosterHash", field(3)],
    ["dealerBatch", field(4)],
    ["pkCommitment", field(5)],
    ["partyId", 1],
    ["skAggCommit", field(6)],
    ["keyBundleCommit", field(7)],
  ] as const) {
    it(`rejects consent for another ${name} without reserving the key`, async () => {
      const f = await networkHelpers.loadFixture(setup);
      await expect(
        f.registry.publishSynchronizedCommittee(
          f.e3Id,
          await publication(f, { [name]: value }),
        ),
      ).to.be.revertedWithCustomError(
        f.registry,
        "InvalidSynchronizedDkgPublication",
      );
      await unchanged(f);
      await f.registry.publishSynchronizedCommittee(
        f.e3Id,
        await publication(f),
      );
    });
  }

  for (const domain of [
    { chainId: 1n },
    { verifyingContract: "0x1212121212121212121212121212121212121212" },
    { name: "InterfoldDkgFoldAttestation" },
    { version: "2" },
  ]) {
    it(`rejects a different attestation domain ${Object.keys(domain)[0]}`, async () => {
      const f = await networkHelpers.loadFixture(setup);
      await expect(
        f.registry.publishSynchronizedCommittee(
          f.e3Id,
          await publication(f, {}, domain),
        ),
      ).to.be.revertedWithCustomError(
        f.registry,
        "InvalidSynchronizedDkgPublication",
      );
      await unchanged(f);
    });
  }

  it("requires exactly H correctly ordered signatures, not duplicates or a quorum shortcut", async () => {
    const f = await networkHelpers.loadFixture(setup);
    const candidate = await publication(f);
    for (const signatures of [
      candidate.signatures.slice(0, 1),
      [...candidate.signatures, candidate.signatures[0]!],
      [candidate.signatures[0]!, candidate.signatures[0]!],
      [...candidate.signatures].reverse(),
    ]) {
      await expect(
        f.registry.publishSynchronizedCommittee(f.e3Id, {
          ...candidate,
          signatures,
        }),
      ).to.be.revertedWithCustomError(
        f.registry,
        "InvalidSynchronizedDkgPublication",
      );
      await unchanged(f);
    }
  });

  it("rejects an inactive canonical signer, invalid proof, and the legacy SS publication entry", async () => {
    const f = await networkHelpers.loadFixture(setup);
    const candidate = await publication(f);
    await expect(
      f.registry.publishCommittee(
        f.e3Id,
        candidate.pkCommitment,
        candidate.proof,
        "0x01",
      ),
    ).to.be.revertedWithCustomError(
      f.registry,
      "SynchronizedDkgPublicationRequired",
    );
    await f.circuit.setReturnValue(false);
    await expect(
      f.registry.publishSynchronizedCommittee(f.e3Id, candidate),
    ).to.be.revertedWithCustomError(f.wrapper, "InvalidPublication");
    await f.circuit.setReturnValue(true);
    await f.registry.exclude(f.e3Id, f.nodes[2]!);
    await expect(
      f.registry.publishSynchronizedCommittee(f.e3Id, candidate),
    ).to.be.revertedWithCustomError(
      f.registry,
      "InvalidSynchronizedDkgPublication",
    );
    await unchanged(f);
  });

  it("uses request-frozen configuration/verifier and rolls back a rejected lifecycle callback", async () => {
    const f = await networkHelpers.loadFixture(setup);
    const candidate = await publication(f);
    await f.controller.configure(
      f.e3Id,
      await f.registry.getAddress(),
      await f.wrapper.getAddress(),
      field(1),
    );
    await expect(
      f.registry.publishSynchronizedCommittee(f.e3Id, candidate),
    ).to.be.revertedWithCustomError(
      f.registry,
      "InvalidSynchronizedDkgPublication",
    );
    await f.controller.configure(
      f.e3Id,
      await f.registry.getAddress(),
      await f.wrapper.getAddress(),
      config,
    );
    await f.controller.setReject(true);
    await expect(
      f.registry.publishSynchronizedCommittee(f.e3Id, candidate),
    ).to.be.revertedWithCustomError(f.controller, "CallbackRejected");
    await unchanged(f);
    await f.controller.setReject(false);
    await f.registry.publishSynchronizedCommittee(f.e3Id, candidate);
  });

  it("requires consent for the exact request verifier, not another identical deployment", async () => {
    const f = await networkHelpers.loadFixture(setup);
    const candidate = await publication(f);
    const replacement = await ethers.deployContract(
      "SynchronizedDkgPublicationVerifier",
      [
        await f.circuit.getAddress(),
        await f.controller.getAddress(),
        config,
        insecureDkg.setupTreeHash,
        insecureDkg.c5KeyHash,
        3,
        2,
      ],
    );
    await f.controller.configure(
      f.e3Id,
      await f.registry.getAddress(),
      await replacement.getAddress(),
      config,
    );
    await expect(
      f.registry.publishSynchronizedCommittee(f.e3Id, candidate),
    ).to.be.revertedWithCustomError(
      f.registry,
      "InvalidSynchronizedDkgPublication",
    );
    await unchanged(f);
    await f.registry.publishSynchronizedCommittee(
      f.e3Id,
      await publication({ ...f, wrapper: replacement }),
    );
    expect(
      (await f.registry.getSynchronizedDkgAuthority(f.e3Id)).verifier,
    ).to.equal(await replacement.getAddress());
  });

  it("rejects an SS identity and noncanonical N/H before any proof can be accepted", async () => {
    const f = await networkHelpers.loadFixture(setup);
    for (const [identity, n, h] of [
      [bfvConfiguration("ss-insecure-64", 0).configId, 3, 2],
      [bfvConfiguration("ss-secure-8192", 0).configId, 3, 2],
      [config, 4, 2],
      [config, 3, 1],
    ] as const) {
      await expect(
        ethers.deployContract("SynchronizedDkgPublicationVerifier", [
          await f.circuit.getAddress(),
          await f.controller.getAddress(),
          identity,
          insecureDkg.setupTreeHash,
          insecureDkg.c5KeyHash,
          n,
          h,
        ]),
      ).to.be.revertedWithCustomError(f.wrapper, "InvalidConfiguration");
    }
  });

  it("binds each Minimum DKG configuration to its own setup tree and C5 key", async () => {
    for (const [local, other] of [
      [insecureDkg, secureDkg],
      [secureDkg, insecureDkg],
    ] as const) {
      const f = await setupProfile(local.cryptoConfigId);
      const circuit = await f.circuit.getAddress();
      const controller = await f.controller.getAddress();
      const registry = await f.registry.getAddress();
      const candidate = await publication(f);
      const deploy = (tree: string, c5: string) =>
        ethers.deployContract("SynchronizedDkgPublicationVerifier", [
          circuit,
          controller,
          local.cryptoConfigId,
          tree,
          c5,
          3,
          2,
        ]);
      const wrapper = f.wrapper;
      expect(await wrapper.SETUP_TREE_HASH()).to.equal(local.setupTreeHash);
      expect(await wrapper.C5_KEY_HASH()).to.equal(local.c5KeyHash);
      for (const [tree, c5] of [
        [other.setupTreeHash, local.c5KeyHash],
        [local.setupTreeHash, other.c5KeyHash],
        [other.setupTreeHash, other.c5KeyHash],
      ] as const) {
        await expect(deploy(tree, c5)).to.be.revertedWithCustomError(
          wrapper,
          "InvalidConfiguration",
        );
        const stale = await ethers.deployContract(
          "SynchronizedDkgMetadataHarness",
          [controller, local.cryptoConfigId, tree, c5],
        );
        const id = f.e3Id + 1n;
        const verifier = await stale.getAddress();
        await f.controller.configure(
          id,
          registry,
          verifier,
          local.cryptoConfigId,
        );
        await expect(
          f.registry.seed(id, controller, f.nodes),
        ).to.be.revertedWithCustomError(
          f.registry,
          "InvalidSynchronizedDkgPublication",
        );
        // Model a request finalized before the registry began checking the frozen wrapper's pins.
        await f.controller.configure(
          f.e3Id,
          registry,
          verifier,
          local.cryptoConfigId,
        );
        await expect(
          f.registry.publishSynchronizedCommittee(f.e3Id, candidate),
        ).to.be.revertedWithCustomError(
          f.registry,
          "InvalidSynchronizedDkgPublication",
        );
        await unchanged(f);
      }
    }
  });

  it("rejects synchronized identities under the insecure SS parameter slot and preserves ERC-165", async () => {
    const system = await deployInterfoldSystem({ deployCircuitVerifier: true });
    expect(await system.interfold.supportsInterface("0x1befd4d3")).to.equal(
      true,
    );
    const rehearsalId = insecureDkg.cryptoConfigId;
    const circuit = await system.mocks.circuitVerifier!.getAddress();
    const pk = await ethers.deployContract(
      "SynchronizedDkgPublicationVerifier",
      [
        circuit,
        await system.interfold.getAddress(),
        rehearsalId,
        insecureDkg.setupTreeHash,
        insecureDkg.c5KeyHash,
        3,
        2,
      ],
    );
    const dec = await ethers.deployContract("SynchronizedDecryptionVerifier", [
      circuit,
      await system.ciphernodeRegistry.getAddress(),
      rehearsalId,
    ]);
    for (const [method, wrapper] of [
      ["setPkVerifier", pk],
      ["setDecryptionVerifier", dec],
    ] as const) {
      await expect(
        system.interfold[method](rehearsalId, await wrapper.getAddress()),
      ).to.be.revertedWithCustomError(
        system.interfold,
        "UnsupportedCryptoConfig",
      );
    }
    const params = await buildRequestParams(
      system.mocks.e3Program,
      system.mocks.decryptionVerifier,
    );
    for (const { cryptoConfigId } of [insecure, secure]) {
      await expect(
        system.interfold.request({
          ...params,
          expectedCryptoConfigId: cryptoConfigId,
          expectedFeeToken: await system.usdcToken.getAddress(),
          maxFee: ethers.MaxUint256,
        }),
      ).to.be.revertedWithCustomError(system.interfold, "CryptoConfigChanged");
    }
  });

  it("refuses the retired secure Minimum identity without changing the secure SS request", async () => {
    const { interfold, mocks, usdcToken } = await deployInterfoldSystem({
      deployCircuitVerifier: true,
    });
    await interfold.setParamSet(3, BFV_PARAMS_SECURE);
    await usdcToken.approve(await interfold.getAddress(), ethers.MaxUint256);
    const params = {
      ...(await buildRequestParams(mocks.e3Program, mocks.decryptionVerifier, {
        paramSet: 3,
        committeeSize: 0,
      })),
      expectedFeeToken: await usdcToken.getAddress(),
      maxFee: ethers.MaxUint256,
    };
    const legacy = { ...params, expectedCryptoConfigId: secure.cryptoConfigId };
    const ss = {
      ...params,
      expectedCryptoConfigId: bfvConfiguration("ss-secure-8192", 0).configId,
    };
    expect(await interfold.getE3Quote(legacy)).to.equal(
      await interfold.getE3Quote(ss),
    );
    const next = await interfold.nexte3Id();
    await expect(interfold.request(legacy)).to.be.revertedWithCustomError(
      interfold,
      "CryptoConfigChanged",
    );
    for (const method of ["setPkVerifier", "setDecryptionVerifier"] as const) {
      await expect(
        interfold[method](
          secure.cryptoConfigId,
          await mocks.circuitVerifier!.getAddress(),
        ),
      ).to.be.revertedWithCustomError(interfold, "UnsupportedCryptoConfig");
    }
    await interfold.request(ss);
    const frozen = await interfold.getE3(next);
    expect(frozen.pkVerifier).to.equal(await mocks.pkVerifier.getAddress());
    expect(frozen.decryptionVerifier).to.equal(
      await mocks.decryptionVerifier.getAddress(),
    );
  });
});
