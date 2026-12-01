// SPDX-License-Identifier: LGPL-3.0-only
import { expect } from "chai";
import type {
  BaseContract,
  ContractTransactionReceipt,
  LogDescription,
  TypedDataDomain,
} from "ethers";
import {
  copyFileSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import { COMMITTEES, bfvConfiguration } from "../../bfv";
import {
  BFV_PARAMS_SECURE,
  buildRequestParams,
  deployInterfoldSystem,
  ethers,
  networkHelpers,
} from "../fixtures";
import { ProofCleanupError, runProofCommand } from "../fixtures/proofCommand";
import {
  decryptionCandidate,
  synchronizedDkgCandidate,
} from "../fixtures/synchronizedCandidate";
import {
  synchronizedDkgAttestationDomain,
  synchronizedDkgAttestationTypes,
} from "../fixtures/synchronizedDkgAttestation";
import {
  compileSynchronized,
  deployCompiled,
} from "../fixtures/synchronizedSolidity";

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

describe("Synchronized DKG registry authority", function () {
  async function setup() {
    return setupProfile(config);
  }

  async function setupProfile(config: string) {
    const dkg = config === secure.cryptoConfigId ? secureDkg : insecureDkg;
    const circuit = await ethers.deployContract("MockCircuitVerifier");
    await circuit.setReturnValue(true);
    const controller = await ethers.deployContract(
      "SynchronizedDkgControllerHarness",
    );
    const libraries: Record<string, string> = {};
    for (const name of [
      "PoseidonT3",
      "RegistrySortitionLib",
      "DkgPublicationLib",
      "SynchronizedDkgSeedLib",
    ]) {
      const library = await ethers.deployContract(name);
      libraries[name] = await library.getAddress();
    }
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
        dkg.setupTreeHash,
        dkg.c5KeyHash,
        3,
        2,
      ],
    );
    const signers = (await ethers.getSigners())
      .slice(0, 3)
      .sort((a, b) =>
        a.address.toLowerCase().localeCompare(b.address.toLowerCase()),
      );
    const nodes = signers.map((signer) => signer.address) as [
      string,
      string,
      string,
    ];
    const e3Id = (1n << 200n) + 8n;
    await controller.configure(
      e3Id,
      await registry.getAddress(),
      await wrapper.getAddress(),
      config,
    );
    const contextReceipt: ContractTransactionReceipt | null = await (
      await registry.seed(e3Id, await controller.getAddress(), nodes)
    ).wait();
    const { chainId } = await ethers.provider.getNetwork();
    const binding = await wrapper.setupBinding(e3Id, nodes);
    const ids = [0, 2];
    // Synthetic public fields and a mock circuit outcome test authority, not proof validity.
    const fields = [
      dkg.setupTreeHash,
      dkg.c5KeyHash,
      field(BigInt(binding) >> 128n),
      field(BigInt(binding) & ((1n << 128n) - 1n)),
      ...ids.map(field),
      field(71),
      field(20),
      field(21),
      field(30),
      field(31),
      field(40),
      field(41),
      field(70),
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
    const pkCommitment = f.fields[13]!;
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
            dealerBatch: f.fields[6],
            pkCommitment,
            partyId,
            skAggCommit: f.fields[9 + row],
            keyBundleCommit: f.fields[11 + row],
            ...changes,
          },
        ),
      );
    }
    return {
      pkCommitment,
      dealerBatch: f.fields[6]!,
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

  (process.env.E3_SYNC_DECRYPTION_PROOFS === "1" ? it : it.skip)(
    "binds a real synchronized decryption to the signed registry publication",
    async function () {
      // Includes the locked Rust build on cold CI workers.
      this.timeout(50 * 60_000);
      // Leave time for group teardown and the EVM checks after the last proof tool.
      const deadline = performance.now() + 48 * 60_000;
      // A separate finalized request is seeded below with the real DKG verifier.
      const base = await networkHelpers.loadFixture(setup);
      const f = { ...base, e3Id: base.e3Id + 1n };
      const root = resolve("../..");
      const dir = mkdtempSync(join(tmpdir(), "sync-decryption-"));
      let cleanup = true;
      try {
        const fixture = join(dir, "export");
        const context = join(dir, "context.json");
        const interfold = await f.controller.getAddress();
        const committee = ethers.keccak256(ethers.concat(f.nodes));
        writeFileSync(
          context,
          JSON.stringify({
            chain_id: Number(f.chainId),
            e3_id: ethers.toBeHex(f.e3Id),
            interfold,
            nodes: f.nodes,
          }),
        );
        await runProofCommand(deadline, "pnpm", ["rust:test:sync-dkg:proofs"], {
          cwd: root,
          env: {
            ...process.env,
            E3_ZK_PROVER_SKIP_FIXTURE_BUILD: "1",
            E3_SYNC_DECRYPTION_CONTEXT: context,
            E3_SYNC_DECRYPTION_EXPORT: fixture,
            E3_SYNC_DKG_EXPORT: join(dir, "dkg"),
          },
        });
        const dkgDir = join(dir, "dkg");
        copyFileSync(
          join(dkgDir, "SynchronizedHonk.sol"),
          join(dkgDir, "DkgHonk.sol"),
        );
        await runProofCommand(
          deadline,
          "pnpm",
          [
            "build:circuits",
            "qualify-dkg-candidate",
            "--preset",
            "sync-insecure-64",
            "--output",
            dkgDir,
          ],
          { cwd: root },
        );
        await runProofCommand(
          deadline,
          "pnpm",
          [
            "build:circuits",
            "decryption-candidate",
            "--preset",
            "sync-insecure-64",
            "--output",
            fixture,
          ],
          { cwd: root },
        );
        const source = "SynchronizedHonk.sol";
        const deployHonk = (path: string, name: string) =>
          deployCompiled(
            compileSynchronized({
              [source]: { content: readFileSync(join(path, source), "utf8") },
            }),
            f.signers[0]!,
          )(source, name);
        decryptionCandidate(join(fixture, "candidate"), "sync-insecure-64");
        const honk = await deployHonk(
          join(
            fixture,
            "candidate/evm/recursive_aggregation/decryption_aggregator",
          ),
          "DecryptionAggregatorVerifier",
        );
        const expected = JSON.parse(
          readFileSync(join(fixture, "expected.json"), "utf8"),
        );
        const fields = ethers
          .hexlify(readFileSync(join(fixture, "public_inputs")))
          .slice(2)
          .match(/.{64}/g)!
          .map((x) => "0x" + x);
        const raw = readFileSync(join(fixture, "proof"));
        const bytes = (x: number[]) => ethers.hexlify(Uint8Array.from(x));
        const wrapper = await ethers.deployContract(
          "SynchronizedDecryptionVerifier",
          [await honk.getAddress(), await f.registry.getAddress(), f.config],
        );
        const dkg = JSON.parse(
          readFileSync(join(dir, "dkg", "publication.json"), "utf8"),
        );
        const dkgHonk = await deployHonk(
          join(dir, "dkg"),
          "DkgAggregatorVerifier",
        );
        f.wrapper = await ethers.deployContract(
          "SynchronizedDkgPublicationVerifier",
          [
            await dkgHonk.getAddress(),
            interfold,
            config,
            dkg.setup_tree,
            dkg.c5_key_hash,
            3,
            2,
          ],
        );
        await f.controller.configure(
          f.e3Id,
          await f.registry.getAddress(),
          await f.wrapper.getAddress(),
          config,
        );
        await f.registry.seed(f.e3Id, interfold, f.nodes);
        f.binding = await f.wrapper.setupBinding(f.e3Id, f.nodes);
        f.fields = dkg.public_inputs;
        expect(dkg.sk_commitments).to.deep.equal(expected.sk.map(bytes));
        expect(dkg.key_bundles).to.deep.equal(expected.bundles.map(bytes));
        expect(dkg.pk_commitment).to.equal(expected.pk);
        const signed = await publication(f);
        await f.registry.publishSynchronizedCommittee(f.e3Id, {
          ...signed,
          proof: coder.encode(["bytes", "bytes32[]"], [dkg.proof, f.fields]),
        });
        const pk = (await f.controller.getE3(f.e3Id)).committeePublicKey;
        const domain = ethers.keccak256(
          coder.encode(
            ["uint256", "address", "uint256", "bytes32", "bytes32", "bytes32"],
            [
              f.chainId,
              interfold,
              f.e3Id,
              committee,
              expected.ciphertext_hash,
              pk,
            ],
          ),
        );
        const plaintext = ethers.keccak256(bytes(expected.plaintext));
        const ct = bytes(expected.ciphertext);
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
            coder.encode(["bytes", "bytes32[]"], [raw, inputs]),
          );
        await checkDecryptionAuthority(wrapper, fields, f.e3Id, call);
        // d is authenticated only by the real proof.
        const altered = [...fields];
        altered[12] = field(BigInt(altered[12]!) ^ 1n);
        await expect(call(altered)).to.be.revert(ethers);
      } catch (error) {
        if (error instanceof ProofCleanupError) {
          cleanup = false;
          throw new Error(`Retained proof fixture at ${dir}`, { cause: error });
        }
        throw error;
      } finally {
        if (cleanup) rmSync(dir, { recursive: true, force: true });
      }
    },
  );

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
      f.fields[9 + i]!,
      f.fields[11 + i]!,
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
    await system.interfold.setPkVerifier(rehearsalId, await pk.getAddress());
    await system.interfold.setDecryptionVerifier(
      rehearsalId,
      await dec.getAddress(),
    );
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

  it("freezes both secure Minimum routes alongside SS across verifier rotation", async () => {
    const { interfold, ciphernodeRegistry, mocks, usdcToken } =
      await deployInterfoldSystem({ deployCircuitVerifier: true });
    const controller = await interfold.getAddress();
    const registry = await ciphernodeRegistry.getAddress();
    const honk = await mocks.circuitVerifier!.getAddress();
    const id = secure.cryptoConfigId;
    await interfold.setParamSet(3, BFV_PARAMS_SECURE);
    await interfold.setCommitteeThresholds(1, [
      COMMITTEES.micro.h,
      COMMITTEES.micro.n,
    ]);
    await usdcToken.approve(controller, ethers.MaxUint256);
    const request = async (
      profile: "ss-secure-8192" | "sync-secure-8192",
      size = 0,
    ) =>
      interfold.request({
        ...(await buildRequestParams(
          mocks.e3Program,
          mocks.decryptionVerifier,
          { paramSet: 3, committeeSize: size },
        )),
        expectedCryptoConfigId: bfvConfiguration(profile, 0).configId,
        expectedFeeToken: await usdcToken.getAddress(),
        maxFee: ethers.MaxUint256,
      });
    const newPk = () =>
      ethers.deployContract("SynchronizedDkgPublicationVerifier", [
        honk,
        controller,
        id,
        secureDkg.setupTreeHash,
        secureDkg.c5KeyHash,
        3,
        2,
      ]);
    const newDec = (authority = registry, configId = id) =>
      ethers.deployContract("SynchronizedDecryptionVerifier", [
        honk,
        authority,
        configId,
      ]);
    const ss = await interfold.nexte3Id();
    await request("ss-secure-8192");
    const first = await interfold.nexte3Id();
    await expect(request("sync-secure-8192", 1)).to.be.revertedWithCustomError(
      interfold,
      "CryptoConfigChanged",
    );
    await expect(request("sync-secure-8192")).to.be.revertedWithCustomError(
      interfold,
      "InvalidEncryptionScheme",
    );
    const pk = await newPk();
    const scheme = (await interfold.getE3(ss)).encryptionSchemeId;
    await expect(
      interfold.setPkVerifier(scheme, await pk.getAddress()),
    ).to.be.revertedWithCustomError(interfold, "UnsupportedCryptoConfig");
    await interfold.setPkVerifier(id, await pk.getAddress());
    await expect(request("sync-secure-8192")).to.be.revertedWithCustomError(
      interfold,
      "InvalidEncryptionScheme",
    );
    for (const dec of [
      await newDec(controller),
      await newDec(registry, insecure.cryptoConfigId),
    ]) {
      await expect(
        interfold.setDecryptionVerifier(id, await dec.getAddress()),
      ).to.be.revertedWithCustomError(interfold, "UnsupportedCryptoConfig");
    }
    const dec = await newDec();
    await expect(
      interfold.setDecryptionVerifier(scheme, await dec.getAddress()),
    ).to.be.revertedWithCustomError(interfold, "UnsupportedCryptoConfig");
    await interfold.setDecryptionVerifier(id, await dec.getAddress());
    await expect(request("sync-secure-8192"))
      .to.emit(ciphernodeRegistry, "SynchronizedDkgContextEstablished")
      .withArgs(first, registry, await pk.getAddress(), id);
    const nextPk = await newPk(),
      nextDec = await newDec();
    await interfold.setPkVerifier(id, await nextPk.getAddress());
    await interfold.setDecryptionVerifier(id, await nextDec.getAddress());
    const second = await interfold.nexte3Id();
    await request("sync-secure-8192");
    for (const [e3Id, key, output] of [
      [ss, mocks.pkVerifier, mocks.decryptionVerifier],
      [first, pk, dec],
      [second, nextPk, nextDec],
    ] as const) {
      const frozen = await interfold.getE3(e3Id);
      expect(frozen.pkVerifier).to.equal(await key.getAddress());
      expect(frozen.decryptionVerifier).to.equal(await output.getAddress());
    }
  });
});
