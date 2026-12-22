// SPDX-License-Identifier: LGPL-3.0-only
import { expect } from "chai";
import { readFileSync } from "node:fs";

import { ethers, networkHelpers } from "../fixtures";
import {
  synchronizedDkgAttestationDomain,
  synchronizedDkgAttestationTypes,
} from "../fixtures/synchronizedDkgAttestation";

const coder = ethers.AbiCoder.defaultAbiCoder();
const field = (value: number | bigint) => ethers.toBeHex(value, 32);
const hash = (types: string[], values: unknown[]) =>
  ethers.keccak256(coder.encode(types, values));
const initial = [0, 1];
const replacement = [0, 2];

// Mock only the Honk verdict and lifecycle checkpoint. The Rust qualification deploys
// the verifier generated from its private build and publishes a real replacement proof.
async function setup() {
  return createRequest(false);
}

async function createRequest(
  inputClosesFirst: boolean,
  size: "minimum" | "micro" = "minimum",
) {
  const [n, h] = size === "minimum" ? ([3, 2] as const) : ([9, 5] as const);
  const { cryptoConfigId: config, dkg } = JSON.parse(
    readFileSync(
      `../../circuits/experiments/sync-prf-x3/request-pins/${size}.json`,
      "utf8",
    ),
  );
  const mock = await ethers.deployContract("MockCircuitVerifier");
  await mock.setReturnValue(true);
  const lifecycle = await ethers.deployContract("InterfoldLifecycle");
  const controller = await ethers.deployContract(
    "SynchronizedDecryptionControllerHarness",
    [],
    {
      libraries: { InterfoldLifecycle: await lifecycle.getAddress() },
    },
  );
  const lib = await ethers.deployContract("DkgPublicationLib");
  const DkgPublicationLib = await lib.getAddress();
  const seed = await ethers.deployContract("SynchronizedDkgSeedLib", [], {
    libraries: { DkgPublicationLib },
  });
  const registry = await ethers.deployContract(
    "SynchronizedDkgRegistryHarness",
    [],
    {
      libraries: {
        DkgPublicationLib,
        PoseidonT3: await (
          await ethers.deployContract("PoseidonT3")
        ).getAddress(),
        RegistrySortitionLib: await (
          await ethers.deployContract("RegistrySortitionLib")
        ).getAddress(),
        SynchronizedDkgSeedLib: await seed.getAddress(),
      },
    },
  );
  const req = await controller.getAddress();
  const reg = await registry.getAddress();
  const wrapper = await ethers.deployContract(
    "SynchronizedC4PublicationVerifier",
    [await mock.getAddress(), req, config, dkg.tree, dkg.c5, n, h, reg, 60],
  );
  const address = await wrapper.getAddress();
  const { chainId } = await ethers.provider.getNetwork();
  const id = (1n << 200n) + 2630n;
  const owners = Array.from({ length: n }, () =>
    ethers.Wallet.createRandom(),
  ).sort((a, b) =>
    a.address.toLowerCase().localeCompare(b.address.toLowerCase()),
  );
  const nodes = owners.map((w) => w.address);
  await controller.configure(id, reg, address, config);
  const deadline = (await networkHelpers.time.latest()) + 600;
  await controller.finalizeDkg(
    id,
    inputClosesFirst ? deadline + 60 : deadline,
    inputClosesFirst ? deadline : deadline + 60,
  );
  await registry.seed(id, req, nodes);
  const binding = await wrapper.setupBinding(id, nodes);
  function proposal(
    parent: string,
    dealers: number[],
    versions = dealers.map((i) => field(100 + i)),
  ) {
    const digest = hash(
      [
        "bytes32",
        "uint256",
        "address",
        "address",
        "address",
        "bytes32",
        "uint256",
        "uint256",
        "bytes32",
        "bytes32",
      ],
      [
        ethers.id("interfold:sync-c4-roster:v1"),
        chainId,
        req,
        reg,
        address,
        config,
        id,
        deadline,
        parent,
        hash(["uint256[]", "bytes32[]"], [dealers, versions]),
      ],
    );
    return {
      dealers,
      versions,
      approvals: dealers.map(
        (i) => owners[i]!.signingKey.sign(digest).serialized,
      ),
    };
  }
  async function publication(ids: number[]) {
    const dealerBatch = field(70 + ids[1]!);
    const pkCommitment = field(80 + ids[1]!);
    const sk = ids.map((i) => field(30 + i));
    const keys = ids.map((i) => field(40 + i));
    const fields = [
      dkg.tree,
      dkg.c5,
      field(BigInt(binding) >> 128n),
      field(BigInt(binding) & ((1n << 128n) - 1n)),
      ...ids.map(field),
      dealerBatch,
      ...ids.map((i) => field(20 + i)),
      ...sk,
      ...keys,
      pkCommitment,
    ];
    const signatures = await Promise.all(
      ids.map((partyId, i) =>
        owners[partyId]!.signTypedData(
          synchronizedDkgAttestationDomain(chainId, address),
          synchronizedDkgAttestationTypes,
          {
            registry: reg,
            e3Id: id,
            cryptoConfigId: config,
            setupBinding: binding,
            rosterHash: hash(["uint256[]"], [ids]),
            dealerBatch,
            pkCommitment,
            partyId,
            skAggCommit: sk[i],
            keyBundleCommit: keys[i],
          },
        ),
      ),
    );
    return {
      partyIds: ids,
      dealerBatch,
      pkCommitment,
      proof: coder.encode(["bytes", "bytes32[]"], ["0x01", fields]),
      signatures,
    };
  }
  await wrapper.advanceRoster(
    id,
    ethers.ZeroHash,
    proposal(
      ethers.ZeroHash,
      Array.from({ length: h }, (_, i) => i),
    ),
  );
  const parent = await wrapper.currentRoster(id);
  const advance = (ids = replacement) =>
    wrapper.advanceRoster(id, parent, proposal(parent, ids));
  return {
    wrapper,
    registry,
    controller,
    nodes,
    id,
    deadline,
    parent,
    proposal,
    publication,
    advance,
  };
}

describe("C4 reserve authorization before publication", () => {
  it("only bypasses grace for confirmed inactive members", async () => {
    const { registry, id, nodes, advance, wrapper } = await createRequest(
      false,
      "micro",
    );
    await registry.exclude(id, nodes[1]!);
    await expect(advance([0, 2, 3, 5, 6])).to.be.revertedWithCustomError(
      wrapper,
      "TooEarly",
    );
    await registry.exclude(id, nodes[4]!);
    await expect(advance([0, 2, 3, 5, 6])).to.emit(wrapper, "C4RosterAccepted");
  });

  it("orders competing successors, checks versions and permanently retires the removed owner", async () => {
    const { wrapper, id, parent, proposal, advance } =
      await networkHelpers.loadFixture(setup);
    await expect(advance()).to.be.revertedWithCustomError(wrapper, "TooEarly");
    await networkHelpers.time.increase(60);
    for (const bad of [
      proposal(parent, [2, 0]),
      proposal(parent, initial),
      proposal(parent, [0, 0]),
      proposal(parent, replacement, [field(999), field(102)]),
      {
        ...proposal(parent, replacement),
        approvals: proposal(parent, [1, 2]).approvals,
      },
      { ...proposal(parent, replacement), approvals: [] },
    ])
      await expect(
        wrapper.advanceRoster(id, parent, bad),
      ).to.be.revertedWithCustomError(wrapper, "InvalidRoster");
    const competing = proposal(parent, [1, 2]);
    const [, relay] = await ethers.getSigners();
    await expect(
      wrapper.connect(relay!).getFunction("advanceRoster")(
        id,
        parent,
        proposal(parent, replacement),
      ),
    ).to.emit(wrapper, "C4RosterAccepted");
    await expect(
      wrapper.advanceRoster(id, parent, competing),
    ).to.be.revertedWithCustomError(wrapper, "WrongParent");
    const child = await wrapper.currentRoster(id);
    await networkHelpers.time.increase(60);
    for (const ids of [initial, [1, 2]]) {
      await expect(
        wrapper.advanceRoster(id, child, proposal(child, ids)),
      ).to.be.revertedWithCustomError(wrapper, "InvalidRoster");
    }
  });

  it("rejects a late complete parent, mixed consent and a second publication", async () => {
    const { wrapper, registry, id, publication, advance } =
      await networkHelpers.loadFixture(setup);
    const old = await publication(initial);
    const next = await publication(replacement);
    await networkHelpers.time.increase(60);
    await advance();
    await expect(
      registry.publishSynchronizedCommittee(id, old),
    ).to.be.revertedWithCustomError(wrapper, "InvalidPublication");
    await expect(
      registry.publishSynchronizedCommittee(id, {
        ...next,
        signatures: [old.signatures[0]!, next.signatures[1]!],
      }),
    ).to.be.revertedWithCustomError(
      registry,
      "InvalidSynchronizedDkgPublication",
    );
    await registry.publishSynchronizedCommittee(id, next);
    await expect(
      registry.publishSynchronizedCommittee(id, old),
    ).to.be.revertedWithCustomError(registry, "CommitteeAlreadyPublished");
    const key = await registry.getSynchronizedDkgAuthority(id);
    expect([...key.partyIds]).to.deep.equal([0n, 2n]);
    expect(key.dealerBatch).to.equal(next.dealerBatch);
    expect(key.pkCommitment).to.equal(next.pkCommitment);
  });

  it("closes advancement if the parent publication wins the race", async () => {
    const { wrapper, registry, id, parent, publication, advance } =
      await networkHelpers.loadFixture(setup);
    await networkHelpers.time.increase(60);
    await registry.publishSynchronizedCommittee(id, await publication(initial));
    await expect(advance()).to.be.revertedWithCustomError(
      wrapper,
      "ClosedWindow",
    );
    expect(await wrapper.currentRoster(id)).to.equal(parent);
  });

  it("permits immediate replacement for expulsion and rechecks eligibility at publication", async () => {
    const { registry, id, nodes, advance, wrapper, publication } =
      await networkHelpers.loadFixture(setup);
    await registry.exclude(id, nodes[1]!);
    await expect(advance()).to.emit(wrapper, "C4RosterAccepted");
    await registry.exclude(id, nodes[2]!);
    await expect(
      registry.publishSynchronizedCommittee(id, await publication(replacement)),
    ).to.be.revertedWithCustomError(
      registry,
      "InvalidSynchronizedDkgPublication",
    );
  });

  it("caps both advancement and key publication at an earlier input close", async () => {
    const { wrapper, registry, id, deadline, advance, publication } =
      await createRequest(true);
    await networkHelpers.time.increaseTo(deadline + 1);
    await expect(advance()).to.be.revertedWithCustomError(
      wrapper,
      "ClosedWindow",
    );
    await expect(
      registry.publishSynchronizedCommittee(id, await publication(initial)),
    ).to.be.revertedWithCustomError(wrapper, "ClosedWindow");
  });

  it("times out on the original deadline when no full successor is eligible", async () => {
    const {
      wrapper,
      registry,
      controller,
      id,
      nodes,
      advance,
      deadline,
      publication,
    } = await networkHelpers.loadFixture(setup);
    await registry.exclude(id, nodes[2]!);
    await networkHelpers.time.increase(60);
    await expect(advance()).to.be.revertedWithCustomError(
      wrapper,
      "InvalidRoster",
    );
    await networkHelpers.time.increaseTo(deadline + 1);
    await expect(advance()).to.be.revertedWithCustomError(
      wrapper,
      "ClosedWindow",
    );
    await expect(
      registry.publishSynchronizedCommittee(id, await publication(initial)),
    ).to.be.revertedWithCustomError(wrapper, "ClosedWindow");
    expect(await controller.failureCondition(id)).to.deep.equal([
      true,
      3n,
      BigInt(deadline),
    ]);
    expect((await registry.getSynchronizedDkgAuthority(id)).version).to.equal(
      0,
    );
  });
});
