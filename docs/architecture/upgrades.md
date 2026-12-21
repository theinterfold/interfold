# Releases, protocol cutovers, and rollback

Owners: [release configuration](../../crates/ciphernode/config/protocol-release.toml),
[upgrade tooling](../../packages/interfold-contracts/scripts/upgrade/),
[storage preflight](../../crates/state/sync/src/preflight.rs), and
[node state commands](../../crates/ciphernode/entrypoint/src/nodes/). Follow
[Protocol compatibility](../../CONTRIBUTING.md#protocol-compatibility) for human rollout approval.
This is reference policy, not authorization to perform a release.

## Independent version boundaries

| Value                                                               | Meaning                                                                          |
| ------------------------------------------------------------------- | -------------------------------------------------------------------------------- |
| `releaseId = keccak256("interfold.node.release:v1:" + exactSemver)` | Exact release identity, not remote attestation of executable.                    |
| `protocol_version` / on-chain protocolVersion                       | Incompatible contracts, events, cryptography, protocol behavior and P2P overlay. |
| `node_generation` / nodeGeneration                                  | Mandatory node-only release within a protocol overlay.                           |
| GOSSIP_WIRE_MAJOR / SYNC_WIRE_MAJOR                                 | Incompatible payload/frame changes, even inside one protocol version.            |
| SCHEMA_VERSION / per-owner recovery schemas                         | Persisted layout boundary; not automatically coupled to release counters.        |

Enabled ciphernode chains verify governance-selected NodeReleaseRegistry before readers/protocol
actors start, acknowledge exact compiled release/counters, and refresh eligibility. Missing
controller or stale version/generation fails startup. Every P2P name/topic/Identify includes
protocol version; differing Identify disconnects, so incompatible nodes cannot discover/gossip/sync.
Node-generation changes do **not** isolate unsafe old peers. Acknowledgment is operator
self-attestation against accidental skew, not Byzantine protection; proofs, signatures, thresholds,
and slashing remain necessary.

Release acknowledgment gets three attempts with capped exponential backoff and jitter. Each attempt
rereads the acknowledged release and operator status. A mined acknowledgment is not sent again when
the exact release/counters already match and the operator is active or unregistered.

## Choose rollout deliberately

- **Compatible rolling:** keep both counters, verify mixed-peer/storage/deployed-verifier
  compatibility, restart one operator at a time without falling below required committee
  participation. No governance transaction is needed solely for a new release ID. A compatible
  contract-only change need not change node policy. `upgrade:node-release --action prepare` confirms
  the no-governance path.
- **Mandatory node-only:** increase generation; pause new requests; drain `activeE3Count` and
  `unreleasedCommitteeCount`; governance raises required generation. O(1) eligibility invalidation
  removes old nodes from committees. Upgraded nodes acknowledge/refresh on the same P2P protocol.
  Refresh **all captured registrations**, including inactive ones, wait a later timestamp, check T−1
  owner capacity for largest N, and verify actual online/topic readiness before checked resume. Use
  prepare `--mandatory` and `--action resume`. Unsafe parsing/peer meaning requires protocol
  cutover.
- **Contract/protocol:** increase protocol version; pause/drain first; one governance batch upgrades
  implementations, routes, programs, and required version. Upgrade bootstrap before remaining nodes;
  restart matching server/client/DAO addresses, validate every enabled route/VK, full registration
  refresh, and discovery/topic readiness before resuming. Do not run a mixed application stack.
  Fresh testnet stacks may use distinct addresses but still require the same validation.
- **Incompatible storage:** drain and controlled reset/resync, unless an explicitly reviewed/tested
  migration exists. An operator reset is breaking behavior, not an implementation cleanup.

An on-chain-compatible ranking change can still be fleet-incompatible: changing VRF seed byte order
makes nodes shortlist different owners, preventing formation though Solidity independently scores
tickets. Pause requests for that coordinated rollout; no honest node is slashed for the failed
selection. When release counter changes are mandatory, governance can only raise them with requests
paused and both drain counters zero. Never decrease required counters.

Release acknowledgment, capacity refresh, and CLI sends use twice estimated gas: same-timestamp
checkpoint overwrites during estimation can become new checkpoint appends when mined (~40k
additional gas in the observed fork). This compensates estimation timing, not a substitute for
receipt validation.

## v0.19 protocol/crypto cutover

The v0.19 source declared protocol **8**, generation **2**, circuit domain `interfold-bfv-v5`. The
signed DKG layouts require storage schema 8, threshold-keyshare recovery schema 8, gossip major 5,
sync major 4. ThresholdShareCreated/DecryptionKeyShared bundle signatures change log/recovery/DHT
bytes; there is no unsigned-layout migration. Drain-and-resync, rebuild all six artifact pairs, and
replace immutable wrappers/routers before serving requests. A historical 0.19 test build reporting
protocol 7 does not satisfy this cutover; the source's compiled values are explicit, not inferred
from SemVer.

Sampler/smudging/BFV validation and non-centered C3/user-encryption/CRISP k1 scale change witnesses
and bounds. That cutover used fhe.rs v0.4.2; the workspace now pins v0.8.0 with both native
decryption features compiled. Production 10/2 deployments shipped with synchronized admission
disabled. Node, client configuration IDs, circuit archives, and OpenVM guest/receipt identity must
match; v1–v4 requests cannot be treated as v5. Runtime/SDK tooling reject old configuration IDs for
new requests.

The workspace, template and guest lock the published
[fhe.rs v0.8.0](https://github.com/gnosisguild/fhe.rs/releases/tag/v0.8.0) at `e454a38f`. It
includes the
[reviewed x3 transcript and Barrett carry fix](https://github.com/gnosisguild/fhe.rs/pull/298); the
Barrett reduction is also used by SS. Interfold explicitly selects `CommitmentX3` for synchronized
decryption. SS clients and the guest do not enable synchronized decryption. Historical request IDs
and verifier keys remain valid for replay. Source-bound release pairs must be rebuilt against the
final workspace lockfile. A guest rebuilt from the new lockfile needs its own executable/receipt
identity check before rollout.

The SS wire layout and honest ciphertext/share encodings are unchanged. **Decoder acceptance
differs**, including between peers reporting `protocol_version = 10`: since
[fhe.rs v0.7.0](https://github.com/gnosisguild/fhe.rs/compare/v0.6.0...v0.7.0), a serialized
polynomial must have the request context's degree. v0.6.0 could expand a shorter coefficient vector;
v0.8.0 rejects it, including on replay. The SS share worker, threshold decryptor and plaintext
collector use this decoder. `protocol_version` and `node_generation` remain 10/2; mixed-version
processing of noncanonical inputs is not equivalent. A rollback to v0.6.0 also restores its more
permissive decoder. Do not rely on a rolling upgrade to enforce rejection across the committee.

**Mainnet parameter-set index 1 remains the previous secure tuple.** v0.19 registered its secure
tuple at index **2** in the paused/drained governance batch; never overwrite/reinterpret old E3
records. Validate the exact bytes before resume. The [n = 45 re-index](#bfv-profile-cutover) makes
indices 0, 1 and 2 historical and sets the current indices. Unsupported IDs are skipped without
storing keys so catch-up can reach supported rounds.

`upgrade:v19` / `scripts/upgrade/v19Cutover.ts prepare` deploys linked Interfold implementation and
BFV routes, then prepares one batch: upgrade Interfold; register missing param sets/thresholds;
install PK/decryption routers/OpenVM ciphertext verifier; register/bind new CRISP and retire earlier
programs; require protocol 8/generation 2; keep paused. Mainnet requires `--openvm-identity`.
Preparation verifies drain/pause, records against live implementation, CRISP owner/binding, common
image/receipt identity, guest commitments, Halo2 runtime hash, Avail bridge/windows, and signer.
CRISP is not in this repository: `prepare` reads the CRISP deployment record from
`--crisp-deployments <path>`, the `packages/crisp-contracts/deployed_contracts.json` of the
[CRISP repository](https://github.com/theinterfold/CRISP). A missing option or file stops the
script. `validate`, `refresh`, and `resume` read the saved plan, not the record.

`upgrade:v19:validate` is read-only/repeatable; `--write-records` updates deployment records and
deployed_contracts for release provenance. After execution restart matching nodes;
`upgrade:v19:refresh` reads registration logs and refreshes each inactive entry. In the next block,
`upgrade:v19:resume -- --ciphernodes-restarted` revalidates readiness/capacity and writes the
unpause batch. The `--ciphernodes-restarted` flag is an explicit operator confirmation of
running/reachable processes, not evidence inferred from active status.
`upgrade:v19:simulate -- --crisp-dir <CRISP checkout>` exercises the sequence on an Anvil mainnet
fork. It overwrites the `mainnet` entry of the checkout's
`packages/crisp-contracts/deployed_contracts.json` with the fork's addresses, passes that file as
`--crisp-deployments`, and restores the file when it ends.

`upgrade:identity` (`scripts/upgrade/identityGate.ts prepare`) rolls out the
[owner identity](registration-and-bonding.md#owner-identity) gate. It reads the `identity` section
of the protocol config (ZKPassport root verifier, version, domain, scope, identifier type, OPRF key
hash, FaceMatch, proof validity, maximum validity) and stops on an incomplete value. It checks the
ProxyAdmin owner, the root verifier's code, the Aragon permissions when governance is a DAO, and the
operator history, then deploys `ZKPassportIdentityVerifier`, `OwnerIdentityRegistry` behind a
transparent proxy (the protocol owner owns the registry and its proxy admin), and a linked
BondingRegistry implementation. Its governance batch upgrades BondingRegistry, sets the identity
policy to the new registry with `required = false`, which publishes the registry to the verification
page, and refreshes every registered operator in batches of 20, because every policy change resets
counted owner capacity.

`upgrade:identity:enforce` writes the batch that sets `required = true` and refreshes every
operator. It refuses while fewer owners than the largest committee needs have a credential that
lasts to the end of the capacity window of the latest execution (`--force` overrides). The latest
execution is a week after the batch is written, or the date of `--execute-by`; the batch description
names the deadline. It also needs `--nodes-upgraded`, which `--force` does not replace: first
confirm that most nodes run a release that reads candidate eligibility and refreshes its own
operator in each window, because older nodes keep the old shortlist and never refresh.
`upgrade:identity:relax` is its rollback; during an admission pause, the identity rule at the pause
cutoff stays until the admission policy changes too. `upgrade:identity:revoke -- --identity <id>`
writes the batch that revokes one identifier and refreshes every operator in the same transaction: a
revocation makes owner capacity read zero until refreshes count the owners again, so a plain
`revoke` call would stop requests. Under a required policy it refuses when too few owners would
still count (`--force` overrides). Revoking an identifier that its owner already replaced leaves
capacity as it is. Validate the executed batch with the current policy. When ZKPassport ships a new
version, the app proves with it and the pinned verifier rejects those proofs, so owners cannot
register or renew. The verifier knows the public-input layouts of versions 0.20 to 0.23 only.
`prepare` and `rotate-verifier` refuse any other version, which needs a verifier update first. Set
the new `identity.zkPassportVersion` and run `upgrade:identity:rotate-verifier`: it deploys a
verifier from the config and writes the batch that sets it on the registry, which keeps every
credential and reservation. It refuses a change to the domain, scope, identifier type, or OPRF key
hash, because those derive every identifier and one document could then verify a second owner.
Rehearse it with a fresh phone proof (`upgrade:identity:proof-fork`) first. To close registration at
once (for example, when ZKPassport's verifier is in doubt), governance calls `setVerifier(0)` on the
registry; credentials stay valid, and `rotate-verifier` opens it again. `prepare` refuses to run
again for a network that has a plan, because a second registry makes every owner prove again
(`--new-registry` overrides); until its batch executes, `prepare --rewrite` writes that batch again
for the contracts in the plan. It also refuses when BondingRegistry already has an identity policy,
which it reads from storage, so a checkout without the plan cannot replace the registry by mistake.
`upgrade:identity:validate -- --required <true|false>` reads back the implementation, the registry
owner, implementation, proxy admin and verifier, every verifier setting and the identifier
namespace, the latest `IdentityPolicyUpdated` against the expected policy, the `IdentityRevoked`
event of a revoke batch, and the owner capacity for the largest committee. It also refuses operators
that registered after the batch was written and before it executed: the batch did not refresh them,
so they stay uncounted. `--refresh-missing` refreshes them from the connected account (anyone may);
run `validate` again after it. The plan keeps the refresh list of the last written batch, so
validate each batch before you write the next. After the prepare batch (and after a verifier
rotation), `validate --write-records` copies the identity contracts into the tracked deployment
record (`deploy/protocol/<name>.deployment.json`). A checkout without the plan file rebuilds the
plan from that record, so `relax` and the other batches work from any checkout. It reads those
registrations from the connected RPC, from the block where the batch read its operator list. Write
each batch shortly before execution: an operator that deregisters after the batch was written makes
`refreshOperatorStatuses` revert, and the whole batch reverts with it, so write it again
(`prepare --rewrite` for the prepare batch). One batch refreshes at most 120 operators: each costs
about 77k gas, and with a 1.5 times gas limit the transaction must stay under the 16,777,216 gas cap
of one transaction (EIP-7825). A larger pool needs a paused, staged refresh. Execute each batch with
a gas limit well above the estimate (for example 1.5 times). An estimate made at the timestamp of an
earlier capacity change can fall short once the batch is mined in a later block, where the capacity
checkpoints start new entries.

Before the Safe signs a batch, run `upgrade:identity:check -- --network mainnet --stage <stage>`
with `FORK_URL`. On a fresh Anvil fork, it sends the batch exactly as governance will (with Aragon,
the proposer Safe calls the Admin plugin, which runs every action in one transaction), then checks
that counted owner capacity covers the largest committee one second before the next block and that
the transaction uses at most half the block gas limit and, with a 1.5 times gas limit, stays under
the gas cap of one transaction. The fork includes everything that changed since the batch was
written, such as late registrations and admission cooldowns. It refuses an `enforce` or `revoke`
batch past the deadline in the plan.

Before `prepare`, `upgrade:identity:proof-fork -- --network mainnet --proof <file>` replays a proof
that the verification page downloaded (open the dashboard with `?identity-preview`, because the
panel is hidden before the deployment) against ZKPassport's verifier on an Anvil mainnet fork. Set
`CONFIRM_MAINNET_FORK=1`, and point the `mainnet` network at the fork with `RPC_URL` and a test
`PRIVATE_KEY`; the script refuses any chain that is not an Anvil mainnet fork. It deploys the
verifier with the proof's settings, checks that another owner is rejected, registers the bound
owner, and checks the identifier and the expiry. The proof's version is the value for
`identity.zkPassportVersion`; ZKPassport rejects a retired version ("Verifier not found"). The
batches and the plan (`deploy/protocol/<name>.identity-*`) stay local and are not committed. With
Aragon governance, the proposer Safe imports `<name>.identity-<stage>.governance.safe-builder.json`;
`<name>.identity-<stage>.safe.json` lists the DAO actions for review only, because its owner-only
calls revert when the Safe sends them. The verification page reads the policy from BondingRegistry
storage, so it needs no setting for the upgrade. After the registry's mainnet deployment, add
`OwnerIdentityRegistry` to `UPGRADEABLE_CONTRACTS` in
`packages/interfold-contracts/scripts/storageLayouts.ts` and run `pnpm snapshot:storage-layouts`
from that build, so `validate:upgrade` checks later registry upgrades.

`upgrade:identity:simulate` runs the whole rollout on an Anvil mainnet fork (`FORK_URL`, and
`LOG_RPC_URL` for the operator history), and executes every batch as governance sends it: prepare
and validate with `--write-records` (a second `prepare` is refused, also without the plan file, and
`--rewrite` writes the batch again); with `--proof <file>`, register that owner; check that
`enforce` refuses without `--nodes-upgraded`, that it and its batch check refuse too few verified
owners, then force it; check that `rotate-verifier` refuses an unchanged config and a changed
identifier setting, then rotate and keep the credential; with a proof, revoke it (refused without
`--force`, and `validate` refuses the batch until it executes); then relax from the deployment
record without the plan file, with a passing batch check, and validate.

During an ordered legacy CRISP server cutover, missing `earliestVotingStart()` can temporarily fall
back to live protocol windows. Install/register new program and update server/DAO addresses before
resume; old servers do not schedule the required separate voting start and cannot make valid new
rounds.

## Aztec v6 toolchain cutover

Release v0.20.0 declared protocol **10**, generation **2**. `bb` 6.0.0 and Noir `v1.0.0-rc.3` change
every verification key, VK tree anchor, and Honk verifier; proofs do not verify across toolchains,
so a mixed fleet attests honest peers' proofs as invalid. Use the contract/protocol rollout:
pause/drain, publish every build-policy artifact pair, replace PK/decryption wrappers and routers in
the governance batch that raises the required protocol version, and upgrade every node before
resume. Persisted peer proofs from in-flight E3s are not foldable under bb 6; drain them first. The
cutover also carries chunked C2: the C2a, C2b, and `c2ab_fold` keys and the C2 branch of the VK tree
change, and final C2 proofs gain a trailing key-tree public field. Stored C2 proofs from in-flight
E3s can be neither folded nor link-checked, so drain them first too. C6 now aggregates over Chonk:
the `decryption_aggregator` key, the C6 tree anchor and every `BfvDecryptionVerifier` change, and no
event encoding changes. Each pair gains 18 required C6 Chonk artifacts (the app, three kernels, tube
and root) and drops the six `c6_fold` and `c6_fold_kernel` files; only `c6_fold.vk_tree_hash` keeps
its retired path. Storage schema and gossip/sync wire majors are unchanged.

The cutover also carries three-node `nodes_fold` steps. `nodes_fold` and `nodes_fold_kernel` change
their public layout, so their keys, the `dkg_aggregator` key, the nodes-tree anchor, and the DKG
verifier change. A nodes fold of an in-flight E3 cannot continue under the new circuits; drain it
first. `ZkRequest::NodesFoldStep` carries `inner_proofs` and `slot_indices`, which changes its
event-log encoding. The request is local-only and shares the **unreleased
schema-9/protocol-10/generation-2 cutover**: this change raises no counter, and there is no
migration or supported replay between intermediate builds. Rollback uses the prior backup or a
controlled reset/resync, never an older binary on a journal that holds the new encoding.

The cutover also carries chunked C4: the final C4 verifies one limb circuit per CRT limb. The C4 and
`c4ab_fold` keys, the C4 branch of the VK tree, the nodes-tree anchor and the DKG verifier change,
final C4 proofs gain a trailing key-tree public field, and each pair gains nine required limb
artifacts. Stored C4 proofs from in-flight E3s can be neither folded, link-checked nor verified by
peers, so drain them first.

## BFV profile cutover

New contract requests require protocol/DKG/committee-bound profile identities, including SS; the
older threshold-only IDs are not admitted. Clients select a profile and committee, deriving the
registry slot and ID together. Nodes resolve the exact chain identity and snapshot that profile;
synchronized insecure-64/minimum remains disabled. C0–C7 generation, recursive folding, verification
(including accusation re-verification), and canonical-key authority retain that profile; workers
reject disabled profiles before witness or artifact access. SS parameter bytes, statements, and
verifier/artifact pair selections are unchanged. Existing chain records are not rewritten;
application indexers retain frozen threshold-only v5/v1 reads, not active-E3 migration or old-format
request admission. Storage schema 9, keyshare recovery 9, sortition recovery 2, and node-fold
recovery 2 reject the previous layouts; gossip/sync majors stay unchanged because the changed
request, selection, and proof-work payloads are local-only. The unreleased protocol 10/generation 2
target remains unchanged. [#2458](https://github.com/theinterfold/interfold/issues/2458) upgrades
contracts, nodes, and applications together with no active E3s; reset/resync and rollback use the
[existing state policy](#controlled-state-reset-never-directory-deletion), not active-E3 migration.
These unreleased slices share the schema-9 cutover, not compatibility between intermediate builds.
Recovery identity checks change no persisted encoding or release counter: valid current snapshots
remain readable, while inconsistent profile/committee/parameter/ID bindings fail closed rather than
being repaired or relabeled. Replace the linked lifecycle library and Interfold implementation
together; the public request ABI and contract storage layout are unchanged. The exported crypto
metadata format is version 2 and no longer presents a threshold-only ID as a current preset
identity. Release artifact qualification still applies; source changes are not permission to restamp
published archives or reuse unqualified deployment bindings.

The n = 45 parameter-search slice, unlike the profile slice above, changes SS threshold parameter
bytes: the `error1_variance` of both threshold tuples, so their hashes, every profile configuration
ID, and every verification key and verifier. DKG tuples are unchanged. **The tuples move to new
registry indices: secure-8192 to index 3 and insecure-64 to index 4.** `setParamSet` is append-only,
and live registries hold earlier tuples at indices 0–2: Mainnet index 0 (`0x18c6d865…7b4f`,
degree-512 v1), index 1 (`0xd7068fdc…43ec`, v1 secure) and index 2 (`0x1b2620f6…2317`, v0.19
secure); Sepolia index 0 (`0xaff065a7…ab1e`, the degree-64 v5 tuple of the later Sepolia
redeployment; the v0.19.x tags shipped the degree-512 tuple there) and index 2 (`0x1b2620f6…2317`).
Indices 3 and 4 are empty on both. Reusing an index is not possible and would not be safe:
`setParamSet` reverts `ParamSetAlreadyRegistered`, and `requestE3` does not compare the registered
bytes with the `BfvProtocol` hash, so it would hand the old bytes to the E3 program and bind their
hash for the ciphertext verifier while nodes prove with the new tuple.

Cutover procedure, in the paused/drained governance batch that upgrades Interfold and its linked
`ActiveCryptoConfig`: call `setParamSet(3, …)` with the secure tuple on Mainnet and Sepolia, and
`setParamSet(4, …)` with the insecure tuple on Sepolia. A fresh deployment registers the chain's
sets through `registerActiveBfvParamSet`: index 3 on Mainnet, indices 3 and 4 on Sepolia and local
chains. `upgrade:v19` prepares each index that the chain lacks, and its `validate` checks them.
Before resume, check that `keccak256(paramSetRegistry(3))` is `BfvProtocol.SECURE_PARAM_SET_HASH`
(`0x4f402598…08c3`), that `keccak256(paramSetRegistry(4))` is `INSECURE_PARAM_SET_HASH`
(`0x2898f8a9…a844`), and that indices 0, 1 and 2 still hold the bytes above. Never overwrite or
reinterpret indices 0, 1 and 2. After the upgrade `getE3Quote` and `request` revert
`UnsupportedCryptoConfig` for a registered one of them (an unregistered index, such as Sepolia's 1,
fails earlier with `BFV param set not registered`), and nodes skip any request event that names
them. Clients derive the index from the profile (`bfvConfiguration(profile, committeeSize).paramSet`
from `@interfold/contracts/bfv`); a client that hard-codes 0 or 2 must change with the release.
Review of the current CRISP server (separate repository, not checked from this repository) found
that it accepts only `E3_PARAM_SET` 0 or 2 at startup, so it cannot be migrated by changing that
value: the old values fail at `getE3Quote` and the new ones at startup, for every committee size.
Resuming CRISP therefore requires a CRISP server release that accepts 3 and 4, and a successful
`getE3Quote` through it. Rollback cannot remove the registrations: after a rollback indices 3 and 4
stay registered but inert, because the earlier implementation does not route them. The indexer
resolves indices 3 and 4 only through a current profile identity. It reads indices 0, 1 and 2 from
the append-only registry bytes and accepts only the frozen threshold-only ID of those exact bytes:
v5 at indices 0 and 2, v1 at indices 0 and 1. E3s that the unreleased profile-aware build (the
source just before the n = 45 search) requested at indices 0 and 2 carry committee-specific profile
IDs, so the indexer skips their committee keys. That build was never tagged, live Sepolia and
Mainnet hold only threshold-only history, and replay between intermediate builds is not supported,
so that history is not preserved; a deployment that ran it must reset and resync.
`crates/bfv/params/tests/fixtures/bfv_protocol.json` freezes these vectors.

The l-BFV protocol path registers its two tuples at new, append-only indices after the current ones:
index 5 for secure-16384 (profile `ss-secure-16384`) and index 6 for the degree-128 insecure l-BFV
tuple (profile `ss-insecure-lbfv`). Both are empty on every live registry, so no earlier index is
reinterpreted. They are routed on Sepolia and local chains only, for the Minimum, Micro and Small
committees; Mainnet routes are unchanged. A fresh deployment registers them through
`registerActiveBfvParamSet`; an upgrade registers each with `setParamSet` and checks that
`keccak256(paramSetRegistry(5))` is `BfvProtocol.SECURE_16384_PARAM_SET_HASH` and
`keccak256(paramSetRegistry(6))` is `BfvProtocol.INSECURE_LBFV_PARAM_SET_HASH`. `InterfoldPricing`
rejects a secure-16384 request while the DKG window is below 21,600 seconds. The timeout
configuration is global, so the default windows do not change for this release. To serve
secure-16384 on a chain, the owner sets `dkgWindow` to at least 21,600 seconds with
`setTimeoutConfig`. That window then applies to every new E3 on the chain.

Each BFV verifier router record holds the verifier, its public-input length, its VK anchors and the
`expectedParamSet` it serves. A public-key route anchors the nodes-fold key hash. A decryption route
anchors `expectedC6FoldKeyHash` and `expectedC7KeyHash` and has no nodes-fold key hash. The router
is built with the `CiphernodeRegistry`, so it reads the E3's parameter set from the registry's
Interfold contract and routes only to a verifier whose `expectedParamSet` matches.

The Medium committee slice routes `insecure-64/medium` and `secure-8192/medium` on Sepolia and local
chains only; Mainnet routes and configuration are unchanged. A secure-8192 public-key aggregation
(C5) at Medium peaks above one 13 GiB prover slot: 14.3 GiB at 16 threads on Linux (16 threads, 32
GiB host, bb 6.0.0), and 15.3 GiB under the `--slow_low_memory` retry. The scheduler gives that job
two slots, or the whole pool on a host with fewer, and the retry keeps them. A node whose detected
memory limit is below 28 GiB (the 4 GiB reserve, 8 GiB for a full router buffer, 16 GiB) refuses the
job instead of risking an OOM kill. bb 6.0.0 aborts on an allocator assertion with four threads or
fewer on that circuit, so the job always sets at least eight bb threads, overriding an inherited
`HARDWARE_CONCURRENCY`, and is time-sliced on a smaller host. Four concurrent secure-Medium rounds
hold about 299 MiB of publications, so the publication outbox and its recovery limit are 512 MiB. On
Sepolia, `upgrade:v19` deploys both routes and adds `setCommitteeThresholds(3, [34, 45])` from the
configuration. The call follows the upgrade in the batch, because the earlier implementation reverts
on size 3; `prepare` reads that revert as an unset threshold only for Medium, the size this release
adds. `upgrade:v19` does not change timeout windows. Live Sepolia holds `dkgWindow` 1800 s, and one
Medium node measured 1,213 s of DKG on 16 cores / 32 threads, so a Sepolia batch must add
`setTimeoutConfig` with the configured windows, which raise `dkgWindow` to 7200 s for every Sepolia
committee size; node checkpoints scale with it. A fresh deployment sets them from the configuration.
`upgrade:v19:validate`, which `upgrade:v19:resume` runs first, compares `getTimeoutConfig()` with
the configured windows and refuses while they differ. An owner that unpauses directly bypasses that
check.

Sepolia is normally redeployed for a release rather than upgraded in place; the in-place steps above
apply only if it is upgraded instead. Either way, Medium needs a CRISP program built against this
release. Review of the recorded dev.3 CRISP deployment found that its `validate()` decodes the full
`E3`, whose committee enum then ends at 2 (not checked from this repository), so a Medium request
would revert during creation even with 45 operators. Before Medium is enabled on Sepolia, deploy
CRISP (separate repository) against this release and complete a Medium request through it; the
registry tests use a mock program and do not cover this.

The v19 batch upgrades two proxies: Interfold first, then `CiphernodeRegistryOwnable` through its
own `ProxyAdmin`, before it sets the Medium threshold. The registry's linked `DkgPublicationLib`
decodes the full `E3` struct from `controller.getE3`, and an implementation compiled before slot 3
rejects `committeeSize == 3` in that decode, so `publishCommittee` would revert for every Medium E3.
`prepare` deploys the registry implementation with `RegistrySortitionLib` and `DkgPublicationLib`
linked, records it and the previous one in the plan, and checks that the protocol owner owns the
registry `ProxyAdmin`. `validate` and `resume` refuse until the registry proxy runs the planned
implementation with the planned `DkgPublicationLib`, and `--write-records` records both.

Tag `v0.20.0-dev.3` already declared protocol 9, generation 2, and live Sepolia's
`NodeReleaseRegistry` requires that pair, so a dev.3 node would count as release-ready after this
cutover although it cannot read parameter sets 3 and 4 or the new encodings. This release therefore
declares protocol 10: the Sepolia and Mainnet batches raise the required release, readiness counts
only nodes that acknowledge it, and protocol 10 nodes form a libp2p network separate from protocol 9
nodes. `--ciphernodes-restarted` still attests that operators run the new build. Live Sepolia also
has fewer than 45 active operators, so Medium requests revert with `InsufficientCiphernodes` until
enough operators join. There, `upgrade:v19:resume`, `upgrade:node-release` resume and
`upgrade:vrf-sortition:resume` take `--sepolia-committee-size` for a smaller gate.

The l-BFV release is the next release after v0.20.0, which shipped protocol 10. It declares protocol
11 and gossip/sync wire majors 8 and 7, so its nodes form a libp2p network separate from protocol 10
(v0.20.0) and older nodes, and the batches that deploy its verifiers raise the required release the
same way.

The 7200 s window rests on one node's DKG measurement; it does not qualify Medium end to end. The
nodes-fold step and the 23-leaf C6 Chonk stack are not measured at N = 45. The count budgets in
`crates/net/src/ingress_limits.rs` and `crates/state/request/src/routing/event_buffer.rs` are now
sized for four concurrent N = 45 E3s, but no capacity test exercises that load, and their byte
ceilings are unchanged. Treat Medium on Sepolia as a trial until those are measured.

Slot 3 is an appended variant in the event log, keyshare pending payloads and threshold-keyshare
recovery. A binary predating slot 3 cannot read a journal that holds it. Its introduction shares the
unreleased schema-9/protocol-10/generation-2 cutover: rollback uses the prior backup or a controlled
reset/resync, and a set size-3 threshold cannot be cleared.

Renaming the 45-party committee from `Large` to `Medium` changes its source/API name, JSON spelling
and artifact directories. Its Solidity/SDK ordinal is still 3 and bincode still writes
`[3, 0, 0, 0]`; request IDs, verifier pins, event identities and positional recovery layouts are
unchanged. This rename alone requires no protocol, generation or schema bump, governance transaction
or node-state reset. Switch explicit configuration and artifact paths to `medium` with the new
tooling; a bare `large` is not an alias. Historical deployment records carry the ordinal, and
benchmark summaries can identify the old label by their full `(N,H,T)`. Use the original binary and
matching archive for rollback; the
[development archive import](circuit-artifacts.md#archive-bytes-are-not-source-or-application-identity)
does not replace a release.

The DKG runtime slice changes local C1/C2/C4 and native-generation request/response encodings,
`ThresholdSharePending` (optional SS lane plus encrypted own rows), and keyshare recovery (optional
synchronized context, sealed keys and public provenance). These positional layouts also share the
**unreleased schema-9/keyshare-recovery-9 cutover**; there is no supported rolling upgrade or replay
between intermediate slice builds, no migration, and no additional protocol/generation bump beyond
the already planned 9/2 target. A deployment of an intermediate build must drain and reset/resync;
rollback needs the pre-upgrade backup or controlled reset, never opening new state with an older
binary. This decision requires human review before merge/release, not fixture approval alone.
Gossip/sync majors remain unchanged: changed request/work/recovery payloads are local-only, existing
SS network bundle bytes and cryptographic statements are unchanged, and synchronized admission is
still disabled. No deployed synchronized verifier is supported; the existing SS verifier selection
remains unchanged. Neither old-intermediate-data replay nor a mixed-intermediate-version fleet is
qualified. Layout tests cover current encoding, not those compatibility guarantees.

The next disabled publication definition adds a dealer-batch commitment to the recipient proof: its
draft IO changes from 6/4 to 6/5. Earlier experimental recipient proofs/VKs are incompatible and
must be regenerated; there is no migration or mixed-intermediate proof acceptance. C5 and the new
publication wrapper use isolated sync namespaces, while all SS layouts, deployed verifiers,
event/snapshot encodings and release counters remain unchanged by this addition. Removing these
unadmitted definitions requires no production reset because the production guards cannot write their
work. This is not approval to deploy an intermediate binary or to reuse schema-9 data on rollback.
The stateless draft Solidity verifier is not an `IPkVerifier` route and remains absent from
deployment manifests. Its disabled request identity now has a separate registry publication entry,
EIP-712 consent domain and versioned SK/key-bundle authority; the SS ESM anchor is not repurposed.

The authority extension appends one mapping after the registry's existing storage, consuming one
reserved gap slot without moving the gap's end. There is no initializer/reinitializer or baseline
replacement. Legacy SS selectors, events, anchor semantics and `IInterfold`/`ICiphernodeRegistry`
ERC-165 IDs remain unchanged. Existing SS publications return version zero from the new getter; no
historical record is migrated. The draft wrapper's return tuple adds threshold-key anchors without
changing proof bytes or public fields; earlier experimental wrapper consumers must update together.
No deployed synchronized wrapper is supported.

The contract-authority extension does not change old node payloads. Its native handoff follow-up
appends `SynchronizedDkgContextEstablished` to the durable event enum; existing variant positions
and SS encodings remain unchanged. A new binary reads those earlier encodings, but an older binary
cannot read the new variant. This remains within the **unreleased schema-9, protocol-10/generation-2
cutover**, with no additional counter change, active-state migration or supported rolling upgrade
between intermediate builds. Drain/reset/resync and rollback retain the backup/reset requirements
above; do not open new-variant journals with the previous binary.

The local worker follow-up appends `ZkRequest::SynchronizedDkg` and `ZkResponse::SynchronizedDkg`
without changing earlier discriminants. The jobs carry public child proofs, independent setup
expectations and native PK bytes; recipient responses also carry setup anchors. These nested layouts
can appear in durable compute requests, responses and errors, even though synchronized production
admission is still disabled. Existing SS encodings remain readable; an older binary cannot decode
the new variants. They share the **unreleased schema-9/protocol-10/generation-2 cutover**, not a new
counter bump, migration or rolling intermediate upgrade. Rollback uses the prior backup or
controlled reset/resync, never an older binary on a new-variant journal. Explicit definition
qualification does not enable production admission or qualify old-intermediate replay.

The local dealer-collection follow-up appends `SynchronizedDealerProofReady` and adds an exclusive
version-1 dealer record under `//synchronized_dkg/dealer/v1/{e3_id}`. It retains public leaf proofs,
the local plan/context and completed output; it contains no plaintext keys. The owner writes and
flushes this record directly before compute/output publication; snapshot batches never write this
key. Restart allocates a fresh compute correlation and retains original proof bytes. These additions
share the same **unreleased schema-9/protocol-10/generation-2 drain/reset cutover**. Existing event
discriminants and SS recovery records remain unchanged; previous binaries cannot decode the new
event, and rollback requires the prior backup or reset/resync. This local output is excluded from
peer forwarding; that slice kept gossip/sync majors at 5/4. It changed no circuit, verifier or
contract encoding.

The recipient follow-up appends local native-intent/setup-result events and a signed peer join
event, and adds an exclusive version-1 recipient record under
`//synchronized_dkg/recipient/v1/{e3_id}`. Existing discriminants, SS payloads and prior record
layouts are unchanged. New events/records share the **unreleased schema-9/protocol-10/generation-2
drain/reset cutover**, without another counter bump or supported rolling intermediate upgrade. Old
binaries cannot decode the appended variants; rollback requires the prior backup or controlled
reset/resync, never old binaries on new journals. The record retains public proofs, native
expectations and authenticated dealer inputs, not plaintext keys. Its acknowledged flush precedes
dispatch and both local/peer result publication.

Peer join delivery changes **gossip/sync majors from 5/4 to 6/5**. The shared forwarding allowlist
admits only the signed peer event; native intents and local worker/setup verdicts remain local.
Prior envelope versions are rejected before decoding payloads, and protocol names select the new
channels. No mixed-version delivery or fallback is supported, including for unchanged SS payloads.
The new EIP-712 `InterfoldSynchronizedDkgProof` domain is version `1`, bound to chain ID and
controller, not the publication-consent wrapper. Its `SynchronizedDkgProof` statement binds
`uint256 e3Id`, `bytes32 committeeHash`, `bytes32 cryptoConfigId`, `uint256 partyId`, `uint8 role`
(dealer 0, recipient 1), `bytes32 proofHash` and `bytes32 publicSignalsHash`, in that order. The
role fixes the join circuit; both byte hashes use Keccak-256. This does not extend `ProofType`,
on-chain slash reasons or the separate H-consent domain. Review of this encoding and cutover remains
required.

The consent follow-up appends `SynchronizedDkgConsentPublished`, carrying the existing signed
attestation without changing its EIP-712 encoding. Gossip/sync majors advance from **6/5 to 7/6**;
earlier envelopes are rejected before payload decode, including unchanged SS messages. The keyshare
recovery material now retains ordered native PK-share bytes. An exclusive version-1 setup intent
lives at `synchronized-setup` within the existing per-E3 keyshare recovery-payload scope. It retains
the local recipient verdict, selection, sealed material and original causal context; snapshot
batches never write this key. It is flushed before consent and removed at terminal cleanup. These
encodings extend the same **unreleased schema-9/protocol-10/generation-2 drain/reset cutover**. The
embedded optional material changes existing keyshare recovery-row encodings for SS too; sharing
schema 9 does not make intermediate databases byte-compatible. Intermediate rolling upgrades and
old-binary rollback over new journals remain unsupported. Rollback requires the prior backup or
controlled reset/resync. SS peer payload encodings, circuits, verifiers, signature domains and
release counters are unchanged.

The publication-aggregation follow-up appends the local-only `SynchronizedDkgPublicationReady` event
and adds an exclusive version-1 record under `synchronized-publication/v1` in the per-E3 public-key
recovery scope. The record retains canonical selection, local verdict, authenticated contributions,
successful C5/publication proofs and started-owner state. Its writes are flushed outside snapshot
batching; worker correlations remain boot-local. These additions share the same unreleased
drain/reset cutover and rollback rules above. Existing SS records and wire payloads remain
unchanged; the local event is not peer-forwardable, so gossip/sync stay at 7/6. No new
release-counter, verifier or signature encoding change is introduced.

`CanonicalPublicKey` and its typed SS/synchronized anchors are in-memory projections rebuilt from
confirmed journals, not saved layouts. Full-authority observations retain the existing lossless
raw-log payload. Local compute requests/responses/errors and the new typed chain-context event are
excluded from peer forwarding, and existing SS payload bytes remain unchanged. Peer join/setup
transport uses the cutover above. The local-intent registry writer rebuilds its gate from retained
events and shared confirmed selection/context; this adds no persisted schema, wire major or release
counter. Synchronized admission stays off. New registry implementations must link
`DkgPublicationLib`; new deployment/upgrade records retain that address while pre-extension records
remain readable. No deployment record is rewritten here. Rollback of this unactivated extension
preserves legacy SS storage and uses the reviewed prior implementation; once synchronized records
can exist, rollback needs a separate drain/backup and consumer decision rather than ignoring them.
Human review must approve the signed encoding, authority schema, artifact pins and governance
rollout/rollback before deployment. Implementation direction approval and passing tests are not that
review.

The request-time context event binds the synchronized wrapper rather than the SS fold-attestation
verifier; it adds no storage slot or initializer. SS requests retain their previous context event.
An earlier intermediate registry with no synchronized context event cannot supply a frozen native
signing domain from its journal: no current-global-verifier or RPC fallback is permitted. Do not
deploy that intermediate route or infer mixed-version support from read-only authority recovery.

The appended `BfvPreset::InsecureSyncDkg64` keeps all prior preset discriminants. The
data-availability recovery layout lock includes its enum row even though that projection records
threshold presets, not transport presets. Existing rows/encodings are unchanged; an older binary
cannot decode a manually stored new variant. This remains part of the unreleased schema-9 cutover,
with no additional release-counter change or mixed-version/rollback guarantee for new-variant data.

The cutover changes these request interfaces. Update their callers together with the contracts:

- The Hardhat task `committee:new` takes `--profile <name>` instead of `--param-set <index>`. It
  defaults to the profile of `ACTIVE_BFV_PRESET`.
- In `e3-evm-client`, `InterfoldRead::get_e3_quote` and `InterfoldWrite::request_e3` take
  `params_profile: BfvProfile` instead of `param_set: u8`.
- In `@interfold/sdk`, `E3RequestParams` takes `profile` instead of `paramSet`. `getE3Quote` and
  `requestE3`, including `requestE3` in `@interfold/react`, derive the registry slot and the
  configuration ID from `profile` and `committeeSize`.
- In `@interfold/contracts/bfv`, `BFV_PRESETS[preset].configId` is removed. Use
  `bfvConfiguration(profile, committeeSize).configId`.

### Synchronized local contribution checkpoints

**#2460 checkpoint compatibility (proposed for review).** The disabled Minimum runtime adds
exclusive v1 keyshare and plaintext subtrees, not fields in existing SS snapshots or a new
journal/gossip variant. No admitted profile writes them. Keep existing schema, wire majors,
`protocol_version`, `node_generation`, circuit pins and deployed verifiers for this change. No
migration is needed for pre-existing SS records. The plan serialization, encryption envelope,
predecessor binding and pinned sampler are part of the v1 private format. The
[BFV profile cutover](#bfv-profile-cutover) changes the Minimum sampling bound: the same seed
produces a different polynomial. The node rejects the retired configuration ID, and that ID is part
of the allocation binding. The profile name alone does not identify a retry.

A binary without these formats cannot resume the allocation or its verified plaintext batch. Retain
each qualification store with its matching binary and key. Do not migrate, relabel, or redraw an
in-flight allocation across the cutover. Before activation the dormant code can be reverted;
restoring an older store for an in-flight request is not a rollback. The wider drain/reset still
applies. [#2588](https://github.com/theinterfold/interfold/issues/2588) tracks human review of
activation, mixed-version policy and rollback.

### Synchronized owner replacement

[#2462](https://github.com/theinterfold/interfold/issues/2462) is an isolated qualification
candidate. SS remains the only packaged and admitted protocol. Keep `protocol_version = 11` and
`node_generation = 2` for local work only. This binary must **not** join the l-BFV 11/2 overlay:
gossip/sync majors change from **8/7 to 9/8**, including for unchanged SS payloads. Previous
envelopes fail admission. Deployment requires a separately approved protocol-version increase,
coordinated drain and resync, and a matched release registry entry. A node-generation change alone
cannot provide interoperability.

- **Persistence.** The event variants follow the l-BFV variants. Keep journals from pre-l-BFV
  failover rehearsals with their original binaries: their variant indices now belong to l-BFV. Only
  signed commitments, bundles and READY messages are forwardable; repair and submission intents are
  local. Old readers cannot replay the new variants. The existing sync and keyshare recovery layouts
  stay at 9. Minimum and Micro keep their v1 contribution bindings, IDs and child keys. Small and
  Medium use separate v2 allocation, share, commitment and signed-bundle slots per attempt,
  per-attempt verified sequences and a write-once local winner. Rebuild authorization from confirmed
  registry logs and delivery from authenticated journal entries. A head read or replay must never
  recreate a missing allocation. Hydration can skip a disabled profile only for a finished E3 whose
  saved configuration ID and parameter bytes still match. Active requests and failures retained for
  accusation work require admission. Keep old qualification stores with their matching binary; there
  is no conversion from an old Small or Medium ID, including in otherwise finished contexts.
- **Contracts and artifacts.** One append-only registry mapping consumes one storage-gap slot.
  Deploy matching registry libraries and implementation together. The existing SS verifier
  commitments and routes are unchanged. Both masked sizes need newly derived configuration IDs,
  matched DKG and C6/C7 pins and regenerated outer verifiers. Install `SynchronizedFailoverVerifier`
  for Small and Medium. Nodes read its phase budgets before the first commitment, so the lifecycle
  checks `attemptTiming()` at route installation and again when binding a request. Minimum and Micro
  retain the fixed-set wrapper. Historical exports and degree-64 rehearsals confer no production
  admission.
- **Rollback.** Before activation, retain the deployed routes and revert the isolated candidate with
  its matching stores. After any release of shares, preserve the complete journal, private
  checkpoints, keys and verifier snapshots through settlement. Drain and follow the rollback
  procedure below. Never resume from an earlier backup that loses a release lock, even if no
  plaintext was published. Review
  [the release assumptions](threshold-decryption.md#replacing-designated-owners) before
  [distributed qualification](https://github.com/theinterfold/interfold/issues/2621) and separate
  [governance approval](https://github.com/theinterfold/interfold/issues/2588).

### Synchronized Minimum rollout proposal (v1, pending review)

1. **Candidate scope.** SS remains the sole admitted protocol. Both synchronized selections resolve
   new work to the matching x3 definition at Minimum, Micro, Small and Medium. Insecure x3 is
   rehearsal-only and appends serialized index 5. Pre-x3 secure and secure x3 keep indices 3 and 4.
   Old binaries cannot decode index 5; do not share an insecure x3 rehearsal store or send its
   profile to an older peer. There is no conversion of saved state: finished contexts validate their
   original ID; active or retained-failure legacy contexts block startup. Minimum retains one
   ciphertext and one designated set per DKG key, including after takeover.
   [Late outside-H setup](dkg.md) changes when a node can finish its existing records. An older
   binary can discard an unfinished join at `KeyPublished`; keep each qualification store with its
   matching binary. No admitted synchronized requests need migration. Do not relabel an older
   allocation or resume it with a fresh draw
   ([#2460 decision](https://github.com/theinterfold/interfold/issues/2460#issuecomment-7161813363)).
2. **Qualify the release candidate.** The
   [Minimum coexistence rehearsal](../../circuits/qualification/minimum-coexistence.md) records the
   tested SS archives, post-#2542 synchronized candidates, rejection cases and limits. Match the
   request's full configuration ID and committee to the signed DKG route, both child VKs and the
   generated outer verifier. The two profiles share an outer key for each graph. The unpublished
   wrappers select their DKG (setup-tree/C5) and decryption (C6/C7) pins by configuration ID. The
   DKG constructor arguments must match those pins; the registry checks the frozen wrapper's getters
   at request and publication. The decryption constructor takes `(honk, registry, configId)`. Do not
   install it in the [existing SS slot](../../packages/interfold-contracts/README.md#to-deploy).
   Repeat the SS and synchronized paths on the release candidate, including the
   [secure signed registry route](https://github.com/theinterfold/interfold/issues/2549),
   substitutions, fixed-set failover and reopen. The archived Minimum receipts predate x3. The
   [x3 Minimum and Micro actor tests](https://github.com/theinterfold/interfold/pull/2608) checked
   local plaintext `37` at degree 8192;
   [#2621](https://github.com/theinterfold/interfold/issues/2621) tracks release-node evidence.
   [#2588](https://github.com/theinterfold/interfold/issues/2588) depends on completing
   [#2456](https://github.com/theinterfold/interfold/issues/2456), including release-node
   qualification of both Medium profiles. Both have request pins; neither has a mined plaintext.
   [Independent crypto review](https://github.com/theinterfold/interfold/issues/2050#issuecomment-7015286864)
   of DKG provenance, PRF equivalence, noise bounds and retry policy, and protocol-owner review of
   [late setup](https://github.com/theinterfold/interfold/issues/2459#issuecomment-6982354376) are
   required before activation. [#2588](https://github.com/theinterfold/interfold/issues/2588) also
   tracks the
   [pre-publication stall with H = `{1,2}`](https://github.com/theinterfold/interfold/issues/2461#issuecomment-7318686595):
   show that DKG can publish with the active outside H, including after standby takeover before
   `KeyPublished`. Late recipient setup after that event exercises a different transition.
3. **Cut over only after approval.** The proposed pre-upgrade SS policy is drain, not migration:
   pause new requests, finish SS under its original verifier snapshots, and require `activeE3Count`
   and `unreleasedCommitteeCount` to be zero. Preserve the pre-upgrade binary, artifacts, keys and
   store backup. Follow the [BFV profile cutover](#bfv-profile-cutover); rehearse request creation
   and verifier routing for both protocols before resuming. Activate secure Minimum only by a
   separately authorized
   [governance release](https://github.com/theinterfold/interfold/issues/2588). Sepolia
   [shipped 10/2](https://github.com/theinterfold/interfold/pull/2585) without this capability:
   require a new protocol version before activation so old nodes cannot qualify.
4. **Rollback.** Before activation, retain the prior deployed routes and use matching qualification
   state. Once registered, the synchronized verifier pair can be replaced but cannot be cleared.
   Before activation, [#2588](https://github.com/theinterfold/interfold/issues/2588) must decide
   whether stopping new SS requests as well as SyncDec is acceptable, or a separately reviewed
   owner-only way to disable just this route is required. After activation, pause new requests and
   finish or settle each admitted E3 under its frozen routes and deadlines. Preserve allocated
   shares and the designated set through failover. Keep the current nodes running until
   `activeE3Count` and `unreleasedCommitteeCount` are both zero and every node has finished any
   accusation or slashing work it retains for failed E3s. Then use the
   [rollback procedure](#rollback-and-evidence) with reviewed routes and compatible state; never
   lower required counters or run an old node against live synchronized allocations.

### Retiring a BFV profile

A node keeps the request metadata of every E3 that it sees until that E3 ends, whether or not the E3
selected the node. On startup it rechecks that metadata and refuses to start if an E3 that still has
work uses a profile that its release disables. This includes a failed E3 that keeps its context for
accusation or slashing work. The restored context of an E3 that ended before startup only completes:
startup still checks its saved configuration ID and parameters, but not whether the release admits
its profile. Restored work never runs under a disabled profile, and the node does not silently drop
work that it still owes. Retire a profile in this order:

1. Deploy contracts whose `ActiveCryptoConfig.configIdForRequest` no longer returns a configuration
   ID of the profile, so that no new request can use it.
2. Wait until every E3 of the profile has ended on each chain, with the same upgrade window as a
   schema raise (see [Identity and active-state guards](#identity-and-active-state-guards)).
3. Ship the node release in which `BfvProfile::admission_enabled` is false for the profile.

Step 3 changes the circuit source hash of every preset/committee pair, although no circuit and no
configuration ID changes. The hash covers `crates/bfv/params/src`, where the flag lives, and the
generated `packages/interfold-contracts/crypto-config.json`, which records it. The release workflow
picks circuit artifacts by their ordered matrix source hash, so rebuild the release pairs of
`scripts/circuits/build-pairs.json` for that release, push them with `pnpm store:circuits push` and
qualify them again (see the [circuit builder usage](../../scripts/circuits/README.md#usage)).
Regenerate the sources with `pnpm generate:crypto-config`. `BfvProtocol.sol` retains exact identity
constants even for disabled profiles; identity is not admission. `ActiveCryptoConfig.sol` must stop
referencing retired identities in step 1. `pnpm check:crypto-config` checks all identity constants
separately from exactly admitted request identities.

If a node of that release still refuses to start, it still owes work under the profile, such as
accusation or slashing work for a failed E3. Keep the previous release running through its teardown
grace **before stopping it**. The timer is in memory; restarting that release after the failure does
not re-arm it. A retained context can therefore block the upgrade even after the chain ends. For a
disposable staging store, first confirm that no key share or unsubmitted slashing report is still
needed, stop the node, back up its store and logs, and use the guarded
[`interfold node reset-data`](#identity-and-active-state-guards) before resyncing. A refusal
requires inspecting the obligations it names. For an operator store with unresolved work, retain the
backup and defer the upgrade; do not clear a checkpoint or assume the timer will fire.

## Dependency replacement

There are **no concurrent registry generations**. Each request validates/snapshots one coherent
graph; snapshots support drain routing, not early activation of a replacement. Generic replacement
drains E3s, committees, assignments, bans, locks, and slash routes; registry/bonding/refund
replacement additionally needs an empty operator generation. Then wire/validate the complete
reciprocal graph before requests. SlashingManager-only replacement may preserve operators if
registry/bonding proxies stay, replacement API/bindings are valid, all old obligations drain, and
one atomic batch switches the complete graph before revoking the old manager. Drain or explicitly
migrate legacy proposals/bans and retry legacy reserved routes before changing their accounting.
[Slashing](slashing.md) owns those prerequisites.

## Controlled state reset, never directory deletion

Preflight accepts exact SCHEMA_VERSION before decoding, repairing, or opening logs/indexes. Older
state halts as no migration; newer state halts as unsupported downgrade and names newer
release/pre-upgrade backup. Read raw marker and detect unmarked log segments without decoding.
`node validate --repair` cannot bypass mismatch. v0.19 requires its **new binary** for reset: v0.18
and older lack keyshare guards.

### Insecure testnet preset reset

`InsecureThreshold64` and `InsecureDkg64` occupy persisted `BfvPreset` discriminants 0 and 1.
On-chain parameter-set index 4 carries the current degree-64 tuple; index 0 keeps the earlier
insecure tuples. Degree-512 stores used the same discriminants under schema 8, so the schema marker
cannot reject them. Before starting against a fresh testnet stack, testnet nodes must run
`interfold node reset-data` under the guards below. Redeploy a testnet that holds degree-512 index-0
E3s; do not upgrade it in place or reinterpret those E3s with degree-64 parameters. This requirement
does not replace the [parameter-set re-index](#bfv-profile-cutover) cutover procedure.

### Identity and active-state guards

The l-BFV contribution-document cutoff (contribution-document version 3; the collection sidecar
accepts only persisted schema 1) uses typed fhe.rs `LBFVPublicKeyShare` and `LBFVRelinKeyShare`
envelopes, not older bare contribution bytes. Version-3 PK documents carry signed PK row proofs
without C1 and reject versions 1/2. Drain active work before a coordinated development-data cutoff
and rebuild matching artifacts/consumers; do not reinterpret retained opaque payloads. This is
separate from the insecure preset reset and is not authorization to erase operator identities or
active keyshares.

Operator/libp2p keys are in the same store under `//eth_private_key` and `//libp2p/keypair`;
deleting a data directory destroys bonded identity. `nodes purge` also deletes cipher-key
configuration. Use `interfold node reset-data`: take ProcessFence, refuse running node, copy
encrypted identities without password into mode-0600 backup, clear store **and every aggregate
log**, restore/readback identities. EventSystem enumerates `log.<aggregate>` (0 plus chain ID), not
the nominal `config.log_file()`. Deleting only that unwritten nominal path leaves unmarked logs and
makes startup fail. Verify all real paths removed. Keep operational `ciphernode.jsonl`; it is not
replayed durable state.

Before deleting, inspect all threshold-keyshare/keyshare-recovery/payload key prefixes, not just the
lifecycle map. Any record whose E3 is not Complete (including absent or locally Failed) refuses:
chain cannot recreate secret shares. Prefix existence works without decoding old-schema values; read
errors or malformed keys fail closed. Also inspect every `//evm_writers/slashing/` record and refuse
unsubmitted reports, even for Complete E3s; undecodable/unknown records fail. List both groups of
refusals. `--allow-active-e3s` overrides these protections; it does not make lost keyshares/evidence
recoverable.

`nodes purge`/`purge-all` require `--yes`, run the same guards for every affected node, take
process/store locks, and refuse missing/uncheckable identity stores. No flag overrides a
running-node refusal. `purge-in-progress` markers are written before deletion; only marked leftovers
may be continued. An unmarked empty mount still needs its store; a conflicting marker file/link
stops deletion.

Start writes `<keyfile>.store-record` with every prior store path (latest last). Purge locks/checks
each recorded store for keyshares and latest store for identity, so different
E3_DATA_DIR/config/working directories or stale copies do not hide live shares. Missing recorded
stores refuse unless marked by prior purge; permanently moved stores require operator record
maintenance. Unused keyfiles need their record too; direct unrecorded config keys refuse and key
folders need a corresponding node/store. **Limit:** older keyfiles without a record rely on
configured/node-folder stores, which a stale copy can pass; discovery finds stores only directly
inside node folders. Override covers cannot-check refusals alongside active-state refusals, not
proof of safe purge.

Reset clears schema/role markers and leaves identity-only store as the explicit fresh-state
exception; next start stamps new role/schema and resyncs from deploy_block. Clearing only store or
logs is invalid. This is also the supported full↔bootstrap role change. DAppNode's historical
v0.2.3 bridge atomically renames `.enclave` to `.interfold`, preserves identities, and stamps schema
1 for shipped v0.1.8 data; ambiguous dual roots fail closed. The current Mainnet and Sepolia
packages migrate no `.enclave` root; each keeps its own `/data` volume and refuses a saved
configuration for another network. Container state must stay in configured persistent volume;
entrypoint refuses competing state locations rather than initializing another identity.

The image entrypoint, not baked image metadata, supplies E3_CONFIG_DIR/E3_DATA_DIR for the
persistent `/home/ciphernode/.local/share/interfold` volume. Explicit `--entrypoint interfold` keeps
the caller's location. Entry resolves key/database paths with and without those overrides for the
selected `--name`, keeps the location holding state, and refuses state at both. It initializes
password/wallet only when missing and tolerates an unremovable read-only secrets mount. Operators of
older images must follow the one-time state-location migration in the running guide, not delete an
apparently empty volume.

Every schema raise needs an upgrade window, even without an on-chain required-counter change (which
otherwise supplies no pause/drain check). Wait for all active work and accusation submission
deadlines, scheduled lifecycle + one day, plus any retained unsubmitted reports. Reset is not
general repair for an active committee; local Failed is not proof that the chain no longer needs its
shares.

## Rollback and evidence

Project program tooling uses a separate `runner/` crate and `e3-program-runner`. Projects retaining
`.interfold/support` must adopt the template runner and remove the old workspace members before CLI
compile/start succeeds. This source-layout migration is not a node-state reset or permission to
change the guest's processor, policy, or deployed receipt identity. Follow the
[runner guide](../../crates/program/runner/README.md#compatibility-and-limits).

Counters never decrease. For bad node-only code, pause/drain and publish restored safe behavior
under a new release ID and **higher generation**. For protocol/contracts, restore safety under
**higher protocol version**, never lower generation or reuse old values. Raise required counters
before resume. Old schema backups need compatible binaries; use tested rollback/recovery rather than
opening new layouts with an old executable.

Before resume check actual processes, expected directed gossip subscriptions, and upgraded bootstrap
reachability. Active count is not a heartbeat. Stuck E3/unreleased committees delay cutover until
normal terminal processing drains them. [Artifact checks](circuit-artifacts.md) are additional
prerequisites.

[Node release tests](../../packages/interfold-contracts/test/Registry/NodeReleaseRegistry.spec.ts),
[V19 cutover tests](../../packages/interfold-contracts/test/Deployment/V19Cutover.spec.ts),
[schema preflight tests](../../crates/ciphernode/entrypoint/tests/validate_older_schema.rs), and
[state guards](../../crates/ciphernode/entrypoint/src/nodes/state_guard.rs) guard their owner
boundaries. Run `pnpm evm:test`/focused Cargo tests and the prepared fork simulation for changed
cutover behavior. These checks do not replace a human-approved rollout/rollback decision or
establish safety of arbitrary operator overrides.
