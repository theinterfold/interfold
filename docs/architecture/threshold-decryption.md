# Threshold decryption

Owners: [keyshare](../../crates/orchestration/keyshare/src/),
[plaintext aggregation](../../crates/orchestration/aggregator/src/plaintext_aggregation/),
[canonical key projection](../../crates/state/request/src/canonical_key.rs), and
[EVM canonical authority](../../crates/evm/runtime/src/canonical_key.rs). [DKG](dkg.md) defines the
accepted H-roster and zero-based committee identities.

## Authority before work

The decryption domain is Keccak of ABI-encoded
`(chainId, Interfold address, e3Id, committeeHash, ciphertextOutputHash, committeePublicKey)`. Every
secret-bearing C6 proof carries it; recursive folding requires one common domain. The final wrapper
compares its 128-bit limbs with the domain Interfold recomputes, compares the SAFE ciphertext
commitment saved at publication, and uses e3Id separately to resolve registry-backed DKG anchors.
Keccak of serialized ciphertext and the SAFE commitment are different bindings.

`CanonicalKeyProjection` derives authority only from confirmed chain observations:
`CommitteeProofPublished` retained as `EvmLogObserved`, the request's saved profile and committee,
and the configured Interfold deployment. It recovers the ordered committee, selected party IDs, key
commitment, and SK/ESM anchors. It updates before domain delivery and rebuilds from the full
retained log before hydration, including history before snapshot cursors. Like chain ingestion, it
admits decryption authority only for enabled profiles. The draft synchronized profile has a separate
read-only DKG setup projection, requiring its confirmed signing context/authority/proof join; this
does not admit C6, decryption domains, ordinary key publication or public-input repair. Invalid
historical disabled requests acquire no authority and do not stop recovery. Chunk history supplies
commitment-checked bytes. Neither gossip nor registry/head-state RPC populates this authority; the
shared router performs no blocking key-authority reads or retry waits.

Keyshare admits `PublicKeyAggregated` only when its commitment and both rosters match this
projection and its decoded bytes reproduce the commitment. Keep the first matching key. Early peer
bytes are bounded candidates, not authority. Ciphertext may wait in `Decrypting` for first canonical
key admission; repeating an already-retained matching key is a no-op.

Before proof-intent deduplication, reject a C6 profile mismatch before accessing or repairing key
material. Within the same profile, repair the public key, domain, and committee size from canonical
authority without changing secret or ciphertext witnesses. Before compute dispatch or response
reuse, `ComputeEffectGate` checks logged C6 requests against it. Missing authority defers admission;
a mismatch must not reserve a party slot or dedup key that blocks corrected work. This is not a
cross-version migration; the [profile cutover](upgrades.md#bfv-profile-cutover) requires
reset/resync.

## Shares and exact batches

`CalculateDecryptionShare` uses the saved summed SK and ESM with the canonical ciphertext. C6 proves
that calculation and binds the full d polynomial into Fiat-Shamir. Its signed proof accompanies each
`DecryptionshareCreated`, broadcast to all committee members. Admission checks:

- finalized sender/party ownership and accepted-roster membership;
- signature, full E3 identity, proof type, and every ciphertext position;
- each raw share's equality to its C6 commitment;
- the canonical C6 domain and matching ciphertext hash.

Reject unauthenticated input without occupying or excluding the claimed party. Keep the first
admitted bundle for each party. Persist accepted inputs on standbys as well as the active
aggregator.

Start verification at **T+1 distinct roster shares**, not H (Small: 10 rather than 14). Save
`VerifyingC6` before `AggregationInputsReady(Plaintext)`, which starts that phase's durable
10-minute failover budget. Shares arriving during verification become durable backups; they do not
mutate the in-flight batch. A failed proof or raw-share check can use backups and verify another
batch. Wait for replacements while T+1 eligible roster parties can still succeed; fail only when
that becomes impossible.

Local verification outcomes authorize their exact dispatch event ID, including the first result.
Equal verdicts for different batches have different delivery IDs. Standby/replayed outcomes persist
but only the active aggregator, or a demoted node that dispatched them, can apply them after effects
resume. A fresh chain-scoped `PlaintextVerificationResumed` gives recovered results a writable
sequence; never write under the earlier result sequence or chain-independent `EffectsEnabled`
context.

The active aggregator reconstructs from exactly T+1 verified shares. A retry batch may contain more;
native reconstruction, C7, and the C6 stack must select the same T+1 lowest runtime party IDs. C7
witness construction refuses any other share/party count. Sort runtime IDs and convert **once** to
one-based Shamir coordinates `party_id + 1`; zero, duplicate, unordered, and out-of-range
coordinates fail. The wrapper subtracts one to locate registry slots. C7 proves every plaintext
coefficient, including claimed zeros.

## Synchronized decryption

The initial set `S` contains the lowest T+1 canonical IDs of the **confirmed H-roster** for one
ciphertext. Minimum and Micro have exactly T+1 members in H. A missing owner can therefore force a
timeout. Small and Medium have spares under the [replacement policy](#replacing-designated-owners).
Changing the aggregator alone never changes a set. The
[synchronized C6 and final verifier](proof-statements.md#synchronized-prf-and-experimental-c6) bind
each share to its ordered set. The C6 witness contains private openings and noise; it is not a log,
transport payload or recovery record. Its range checks do not prove sampling freshness. For both
disabled x3 profiles, the request selects `CommitmentX3` at share production, import and
reconstruction. A serialized polynomial alone identifies neither the PRF nor its ciphertext. Its
signed C6, the request's child VK and the confirmed ciphertext and setup bind it to that request.

The signing-context/selection check also applies to legacy synchronized Minimum. Whichever arrives
second must match the first one's profile and committee. On C6 preparation the serialized ciphertext
must match the confirmed publication's Keccak even when the plan is already cached. Valid legacy
records keep their encoding; a conflicting context or ciphertext is rejected on replay.

**Shared runtime policy (#2460, pending independent review).** The node can derive a read-only C6
plan from confirmed `CiphertextReady`, the confirmed registry setup, and the ciphertext publication
(inline or DA reference). A local DA result can supply bytes but cannot set either their Keccak hash
or the published SAFE commitment. Check both and decode one two-component level-zero ciphertext
before allocating private work. The node checks the signer at the designated committee ID; the
coordinator, arrival order, and retry correlation are not inputs to this choice. A second position
or different publication is not a retry. Terminal history retires the plan even if key authority
remains for hydration.

Only the designated keyshare that receives the first matching opening live with effects enabled may
make its initial allocation. If it misses that delivery, replay cannot grant it a second chance. If
its deadline read fails, the same actor can retry: it draws no seed until the window is confirmed
open. It then retains one pending seed until the allocation flush is acknowledged. A pre-insert
failure retries those same bytes; a visible but unflushed insert is flushed again. A replacement
actor with no saved allocation fails closed in either window. This can cost the request a designated
share even when other parties are online. Projection replay restores the bytes and their original
cause, not permission to substitute an owner or draw fresh noise. Reservation, proving and release
use the latest block timestamp and the same inclusive chain deadline. The private worker consumes
only a **previously flushed** allocation. It uses the saved summed SK and C4 directed keys to derive
the native weighted share, checks the C4 openings, and flushes the exact share before proving it. On
retry it compares bytes before proving or reusing a signed proof. Both paths verify C6 against the
profile-specific VK, the confirmed row and the full native polynomial. Native work and proving use
the shared node/E3 task group; retirement is checked again before signing and release. Keyshare
flushes the signed bundle before broadcast.

Each collector checks the C6 body, signer, public row and full share before pinning its journal
sequence. A standby signals readiness only after all designated rows are durable. After the chain
and checkpoint reads, only the current active collector may record a new batch from those rows. Once
the ordered sequence vector is flushed, demotion or restart can finish it. Native reconstruction
sums the locally weighted shares and adds `c0` once. C7 opens those same polynomials; the outer
proof binds their C6 statements and the plaintext. The writer checks both profile-specific child VK
pins and the confirmed request before submitting the local intent. The existing chain failure watch
starts at `CiphertextReady`, independently of collector readiness. The decryption deadline is
inclusive; a missing owner after expiry follows `DecryptionTimeout`.

`pnpm rust:test:sync-dkg:recovery` defaults to degree-64 x3 Minimum, as in CI. To run secure
Minimum, set `BENCHMARK_MODE=sync-x3-secure-8192`.

The Minimum and
[Micro disk-reopen cases](../../crates/orchestration/keyshare/README.md#micro-x3-disk-recovery-and-anvil)
prove x3 requests from the actors' restored shares. Minimum can read a pre-x3 signed export for
wrong-profile substitution checks. The Anvil controller seeds the finalized committee and emits a
ciphertext reference. The production log reader and DA coordinator retrieve the object from a local
HTTP fixture and deliver the opening to all designated keyshare mailboxes. After demotion the
collector reopens its commit log, sequence index and plaintext checkpoints and rechecks the pinned
rows. The writer effect calls the production `InterfoldLifecycle.verifyPlaintext` and request-bound
registry wrapper. This exercises orderly restart below admission, not Avail bridge finality,
production request admission or gossip delivery. The
[Minimum rehearsal](../../circuits/qualification/minimum-coexistence.md) records the **pre-x3**
mined results. The [x3 actor run](../../crates/zk/benchmarks/README.md#secure-micro-x3-actors) ends
at local `PlaintextAggregated`. The fixed-set and one-use policies await protocol review under
[#2461](https://github.com/theinterfold/interfold/issues/2461).

### Replacing designated owners

[The #2462 design](https://github.com/theinterfold/interfold/issues/2462#issuecomment-7619292696)
applies only to disabled Small and Medium x3 requests. Use one confirmed DKG, one ciphertext at
index zero and one chain-ordered sequence. Bit `i` refers to position `i` in the H-roster, even when
the corresponding committee ID is different. Attempt zero uses the implicit prefix. Only the
confirmed registry log can extend the sequence; a READY certificate, transaction receipt or
head-state read grants no authority. The projection reconstructs every predecessor from the journal
and checks numbering, masks, eligibility and activation times. A gap or conflict in a tracked
request stops the live pipeline and retires the previous authorization. Registry logs for an
unsupported request skipped by the reader confer no authority. If a supported synchronized request
arrives after its first advance, the projection rejects that history before admitting the request.
Starting at attempt zero would lose the confirmed successor.

1. **Commit.** A designated owner must receive the latest authorization live with effects enabled
   (the opening for attempt zero). It reserves and flushes independent noise once per attempt,
   checks its restored secret and directed keys against C4, then flushes the exact share and signed
   commitment. All three checkpoints are encrypted. Only the commitment is broadcast. The signature
   binds chain, registry, E3, setup, dealer batch, ordered H, both ciphertext hashes, index,
   attempt, mask, owner and the full C6 share commitment. Replay can resume a saved allocation; it
   cannot start an absent one.
2. **Prove.** Only after all T+1 authenticated commitments are locally available may the owner
   prepare the C6 witness and prove. The release includes the original signed commitment, the share
   and the signed C6. The collector verifies the opening and proof before counting the row. A bundle
   arriving first carries its own header. On restart or takeover, retransmit saved bytes. A bad
   signature cannot disqualify an owner. Two conflicting authenticated commitments retain both
   headers for repair and disqualify the slot before completion. A conflict observed after
   completion cannot unpin the batch. Equivocation penalties require separate contract work; missing
   delivery alone carries no penalty.
3. **Reconcile.** With incomplete commitments, remove only missing or conflicting committers after
   the commitment cutoff. With complete commitments, wait through the additional proof window and
   remove only owners missing valid bundles. Unchecked contributions or inconclusive local
   verification defer voting. The collector checks the local C6 verification key against the request
   pin and passes those same bytes to bb. This lets it reject a proof decoding error without
   confusing it with a local key error. Missing artifacts, unknown backend pins and process failures
   still retry. Once the opening is known, rejected vote signatures and repeats of retained votes or
   verified rows cannot extend the range awaiting verification. Scan new READY votes for repairs and
   certificates without delaying a decision on which contributions are missing. A new proof for a
   known commitment still needs checking until the slot verifies. A completed scan wakes waiting
   owners to recheck READY and C6 against current authority. Peers answer disagreement with the
   original authenticated headers or verified bundles, including after pinning a result. On restart,
   only pinned rows from other attempts are reverified for repair. They cannot change the winner.
   Late delivery can shrink the missing set or switch the local phase. Convergence requires delivery
   and enough time to check outstanding contributions. A sustained backlog of distinct proof
   candidates can defer voting until the deadline. Bounding that work while allowing corrections
   remains open for distributed qualification.
4. **Advance.** All T+1 successor owners must sign the same parent attempt and mask, scope, phase,
   removal mask and expiry. READY omits the successor mask so another agreeing spare can fill a
   vacancy. Prefer parent signers, then spares, and encode signatures in H order. Proposers stagger
   by eligible rank. A collector keeps two votes per signer, phase and missing count so that
   narrowing a mask does not displace a still-matching vote. While the collector or the writer's
   chain head catches up, the writer rechecks expiry and settlement with capped exponential backoff.
   A head before the signing interval or proposer stagger can justify waiting only while the same
   evidence still selects the certificate at its last usable second. Only the actual head can
   authorize submission. Waiting shares one READY lifetime and does not consume transport retries.
   Each observed head limits the remaining vote lifetime from the start of the head read, even when
   the subsequent deadline read fails. A stalled head or transport retry cannot extend it. The
   writer rechecks both the budget and the collector's certificate before gas estimation and again
   after the nonce lookup, before reserving a nonce. Gas estimation can see an earlier block and
   return `InvalidDecryptionAttempt`; the writer retries with the same budget and full preflight.
   One frozen lifetime bounds the entire operation, including RPC and receipt waits. A transaction
   already broadcast can still expire before inclusion. Losing its receipt does not free the nonce.
   The registry checks active membership and signatures; it cannot observe who received a message.
   The first valid transaction consumes the parent. Removals are nonempty, drawn from the parent and
   permanent. Each transition rules out every earlier set, bounding the **total** at H − T: five for
   Small and twelve for Medium. Expelled nodes cannot authorize or join a successor. Original H, DKG
   keys and setup anchors remain fixed.
5. **Finish.** A previous set can still finish from its flushed allocations. Each collector pins the
   first complete verified set it observes and the journal positions of its rows. Collectors can
   pick different authorized sets; each reconstruction uses just one. The first accepted plaintext
   ends the E3. Exhaustion, too few eligible signers or too little time for a complete successor
   leaves the original deadline and `DecryptionTimeout` path intact.

The request's frozen decryption deadline minus its frozen window starts attempt zero. Successors
start at registry activation. The qualification verifier supplies immutable phase budgets, READY
lifetime, proposer stagger and a reserve for reconstruction and publication. Expiry is exclusive;
the registry requires room for both windows and the reserve even at expiry. Request binding must
allow one complete successor after the first proof timeout. Both that margin and the READY lifetime
must allow distinct seconds for signing, inclusion and exclusive expiry. These arithmetic minima do
not account for block times, finality or transport. No production timeout changes follow from a
local run. A silent member costs no C6s in an incomplete commitment phase, but withholding after
commitment can still consume up to 50 Small or 276 Medium proof slots.

When sizing the commitment window, allow for an owner still proving the previous set. A successor
can be confirmed while that proof is running. The owner finishes the proof before starting its new
contribution and can miss the cutoff. Measure this overlap together with confirmation time, journal
catch-up and the delay until actors next check for work. A persistent local verification error can
defer READY until the overall deadline; it does not establish that the sender supplied a bad proof.

The
[Small Anvil cases](../../crates/orchestration/keyshare/src/tests/synchronized/recovery/decryption.rs)
exercise commitment and proof timeouts below admission. The actors share a projection and receive
decoded receipts from a local chain. Separate Small and Medium collector journals exercise selective
delivery, repair and late parent completion. Run these four long cases separately from Minimum with
`BENCHMARK_MODE=sync-x3-insecure-64 pnpm rust:test:sync-dkg:failover` after
[fixture preparation](../../crates/orchestration/keyshare/README.md#tests). Neither fixture
establishes distributed delivery, confirmation depth or production timing. Those checks belong to
[#2621](https://github.com/theinterfold/interfold/issues/2621).

The [review assumptions](proof-statements.md#synchronized-prf-and-experimental-c6) require a single
finalized history. A local per-attempt lock rejects a different branch at the same slot, but two
size-10 subsets of 14 can intersect in only six nodes, and two size-23 subsets of 34 in only twelve.
Under up to T corruptions the intersection need not contain an honest signer. A deep reorg crossing
a released attempt requires halting and reconciling the recorded releases; do not reset the store or
authorize a fresh draw. Finality and corruption assumptions still need independent review before
activation. See [compatibility and rollback](upgrades.md#synchronized-owner-replacement).

## SS verification and publication

C7 admission binds the exact selected C6 commitments, ordered party IDs, ciphertext index, and
plaintext. A C7 result replayed before `EffectsEnabled` is held in memory and used only if it binds
to the batch this node reaches; a resumed C7 phase applies it under a fresh chain-scoped
`AggregationResumed`. Deduplicate by request, not merely E3. Replacing a batch invalidates all old
worker correlations and regenerates matching proofs. Each final job folds its C6 leaves, checks C7,
and surfaces the common domain, selected coordinates, and DKG anchors. Missing proofs or a final
proof-count mismatch follows `DecryptionInvalidShares`, not a silent local trap.

## Failover and publication

Only the active party starts aggregation. A node demoted after starting C6 finishes and submits its
local result; after restart it can resume from `Computing`, `GeneratingC7Proof`, or `Complete`. A
demoted restart still in C6 verification does not resume that work; the promoted aggregator does.
First valid on-chain output wins. Local infrastructure failure retains the exact input and
correlation; it is not proof that a peer supplied invalid shares.

`PlaintextAggregated` is a **local durable publication intent**, never a gossip artifact or
canonical completion. The writer admits final domain limbs against confirmed key authority and
retained ciphertext hashes before deduplication. Missing authority retains one history sequence
range per E3, not payload queues. Read bounded pages only when that E3's authority arrives;
unrelated E3s do not rescan it. Reject mismatches and allow corrected intents. Confirmed terminal
stages retire pending work and reject later intents; local completion alone does not prove that the
result landed.

The writer retains the admitted protocol with the intent. An SS intent that already passed the
domain check can still submit after local cleanup releases the key. A synchronized intent instead
rechecks the current opening at submission. Missing authority or an ambiguous RPC outcome leaves it
pending; a confirmed domain mismatch or a decoded proof-data rejection releases its slot for a
subsequent corrected intent.

After `EffectsEnabled`, the writer checks chain state, coalesces the first admitted local intent,
and calls permissionless `publishPlaintextOutput`. The contract requires `CiphertextReady`,
inclusive decryption deadline, currently viable request-time committee, and mandatory final
verification. Complete then credits pull rewards and emits
`PlaintextOutputPublished`/`E3StageChanged(Complete)`. Temporary write failures retry; neither
failover demotion nor request cleanup may erase unfinished publication. Reward and settlement
details belong to [failure settlement](failure-settlement.md).

## Restart and redelivery limits

Hydration validates saved signed C6 shares and retained inputs in every phase, including `Complete`.
Invalid work clears verification outcomes and derived C7/final proofs, then rebuilds collection from
authenticated history with effects disabled. Corrected shares can use released slots. Valid C6 work
survives a stale C7; regenerate only C7/final proofs when its binding differs.

Restore deferred ciphertext and shares from the full retained log, not only the post-snapshot
suffix. A missing plaintext actor rebuilds authenticated collection before effects run. A saved
actor with no canonical authority remains dormant without replacing its snapshot or aborting
startup. Retain one history range and one current-boot effects signal; recover in pages of 1,024
events/16 MiB, allowing one larger event so the cursor advances. Global verifiers restore the
canonical party-slot map before replay, and the per-E3 consistency checker restores its cache and
roster.

Keyshare coalesces share calculation and C6 intent per process. Hydration clears dispatch markers;
repeated key/ciphertext observations do not create extra work. A late share response after leaving
`Decrypting` is ignored. Local retries use the same live request. A phase missing its result for
five minutes redelivers at most six times: a fresh calculation correlation or a fresh random C6
`redelivery` token. Proof completion carries that token so EventBus dedup permits redelivery.
Terminal events stop it at once. The compute gate answers all waiting correlations and only resends
a ten-minute-old missing outcome when no copy remains queued/running. Its buffers are not a durable
external-effect outbox.

Network share retransmission backs off from 60 seconds to 10 minutes, stops at failure/completion,
and lasts at most eight hours. Fresh transport delivery IDs preserve the embedded stable event ID.
Replay schedules local retransmissions in log order, only after replay finishes. Chain-terminal
memory is bounded to the last 1,024 E3s, so a round ended while offline can be reannounced until its
chain history arrives. See [network delivery](network-delivery.md) for loss and durability limits.

## Existing guards and limits

- [Workflow tests](../../crates/orchestration/aggregator/src/plaintext_aggregation/workflow_tests.rs):
  `small_starts_verification_with_up_to_four_missing_roster_members` and
  `duplicate_shares_do_not_count_or_replace_an_in_flight_batch` pin T+1 admission and stable
  batches.
- [Hydration tests](../../crates/orchestration/aggregator/src/ext.rs), including
  `plaintext_dependencies_use_chain_rosters_across_restart`, and
  [keyshare tests](../../crates/orchestration/keyshare/src/tests.rs), including
  `retained_c6_work_recovers_key_bytes_in_every_decryption_phase`, cover recovery admission.
- [Effect-gate tests](../../crates/ciphernode/multithread/src/effect_gate.rs), including
  `replayed_c6_compute_requires_canonical_public_inputs`, guard logged request release.
- [BfvDecryptionVerifier tests](../../packages/interfold-contracts/test/BfvDecryptionVerifier.spec.ts)
  own on-chain domain/anchor checks. Use `cargo test -p e3-aggregator`, `pnpm evm:test`, and
  `pnpm rust:test:proofs` for changed recursive statements; unit hydration is not a full crash test.

The [persistence gaps](persistence-and-replay.md) still apply. Do not infer exactly-once effects,
full replay/snapshot equivalence, or crash-safe snapshots from these focused guards.
