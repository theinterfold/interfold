# Persistence, replay, and shutdown

Owners: [event system](../../crates/state/event-system/), [events](../../crates/events/),
[data](../../crates/state/storage/), [request router](../../crates/state/request/),
[sync](../../crates/state/sync/), and [ciphernode builder](../../crates/ciphernode/builder/).
[Design principles](design-principles.md) describe the direction; owner-local documentation
describes implementation boundaries. Neither makes an unimplemented durability guarantee true.

Here **durable** means flushed to disk. EventStore flushes appended events before dispatch.
`Persistable::try_mutate` only enqueues a snapshot write; durability arrives when its batch flushes.
An enqueued mutation is not a commit acknowledgment.

## One-use synchronized decryption (disabled definition)

Keyshare has one private `synchronized-contribution-v1` scope per local E3, **not** per ciphertext,
set, coordinator or delivery ID. The first live authorization reserves a freshly seeded noise stream
before sharing it with any calculation. V1 fixes ChaCha20 from a 32-byte CSPRNG seed, starting at
offset zero for the pinned fhe.rs signed-integer sampler. This stream is exclusively for one noise
polynomial. The range proof does not establish freshness.

| Last acknowledged checkpoint | Permitted redrive after rechecking authority                                |
| ---------------------------- | --------------------------------------------------------------------------- |
| None                         | Recovery stops. Only a known first live authorization may reserve a stream. |
| Allocation                   | Calculate with the saved stream and confirmed setup.                        |
| Generated share              | Prove the exact saved native bytes with the same noise.                     |
| Signed bundle                | Retransmit that exact payload. Transport delivery IDs may change.           |

Each checkpoint is immutable and locally authenticated/encrypted. It binds the C6 phase, plan,
owner, and sealed predecessor. A visible insert whose flush failed must be flushed successfully
before releasing its value. A conflict, corrupt record, missing predecessor or lost store is not
authorization to resample. Never restore an older private store into an active E3: complete loss of
local history cannot be detected from an empty database alone. Terminal keyshare cleanup retires the
private slots. Standbys pin the verified party sequences in `synchronized-v1` under plaintext
recovery; the started ordered batch and final intent are write-once and survive node shutdown.
Terminal cleanup removes this public scope. Before request discovery, early shares supply exact
journal bounds keyed by chain and request, not verdicts. Overflow uses a temporary disk index;
startup rebuilds it from the retained journal. An index error fails recovery or the live pipeline
instead of treating unavailable history as empty. Restart rechecks signed inputs, the current plan,
and the saved proof before release. See [threshold decryption](threshold-decryption.md).

## Contracts and actual boundaries

The intended model is at-least-once delivery with stable identity, idempotent reducers, deduplicated
effects, and read-before-write guards, never assumed exactly-once execution. The desired sequence is
validate/dedup → reduce → atomic transition/outbox commit → acknowledgment → external intents →
persist correlated results before progress. **Current gaps below limit both claims.** Actors are
concurrency boundaries; deterministic workflows return typed intents, adapters perform I/O.

Durable work must preserve chain/E3 identity and monotonic legal progress. E3 actors include chain
in `E3id`, but durable ordering is by chain aggregate, not independent E3 partitions. Fan-out sends
one event at a time, so a slow subscriber can block unrelated requests. Canonical on-chain committee
ordering remains authoritative.

| Boundary              | Current contract                                                                                                                                                                                                                                                        |
| --------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Event identity        | Same HLC + stable event ID + equal payload is an idempotent duplicate, even Local vs Net; retain first context. Different payload at the same timestamp fails closed.                                                                                                   |
| Log append            | Sync blob first, then log record and index before broadcast; sync directory initially and after rollover. Append/flush failure stops storage and signals supervisor; startup/CLI exits nonzero.                                                                         |
| Log recovery          | Verify every referenced blob's hash/length before decoding or deleting unreferenced files. Recover complete CRC-valid unindexed records; truncate only an unindexed invalid physical suffix or exact index-free two-byte rollover remnant. Indexed corruption is fatal. |
| Replay order          | Preserve durable sequence inside each aggregate. HLC chooses between aggregate heads only; an older remote HLC cannot jump an earlier local sequence.                                                                                                                   |
| Bounded reads         | Count and decoded-byte page budgets both apply, with one larger valid event allowed for progress. A short or filtered-empty page is not necessarily end-of-log; follow physical cursor/head.                                                                            |
| Snapshot batches      | Open each durable live/replay sequence's batch before domain dedup. Newer sequences schedule older open batches; storage atomically rejects contextual writes older than its aggregate cursor. Drain cross-aggregate batches in original event order.                   |
| Infrastructure events | Sync/readiness/effect/shutdown events belong to this boot, never EventStore replay. Arm `NetReady` listener before transport so old payload IDs cannot suppress current startup readiness.                                                                              |

Large local events use versioned content-addressed blobs beside the log; 32 MiB inline/network
limits remain. Runtime query errors return to correlated callers, not panics. Startup replay uses
bounded disk-backed external merge runs with bounded file-descriptor fan-in. It waits for each
EventBus handler acceptance; unavailable/timed-out replay listeners fail recovery. Projections run
before snapshot observers, and each listener gets its own acceptance window. This does not make
every downstream asynchronous snapshot edge durable at each step.

Snapshot admission precedes domain dedup even for source/forked buses. Delivery identity keeps equal
EVM facts from different logs and equal local verdicts/errors from different causes deliverable. For
every `ShareVerificationComplete` kind, including SS, the bus pairs the payload ID with the
causation ID. The verifier must preserve the dispatch context: distinct proof batches must have
distinct dispatch IDs, and retries of a batch must reproduce its ordered inputs and ID. The verdict
payload already includes the E3 and verification kind. This leaves logical IDs and durable encodings
unchanged.

For [C4 reserves](dkg.md#pre-publication-c4-reserves), a gap in confirmed authority stops the
**whole node**. The key projection checks confirmed history before snapshot admission. If it rejects
an advance or publication, the bus withholds that event and all queued work, including unrelated
requests, from snapshots and domain subscribers. Admission closes and replay returns the error.
`Shutdown` opens no batch, so projections and snapshot observers receive it concurrently despite a
recorded rejection. Closing admission starts a shared five-second grace period for pending
projections. On expiry the bus records a pipeline failure and leaves that sequence and the queue for
replay before opening another snapshot batch. A batch that has already started must finish in order.
Slow snapshot or domain acknowledgements and flushes can still exhaust the node's 60 s deadline.
Settling receipts releases capacity only. The durable log retains the rejected observation. Cold
startup checks the full log and will fail again until the history or reader configuration is
reconciled. Preserve the store and logs; skipping a row or resetting one request could leave workers
using the previous roster.

EventStore append/index/flush errors call `report_fatal_failure` and stop the store before dispatch.
An event with no configured aggregate store sets the same failure signal without dispatch or
misrouting. EventSystem connects the health watch, builder fails startup, and the CLI monitors it
after startup and exits unsuccessfully. A standalone helper without the signal does not acquire that
process guarantee. Tests in [eventstore.rs](../../crates/events/src/eventstore.rs) cover
append/flush failure and stopping before dispatch; [CLI start](../../crates/cli/src/start.rs) owns
the health wait. The start command also installs `e3_entrypoint::actor_panics::ActorPanics`: the
first panic on the thread running the node's actors triggers the shutdown barrier and an
unsuccessful exit. Panics on other threads remain with their owners; compute-pool panics become job
errors. Dead fire-and-forget mailboxes outside the live event pipeline are not universally
supervised. Logging/trapping a handler error is not itself a restart.

Live publication is bounded. `BusHandle` admits each event into one node-wide window, counted in
events and encoded bytes, and the event holds its share until its EventBus fanout ends, whatever the
outcome. A stalled store, EventBus, or subscriber therefore fills the window instead of the
pipeline's internal mailboxes, so one slow subscriber saturates publication for the whole node.
Synchronous publication then returns a saturation error, which is not fatal by itself.
`naked_dispatch_async` waits for capacity instead, within a quarter of the window, so bulk
publishers such as the chain gateway and sync reconciliation cannot starve handlers that publish
synchronously. One event holds at most three quarters of the window's bytes, so even an event larger
than the window leaves room for the events its handlers publish during its fanout. That room does
not hold a large batch, so the proof-request actor dispatches C1–C3 work after its handler returns,
one request at a time through `naked_dispatch_async`. An admitted event lost before its fanout ends
(append failure, or a stopped Sequencer, store, or EventBus) sets the failure signal without
replacing an earlier reason, and later publication fails. Once shutdown closes admission,
publication returns `AdmissionClosed`; the chain gateway then drops its unpublished chain events
instead of failing closed. [event_admission.rs](../../crates/events/src/event_admission.rs) and
[event_system.rs](../../crates/state/event-system/src/event_system.rs) test these paths.

Before enabling EventBus, seed its HLC above the greatest timestamp in **all durable logs**,
including post-snapshot suffixes. A snapshot alone is not a clock floor. Correlation IDs similarly
reserve a high-water range in `correlation-ids` beside the log before replay; restart rises above
the previous reservation even after wall-clock rollback. Old state without the file starts from the
clock; the v0.19 reset prevents carrying pre-reservation history into that release.

## Startup and canonical reconciliation

Full and bootstrap composition share storage/router/lifecycle/sortition/DA infrastructure, but
bootstrap reads only Interfold and has no protocol recipients, compute scheduler/memory admission,
keyshare/prover/aggregators, registry/bonding readers, or transaction writers. It still needs
encrypted identity for node/HLC/peer identity and serves gossip, discovery, documents, and history.
Its optional peer-history policy allows a seed to start without available peers; a full node fails
required-history fetch. Profile isolation is not permission to reuse one populated role's cursors
for the other.

Startup verifies schema and node role before logs/index repair or decoding. One data directory
belongs to one role: all chain readers share a block cursor, so a smaller reader set can skip events
required by another role. `preflight_node_role` stamps first boot and rejects another role; a
pre-existing unmarked directory is a full node's. Schema 8 prevents old schema-7 binaries ignoring
the role check. Historical limitation: v0.18.0 can open a schema-7 directory written with the
development role marker without checking that marker.

Recover selector and finalized-committee snapshots, prune terminal E3s, and fail on contradictory
committees/missing required metadata. Seed roles, party IDs, verifier caches, and DHT interests
directly. Do not append synthetic selections/role changes on each boot. Apply derived local
participation only at fenced `SyncEffect`, after effects attach and before canonical backfill.

The router checkpoint is exactly `//router/recovery_checkpoint`, holding active/completed contexts
and aggregate cursors. Keep the highest sequence on live and recovery paths. If it trails snapshot
cursors, project **only its missing EventStore suffix** without replacing admission state or
replaying that suffix into hydrated protocol actors. Never let an older contextual write move a
cursor backward. The live `on_event` path must not synchronously read stores or replace restored
actors with fresh ones.

Before hydration, finalized Ethereum reconciliation reads `getE3Stage`/`getFailureReason` for every
restored or replay-admitted context with nonterminal local stage. It handles 16 contexts per batch,
60-second connection/batch limits, and two retries on RPC error. Complete and non-slashing failed
E3s become terminal; slashable failures retain their contexts for accusation work only. A chain-head
E3 not yet finalized waits rather than being called unknown. Unknown E3, failed bounded reads, or an
unconfigured chain fails startup. Explicitly disabled configured chains resume their contexts
unchecked.

For retained slashable failures, seed Failed into router recipients before replay or at effects for
a newly admitted context; later recipients get it first. Stop keyshare, PK/plaintext aggregation
(also while waiting for authority), C0 verification, ordinary compute, and DA recovery, while
retaining accusation re-verification. The fixed-set plaintext collector treats the router's local
`E3StageChanged(Failed)` seed as reconciliation and clears its checkpoints. A local `E3Failed`
proposal stops the collector but preserves its checkpoints. Give cleanup the E3's aggregate/cursor
so writes are not stale. Completed contexts receive `E3RequestComplete`, not another effects signal.
Document publication recovery does not itself read lifecycle; canonical backfill closes it later.

**Two open reconciliation gaps:** lifecycle stores stage but not failure reason, so a **locally
Failed** context completes on restart even when accusation work remains. Also, a canonical Failed
stage read at startup exists only in the lifecycle snapshot, not a replayable event. Ordinary
restart keeps it, but rebuilding from the log can record Complete and lose failure-settlement
recovery. A canonical observation still needs a replayable representation (historical concern #48).

Canonical key authority is rebuilt from full retained chain history before proof replay/hydration,
including publication/chunks before snapshot cursors.
[Threshold decryption](threshold-decryption.md) owns C6/C7 admission, dormant snapshots, bounded
deferred history, and result repair. Missing authority must not block unrelated E3s or turn gossip
into authority. The EVM writer seeds terminal IDs from confirmed history and discards later
publication work for those IDs.

The same canonical-key projection retains the unactivated synchronized signing context and joins its
confirmed authority/proof rows. These are dormant DKG facts, not an admitted request or permission
to decrypt. No separate authority snapshot or RPC cache is introduced. Its appended chain-context
event and intermediate-binary rollback limits follow the
[schema-9 cutover](upgrades.md#bfv-profile-cutover).

The E3LifecycleCoordinator observes monotonically and emits no protocol events. Its stage map feeds
cleanup, writer, and compute recovery, so its schema/update order is durability-critical despite
being a projection. Dashboard projections are disposable: page logs to derive stages, committees,
tickets, failures, rewards, IDs, causation/origin, HLC, aggregate, watermark, and recorded source.
Local causality is exact; network context stays receiver-local. Known ABI logs without a protocol
decoder become lossless named `EvmLogObserved`; absent catalog signatures are `UnknownEvmLog` with
raw topics/data. Settlement receipts are global facts and cannot reopen completed per-E3 actors.

## Deferred recipients and capacity

Only chain facts or restored snapshots admit an E3; peers cannot create unknown contexts. The router
holds peer events for unknown E3s in `UnadmittedInputs` until a chain fact admits the E3. It then
forwards them after that fact, in arrival order, through each extension and the normal recipient
buffer, preserving sequence and identity. Completed E3s ignore them; teardown removes them. This
memory-only hold has separate limits:

| Scope  | Items | Accounted bytes |
| ------ | ----: | --------------: |
| One E3 |   512 |         128 MiB |
| Router | 1,024 |         256 MiB |

Overflow drops the oldest held event, within the same E3 for its per-E3 limit, and logs a warning.
An event exceeding the per-E3 byte allowance is not held. A restart before admission loses held
events because the checkpoint already passed them. During startup, `NetEventBuffer` instead holds
gossip until `SyncEnded`, after historical chain events.

Installed extensions declare expected recipient keys; dependency-only extensions and bootstrap
contexts expect none. A missing recipient receives deferred events in arrival order **before** its
creation event. Each recipient copy reserves its own item and byte budget:

| Scope                         |  Items | Accounted bytes |
| ----------------------------- | -----: | --------------: |
| E3, across missing recipients |  5,552 |           2 GiB |
| Router                        | 22,208 |           6 GiB |

`event_size` accounts fixed-integer bincode, inline storage, and 64 bytes per allocation candidate
in one serde pass without allocating an encoded copy. It reserves twice event inline size for queue
capacity. Collections, fields, strings, and elements may conservatively reserve without separate
allocations. `ArcBytes` removes spare capacity; deferred shared key/share collections are compacted.
Encoded size alone is not retained-memory accounting, and the ceiling is not total RSS.

The capacity rationale is four concurrent N=45/H=34 secure-8192 histories (three threshold/two DKG
limbs, one smudging polynomial). Accusation/checker recipients start at committee finalization;
keyshare/PK at local selection; plaintext after ciphertext plus dependencies. Their histories do not
all overlap. The late plaintext allowance reserves 2,992 records, including 264 C3 proofs (two
inputs, three limbs, 44 recipients), C0/C1/C2/C4, four records per proof, 256 controls, and `32*N`
key/share/document records; the 240 C0/C1/C2/C4 records do not scale with N. The capacity fixture
(`routing/capacity_tests.rs`) measures one such history at 1,087 MiB of accounted bytes after local
selection, mostly the 264 pending C3 requests and their failure copies, and 185 MiB before it (467
and 76 MiB at N=19). The late allowance is 1,280 MiB and the pre-selection allowance 256 MiB.

Up to five formation prefixes drain before local witnesses, rather than five copies of the largest
history. E3 limits leave 768 MiB and 2,560 items above the late allowance; four histories reserve 5
GiB/11,968 records, leaving 1 GiB/10,240 items under the router cap. Saturated at 6 GiB, the fixture
measured 7.7 GiB resident on Linux, so a 12.5 GiB process budget additionally reserves 3 GiB
fragmentation/in-flight storage (half the cap, as before) and 3.5 GiB baseline/live/system; prover
memory is separate. These are operating allowances, not validation rules for arbitrary payloads or
allocations already owned outside the router.

Overflow clears only that missing recipient's E3 queue, logs ERROR, records delivery failure, and
disables further deferral until teardown/restart. Live routing, checkpoints, other recipients, and
other E3s continue; the affected E3 can fail at its existing deadline. **Gap:** queues and failure
records are memory-only; restart cannot recover their pre-checkpoint backlog.

[Capacity tests](../../crates/state/request/src/routing/capacity_tests.rs) route four independently
allocated secure-sized histories through real recipient creation, including full failed C3/C4
requests and document envelopes. They test ordered delivery, default-limit overflow, spare-capacity
release, and allocation-heavy empty buffers. Linux RSS checks require distinct resident storage and
<=4.5 GiB growth at saturation. This does not establish a maximum node RSS or durable queue
recovery.

## Effect recovery and shutdown

Fence startup `EffectsEnabled` → `SyncEffect` → merged canonical history → `SyncEnded`. Compute
waits for effects; document publication waits for SyncEnded. `ComputeEffectGate` subscribes before
replay, uses durable lifecycle, coalesces requests and routes admitted outcomes to waiting
correlations. Reuse successful responses but not replayed errors. At `KeyPublished` the gate refuses
new obsolete DKG requests and retains outcomes and waiters for SS work it already forwarded. Only
the [outside-H recipient join](dkg.md) can continue synchronized DKG against the confirmed batch.
Keep C6 verification (inspect proof type in the shared verification request); canonical C6 admission
still applies before dispatch or reuse.

`E3Context::effects_enabled` stays false until the router receives `EffectsEnabled`. Extensions must
propagate it to actors created during replay, not only hydrated actors. Keyshare collectors and
accusation signing wait for that signal; replay records their inputs without starting timers or
signing another accusation. Replay puts each event's delivery ID in the dedup window. The bus then
drops an identical request dispatched again after `EffectsEnabled`, and a repeated result whose
identity is payload-only, so a fenced actor must keep its replayed result and apply it only to the
request that it answers. Replay can also commit a snapshot past that result's sequence, so apply it
under a later event of the same E3 chain, never under the result's own context or `EffectsEnabled`.

After ten minutes without an outcome for a fresh ID, resend only once no identical request remains
queued/running. A hung run waits for its prover cap. Terminal E3 cancels queued node-scoped compute
work; executing Rayon jobs may finish, but cannot revive the E3. The key includes local node
identity so one node cannot cancel another in a shared pool. Accusation re-verification has its own
group, survives local failure, and ends with request teardown.

The composition root shares one `e3-task-pool` budget and node scope between ordinary compute and
the C0 verification adapter. C0 waits asynchronously for admission but preserves serial completion
and mailbox barriers. Pool failures return infrastructure outcomes; queued cancellation retires the
pending C0 verification plan without retry or peer blame. Existing verification admission/terminal
filtering still decides whether a late result can progress.

Local resource/prover/verifier failure retries exact requests, never labels peer data invalid.
Production begins at two compute jobs/two reserved CPUs, reduces against CPU and host/cgroup memory
(4 GiB node reserve plus 13 GiB per prover), and refuses participation if one prover cannot fit.
Retries back off to five minutes, use bb low-memory mode after the first attempt, and limit WARN
retry messages to one per node per minute. Task panics/channel closure become structured local
errors. The pinned bb timeout is configurable (`bb_timeout_secs`, default 12 hours); kill timed-out
processes and bound included output. Per-attempt temporary directories clean normal/stale restart
work. Do not reuse historical #72's older 7,200-second timeout as the current default.

Durable phase recovery is domain-owned: [DKG](dkg.md), [decryption](threshold-decryption.md),
[sortition](committee-selection.md), and [slashing](slashing.md). Absolute deadlines/purpose,
semantic inputs, randomized contributions, proof bundles, publication intents, and failover state
must survive or be deterministically derivable. Classify fields Durable/Derivable/Ephemeral; process
lifetime alone does not justify ephemeral state. Additive backfill creates missing versioned
records, never overwrites existing ones. Missing required/unsupported active recovery records fail
startup.

DKG's pending work payload includes encrypted own-share rows as well as the exact randomized
fan-out/proof requests; recovery reuses the plan rather than reencrypting it. The disabled
synchronized profile also saves request/owner-bound encrypted PRF keys and compact verified C2
public statements. Neither raw keys nor raw own shares enter ordinary snapshots. Its inner sealed
encoding is version 1 and binds profile, two setup limbs, owner and ordered key bytes; the normal
layout lock sees only the encrypted wrapper. Wrong context/profile/owner or altered authenticated
ciphertext fails before key use. These are part of the
[unreleased BFV profile storage cutover](upgrades.md#bfv-profile-cutover), not an old-data
migration.

The disabled synchronized DKG
[capability fixture](../../crates/orchestration/keyshare/README.md#tests) checks a real commit-log
suffix through production startup sync into a manually hydrated keyshare actor. It preserves
aggregate sequence under decreasing HLC, filters old boot controls and retains authenticated
replacements without pre-enable effects. Its persistence assertions explicitly drain buffered
snapshots before reading/reopening them; event-log flush is not a snapshot drain. Empty historical
adapters and fixture checkpoint hydration do not establish whole-node startup, network recovery or
hard-crash durability.

Shutdown's barrier covers delivery of persisted Shutdown to current subscribers, event flush, open
snapshot drain, and backing-store flush. The node rechecks pipeline health after the flushes so a
failure during signal-initiated shutdown still produces an unsuccessful exit. Process exit can
cancel detached work outside the barrier. The node deadline is 60 seconds; swarm/Docker wait 65
before SIGKILL. Detached daemon launch confirms its control socket; dropping a launcher must not
kill the daemon. Supervisors must exceed the node deadline.

Chain gateway fatal errors after startup trigger unsuccessful exit **after durability shutdown**.
Head-read heartbeats under `<data>/ingestion/` fail health at >120 seconds age or no head/cursor
movement for 600 seconds. Record expected reader count/start first; after 900-second startup grace
every expected reader needs a heartbeat. **Gap:** post-probe heartbeat write failures are only
logged.

## Storage representations and decoding

The data crate's [in-memory store](../../crates/state/storage/src/in_mem_kv_store.rs) uses
[`e3-hamt`](../../crates/hamt/) to share unchanged nodes between immutable map versions. Here
"persistent" describes the data structure, not a disk flush. Its exported dump remains a
bincode-encoded ordered map; changing the live structure does not authorize changing those bytes.

[`e3-utils`](../../crates/utils/src/bounded_bincode.rs) provides fixed-integer bincode decoding with
a byte budget and complete-consumption check. Its retry and channel adapters are mechanisms, not
durable delivery guarantees. [`BytesSerde`](../../crates/utils-derive/src/lib.rs), re-exported by
utils, gives one-field byte newtypes hex in human-readable formats and bytes in binary formats
through `AsBytesSerde`. A readable JSON value does not establish binary-layout compatibility.

## Schemas and validation

The l-BFV path saves its accusation state in separate records, so the trBFV records keep their
layout: `//accusation_votes_lbfv/v1/{e3_id}`, `//commitment_consistency_lbfv/v1/{e3_id}` and
`//evm_writers/slashing/{chain_id}/lbfv_recovery/v1`. A trBFV E3 never writes these records. An
l-BFV E3 never writes the trBFV records.

l-BFV work also uses versioned sidecars: `//threshold_keyshare_lbfv_generation/v1/{e3_id}` retains
the encrypted seed and completed publication bundle; `//publickey_lbfv_collection/v1/` retains
manifests, content-addressed documents, attempts, absolute retries, candidate IDs and sealed
commitments; `//publickey_lbfv_aggregation/v1/` retains accepted contribution documents and both
operational keys before final-proof dispatch; `//publickey_lbfv_publication/v1/` retains the local
publication intent before emission. The collection, aggregation and publication sidecars each accept
only persisted schema 1. The publication sidecar also rejects a pending version-2 key envelope. The
envelope version is separate from the schema version. Persist one immutable aggregation failure
before publishing it; recovery of that failure must not resume rows, folds, final proofs, or
publication. Terminal cleanup does not erase old secret-bearing protocol-event records from
historical logs.

Persisted snapshots/events are positional bincode; gossip embeds bincode in a versioned envelope.
Only some types have per-type versions (for example BondOwnerState). Until a tested per-type
migration exists, every incompatible persisted layout/event variant change, even an added field,
requires a manual `SCHEMA_VERSION` increase. Raw preflight runs before logs/index
opening/repair/decoding; `node validate`, including `--repair`, uses it and leaves incompatible log
bytes unchanged. An appended `InterfoldEventData` variant keeps existing logs decodable without an
increase, but preflight then cannot guard a rollback: once a node writes the new variant, an older
binary passes preflight and fails to open the log ("event log integrity check failed during open"),
so that node can only roll forward. Global storage schema is **not linked** to
`protocol-release.toml`; wire major changes are separate.

[Layout locks](../../crates/testing/layout-lock/) detect encoding drift and same-encoding field
swaps/renames for roots explicitly listed by hand.
[Shared fixtures](../../crates/testing/system/tests/layout_lock.rs) cover events, keyshares, gossip,
public repositories; e3-slashing/e3-zk-prover cover private roots and e3-net covers DHT documents
and sample wire frames. **Not covered:** unlisted roots, repository store keys, hand-written log
framing, or opaque encoded/encrypted contents (SharedSecret shares, fhe.rs keys in SensitiveBytes).
Rewriting a fixture does not raise a version; review must connect the diff to schema or wire
rollout. Rust type compatibility is not a migration strategy.

`BfvPreset` also persists enum discriminants. Under schema 8, variants 0 and 1 mean the degree-64
insecure presets. Degree-512 stores used those same positions and marker, so preflight cannot detect
the changed meaning. The degree-128 and l-BFV variants are appended after the earlier variants, so
no existing position changes meaning. Testnet nodes must reset state against a fresh testnet stack,
as [upgrades](upgrades.md#insecure-testnet-preset-reset) describes. Future changes to a persisted
discriminant's parameters require a schema increase or an explicit, coordinated reset requirement.

`CircuitName` is encoded by position in every persisted or gossiped bincode encoding: the event log,
the keyshare, threshold-keyshare, TRBFV-plaintext, and public-key layouts and their recovery
documents, DHT documents, and slashing records (see the layout lock above). Append new variants
after the last one. Never remove or reorder one: a retired circuit keeps its variant in place,
documented as retired.

`node validate` opens no absent store, reports unreadable cursors/projections as failed checks, and
detects recoverable tails read-only. With node stopped, `--repair` applies narrowly bounded
tail/index recovery and reconciles derived sortition membership/history against intact logs without
deleting identity or already matching history. It is not generic repair for committed corruption.
[Upgrades](upgrades.md) owns controlled reset, role changes, and identity preservation.

## Remaining durability gaps

- Live fanout logs an accept timeout and does not retry. Snapshot-suffix replay does not necessarily
  redeliver it. Thus at-least-once is a requirement, not a complete live guarantee.
- Admission bounds only the event pipeline. Queues in front of it are not bounded: while the chain
  gateway waits for capacity, the EVM parser's sends still grow the gateway's mailbox. A synchronous
  publisher that traps a saturation error logs and drops that event; the pipeline does not retry it.
- Snapshot `try_mutate` queues without acknowledgment; no general transactional outbox exists. Slash
  intent and BFV key DurableIntent are narrower protections, not replacements.
- Current recovery needs matching snapshots, not log alone. No test compares full replay and
  hydration for equivalent state/pending intents. Canonical startup failure observations add the gap
  above.
- Accusation buffered votes, window-move limits, in-flight re-verifications, and other verification
  cache entries remain memory-only. Pending accusations with this node's vote, admitted votes,
  absolute timeouts, failed-proof evidence, and accused-proof identities are saved per E3.
  Slashable-failure teardown, compute-gate buffers, deferred recipient queues, and peer events held
  before admission remain memory-only. Collector and slash-fallback clocks are not injected.
- Checker snapshot failure and terminal DKG snapshot publication remain unacknowledged; C4
  roster-fixed writes can be stale after restart. [DKG](dkg.md) retains exact failure windows.
- `e3-sync`'s `state.rs` reads repositories; document workflow and keyshare timeout policy read wall
  clock, exceptions to the target pure-workflow boundary. Do not widen them.
- Chain nonce serialization is in memory; only slash submissions have a durable intent record beyond
  replay-derived publication work. Other transactions rely on preflight. Chain confirmation depth
  supplies no general reorg rollback. Cancellation ownership remains uneven across crates.
- The program-server test endpoint is unauthenticated and is never a production trust boundary.
- Snapshot routing still retains a child Batch actor for each open aggregate/sequence until flush;
  bounded replay pages do not bound the whole simultaneously open snapshot set. Its asynchronous
  edges need their own delivery/pressure evidence, not an event-log page-limit argument.

## Existing guards

Use `pnpm check:repository` for Cargo feature containment, Docker workspace coverage, configured
shutdown grace, the startup proof-guard presence check, and the `.do_send(` line-count ratchet. The
ceiling lives in `scripts/checks/repository-baselines.env`. Event admission acknowledges only the
event pipeline's own hops, so keep the ratchet for `do_send` elsewhere. These static checks do not
prove runtime delivery or a successful shutdown. The remaining `do_send` sites include correctness
paths; a call-count ceiling cannot establish safe delivery. Proof-skipping rejection is tested in
[`start/mod.rs`](../../crates/ciphernode/entrypoint/src/start/mod.rs), but those unit tests exercise
the validation function rather than the full startup path.
[Schema tests](../../crates/ciphernode/entrypoint/tests/validate_older_schema.rs) check failure
before recovery;
[finalized reconciliation tests](../../crates/ciphernode/builder/src/finalized_lifecycle.rs) include
bounded failed-batch retry.
[Effect-gate tests](../../crates/ciphernode/multithread/src/effect_gate.rs) include
`replayed_failure_does_not_suppress_a_recovery_attempt`. Run affected focused Cargo tests and
`pnpm test:integration` for cross-layer restart/shutdown scenarios. None closes the gaps merely by
existing.
