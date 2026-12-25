# Distributed key generation

DKG creates a collective BFV key without revealing its secret to one operator. The hot operator
signs protocol messages; delegated collateral ownership does not change that identity.

Owners: [keyshare](../../crates/orchestration/keyshare/src/),
[proof requests](../../crates/zk/prover/src/proof_request/),
[share verification](../../crates/zk/prover/src/share_verification/),
[public-key aggregation](../../crates/orchestration/aggregator/src/public_key_aggregation/), and the
[registry](../../packages/interfold-contracts/contracts/registry/).
[Proof statements](proof-statements.md) owns arithmetic and recursive trust;
[threshold decryption](threshold-decryption.md) owns C6/C7.

## Identities and dimensions

There are two proof paths. `secure-8192` and parameter set 4 (`insecure-64`, degree 64) use trBFV;
`secure-16384` (parameter set 5) and the insecure l-BFV preset `insecure-lbfv` (parameter set 6,
degree 128) use l-BFV. The two protocol paths are not interchangeable. The C1/C5 and singleton C2
descriptions below describe trBFV unless stated otherwise.

- Normalize the finalized committee by ascending parsed EVM address. Runtime, DKG circuit, and
  fold-attestation party IDs are zero-based. Address casing never changes membership or exclusion.
  Only the decryption boundary converts to one-based Shamir coordinates.
- `N` is the complete committee, `H` the selected dealer roster, and `T+1` the reconstruction count.
  Every supported committee has `H < N`. DKG aggregation requires exactly H NodeFold proofs with
  unique, ascending, in-range party IDs and exactly N ordered committee addresses, including
  excluded members. Never reconstruct the complete committee from the reduced keyshare set.
- N-wide C3 recipient-key and C2 share slots use the recipient's full-committee party ID. H-wide C4
  sender slots use the sender's position in the selected fold rows. A non-prefix H-roster makes
  these indices different.
- C2a/C2b are singleton proof bundles for each recipient; C3a/C3b use the configured Shamir
  multiplicities. Derive witness dimensions from the saved profile, not incidental vector lengths.

## Exchange and verification boundaries

Admitted SS recipient bundles contain one C2a and one C2b plus C3a/C3b per **threshold Shamir row**,
not per share-encryption/DKG CRT limb. Shape validation derives the row count from the request-time
profile's threshold parameters. Current TrBFV generates one smudging set (Z=1); extending C3b to
multiple sets needs coordinated producer, validator, NodeFold, wire, and circuit changes, not
inferred vector sizes.
[Shape tests](../../crates/zk/prover/src/share_verification/workflow_tests/shape.rs) pin that
distinction for both presets.

Both insecure-64 and secure-8192 use three threshold Shamir rows. The l-BFV path uses chunked C2/C3
proofs; `secure-16384` has six threshold rows. Do not infer one path's proof shape from the other.

Both synchronized tiers pack the directed PRF key into the native SK share. Degree 8192 uses all 256
bits of the little-endian key; rehearsal degree 64 uses the low 64 bits and requires every higher
bit to be zero. For native ascending coefficient j in threshold limb zero, the transport plaintext
is `share[0][j] + key_bit[j] * q_0`. Other limbs are unchanged. All original residues must be
canonical under their own threshold modulus. The synchronized DKG plaintext modulus is twice `q_0`,
the packing limb's modulus; these parameters are not interchangeable with the SS DKG pair. Unpacking
rejects out-of-range packed coefficients and restores SK residues before aggregation. Native round
trips exercise the existing encrypted SK-share transport, not a new key-bearing wire field or
signature. The isolated [C0–C4 leaves](proof-statements.md#synchronized-dkg-leaves) bind
packed-message openings and directed-key roots/bundles. Native generation, encrypted proof-request
preparation and keyshare planning now carry those keys without an SS smudging lane: synchronized
recipient bundles have one C2a and three C3a proofs; C4 has one SK proof. Keys stay in the existing
encrypted share plaintext, not a new public wire field. All synchronized profiles remain below
public admission.

The draft setup context is
`keccak256(abi.encode(keccak256("interfold:sync-dkg-setup:v1"), uint256(chainId), interfold, fullE3Id, committeeHash, cryptoConfigId))`,
split into high/low 128-bit big-endian limbs without reduction. Selection supplies the complete
canonical committee and exact profile parameters/configuration ID; the node supplies its configured
chain deployment. This derivation and the synchronized dealer-identity domain
`interfold:sync-dkg-dealer:v1` are **unratified protocol interfaces**, not deployed contract
bindings.

Synchronized intake authenticates the complete dealer bundle before retention, then checks its C2
context/owner, exact recipient/CRT C3 message commitments and ciphertext commitments. Local planning
decrypts the actual transport plaintexts, opens every selected C2 message, and saves the
incoming/outgoing keys with the aggregate-SK and bidirectional-bundle anchors. Same-owner commitment
links connect C1→C2, C3→C2 and C4→owner-C2 under exact synchronized public layouts. C4 checks every
dealer row against the complete saved verified C2 batch: the SS C2→C4 check's cross-party blame and
partial-cache semantics are not reused. Missing provenance is a local failure, not an accusation.
The generic C3→C2 membership link is supplemented by exact recipient/CRT indexing at intake and in
the dealer join. Pre-slot rejection is not a verified dishonest-peer verdict. A rejected saved C4
input releases its slot and restarts collection with the valid retained inputs; a partial batch
cannot authorize an H verdict.

The synchronized definitions include separate dealer and per-recipient
[provenance joins](proof-statements.md#synchronized-provenance-joins). They bind all H contributions
to each recipient's C0/C4 and expose the aggregate-SK/key-bundle commitments without SS smudging
proofs. Recipients outside H prove their own C2 root without requiring N C4 proofs or changing the
accepted dealer roster.

The explicit proof API verifies a supplied canonical context/roster; it does not establish their
chain/signature authority. The isolated
[C5/publication boundary](proof-statements.md#synchronized-c5publication-boundary) joins H recipient
setups to the aggregate key and a common dealer-batch anchor, with native and Solidity verification
against independent expectations, including reopened runtime artifacts. The separate
[registry authority](proof-statements.md#synchronized-registry-authority) requires every selected
recipient's consent and stores distinct SK/key-bundle anchors. Its request-time context event
freezes the synchronized wrapper, not the SS attestation verifier. Native ingestion joins confirmed
request/context, full-authority and publication-proof observations in the existing shared
canonical-key projection, including retained history before snapshot cursors. The authority is typed
separately from SS anchors; it permits DKG byte validation, not decryption-domain repair or profile
admission.

Keyshare retains the exact native PK shares from the authenticated C4 dealer batch. The fixed route
can then retire encrypted transport; the [reserve route](#pre-publication-c4-reserves) still needs
it for replanning. The consent boundary independently aggregates those bytes and checks each
selected threshold-PK commitment against the locally admitted recipient result. Its read-only #2050
handoff joins the recipient's setup to confirmed batch/threshold-key authority and checked PK bytes,
reopens its sealed keys and checks their bundle. An outside-H recipient uses its own verified setup
for the same batch; it does not acquire an H publication-consent slot. A setup DTO alone is not a
proof verdict: callers must admit the local worker source/correlation and cryptographic result
before either helper.

In the synchronized path, `KeyPublished` ends dealer, publication and consent work. A local
committee member outside confirmed H may still finish its recipient join through `CiphertextReady`.
This requires its fixed native C4 intent, its already-produced C0, own C2 and C4 proofs, and
authenticated dealer joins for H. Missing leaves do not authorize new leaf proving. The controller
callback can arrive before the registry authority and proof logs. In that gap a previously
dispatched join can finish, but the stage alone cannot release a new join or a local setup.
Dispatch, retry and local handoff check the owner, request binding, ordered H, dealer batch and
threshold-key commitments against confirmed history. Failure or completion retires pending work.

Private x3 fixtures select signed-publication and decryption wrappers by full configuration ID. The
joins, root/bundle/batch schemas, attestation domain and setup derivation require human protocol
review before production activation.

Typed local dealer/recipient/publication work uses a separate synchronized executor, not SS fold
requests. Runtime admission rejects synchronized profiles before touching proof artifacts; isolated
qualification uses the explicit definition API. The shared compute gate waits for current-boot
effects and applies the publication boundary above. Neither the gate nor a setup response
authenticates peer inputs or replaces actor-owned correlation and durable phases.

The node proof collector now has a distinct local dealer phase. It checks the request profile,
configured Interfold controller, finalized committee/local owner, local source and canonical
non-self C3 order, then collects C1–C3 without waiting for C4. The C1/C2 secret commitments must
agree before dispatch. C2 is provisional until each C3 binds its exact recipient/CRT message and the
key from the native fan-out. Up to one alternate per slot stays repairable until a complete batch
qualifies. Its exclusive flushed record fences work dispatch and local output publication. Startup
reads the retained journal, including the snapshotted prefix, for the native key anchors and
provisional alternates without changing the snapshot encoding. It rejects saved plans for chains
without a configured journal. Replay waits for current-boot effects, restart preserves qualified
proof bytes and replaces compute correlations, and confirmed key publication retires the phase.
Local generation errors retain the exact request rather than accusing peers.

Dealer and recipient joins have a separate signed peer envelope, not an extension of the on-chain
fault-attribution roles. Its `InterfoldSynchronizedDkgProof` EIP-712 domain (version `1`) binds the
chain and Interfold controller; the statement binds the full uint256 E3 ID, committee hash,
configuration, party, role and hashes of both proof and public-signal bytes. Dealer/recipient roles
map exclusively to their respective join circuits. Low-S and canonical 27/28 parity are required.
The exact encoding and wire cutover are described in [upgrades](upgrades.md).

The same node collector owns recipient collection. It authenticates dealer authorship against the
finalized committee before reserving a bounded slot. Early authenticated rows cannot choose a
roster: native keyshare's C4 intent supplies the fixed H roster, verified C2 provenance,
transport-key and SK/bundle anchors. Before that intent, the signed controller domain is provisional
too. Incompatible early rows are discarded when the native intent arrives. C0, own C2 and C4 must
come from local planned slots; all N recipients, including outside H, join exactly those H dealers.
Retained peer rows are authenticated candidates; `NodesFold` recursively verifies their proofs, and
the executor verifies the join. Proof bytes or genealogy can repair a candidate without changing its
fixed statement. During a join, each dealer slot holds one alternate at most. Only a matching
reported failure can promote a compatible repair and retire its correlation, within a per-boot
budget per dealer. Neither new bytes nor local worker retries invalidate a running join. A join
failure is not a localized peer-invalid verdict. PK/batch expectations are derived from those dealer
rows; this collector does not independently compare native PK shares. Its exclusive record flushes
before work or output, preserves completed output and replaces restart correlations. A peer setup is
never a local recipient verdict. After publication only the matching local verdict is delivered to
keyshare; no new signed peer setup is needed. Reopening a pending join reuses its inputs; reopening
a completed join redelivers its saved proof locally without proving again.

Recipient storage and bus delivery back off independently. Storage retry validates the latest
retained record without dispatching unflushed work. Refused delivery retries from acknowledged
progress without another write. Confirmed retirement cancels both timers.

Keyshare consumes only the local result, checks request/owner, native PK and sealed-material
anchors, and records an exclusive setup intent before consent. Replay records that intent without
signing; current-boot effects and the request-frozen context must both be available. Restart
restores the original result and causal context before considering a differing replayed candidate;
that candidate cannot replace or block the durable verdict. Selected H recipients publish signed
consent through gossip/history; outside-H recipients retain their own setup without acquiring a
consent slot. Canonical publication ends consent production but retains setup until the E3 ends.

Public-key aggregation consumes the local verdict to fix the batch, authenticates native C1
contributions against its threshold-PK commitments, and joins exactly the selected H recipient
proofs. Before that verdict, C1 already checks the canonical request binding, signer/slot and native
PK commitment, so a late wrong-binding replay cannot overwrite a corrected contribution. The
existing C5 and synchronized publication workers produce the proof; all H consents must match its
native PK, batch, recipient anchors and shared frozen context before a local publication intent is
emitted. A known frozen domain is checked before replacing a consent slot, including on replay.
Provisional peer SK/bundle anchors cannot invalidate retained early consent before local wrapper
verification. Standbys retain authenticated inputs without dispatching work; an owner that started
C5 continues after demotion. Exclusive flushes precede readiness, compute and output, and restart
reuses successful proof bytes with fresh worker correlations.

The registry writer accepts only local intents and rechecks the shared confirmed selection, frozen
context, complete native key and ordered all-H consent before deduplication. It reconstructs pending
intents from retained history before snapshot cursors, with terminal history taking precedence.
Invalid recovered candidates are logged and skipped before deduplication; journal
read/decode/sequence errors still fail recovery. Its preflight compares the complete synchronized
authority, not only the PK commitment, before publishing or resuming key chunks through the existing
nonce/receipt machinery. Transaction success never installs canonical authority.

Publication workers ignore unrelated correlations. Local generation failures and changed recipient
candidates share one coalesced, capped-backoff retry per actor; repaired children retire stale work
without immediately dispatching on every delivery. Invalid parameters do not automatically retry.
Successful progress or canonical DKG termination cancels the timer; no timer starts during replay.
The existing started-owner rule still permits finishing after demotion.

Missing recipient/C5/publication outcomes trigger fresh-correlated redelivery; the shared compute
gate waits for matching queued/running work before another execution. Stale errors cannot bypass
that guard. A flushed replacement wrapper reaching the gate cancels its superseded attempts using
node/E3/correlation-scoped cancellation, including queued work and worker backoff; executing native
closures are not preempted. Refused worker outcomes retain the exact completed value for delivery
retry rather than recomputing randomized material. These memory-only guards are not an outbox.

Publication flush failures retain the latest validated inputs/results and retry independently from
worker redrive, including on standbys. Storage retry revalidates that snapshot without clearing
unrelated in-flight correlations. Readiness and effects stay fenced until flush acknowledgment;
canonical publication/termination cancels both retry owners.

The registry requires every H signer to be active. On the fixed route, expulsion can strand the
request. On the reserve route, it can trigger a full replacement. Local proof work can outlive
expulsion on either route; direct retirement remains an activation prerequisite.

Secure Minimum also has an unresolved stall **before** key publication. In
[staging request `…6244`](https://github.com/theinterfold/interfold/issues/2461#issuecomment-7318686595),
H was `{1,2}`. Neither the active aggregator (party 0, outside H) nor the standby (party 1, in H)
published the key. The missing input or transition has not been identified. Before activation,
[#2588](https://github.com/theinterfold/interfold/issues/2588) requires evidence of key publication
with the active outside H, including takeover before publication. The
[passing Minimum run](https://github.com/theinterfold/interfold/issues/2461#issuecomment-7344723952)
used H = `{0,1}`.

Retryable setup storage failures retain the candidate. Retries wait for current-boot effects and
back off from one to thirty seconds plus jitter, with one journal error per failure episode. Invalid
saved intents remain untouched. An unexpectedly closed store stops setup attempts for the boot
without labeling saved data corrupt; known shutdown starts no new attempts or repair diagnostics.
See [keyshare recovery guidance](../../crates/orchestration/keyshare/README.md#runtime-integration).
A rejected new candidate does not block a later corrected candidate. Effects remain withheld until a
flush succeeds, and consent publication is guarded once per roster per boot.

| Boundary                                             | Requirement and reason                                                                                                                                                                                                                                                             |
| ---------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `CiphernodeSelected` → initialization                | Read `getDeadlines` and the request-frozen timeout configuration at `CommitteeFinalized`. Retry unavailable RPC; do not substitute a local window. Record the encrypted BFV keypair with flushed `DurableIntent` before using or publishing it.                                    |
| `EncryptionKeyPending` → C0 → `EncryptionKeyCreated` | Sign the proof. Publish own `DKGInnerProofReady` sequence 0 before the created key, so leaving key collection cannot lose C0. C0 intake checks canonical party ownership, signature, key commitment, and request-specific artifacts before verification.                           |
| Key collection → TrBFV generation                    | Keep the first authenticated key per party. Seed rebuilt collectors with expulsions before inputs. Require at least H remaining keys, including this node's key. Early keys in `Init` are recorded and replayed into the collector after timing is known.                          |
| `ThresholdSharePending` → `ThresholdShareCreated`    | Finish and sign C1, C2a, C2b, and every C3a/C3b before any share is published. Each recipient gets its encrypted shares and complete proof bundle. C4–C7 are later phases.                                                                                                         |
| Threshold-share intake                               | Authenticate the complete message before saving it or reserving the claimed dealer's slot. Check E3, dealer, recipient, share bytes, and ordered proof bundle. Rejection leaves the slot free and cannot accuse the claimed dealer.                                                |
| Share verification → signed Ready                    | Validate proof signatures, E3, circuit names, and party ownership; check cross-proof commitments; then run ZK verification. Save verified dealer IDs and exact contribution hashes. Fewer than H locally verified dealers waits outside C4 rather than immediately failing the E3. |
| Accepted roster → C4                                 | Use the saved canonical H-roster, never the lowest H local cache entries. C4 proves decrypted SK/ESM shares match C2 commitments and produces the summed decryption anchors.                                                                                                       |
| `DecryptionKeyShared` → `KeyshareCreated`            | Authenticate the complete C4 message, collect the selected peers, verify C4, and only then authorize keyshare publication.                                                                                                                                                         |

The N-slot C3 fan-out proves every non-own slot. A recipient without a collected C0 key gets a
placeholder encrypted under the sender's C0 key, but receives no share. The sender's own slot is
empty; its plaintext share enters C4 locally. A recipient outside the H-roster needs all H selected
encrypted dealer shares; it cannot replace one with its own plaintext. A selected recipient uses its
plaintext only at its own row.

Whole-message signatures are type-separated. Threshold shares bind the E3 hash (including chain),
dealer, recipient, share hash, and complete bundle hash. C4 binds E3, dealer, node-address hash, and
ordered bundle hash. Hashes cover positional bincode, optional fields, signals, signatures, and
proof order; transport `external` is excluded. Individual proof signatures remain fault evidence. An
unrecoverable or mismatched signer cannot name the claimed dealer in an accusation.

## Timing and collection

The encryption-key hard cutoff is 10% of the frozen DKG window. The threshold-share 75% checkpoint
is **soft**: at H−1 external shares verification can start, but collection remains open; below H−1
it keeps waiting. The checkpoint can occur earlier when every missing dealer had no C0 key when key
collection closed. Such a dealer received no share from this node, so no mutually ready roster can
contain both. Recorded keys count as present, and rebuilt collectors receive the same keyless dealer
set. Only completion or the canonical on-chain DKG deadline ends that collection. C4 collection has
the canonical deadline. Overrides may advance a cutoff, never extend it. Restart uses absolute
remaining time, not a new window.

A restart after the key cutoff but before the DKG deadline applies the cutoff to recorded keys
without a new timer. Peer history sync does not carry missing key documents: reannouncement after
effects resume may be too late, including a key whose C0 check was still pending at cutoff.
Authenticated late inputs can be recorded without entering an expired collector. Local cutoffs omit
missing nodes; they are not evidence that those peers failed to publish.

Collector failures must match the E3 and current phase. Threshold-share failure cannot replace
`ReadyForDecryption`; C4 failure applies there only before verification or publication
authorization. Canonical `CommitteePublished` or `E3StageChanged(KeyPublished)` and later successful
stages supersede all DKG collector failures. A local `PublicKeyAggregated` intent is not canonical
publication. Hydration restores the canonical publication flag before actors start; earlier stages
cannot clear it.

A fatal timeout records immutable `KeyshareState::Failed` stage/reason and redrives the same
`E3Failed` after `EffectsEnabled`. **Gap:** this snapshot write is enqueued, not durably
acknowledged, before publication. The intended commit-before-dispatch property is not established.

## One H-roster, with bounded failover

On the admitted SS route, the active aggregator is the lowest eligible runtime party ID after
expulsions, proof-fault exclusions, and the current phase's unresponsive set. It selects H mutually
ready dealers whose signed Ready reports identify the same contributions. This reuses sortition's
aggregator; there is no second election.

Receivers retain one authenticated roster per proposer and accept only a proposer no later than
their current active party ID. The proposer must have a matching Ready report, local Ready must
contain the roster, and held selected-dealer reports must support it. Expelled proposers or dealers
cannot supply a new accepted roster. Ready growth keeps every unexpelled earlier dealer and adds a
live dealer. An update missing a held dealer can wait for an expulsion that explains it; retain at
most one such update per committee member for each reporter. Reconsider held updates and rosters
after expulsions and restart. A later roster from the same proposer can replace an unsupported held
roster.

Before C4 starts, a lower-ID roster can replace an accepted higher-ID roster; an expelled selected
dealer is no longer honest. Sending decryption-key calculation fixes the roster. Promotion reuses
the accepted list rather than choosing from local arrival order. **Gap:** after restart the store
can reject the write fixing C4's roster as stale. Memory retains it and a later write saves it, but
a second restart before that write can allow a lower-ranked replacement. The existing restart test
does not prove crash durability of that write.

Deriving a valid roster, or receiving a supported roster not yet derivable from all local peer
reports, starts the durable 10-minute roster budget. Acceptance ends that phase and clears its
skips. C5 has a separate readiness-gated 40-minute budget because it also waits for the H node-fold
proofs. Unchanged ready assignment preserves its absolute deadline; promotion gets a new budget.
Re-arm or fire overdue only after effects resume.

This is not Byzantine agreement. An aggregator can choose any qualifying mutually ready H-set or
withhold until failover. On-chain proof verification and single publication prevent two accepted
keys. There is no replacement/rebuild after a selected dealer permanently stops following roster
acceptance; the E3 can fail with other nodes still online. Before canonical key publication,
selected-dealer expulsion/exclusion fails the fixed H-row DKG. After it, every public-key
aggregator, including an incomplete standby, ignores raw DKG removals. Chain failures and T+1
decryption viability still apply.

### Pre-publication C4 reserves

The opt-in x3 route in [#2630](https://github.com/theinterfold/interfold/issues/2630) freezes a
[separate wrapper](../../packages/interfold-contracts/contracts/verifiers/bfv/SynchronizedC4PublicationVerifier.sol)
at request time. The wrapper must use the request registry. Selection, full N coordinates and H size
never change. The first mutually ready H can start without the remaining Ready reports. A spare slot
in N gives no guarantee of a reserve: each proposed member must already hold authenticated, verified
contributions from every other member, and every selected Ready must identify the same ordered PK/C2
versions. A delayed Ready can complete that check. Missing share delivery at fixation, changed
versions, expulsion or a failed verification can prevent it. Preparing an outside-H recipient setup
establishes no reciprocal delivery.

The active aggregator can relay a proposal; any sender can submit it. All proposed members sign the
ordered IDs and versions, parent digest, chain, controller, registry, wrapper, configuration, E3 and
original cutoff (the earlier of DKG deadline and input close). This approval is separate from key
publication consent. It attests to local checks; the wrapper cannot observe peer delivery. For the
initial roster the parent is zero. For a successor:

- The relay checks for missing C4, then recipient setup, then consent. It tries the remaining
  incumbents before reserves, so a late lower-ID reserve cannot displace an incumbent when that set
  can be completed. The relay requests approvals concurrently and submits signatures in full-N party
  order. It retries a missed successor approval once per member and rechecks progress and the chain
  head before submission. Completed timeouts carry across the relay's per-attempt limit for the same
  parent. A new parent or exhaustion clears these local scheduling hints.
- Expelling a member of the installed roster interrupts work even on healthy nodes. The relay first
  tries to keep the other eligible incumbents. If one also misses both approval requests, the relay
  can omit it after grace when the local delivery record supports that removal. Each signer still
  checks its own deliveries. A signer that never installed this roster cannot scan for missing C4
  shares or produce its local recipient proof. Without a matching publication record it can approve
  only confirmed expulsions, even after grace. A second silent member can then prevent a successor.
- Before the fixed grace period elapses, **every** removed member must be inactive in the registry.
  After grace, a single proposal can replace both expelled and silent members. Each signer checks
  every removal against a confirmed expulsion or its own evidence from the first incomplete stage
  (C4 deliveries, then flushed recipient and consent progress). Silence carries no penalty. The
  wrapper enforces elapsed time; it cannot prove a stall.
- The first valid child in chain order wins. Retained members keep their versions. Every change
  permanently retires at least one member, so there are at most `1 + N − H` rosters. A partition can
  waste reserves. With no eligible successor the current H can still finish until the original
  cutoff; there is no smaller roster or deadline extension.
- A promoted standby reads its own flushed publication progress and can collect approvals again. A
  receipt, RPC error or head read cannot install a roster. Replay joins confirmed wrapper logs to
  the frozen request and checks the emitter, parent and digest. Logs for requests skipped by the
  request reader do not install authority. For a tracked request a missing parent, conflicting
  advance or publication for a different H stops both replay and live ingestion. A reorg across the
  assumed confirmation boundary requires operator reconciliation.

Before native dispatch, keyshare flushes the confirmed digest in an exclusive per-round store. An
interrupted start retries with backoff while the request is open, reloading confirmed authority on
each attempt. Keyshare rechecks its C0 key, sealed generation and dealer plan, received transport
and original verification dispatch. A proposed member needs all its signed C1–C3 proofs. A reserve
can finish verifying peers before its own prover finishes. On restart within the original window, it
reissues the validated dealer plan if it still lacks its signed C2. The prover signs the batch
before emitting C2. After that, a reserve outside the current H can still record delayed local C1
and ordered C3 rows in empty slots of its original plan. The signed C2 root and completed rows stay
fixed.

On confirmation, keyshare and public-key aggregation also read the journal for deliveries that
preceded local roster confirmation. They recheck candidate shares, recipient proofs and consents
against the confirmed roster. This covers messages that domain deduplication may suppress on
retransmission. If the snapshot mailbox rejects a live or recovered C4 share for the installed
roster, keyshare retries the journal scan with backoff. Until the scan succeeds, only confirmed
expulsions justify a removal on that node. After an expulsion, the node still records authenticated
deliveries from the other members, including on restart. These rows inform replacement decisions
without restarting the interrupted calculation, verification or publication. Enqueuing a write does
not guarantee a durable flush. Within the original window, a matching local calculation failure or a
rejected proof-intent or phase write triggers a new calculation against current authority with a
fresh correlation. Once the phase advances, keyshare reissues the saved proof job if the bus refuses
it. A refused verification dispatch can be rebuilt from the accepted rows.

A reserve may send its signed C1 contribution and dealer join only once. The collectors retain
authenticated candidates by full-N slot, even after the initial plan completes. Only the new plan's
H can enter its proofs, after rechecking the native commitments and C2 provenance.

Recipient proofs require every selected dealer's join. A missing join alone cannot justify removal.
It can prevent a signer from producing its own proof and recording progress for the current roster.
After grace, if the C4 delivery checks identify no missing member, a signer can approve removing a
recipient whose proof is absent from the signer's flushed publication record for the current parent.
Without that record the signer cannot infer a missing recipient. The recipient may be waiting for
another dealer's join, so removal does not establish fault.

C5 still needs every selected `KeyshareCreated`, even after all recipient proofs and consents
arrive. A missing `KeyshareCreated` alone cannot justify removal. Either missing input can stall
publication until the original cutoff with reserves unused.

A new H requires fresh C4 and recipient proofs, summed SK and directed-key bundle commitments,
dealer batch, C5, publication proof and every H consent. Equal C4 verdicts from different dispatches
must both reach keyshare. A local verdict replayed before effects resume waits for the rebuilt
dispatch with the same ordered proofs. If a verdict write, authorization or `KeyshareCreated`
publication fails, keyshare retains the matching verdict in memory. Redispatch alone can be
deduplicated. Recovery rechecks the confirmed roster and applies the verdict under a fresh
chain-scoped `AggregationResumed` so the snapshot cursor cannot discard the write as stale. The
in-memory retry cannot recover a verdict lost across a crash before the replay cursor. A successor
can change the aggregate public key.

The registry transaction checks the current H through the wrapper and installs the proof-bound key,
H and batch atomically. Advancement first invalidates even a fully signed parent. Publication first
closes advancement. C6/C7 require the confirmed publication and matching local setup. The proof
layout is unchanged: the approval versions are checked by the signers against retained inputs; the
circuit proves the common dealer batch. Independent review of reuse across rosters, withholding,
finality and the grace budget is outstanding.

The [Minimum qualification](../../crates/orchestration/keyshare/README.md#c4-reserve-qualification)
uses in-process approval delivery. Live transport, coordinated wrapper registration and rollout
remain open. Existing wrappers, SS admission, shared event encodings and snapshot layouts stay
unchanged. Never enable this route on mixed nodes or reconstruct missing reserve inputs from a
legacy fixed-roster store.

## C5 and key publication

Every committee member buffers authenticated keyshares and the accepted roster in its persisted
actor state. Once all H keyshares exist, save `VerifyingC1` before
`AggregationInputsReady(PublicKey)`. Only the active aggregator starts effects. A demoted aggregator
that started C1 finishes and publishes, including after restart, but stops when the key is
canonical; late C1 results then change nothing. A local C1 result authorizes only the keyshares of
its exact dispatch event ID, never those of a replacement roster; equal verdicts for different
rosters have different delivery IDs. A result arriving before recovered keyshares is held until they
rebuild its request. A local result replayed before `EffectsEnabled` is held the same way and
restores the record that this node started C1, also when replay demotes it.

Verify C1 for all H dealers, aggregate their public shares, prove C5, and combine exactly H
NodeFolds. A mixed Some/None NodeFold set is a local test-configuration mismatch: retain inputs, do
not accuse dealers. Local compute errors retain the pending input/correlation for recovery. A local
C5 proof replayed before `EffectsEnabled` is applied when the C5 phase resumes, if its public inputs
are the commitments of the current honest keyshares: the prover would re-sign the replayed proof
identically, and the bus drops that duplicate. A resumed phase applies a held C1 or C5 result under
a fresh chain-scoped `AggregationResumed`. Each roster member sends its NodeFold once, so hydration
reads received folds back from the event log: folds received before C5 are held only in memory, and
the snapshot can miss folds moved into C5.

`publishCommittee` is permissionless. It requires a viable committee, an unset commitment, mandatory
DKG proof verification, and fold attestations. The request freezes the registry and fold verifier in
`DkgFoldAttestationContextEstablished`. Signers and consumers bind both through EIP-712, including
the frozen verifier as verifying contract. Rotation cannot silently change the attestation domain.
The callback must meet both the inclusive DKG deadline and input-window end; late key publication
cannot turn a committee timeout into requester-paid compute failure.

The on-chain fold verifier requires strictly increasing proof party IDs, binding party IDs, and
attestation party IDs. Each attestation must match its binding and the finalized address-sorted
committee slot. Runtime sorting alone does not replace these contract checks.

Committee hash is Keccak over ordered raw **20-byte** addresses, not padded
`abi.encodePacked(address[])`. Solidity's `CommitteeHashLib`, Rust's `committee-hash`, and Noir must
agree. The wrapper checks its 128-bit limbs; other contextual PK-verifier arguments are not
additional circuit bindings merely because the interface accepts them.

The proven commitment is authority; shared
[chunk mechanics](../../crates/data-availability/README.md) only validate transport. Request-time
members, including retained expelled members, can publish canonical 90 KiB chunks of a candidate up
to 16 MiB for an l-BFV parameter set, or 512 KiB for any other, while `KeyPublished`. Each consumer
admits at most the first candidate per publisher and groups chunks by E3, publisher, and candidate
hash. Require a complete sequence, Keccak candidate hash, valid BFV decode with request-time
parameters, and recomputed C5 commitment equality before producing runtime `CommitteePublished` or
storing a client key. An invalid candidate cannot consume another member's candidate. Terminal
stages reject chunks and cannot recreate cleaned-up assemblies. `KeyPublished` alone does not mean
clients have usable key bytes.

**Accepted processing cost (ZEN2-17):** publication accepts dynamic proof/data without wrapper-level
caps. Canonical chunk shape and candidate limits (16 MiB for l-BFV, 512 KiB otherwise) bound
retained assembly, not total emitted logs: members may repeat valid chunks while KeyPublished
because contracts do not track emitted indices. Senders pay gas; observers pay processing.
Verification failure still reverts atomically. The transport caps do not establish a bound on every
publication's observer cost.

The local writer coalesces publication intents until effects resume and uses chain preflight reads.
An equal commitment published by another aggregator completes that step; a different one is an
error. Restart resends unfinished chunks, then confirmed assembly clears the saved intent. Retry
temporary failures after 30 seconds, not permanent payload/contract errors or RPC request-size
rejection. Peer `PublicKeyAggregated` copies distribute state but cannot create local transaction
intents.

## l-BFV generation, collection, and publication

The l-BFV path has **no C1 and no C5**. PK and RLK generation row proofs bind the same secret as the
C2a secret root; C2b chunk leaves enforce the lifted smudging bound themselves. For secure-16384,
generation supplies six ordered PK rows and six ordered RLK rows. Aggregation uses the same exact H
ascending parties for PK, RLK D0, and RLK D2, with expected commitments equal to their verified
generation records. Row identity includes family and row; RLK aggregation uses
`component * rows + row`, not only `ProofType`.

Signed manifests bind the E3/session, party, document role, and SHA-256 of each exact contribution
document. Generic document notifications do not initiate a fetch. Versioned requests also bind
attempt number; unavailable and invalid responses are distinct. Persist document bytes before
marking their collection slot durable. Persist the exact-H ready candidate set before verification,
match results to its stable ID, and durably invalidate a failed candidate before selecting another.
Seal the accepted commitments before row aggregation advances. Late noncandidate failures do not
create dishonest-party evidence. Recovery redrives the saved dispatch or sealed set, not a new
arrival-order quorum.

`lbfv_generation_fold` and `lbfv_aggregation_fold` cover the ordered rows. `node_fold_v2` binds the
generation secret to the chunked node's C2a root; `nodes_fold_v2` contains exactly H parties.
`dkg_aggregator_v2` binds independent legacy and V2 VK manifests, the session, accepted set,
committee, and operational key-envelope commitment. The final public-input length is
`39 + 3*H + 3*rows` (63 for secure-16384/minimum), not the trBFV C5 layout. Aggregator ID is
statement metadata; publication remains permissionless.

Persist both operational keys reconstructed from accepted contribution documents before final V2
proof dispatch. `LbfvPublicKeyAggregated` is a local publication intent, not canonical authority.
The registry writer retains the existing publication gate and attestation bundle. The published
`IFLBFVKE` version-3 envelope carries canonical `LBFVRelinearizationKey` bytes; consumers
reconstruct the level-zero `LBFVPublicKey`, validate fixed CRS/URS material, convert all rows to
reversed, centered circuit CRT form, and recompute the combined PK/D0/D2 commitment. Only equality
with the on-chain `pkCommitment` authorizes encryption or exposing the RLK. A decoded public-key
prefix alone is insufficient.

Owners include
[l-BFV collection](../../crates/orchestration/aggregator/src/public_key_aggregation/lbfv_contribution_collection.rs),
[V2 aggregation](../../crates/zk/prover/src/circuits/aggregation/v2.rs), and
[the V2 wrapper](../../packages/interfold-contracts/contracts/verifiers/bfv/BfvPkVerifierV2.sol).
These are protocol requirements, not a claim that mock lifecycle tests verify real row proofs.

## Recovery and evidence

During replay, `ThresholdKeyshare` records keys, threshold shares, and C4 shares without starting
collectors or their timers. Both hydrated actors and actors created during replay inherit the
router's `E3Context::effects_enabled`. At `EffectsEnabled`, `resume_in_flight_work` rebuilds
collectors from recorded inputs before work continues.

Randomized successful TrBFV responses are protocol contributions: reuse their exact bytes. Hold
early replayed `GenPkShareAndSkSss`/`GenEsiSss` until prerequisites return; identical replay is
idempotent, conflicting responses fail closed. Failed attempts can retry only before durable
success. A lost BFV secret cannot be repaired by generating and advertising a second key; recovery
abstains when history reveals the earlier key. A pre-existing key already published before that
history arrives remains a risk.

The saved randomized threshold-share work plan also retains encrypted own-share rows. A restart
reuses its exact ciphertexts, witnesses and local rows instead of rerunning BFV fan-out.
Synchronized recovery seals directed keys with profile, setup binding and owner inside authenticated
local encryption; H-ordered incoming keys and N-ordered outgoing keys open the saved bundle and
owner's C2 root. It retains compact C2 public statements after the large transport payloads retire.
Context/key/roster substitutions and conflicting successful native responses fail closed. Early C4
records are provisional until the complete C2 batch is available; recheck and discard invalid ones
before collector admission so they cannot reserve a recovered slot against a valid replacement.
These records still use the existing snapshot/payload write boundaries, not a new durable-flush
guarantee.

The private
[disk recovery fixture](../../crates/orchestration/keyshare/src/tests/synchronized/recovery.rs)
stops, flushes and physically reopens independent stores and keyshare actors with fresh
password-derived ciphers. Minimum uses three stores and H `[0,2]`; the
[opt-in Micro case](../../crates/orchestration/keyshare/README.md#micro-x3-disk-recovery-and-anvil)
uses nine and H `[0,2,4,6,8]`. Both check exact reissued work and saved artifacts, provisional C4
retirement and authenticated replacement after restart. The explicit real-proof variant proves C4
from the restored request, then joins reopened signed contributions, sealed material and native
PK-share bytes through C5/publication verification in Rust and Solidity. Selected C4 artifacts come
from peers' reopened snapshots; outside-H recipients use their disk-restored C4 requests and the
verified publication's key/batch authority. Native H signatures then publish the real proof to a
locally deployed registry. The fixture checks authority and PK-chunk readback and reopens the
decoded confirmed journal. Only H consents. One outside-H worker is in flight at the mined
controller callback: its result cannot create setup until the registry observations are replayed. In
separate histories all outside-H workers start after the callback and confirmed batch. Each
exclusive setup store reopens without another worker result. Both
[Minimum profiles](../../circuits/qualification/minimum-coexistence.md) exercised their
request-bound registry route. Finalized selection and the lifecycle controller remain test
harnesses. The
[Minimum closeout](https://github.com/theinterfold/interfold/issues/2461#issuecomment-7345841140)
records maintainer supervision of the late-setup review;
[#2588](https://github.com/theinterfold/interfold/issues/2588) requires its sign-off before
activation.

The complementary
[replay fixture](../../crates/orchestration/keyshare/src/tests/synchronized/recovery/replay.rs)
reopens a commit-log suffix through `EventSystem` and production startup sync into one manually
hydrated keyshare actor. It checks authenticated replacement/deduplication, decreasing-HLC aggregate
sequence, stale boot-control filtering, no pre-enable effects and persisted inputs after an
acknowledged snapshot drain/reopen. Historical EVM/network adapters return empty history. These are
capability-level, orderly recovery checks below disabled production hydration/compute admission, not
whole-node startup, network delivery, hard-crash durability or guarded production publication. See
the [test commands](../../crates/orchestration/keyshare/README.md#tests).

Dealer identity binds public statement (E3, proof type, circuit, signals), not randomized proof
bytes. Replacing a proof plan invalidates all old correlations first. C2/C3 verification outcomes
authorize only their exact dispatch batch, including the first result; growth needs a new verdict.
Save dispatch IDs and bound held early results (64). Even an empty post-precheck batch produces a
saved outcome; later authenticated shares may grow it. Retired batches cannot reopen.

C0 recovery scans the full durable event log for unresolved authenticated inputs and local outcomes,
not just snapshot suffixes. Continue across filtered-empty/byte-limited pages using physical head
and one-record reads for skipped positions; only router-quarantined legacy records explain a gap.
Wrong aggregates, ordering, or other gaps fail startup. Restore party/profile/committee context
before replay; past-DKG lifecycle rejects old/new C0 work even if document dedup suppresses another
fetch. Dispatch only after EffectsEnabled. Local verification errors retry from five seconds to a
60-second cap; request completion cancels them. This recovery is not a durable-general-outbox claim.

Restore C4 collectors from the saved roster and first authenticated peer messages before resuming
proof jobs; completed collection ignores duplicates. Node-fold aggregation records each ordered
inner proof before admitting it to its buffers and records the completed fold before publishing it.
An enqueue failure cannot authorize admission or publication. Metadata and completed output recover
with those inputs; C4 waits for the sequence layout from `ThresholdSharePending`. `KeyPublished` and
terminal events retire that data. Large immutable recovery payloads have separate keys with
length/Keccak references; verify before hydration, retire references before payloads. Inactive
node-fold entries are tombstoned before removing their index entry.

The commitment checker restores its complete verified-proof cache and H-roster before proof
recovery. It checks C1→C2, C2→C3, selected-roster C2→C4, and C1→C5; C0→C3 local-cache absence is not
fault evidence, so each recipient checks its own key. C2→C4 waits for all selected targets and maps
full party IDs to H-row positions. C4→C6 and C6→C7 continue this chain. Save changed checker state
with the triggering event's context, in the same snapshot batch as that event. These ordering rules
do not make snapshot enqueue a durable-flush acknowledgment. **Gap:** failed checker snapshot writes
are logged and retried on the next mutation while processing and publication continue. See
[persistence](persistence-and-replay.md) for the wider snapshot limit.

The checker owns the `CommitmentLink` interface in `e3-slashing`; `e3-zk-prover` supplies concrete
public-signal extraction/comparison. `ProofType` and signed proof payloads stay in events. Static
circuit identity and layout selection belong to `e3-zk-config`, not to the transport pipeline.

Representative guards (not a complete protocol proof):

- [Keyshare tests](../../crates/orchestration/keyshare/src/tests.rs):
  `a_first_c2_c3_result_applies_only_to_the_batch_of_its_dispatch`,
  `a_verdict_of_an_earlier_batch_does_not_complete_a_grown_batch`,
  `canonical_publication_supersedes_collector_failures`, and
  `a_restart_keeps_the_roster_that_its_c4_started_from` cover actor admission/recovery boundaries.
- [Roster helpers](../../crates/orchestration/keyshare/src/effects/coordinate_roster.rs) test
  outsider completeness and Ready growth. Recursive Noir tests in
  [circuits](../../circuits/bin/recursive_aggregation/) cover non-prefix links and party ordering.
- [DKG publication tests](../../packages/interfold-contracts/test/Registry/DkgPublicationBinding.spec.ts)
  and
  [fold attestation tests](../../packages/interfold-contracts/test/Registry/DkgFoldAttestationVerifier.spec.ts)
  own the contract boundary, not process crash recovery.
- Run `cargo test -p e3-keyshare`, `pnpm evm:test`, and for changed proof statements
  `pnpm rust:test:proofs` plus `pnpm noir:test` with the affected artifacts. Secure-only branches
  need secure witnesses; default insecure proof tests do not establish their completeness.
