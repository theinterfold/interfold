# e3-zk-prover

## Purpose

Noir witness/proof execution, verification, recursive folding, and artifact installation for
ciphernode protocol proofs. This is separate from the
[OpenVM computation worker](../../program/openvm-prover/README.md). Static bounds/layouts belong in
[e3-zk-config](../config/README.md), and production input preparation/encoding belongs in
[e3-zk-witness](../witness/README.md).

Import circuit identities/variants from `e3-zk-config` and commitment-link interfaces from
`e3-slashing`. This crate implements the ZK-specific links; its compatibility re-exports do not
define a second owner.

## Map

| Location                                                                                                 | Responsibility                                                                                            |
| -------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------- |
| [`backend/`](src/backend), [`config.rs`](src/config.rs)                                                  | Version/checksum admission, downloads, transactional artifact installation, and backend status.           |
| [`witness.rs`](src/witness.rs), [`prover.rs`](src/prover.rs)                                             | Noir execution and bounded/deadlined Barretenberg subprocesses.                                           |
| [`chonk.rs`](src/chonk.rs)                                                                               | The `bb prove --scheme chonk` input of a Chonk stack, which `prover.rs` runs like any proof.              |
| [`actor_system.rs`](src/actor_system.rs)                                                                 | Node-wide proof actor composition and recovery inputs.                                                    |
| [`request_execution.rs`](src/request_execution.rs)                                                       | Correlated C0–C7, batch verification and recursive request execution, including local witness decryption. |
| [`proof_request/`](src/proof_request), [`proof_verification/`](src/proof_verification)                   | Local proof planning/signing and authenticated key-proof verification/recovery.                           |
| [`share_verification/`](src/share_verification), [`node_proof_aggregation/`](src/node_proof_aggregation) | Signed share bundles, per-batch outcomes, and node-fold accumulation/recovery.                            |
| [`circuits/aggregation/`](src/circuits/aggregation), [`commitment_links/`](src/commitment_links)         | Recursive folds, C3 and C6 Chonk aggregation, and cross-proof links.                                      |
| [`tests/`](tests)                                                                                        | Prepared local, recursive-fold, network/download, and proof-to-slash suites.                              |

A capability actor records a proof/verification plan and requests compute work. Shared workers
execute the circuit/prover and return correlated outcomes; actor effects sign/publish complete
results or retain exact retry inputs. Recovery restores canonical context and unresolved work before
current-boot effect readiness. This is distinct from artifact installation, which prepares the
backend before requests are served.

## Backend and public API

`ZkBackend::new(bb_path, circuits_dir, work_dir)` takes this crate's `BBPath` and artifact/work
paths. `BBPath::Default` selects a managed, version-checked binary; `Custom` retains an
operator-managed binary. Application composition translates resolved paths and the custom-binary
setting into this backend-owned choice. `check_status().await` reports setup state;
`ensure_installed().await` prepares required tools/artifacts and may download/install them.
Version/checksum requirements come from [versions.json](versions.json). `with_bb_timeout` bounds
each proving process. `install_circuits_dir(dir, configurations)` installs a local circuits tree (a
dist directory or a staged `circuits/bin`) under the archive admission rules, copying it. It is
unpinned: it checks the tree against the tree's own `checksums.json`, not against a release pin, and
records the configured circuits version. Only local builds and tests call it.

`ZkProver::new(&backend)` executes proof generation and verification. Check the request profile with
`BfvProfile::ensure_admission_enabled()`, then select the matching artifact directory with
`BfvProfile::artifacts_dir_for_committee(committee)`, and use the explicit variant methods where
needed. Verification returns `Result<bool, ZkError>`: infrastructure failure is distinct from
completed invalid verification. `CompiledCircuit`, `WitnessGenerator`, and `input_map` expose
compiled-circuit loading and witness generation (using `noirc_abi::InputMap`) without defining
another circuit parameter table.

`execute_zk_request(prover, cipher, request, record_step)` is the synchronous protocol-request
adapter used by shared workers. It preserves the request's correlation/E3 identity and reports
completed node-fold step timings through the caller's callback. `zk_operation_name` owns the stable
diagnostic labels. This API creates no actor, pool, retry loop or publication side effect; call it
from the node's existing bounded executor. Signature admission remains upstream, and deterministic
witness computation/encoding remains in `zk/witness`.

`synchronized::provenance` is the proof API for synchronized dealer and per-recipient DKG joins,
separate from SS folding. Callers supply authenticated children, canonical request context and the
accepted H-roster. Preparation uses the witness owner; proving uses the profile's isolated
artifacts. Verification checks the full descendant VK pin and exact context/recipient/roster before
returning aggregate-SK/key-bundle commitments. It requires matching previously admitted C4,
dealer-batch and selected threshold-key anchors, not expected values taken from the candidate proof.
`synchronized::publication` adds bounded C5 and a separate EVM wrapper over H recipient proofs,
preserving that batch and the SK/key-bundle handoff. Both APIs require canonical caller-supplied
authority; neither enables worker dispatch, registry publication or C6.

`synchronized::execution::execute_definition` executes typed local dealer, recipient and publication
jobs through those same owners, returning only verified proofs/setup anchors. It is shared by the
runtime adapter and isolated real-proof qualification, not an admission API. Runtime dispatch
rejects disabled profiles before configuration, witness, artifact or process access; it never
substitutes the SS graph. Expected anchors/native PK must come from independently admitted inputs,
not the candidate's outputs. Actors must still authenticate children, admit the exact local response
source/correlation and persist phase progress. Runtime generation/verification errors retain the
original request for retry, never a peer-invalid verdict.

The node collector's guarded dealer phase uses `synchronized::dealer::DealerPlan` to collect local
C1–C3 and check the correlated join result. That definition API checks statements, not cryptographic
validity, chain authority or runtime admission. The actor checks local source/request/committee,
flushes its exclusive recovery record before effects and retires at confirmed publication. The
configured controller, not the proof request, supplies the Interfold address. Until C1/C2 agree and
all C3 rows match that C2 and the native recipient keys, every slot stays repairable with one
alternate. Startup recovers those alternates and native key anchors from the retained prefix; it
rejects saved plans whose chain has no configured journal. Only the qualified batch seeds the
producer's proof cache, with its original bytes. An unchanged input only redrives a write that still
needs acknowledgment. Refused flushed effects retain their exact payload/correlation and causation
for a coalesced publication retry with capped backoff, cancelled on retirement. The local dealer
output is not a recipient setup or consent.

The signed dealer envelope feeds the same collector's recipient phase.
`synchronized::recipient::RecipientPlan` consumes native keyshare's fixed C4 intent, local
C0/own-C2/C4 and authenticated H dealer joins, including for outside-H recipients. Retained dealer
rows are authenticated candidates, not individually verified proofs. `NodesFold` recursively
verifies every dealer proof, and the executor verifies that resulting join. A failed join does not
identify a dishonest peer: local artifacts or a candidate may be at fault. Corrected authenticated
proof bytes or genealogy can repair a fixed statement. During a join, the collector holds at most
one alternate per dealer, and promotes a compatible repair only after a matching reported worker
failure, with a per-boot cap per dealer. The active correlation and successful verdict are not
superseded by new bytes alone. Local retries that have not returned an outcome remain in flight.
Recipient bus refusals retry from flushed progress without another store write; storage and delivery
back off separately. New progress updates the pending write without bypassing its backoff. Missing
outcomes trigger fresh-correlated redelivery of the same work; the compute gate owns running-job
deduplication. The native intent fixes C4/C2 provenance and setup context; PK/batch expectations are
derived from those authenticated dealer rows, not an independent native PK check at this collector.
Consent, publication aggregation and registry writing have separate owners.

Node runtimes use `setup_zk_actors` with `ZkActorRecovery`, canonical committees/keys, signer, and
repositories, plus the compute dispatcher's shared `e3_task_pool::TaskPool` and node scope. C0
verification runs off the actor runtime through that pool, preserving serial response/barrier order.
These arguments are required: callers must not create an independent production verification pool.
The [builder wiring](../../ciphernode/builder/src/extensions.rs) shows hydration before
effect-enabled replay. Operators normally use the [CLI Noir commands](../../cli/src/noir.rs), not
manual actor construction. Slashing implementation lives in
[e3-slashing](../../orchestration/slashing/README.md).

`Provable::Config` carries each circuit's concrete configuration into preparation. Workers build it
from their existing BFV parameter owner; C6/C7 reuse it across ciphertext indices. User encryption
prepares from one exact ciphertext and its encryption intermediates, not a second encryption. The
l-BFV row helpers and chunked C2 helper also take concrete configs, not preset-only inputs. Chunk
slicing lives in `e3-zk-witness`; the prover reuses its prepared inputs while bounding parallel leaf
proof execution. C5 artifacts are required only for the trBFV path.

## Before running Cargo

`build.rs` runs `scripts/build_fixtures.sh` even for checks. With nargo and required artifacts
available, it compiles the dummy Noir fixture and rewrites tracked fixture JSON using jq. If
required circuit artifacts are absent and bb is available, it can run
`pnpm install --frozen-lockfile` and `pnpm build:circuits` in a separate target directory. Missing
nargo/bb can skip preparation; a successful Cargo command does not establish matching artifacts.

For **compile-only** work:

```sh
E3_ZK_PROVER_SKIP_FIXTURE_BUILD=1 cargo check --locked -p e3-zk-prover --tests
```

This skips fixture preparation only. It neither skips proof tests nor supplies valid artifacts. The
dependency graph can also need
[Solidity fixtures](../../testing/system/README.md#prerequisites-and-assurance).

## Tests

`cargo test --locked -p e3-zk-prover --lib` runs native/unit and actor suites after the preparation
above. Backend tests cover local archives/install rollback; prover tests use fake processes for
timeout/error classification; witness tests execute the dummy compiled circuit; capability tests
cover plans, signature admission, correlations, and restart inputs. These have different external
requirements from the explicitly selected real-proof suites below.

`zk_actor` tests use controlled fake verification processes to cover actor-runtime progress, shared
pool saturation, serial barriers and node-scoped queued cancellation. They test scheduling and error
classification, not proof correctness.

`cargo test --locked -p e3-zk-prover --lib request_execution::` covers request-kind admission,
request correlation, unavailable-verifier versus invalid-statement classification, C5/C7 threshold
guards and C6 key validation. The ignored
`local_small_c7_request_proves_ten_shares_with_the_canonical_committee` test also lives here; it
requires `E3_CUSTOM_BB` and `E3_TEST_ARTIFACTS_ROOT` for prepared insecure-64/small artifacts.

### Real-proof tests

Prepare pinned nargo and bb, jq, pnpm/workspace dependencies, and circuits/VKs matching the active
preset and committee through the
[circuit build guide](../../../scripts/circuits/README.md#circuit-builder). Then use root
`pnpm rust:test:proofs` for the explicitly selected ignored proof suites, or
`pnpm rust:test:slashing` for proof-to-slash integration. The `integration-tests` feature gates the
separate network/download integration target; enabling it alone is not evidence of proof execution.
Test-only aggregation skipping in the wider harness is never a production fallback.

See [proof statements](../../../docs/architecture/proof-statements.md) and
[artifact compatibility](../../../docs/architecture/circuit-artifacts.md) for required cross-layer
acceptance. Witness generation, process success, checksum matching, and verified statements are
different results. See [AGENTS.md](AGENTS.md) for proof-plan, verification-outcome, and artifact
change rules.

### Secure l-BFV committee campaigns

The V2 measurement targets accept `INTERFOLD_SECURE_16384_COMMITTEE=minimum|micro|small` (default
`minimum`) and read that exact pair below `INTERFOLD_SECURE_16384_ARTIFACTS`. Build the complete
matching pair first; missing artifacts or invalid explicit selections fail rather than substituting
another committee. Proof caches are namespaced by preset/committee so saved runs for another pair
are preserved.

```sh
# Focused row proofs and recursive generation/aggregation folds.
E3_ZK_PROVER_SKIP_FIXTURE_BUILD=1 \
INTERFOLD_SECURE_16384_ARTIFACTS="$PWD/dist/circuits" \
INTERFOLD_SECURE_16384_COMMITTEE=small \
cargo test --locked -p e3-zk-prover --test v2_generation_fold_measurement -- --nocapture

# Expensive full DKG chain through the EVM-target V2 proof, not a deployed-contract acceptance test.
E3_ZK_PROVER_SKIP_FIXTURE_BUILD=1 \
INTERFOLD_SECURE_16384_ARTIFACTS="$PWD/dist/circuits" \
INTERFOLD_SECURE_16384_COMMITTEE=small INTERFOLD_RUN_V2_FINAL_PROOF=1 \
cargo test --locked -p e3-zk-prover --test v2_final_proof_measurement -- --nocapture
```

Run these commands from the repository root. Small's full DKG campaign includes 2,520 C3 proofs
before recursive folding; it is not routine unit-test preparation. The full target is gated by
`INTERFOLD_RUN_V2_FINAL_PROOF`; a run without that flag does not execute or qualify the proof chain.
Setting `INTERFOLD_VERIFY_V2_FINAL_PROOF_CACHE` instead (without the run flag) only verifies the
final proof a previous full run saved under `INTERFOLD_V2_FINAL_PROOF_CACHE`; it proves nothing.
Neither target alone qualifies the C6/C7 decryption lifecycle, a release archive, or a deployed
Solidity verifier/router. Keep those acceptance checks separate.

`E3_C2_CHUNK_PROOF_CONCURRENCY` (default `2`) bounds how many C2 chunk proofs, and then how many C2
batch proofs, one chunked C2 call proves at once. Each `bb prove` uses every core, so a higher value
buys little speed and multiplies memory: all 8 secure-16384 leaves at the small committee exceed a
32 GB host. The bound is per call, so concurrent C2a and C2b requests each run up to this many
proofs; size it with the job-slot limit in mind. Values that are not positive integers fall back to
the default.
