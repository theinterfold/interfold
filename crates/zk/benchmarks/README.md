# Circuit and protocol benchmarks

## Purpose

`pnpm bench:circuits` runs this crate, `e3-zk-benchmarks`. It is an unpublished development tool: it
links the unpublished `e3-zk-samples` crate as a normal dependency to build artificial cryptographic
material. Samples are not live application inputs. The runner executes production preparation, the
production Noir witness generator, and the production BB adapters.

Run `pnpm bench:circuits --help` for every flag. This page lists the commands and the measurement
rules that the recorded numbers depend on.

## Map

| Location                                                                                     | Responsibility                                                |
| -------------------------------------------------------------------------------------------- | ------------------------------------------------------------- |
| [selection.rs](src/circuit_benchmark/selection.rs)                                           | Configured cases, modes, and committee selection.             |
| [inputs.rs](src/circuit_benchmark/inputs.rs), [leaf.rs](src/circuit_benchmark/leaf.rs)       | Samples, production preparation, and measured leaf execution. |
| [artifacts.rs](src/circuit_benchmark/artifacts.rs)                                           | Pair, digest, compiler, and config-cache provenance.          |
| [protocol.rs](src/circuit_benchmark/protocol.rs)                                             | Existing integration and gas child-process orchestration.     |
| [records.rs](src/circuit_benchmark/records.rs), [report.rs](src/circuit_benchmark/report.rs) | Schema-preserving records and metric rendering.               |

## Commands

```bash
pnpm bench:circuits list --mode insecure --committee minimum
pnpm bench:circuits run --mode insecure --committee minimum --circuit dkg/pk --leaf-only
pnpm bench:circuits protocol --mode insecure --committee minimum --multithread-jobs 2
pnpm bench:circuits gas --mode insecure --committee minimum
pnpm bench:circuits list --mode insecure --preset insecure-lbfv --committee minimum
pnpm bench:circuits list --mode secure --preset secure-16384 --committee small
pnpm bench:circuits replay --input <saved-run-or-summary> --output <new-directory>
pnpm bench:circuits report --input <saved-run> [--output <new-report.md>]
pnpm test:circuit-bench
```

`circuits/benchmarks/config.json` selects the leaf cases and their permitted modes/presets; unknown
or restricted selections fail. `--preset` names the protocol preset and its artifact archive:
`insecure-64` (the insecure default), `insecure-lbfv` (degree 128, l-BFV), `secure-8192` (the secure
default) or `secure-16384` (l-BFV). `protocol` and `gas` run the integration scenario of the same
name. Historical result directories and that config stay under `circuits/benchmarks/`.

## Threshold BFV host work

Run the [Rust benchmark](benches/threshold/main.rs) on the fixed, public secure-16384 / Small
fixture. Only use its synthetic keys, shares and coins. Keep the environment variable on each
command: it tells the prover dependency to skip rebuilding circuit fixtures. Without it, a host
with Nargo installed can overwrite the tracked `dummy.json` and start a circuit build.

```bash
E3_ZK_PROVER_SKIP_FIXTURE_BUILD=1 cargo bench --locked -p e3-zk-benchmarks --bench threshold -- suite 1
E3_ZK_PROVER_SKIP_FIXTURE_BUILD=1 cargo bench --locked -p e3-zk-benchmarks --bench threshold -- roots 4
E3_ZK_PROVER_SKIP_FIXTURE_BUILD=1 cargo bench --locked -p e3-zk-benchmarks --bench threshold -- dealer 4
E3_ZK_PROVER_SKIP_FIXTURE_BUILD=1 cargo bench --locked -p e3-zk-benchmarks --bench threshold --features threshold-heap -- suite 1
```

`suite` measures arithmetic, sharing, encryption, multiplication, relinearization, C3 and C6 witness
preparation, JSON construction and recovery from ten shares. `roots` computes the commitments from
the original keys and rows. `dealer` splits one secret and smudging noise, then encrypts and
prepares 216 witnesses. It excludes proofs and publication. Allow several minutes for the dealer.
Both modes check the same ordered commitment pairs.

Choose one or four workers. Append `check` to run once without warm repetitions. Keep results only
when the final fixture check passes. The first call retains its output for checks. Warm times
include dropping outputs; the benchmark prints their median and individual nanoseconds (three
repetitions, one for `dealer`). `threshold-heap` measures allocations on the first call instead of
timing. Peak live bytes include earlier results still in memory.

The [historical run](../../../circuits/benchmarks/results_threshold_secure_small/report.md) also
measured the existing exact transform. To repeat that comparison in a disposable checkout, in
[`product_for_fold`](../witness/src/negacyclic.rs#L122) replace `let product = lhs.mul(rhs);` with
`let product = ntt_negacyclic_mul(lhs, rhs, n).expect("NTT fallback");` and run the same commands.
This change is only for the fixed fixture. The report identifies the archived driver used for
internal timings and commitment reuse. The Cargo benchmark prints timings or heap counters as text.

## Measurement rules

These rules apply to `pnpm bench:circuits`. The Rust host benchmark above has its own timers and
repetition counts.

- Each selected case runs once. The command uses an optimized Cargo profile; run metadata records
  the profile, and a debug-profile run is labeled non-performance data.
- Metrics stay distinct: `production_input_preparation_wall`, `production_noir_execution_wall`, and
  `production_bb_adapter_wall` measure production Rust phases; `external_bb_prove_wall` and
  `external_bb_verify_wall` measure development circuits without a protocol `CircuitName`;
  historical records keep their original `isolated_nargo` label. Integration phases are
  `wall_clock`; overlapping shared jobs are `tracked_job_wall` and never sum to end-to-end latency.
- Sample generation, configuration construction, and artifact loading sit outside the phase timers.
  BB adapter measurements include process startup and file I/O.
- Missing measurements are JSON `null`, never zero. A failed stage fails the run; it does not become
  a successful N/A result. Raw records retain failed-stage durations for diagnostics. Reports show
  failed leaf-phase durations as `N/A` and exclude them from leaf totals; the run remains failed.
- Both UDE legs share one encryption and one prepared witness. The runner measures this shared work
  once, and each leg projects the compiled ABI, including ct1's separate `r_ct1` quotient.

## Artifacts and provenance

The default artifact root is `dist/circuits`; `--artifacts <root>` selects another root. The runner
checks the pair stamp, the manifest digests of the files it reads, the compiled Noir version, and
the proof variant. An artifact source hash that differs from the working tree is accepted and the
original stamp is recorded; the runner never restamps or rebuilds an artifact because Rust source
changed.

The `config` case is not part of the runtime release inventory. Reusing its local cache requires the
artifact-specific `.config-benchmark.json` stamp that binds the selected pair, the compiler version,
the compiled digest, and each cached VK digest; the global active stamp alone is not evidence. Fresh
compilation (`--bench-compile`) hashes the actual local config package and shared Noir library
sources, so a hydrated archive hash never identifies a fresh compile. Select the pair first with the
canonical builder (`pnpm build:circuits`).

## Protocol, gas, replay, and report

For SS, `protocol` runs the `e3-tests` integration target's ignored `benchmark_trbfv_actor` entry in
the release profile with full proof aggregation. `gas` adds the existing Hardhat verifier replay
tool. `run` includes these stages unless `--leaf-only` or `--witness-only` is set. The driver copies
no protocol workflow and implements no EVM: it sets export paths and concurrency controls, then
reads structured JSON exports. The integration child receives the runner's validated canonical BB
path through `E3_CUSTOM_BB`, never a PATH lookup; run metadata records that path and version.

Install workspace dependencies with `pnpm install --frozen-lockfile`. Select a complete archived
node pair before gas collection. Run benchmarks serially: they change shared Noir selectors.

The active preset and committee must match the request, and the driver verifies the runtime artifact
inventory and checksums. To select an archived pair without compiling:

```bash
pnpm build:circuits --preset insecure-64 --committee minimum --hydrate-bin-only
```

Verifier gas and calldata gas stay separate measurements; calldata cost never substitutes for
verifier gas. The gas stage measures the DKG and decryption verifiers. It does not measure the CRISP
user verifier, which the CRISP repository owns. Saved results that contain a user-verifier gas value
keep it in reports.

To measure gas again for saved protocol proofs without another integration run:

```bash
pnpm bench:circuits replay --input <saved-integration-summary> --output <new-directory>
```

Keep the saved integration export and its original metadata unchanged. Replay records new EVM
measurements. It does not repeat protocol proving.

Replay re-verifies saved folded proofs against matching verification keys; it does not regenerate
proofs to hide a mismatch, and an explicit selection that disagrees with the export fails. Report
runs no compiler, prover, integration, or EVM tool, reads schema 1 (historical) and schema 2 (Rust)
records without relabeling, and never overwrites saved output.

Each run writes a new directory under `circuits/benchmarks/runs/` (or `--output`): raw per-case
records, `benchmark_run_meta.json`, `report.md`, protocol exports, and process logs. The runner
refuses to reuse a non-empty directory.

### Secure Micro x3 actors

`protocol --mode sync-secure-8192 --committee micro` selects `sync-x3-secure-8192` and runs the
[ignored Micro actor test](../../orchestration/keyshare/README.md#secure-micro-x3-actor-test) once.
Its two folded proofs and timings come from the same checked request. Use `--dry-run` to inspect the
selection. `--committee minimum` runs the same scenario with three actors, two roster consents and
two signed C6 contributions. `--mode sync-insecure-64` selects the same private scenario with the
degree-64 x3 identity, key width and verifier pins. The saved actor measurements are secure Minimum
and Micro only. Small and Medium have request definitions but no ordinary actor benchmark. Select
one committee per run with the pinned Nargo and bb:

```bash
size=minimum  # or micro
E3_ZK_PROVER_SKIP_FIXTURE_BUILD=1 python3 scripts/circuits/guard-proof-rss.py \
  pnpm bench:circuits protocol --mode sync-secure-8192 --committee "$size" --output "$runs/$size-x3"
```

The guard prints command wall time and sampled process-tree peak RSS. `integration_summary.json`
times private circuit compilation/keying separately from the actor run. Actor phases cover signed
DKG, roster consents, encryption and addition under the confirmed key, signed C6 collection, and
local plaintext aggregation and verification. The total includes checks and actor shutdown; the
opening-to-`PlaintextAggregated` span includes C6 collection and aggregation. These overlapping
times must not be added. Proof jobs run serially. The harness allows two hours for the plaintext
flow, including all signed C6 contributions and final aggregation. Set
`BENCHMARK_PLAINTEXT_FLOW_TIMEOUT_SECS` to a positive number of seconds for a slower host. This
changes only the observer's wait; request deadlines and collector settings are unchanged.

As for SS `protocol`, `folded_artifacts.json` contains both public outer proofs and their public
inputs. The x3 export identifies the compiled circuits and VKs by SHA-256. `report --input` reads
the saved run; an explicit `--summary` or `--gas-json` must match that run's saved data. Both sizes
supply registry confirmation and chain time in-process; x3 `request`, `gas` and EVM `replay` are
outside this actor benchmark.

## Synchronized Minimum

For an archived pre-x3 Minimum measurement, `replay` reads the saved mode verbatim and checks its
`candidate/` files against the matching
[qualification manifest](../../../circuits/qualification/README.md). An explicit mode that disagrees
with the export fails. Replay checks only the saved decryption proof against its original Solidity
verifier. The replay needs standalone `solc` 0.8.28 on `PATH` as well as the compiled Hardhat
wrappers:

```bash
pnpm -C packages/interfold-contracts exec hardhat compile
E3_ZK_PROVER_SKIP_FIXTURE_BUILD=1 pnpm bench:circuits replay \
  --input "$runs/graph" --candidate "$export" --output "$runs/replay"
```

For the
[SS comparison](../../../circuits/benchmarks/synchronized-decryption.md#optimized-minimum-comparison--2026-11-26),
hydrate the matching SS archive first. Use `mode=insecure` for `insecure-64/minimum` or
`mode=secure` for `secure-8192/minimum` and a fresh output directory for each command:

```bash
python3 scripts/circuits/guard-proof-rss.py pnpm bench:circuits run --mode "$mode" --committee minimum \
  --circuit threshold/share_decryption --circuit threshold/decrypted_shares_aggregation \
  --leaf-only --output "$runs/ss-$mode-leaves"
python3 scripts/circuits/guard-proof-rss.py pnpm bench:circuits gas --mode "$mode" --committee minimum \
  --multithread-jobs 1 --output "$runs/ss-$mode-gas"
python3 scripts/circuits/guard-proof-rss.py pnpm bench:circuits request --mode "$mode" --committee minimum \
  --multithread-jobs 1 --output "$runs/ss-$mode-request"
```

SS `request` runs three full nodes and a local libp2p bootstrap peer on a private Anvil deployment.
Before starting the nodes, the child checks its private installation's build stamp and SHA-256 of
`checksums.json` against the parent's selection. The mined receipt records that same identity. The
nodes submit tickets, sign and prove DKG, publish the key, fetch one encrypted `19 + 18` result over
HTTP, and submit the decryption proof. The request freezes the real SS verifiers before the future
decryption default rotates. The host observes the last key-chunk and plaintext receipts over RPC. It
saves the matching mined plaintext before the final state reads; `owners` appears only after the
route and registry checks pass. All SS nodes remain online; the archived pre-x3 request included
failover and reopen. Standalone verifier estimates replay the mined calls after the timing interval.

## Focused checks

```bash
E3_ZK_PROVER_SKIP_FIXTURE_BUILD=1 pnpm test:circuit-bench
E3_ZK_PROVER_SKIP_FIXTURE_BUILD=1 cargo check --locked -p e3-zk-benchmarks
E3_ZK_PROVER_SKIP_FIXTURE_BUILD=1 cargo check --locked -p e3-zk-benchmarks --bench threshold
E3_ZK_PROVER_SKIP_FIXTURE_BUILD=1 cargo check --locked -p e3-zk-benchmarks --bench threshold --features threshold-heap
```

The last two commands compile the timing and allocation variants. `pnpm test:circuit-bench` does
not build either one.

The tests cover selection, ABI projection, nullable outcomes, artifact identity, and
external-command failures. They do not claim to verify mocked cryptographic proofs. The retained
fixture shell utility `sync_bfv_vk_binding_fixture.sh` under `circuits/benchmarks/scripts/` runs
only when explicitly requested.
