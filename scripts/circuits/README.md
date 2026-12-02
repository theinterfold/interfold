# Circuit tooling

## Purpose

Root package commands are the supported entry points. The
[Rust builder](../../crates/zk/build/README.md) owns generation; these scripts own transport,
verifier adaptation, and wrappers.
[Artifact boundaries](../../docs/architecture/circuit-artifacts.md) explain identity and
compatibility.

## Map

| File                                                                               | Responsibility                                                                     |
| ---------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------- |
| [Rust build crate](../../crates/zk/build/README.md)                                | Selects pairs, compiles Noir, generates keys, and stages artifacts.                |
| [`build-pairs.json`](build-pairs.json)                                             | Shared build policy, separate from release requirements.                           |
| [`constants.ts`](constants.ts)                                                     | Shared circuit group, variant, preset, and committee metadata.                     |
| [`artifacts.ts`](artifacts.ts)                                                     | Published artifact transport, checksums, and release-inventory validation.         |
| [`verifiers.ts`](verifiers.ts)                                                     | Generates/checks Solidity verifiers and applies contract-specific transformations. |
| [`lint.sh`](lint.sh)                                                               | Noir formatting and compiler checks.                                               |
| [`test.sh`](test.sh)                                                               | Noir tests across the configured preset/committee selections.                      |
| [`artifacts.test.ts`](artifacts.test.ts), [`verifiers.test.ts`](verifiers.test.ts) | Tooling regression tests.                                                          |

## Tests

`pnpm test:circuit-tooling` exercises transport/inventory and verifier transformations.
`pnpm test:circuit-build` checks the Rust generator; `pnpm test:circuit-bench` checks benchmark
orchestration and measurement. Install workspace dependencies first. These tests are separate from
`pnpm noir:test` and real-proof suites. `pnpm noir:lint` runs compiler/format checks, but reports a
skip when Nargo is absent. The commands below describe the pinned tools and prepared artifacts
needed for actual circuit/verifier work.

## Circuit Builder

`pnpm build:circuits` runs `e3-zk-build`. It compiles Noir, generates keys, and stages artifacts.

### Usage

```bash
# Build all circuits (defaults: --preset insecure-64 --committee minimum)
pnpm build:circuits

# Switch the active committee size (regenerates committee/active.nr,
# default/mod.nr, and selects deployment preset/committee names atomically)
pnpm build:circuits --committee micro

# Combine preset + committee
pnpm build:circuits --preset insecure-64 --committee small

# Build only specific group (dkg or threshold)
pnpm build:circuits --group dkg

# Skip verification key generation (faster)
pnpm build:circuits --skip-vk

# Dry run to see what would be built
pnpm build:circuits --dry-run

# Get source hash for change detection
pnpm build:circuits hash
# Ordered release-matrix identity (distinct from a single pair's stamp)
pnpm build:circuits hash --preset all --committee all

# Regenerate protocol hashes and config IDs without compiling circuits
pnpm build:circuits sync-config --preset insecure-64 --committee minimum

# Regenerate static declarations without proving
pnpm build:circuits sync-preset --preset insecure-64 --committee minimum

# Prepare all pairs explicitly (this switches live selectors)
pnpm build:circuits --preset all --committee all
# Normalize unselected preset declarations after the last pair; retain its active selection.
# This refreshes sources only, not compiled artifacts or their stamps.
pnpm generate:crypto-config
pnpm build:circuits check --committee all
pnpm generate:vk-commitments
pnpm check:crypto-config --full

# Optional independent key/verifier rederivation over the prepared matrix
pnpm qualify:crypto-config

# Benchmark production preparation and Noir execution with artificial inputs
pnpm bench:circuits run --mode insecure --committee minimum --circuit dkg/pk --leaf-only
```

### Committee sizes

Four sizes are supported, mirroring `e3_committee::CiphernodesCommitteeSize`:

| Committee           | N (parties) | T (threshold) | H (honest) |
| ------------------- | ----------- | ------------- | ---------- |
| `minimum` (default) | 3           | 1             | 2          |
| `micro`             | 9           | 4             | 5          |
| `small`             | 19          | 9             | 14         |
| `large`             | 45          | 22            | 34         |

[`build-pairs.json`](build-pairs.json) owns permitted pairs. Both Rust and TypeScript read it.
Wildcards preserve manifest order; unsupported explicit pairs fail before tools or writes. The
release matrix is a separate required subset. The Rust builder calls `e3-zk-config` to generate Noir
configuration; files on disk are derived artifacts, not hand-tuned data.

The legacy `--preset` spelling selects a `BfvProfile`; SS names/paths remain unchanged.
`--preset sync-secure-8192 --committee minimum` builds the nine signed-DKG and three decryption
roles. Both manifests preserve their original qualification bytes. The pair has its own build stamp;
`pnpm generate:verifiers --preset sync-secure-8192 --committee minimum` uses its two archived Honk
sources independently of the active SS selection. The insecure synchronized profile remains
rehearsal-only.

### Local release candidate

Use the checkout's rustup toolchain (`export PATH="$HOME/.cargo/bin:$PATH"` if system Cargo takes
precedence), the pinned Nargo and bb, and `pnpm install --frozen-lockfile`. Run the matrix build,
generation and checks above in order. From the repository root, package that matrix once and build
the release node against the exact archive:

```sh
pnpm store:circuits prepare-release
pnpm store:circuits verify-release
version=$(node -p 'require("./package.json").version')
(cd dist && COPYFILE_DISABLE=1 tar -czf "circuits-${version}.tar.gz" circuits/)
archive="$PWD/dist/circuits-${version}.tar.gz"
digest=$(shasum -a 256 "$archive" | cut -d' ' -f1)

# Hand the checkout back to the committed Minimum selection before building the node or contracts.
pnpm build:circuits --preset insecure-64 --committee minimum --hydrate-bin-only
pnpm generate:crypto-config
pnpm build:circuits check --committee all
git diff --exit-code HEAD -- circuits packages/interfold-contracts/scripts/utils.ts \
  packages/interfold-contracts/crypto-config.json packages/interfold-contracts/contracts/lib/BfvProtocol.sol

GIT_SHA="$(git rev-parse HEAD)" E3_CIRCUITS_ARCHIVE_SHA256="$digest" \
  E3_ZK_PROVER_SKIP_FIXTURE_BUILD=1 cargo build --locked --release -p e3-cli --bin interfold
target/release/interfold rev
target/release/interfold rev --features
```

The fixture-build flag stops Cargo from rebuilding **test fixtures** over the prepared circuits.
Record the revision, empty release feature list, `dist/circuits/SOURCE_HASH` and SHA-256 of the
archive, node and bb used for the run. Repacking the archive can change its digest.

When using the [staged Minimum deployment](../../packages/interfold-contracts/README.md#to-deploy),
install **once before starting the nodes**, with their configuration:

```sh
config=tests/integration/interfold.config.yaml
target/release/interfold noir setup --config "$config" --circuits-archive "$archive"
target/release/interfold noir status --config "$config"
```

Check the archive pin and installed paths in that status. The integration nodes share
`tests/integration/.interfold/noir`; a default-user install populates a different directory.
Starting several nodes against an empty directory can race their installers and trigger a download
of the published archive for the same version.

### Synchronized decryption candidates

Run `bash scripts/circuits/qualify-sync-decryption.sh sync-secure-8192 NEW_EXPORT_DIRECTORY` with
the pinned Nargo, bb and solc 0.8.28, installed workspace dependencies, and capacity for the 32 GiB
sampled process-tree RSS guard. The export's parent must already exist. Use `sync-insecure-64` for
the development profile. The runner proves one fixed Minimum set against native `fhe.rs`, rebuilds
the exact C6/C7/outer keys from source, checks both leaf pins and verifies the proof in bb and the
generated Solidity verifier. The new directory contains only public proof material and the
`candidate/manifest.json` with its artifacts; do not pass a live install directory. Given an
existing public proof export,
`pnpm build:circuits decryption-candidate --preset PROFILE --output EXPORT` runs just the rebuild
and native verification step. An existing candidate is never overwritten.

For Micro or Small, the
[standalone run](../../crates/zk/benchmarks/README.md#first-decryption-proof-for-a-new-committee)
starts from source without a previously pinned verifier. To inspect or size individual packages
without changing the active checkout, use
`pnpm build:circuits candidate-sources --preset PROFILE --committee SIZE --output NEW_DIRECTORY`.
The export retains the `circuits/` source layout. Both generated parameter modules select the same
committee because the two EVM outers share source.

To obtain the first signed DKG proof for a candidate, select a new export path outside the checkout:

```sh
work=$(mktemp -d)
export E3_SYNC_CANDIDATE_PROFILE=sync-insecure-64 E3_SYNC_CANDIDATE_COMMITTEE=micro
export E3_SYNC_CANDIDATE_DKG_EXPORT="$work/dkg-micro"
python3 scripts/circuits/guard-proof-rss.py cargo test --locked --release -p e3-trbfv \
  --test synchronized_dkg candidate::signed_publication_candidate -- --exact --ignored --nocapture
python3 scripts/circuits/guard-proof-rss.py pnpm build:circuits dkg-candidate \
  --preset "$E3_SYNC_CANDIDATE_PROFILE" --committee "$E3_SYNC_CANDIDATE_COMMITTEE" \
  --output "$E3_SYNC_CANDIDATE_DKG_EXPORT"
```

The test checks the non-self C3 fan-out, all H signed dealer and recipient joins and the H
publication consents against native commitments. Its signing domain is local to the fixture. The
rebuild checks the exported proof and its key tree; neither command publishes a key on chain. Once
the pair's DKG manifest is recorded, replay the export in Solidity and check the H consent
signatures with ethers:

```sh
E3_SYNC_CANDIDATE_DKG_FIXTURE="$E3_SYNC_CANDIDATE_DKG_EXPORT" \
  pnpm --dir packages/interfold-contracts exec hardhat test mocha --no-compile \
  test/SynchronizedDkgCandidate.spec.ts
```

For the signed DKG → ciphertext → plaintext rehearsal, first build the contracts (`pnpm evm:build`)
and put Anvil on PATH. Run the insecure control before the secure case:

```sh
work=$(mktemp -d)
bash scripts/circuits/qualify-sync-decryption.sh sync-insecure-64 "$work/insecure" --signed
E3_SYNC_OTHER_PROFILE_EXPORT="$work/insecure" \
  bash scripts/circuits/qualify-sync-decryption.sh sync-secure-8192 "$work/secure" --signed
```

Use new paths outside the source tree for the exports. The signed run uses the real registry, mined
receipts and physically reopened keyshare/collector stores. The secure run needs the insecure proofs
for the cross-profile rejection checks. `qualify-dkg-candidate` rebuilds the nine DKG roles from
source, derives the complete setup tree and C5 pin, and verifies the exported publication before
writing `dkg-candidate/manifest.json`. It compares the complete artifact records with the committed
`dkg-publication.json`, including both pins and the generated Solidity checksum. A later checkout
has its own source stamp; the original stamp is never rewritten. Use `dkg-candidate` to build a new
candidate for review. `decryption-candidate` checks the decryption proof from that same request.
Neither operation changes the installable archive or enables admission.

The two-argument runner proves decryption from native openings. PR CI type-checks the secure
packages, exercises the secure C6 constraints on a small fixture, and compares the rebuilt secure C7
recursive VK bytes and field pin with the recorded candidate. Secure C6 compilation alone exceeds
the 16 GiB proof runner budget; rerun the guarded qualification on a larger host when changing that
leaf or its shared dependencies.

The local artifact cache selection is written to `circuits/bin/.active-preset.json`. Source checks
compare `active.nr` and `utils.ts`; a different hydrated cache is only a note. Switching committee
always goes through `pnpm build:circuits --committee` — never edit `active.nr` or `utils.ts` by
hand; the check will reject pushes where they drift from what the generator would produce.

### What it does

1. **Discovers circuits** in `circuits/bin/{dkg,threshold,chonk,recursive_aggregation}/`
2. **Compiles** each circuit using `nargo compile`
3. **Generates verification keys** using `bb write_vk` (`--scheme chonk` for the `chonk` group)
4. **Sanitizes paths** in compiled JSON (removes local filesystem paths for opsec)
5. **Generates checksums** (`SHA256SUMS` and `checksums.json`)
6. **Copies artifacts** to `dist/circuits/`

### Options

- `--preset <name>` - Profile namespace: `insecure-64` (default), `secure-8192`, `sync-secure-8192`
  (Minimum only), or `all`
- `--committee <name>` - Committee size: `minimum` (default), `micro`, `small`, `large`
- `--skip-utils-patch` - Skip selecting deployment preset/committee names in
  `packages/interfold-contracts/scripts/utils.ts`
- `--group <groups>` - Circuit groups (comma-separated: dkg,threshold,chonk,recursive_aggregation)
- `--circuit <name>` - Build specific circuit(s)
- `--skip-vk` - Skip verification key generation
- `--skip-checksums` - Skip checksum generation
- `-o, --output <dir>` - Output directory (default: dist/circuits)
- `--dry-run` - Show what would be built
- `--no-clean` - Don't clean output directory
- `--no-clean-targets` - Keep compiler targets during a source build
- `--skip-if-built` - Reuse a source-matched build or hydrate its archived pair
- `--hydrate-bin-only` - Hydrate a stamped pair without compiling

Hydration accepts a different source hash, reports it, and records the original artifact hash in the
active stamp. It never restamps the archive. `--skip-if-built` still requires a source match.

Only a complete build with verification keys writes the `nodes_fold.vk_tree_hash` and
`c6_fold.vk_tree_hash` anchors. A build with `--group`, `--circuit`, or `--skip-vk`, or a build with
a failed circuit, removes both anchors from the pair and from `circuits/bin/`. An old anchor can
hash a key that no longer matches the compiled circuits. Run a complete build before you deploy the
BFV verifiers or aggregate proofs.

After preparing every build-policy pair, run `pnpm generate:vk-commitments`. Partial or failed
builds invalidate affected archive metadata, not the committed catalogue. Generation preserves old
source stamps; it does not qualify them against current sources.

For published archives, `pnpm build:circuits prepare-vk-commitments` fills the archive metadata only
if its VK commitments match the committed catalogue. It never refreshes those expectations or source
stamps.

`pnpm check:crypto-config` needs Cargo and pinned Nargo but no compiled artifacts. Add `--full` to
validate a prepared matrix, or use `pnpm qualify:crypto-config` for backend key/verifier
rederivation. Neither prepares or repairs artifacts. Use `--artifacts-dir <directory>` for a custom
output (`--output` during generation). Source checks and default-pair CI are not complete-matrix
qualification or proof acceptance.

`sync-config` updates only `scripts/utils.ts` and `BfvProtocol.sol`. Use it when BFV parameter
constants change and the prebuilt circuit artifacts already exist. It does not compile Noir circuits
or regenerate verification keys.

`pnpm check:decryption-layout` requires compiled EVM decryption aggregators and checks their public
ABI against the shared layout, separately from Honk's extra pairing-point fields. Add
`--preset all --committee all` to inspect every build-policy pair. It is read-only and does not
prepare artifacts or qualify their source identity, verification keys, or proof acceptance.

### Prerequisites

- `nargo` - Noir compiler ([install](https://noir-lang.org/docs/installation))
- `bb` - Barretenberg prover (for verification keys)

## Circuit Artifacts

`artifacts.ts` - Push/pull pre-built circuit artifacts via git branch.

`crates/zk/prover/versions.json` pins the circuit archive that a released ciphernode downloads. Its
`required_circuits_version` must equal the release tag without the `v` prefix. The release workflow
checks this before it publishes binaries or `circuits-<version>.tar.gz`.

### Usage

```bash
# Build the required pairs. Push derives the catalogue from the assembled archive
# and refuses publication if it differs from the checkout.
pnpm build:circuits --preset all --committee all
pnpm store:circuits push

# Pull circuits from git branch (used by releases)
pnpm store:circuits pull

# Non-release CI: pull a published set matching this checkout's committed verifier catalogue
pnpm store:circuits pull --compatible

# Inspect the literal branch tip without a SOURCE_HASH match
pnpm store:circuits pull --latest
```

### Source hash

`pnpm build:circuits hash --preset all --committee all` derives `SOURCE_HASH` from the named pairs
and their individual source hashes in matrix order. Each pair's hash covers the Noir circuits and
the config for the selected preset and committee, shared constants, the pinned nargo and bb
versions, the Rust configuration, witness and build sources and templates, and the external crate
pins in `Cargo.lock`. It ignores the generated bound values, Rust `#[cfg(test)]` modules, the
workspace release version, and the dependency graph between workspace crates. `SOURCE_DIRS` and
`SOURCE_FILES` in [`identity.rs`](../../crates/zk/build/src/identity.rs) are the exact inputs, and
[circuit artifacts](../../docs/architecture/circuit-artifacts.md) describes the boundary. A change
outside those inputs does not need a circuit rebuild.

### What it does

- **Push**: Merges local `dist/circuits/` into the `circuit-artifacts` branch, refreshes
  `SHA256SUMS` and `checksums.json`, then pushes to origin
- **Checksums**: `pnpm store:circuits checksums --dir <path>` writes `SHA256SUMS` and
  `checksums.json` for exactly the staged directory. CI runs this before packaging the
  circuit-download fixture
- **Pull**: Fetches `circuit-artifacts` and selects its newest first-parent commit with a matching
  `SOURCE_HASH`. It extracts that build to `dist/circuits/`. A build for another source tree at the
  branch tip does not replace this match. If no match exists, the command fails before it changes
  local artifacts. `verify-release` still checks every required pair and build stamp. With
  `--latest`, the command takes the branch tip and does not check `SOURCE_HASH`. Non-release proof
  jobs use `--compatible`: select by the checkout's exact VK catalogue, validate published checksums
  and recompute the expected VK trees before replacing the local set. An older SS-only build can
  satisfy this development check, but cannot pass `verify-release`. A corrupt selected build fails;
  the command does not retry older builds to evade validation.
- **Replace**: `pnpm store:circuits push --replace` rewrites the branch from local `dist/circuits/`;
  use only when intentionally deleting old artifact sets
- **Restamp**: `pnpm store:circuits restamp --expect-source-hash <previous hash>` rewrites the build
  stamps when the hash scheme changed but the artifacts did not. Compute the previous hash from the
  same tree with the previous hash implementation. The command refuses a branch that records another
  hash, and it fails when a rewrite touches a circuit artifact

### Workflow

Circuits are built locally and stored in a git branch:

1. **Local**: Build circuits and push to branch

`push` runs `prepare-vk-commitments` on the staged release tree before hashing it. If a pair
disagrees with the committed catalogue, rebuild the matching artifacts.

```bash
pnpm build:circuits --preset all --committee all
pnpm store:circuits push
```

2. **CI**: Pulls from branch during release, attaches to GitHub release

3. **After release**: Circuits live permanently in release assets

The release archive must include:

- `insecure-64/{minimum,micro,small,large}` for Sepolia and local rehearsals
- `secure-8192/{minimum,micro,small,large}` for Sepolia secure-parameter tests. Mainnet committees
  use only `minimum`, `micro` and `small`
- `sync-secure-8192/minimum` for secure synchronized DKG and decryption

Nodes download one archive and select artifacts by the E3's frozen configuration ID and committee
size. The threshold BFV parameters alone do not distinguish SS from SyncDec.

## Verifier Generator

`verifiers.ts` - Generates (or verifies) Solidity Honk verifier contracts from compiled Noir
circuits.

The generated `.sol` files under `packages/interfold-contracts/contracts/verifiers/bfv/honk/` are
**committed to git**. The root files correspond to `(insecure-64, minimum)`, which is the
development / CI / benchmark default. Non-canonical pairs are committed under
`honk/<preset>/<committee>/`. The Honk verifiers bake in the recursive VKs of `dkg_aggregator` /
`decryption_aggregator`, which are preset- and committee-dependent. Different BFV parameter sets or
`H/T` sizes compile to different VKs and therefore different `.sol` bytes.

The generator enforces this: both `--check` and `--write` refuse to run unless
`dist/circuits/<preset>/<committee>/.build-stamp.json` exists and reports the requested preset, and
`circuits/bin/.active-preset.json` matches the requested preset and committee. The stamps are
written by [`pnpm build:circuits --preset <preset> --committee <name>`](#circuit-builder) and record
which `(preset, committee)` produced the artifacts. If either dimension drifts, the generator
refuses with a clear fix recipe instead of silently producing the wrong `.sol`.

For non-canonical pairs, pass `--preset <name> --committee <name>`; the verifiers land under
`honk/<preset>/<committee>/` so the canonical `.sol` files committed to git are not clobbered.
`--check` compares that pair with its committed files. CI source builds compile/check the selected
default pair; releases require the complete supported matrix.

The script has two modes:

- **`--check` (used by test and CI flows)** — regenerate in memory and diff against the committed
  files. Exits non-zero on drift without touching the working tree.
  `tests/integration/lib/prebuild.sh`, `pnpm check:verifiers` in CI, and the pre-push hook invoke
  the script this way — so accidental drift between committed verifiers and current circuit VKs
  surfaces as a failure rather than a silent rewrite mid-test.
- **`--write` (default for manual runs)** — regenerate and overwrite the committed files. Use this
  when you intentionally bump the canonical-preset circuits or the Noir/bb toolchain.

### Usage

```bash
# Verify committed verifiers match current circuit VKs (CI/tests use this)
pnpm generate:verifiers --check

# Regenerate (default; equivalent to --write)
pnpm generate:verifiers

# Generate for non-canonical pairs
pnpm build:circuits --preset secure-8192 --committee minimum
pnpm generate:verifiers --preset secure-8192 --committee minimum --write

pnpm build:circuits --preset secure-8192 --committee small
pnpm generate:verifiers --preset secure-8192 --committee small --write

# Generate all circuits in a group, without the root alias's on-chain circuit filter
pnpm exec tsx scripts/circuits/verifiers.ts --group dkg
pnpm exec tsx scripts/circuits/verifiers.ts --group threshold

# Generate for specific circuit(s)
pnpm generate:verifiers --circuits pk
pnpm generate:verifiers --circuits dkg_aggregator,decryption_aggregator

# Clean existing verifier directory first (write mode only)
pnpm generate:verifiers --clean

# Preview what would be generated
pnpm generate:verifiers --dry-run

# Skip auto-compilation (requires pre-built circuits)
pnpm generate:verifiers --no-compile
```

### Isolated synchronized publication qualification

`E3_CUSTOM_BB=$(command -v bb) pnpm rust:test:sync-dkg:publication` prepares native DKG/C5 and
publication proofs, then checks the draft wrapper with solc 0.8.28 and Hardhat. It does not install,
stamp or publish artifacts or enable a registry route. The caller-authority limits are in
[proof contracts](../../docs/architecture/proof-statements.md#synchronized-c5publication-boundary).

On contract qualification failure the Rust test retains its temporary fixture and VKs. Retry only
that boundary with `pnpm test:sync-dkg:contract <retained-directory>/publication.json`; the
canonical renderer reads the fixture's explicit VK and writes `SynchronizedHonk.sol` beside it,
never over a committed verifier. The command requires pinned BB, solc 0.8.28 and workspace
dependencies, and propagates renderer/compiler/test failures. This temporary output is not a release
artifact.

### What it does

Automates the full pipeline from Noir circuits to on-chain Solidity verifiers:

1. **Discovers circuits** in `circuits/bin/{dkg,threshold,recursive_aggregation}/`
2. **Compiles circuits** with `nargo compile` (if not already compiled)
3. **Generates verification keys** using `bb write_vk -t evm`
4. **Generates Solidity verifiers** using `bb write_solidity_verifier`
5. **Post-processes** the generated Solidity:
   - Renames contract from `HonkVerifier` to descriptive name (e.g., `DkgAggregatorVerifier`,
     `DecryptionAggregatorVerifier`)
   - Replaces Apache-2.0 license header with LGPL-3.0-only
   - Runs `prettier-plugin-solidity` so on-disk format matches the rest of the repo (and so
     `--check` doesn't trip on whitespace differences vs. raw `bb` output)
6. **Outputs / verifies** at `packages/interfold-contracts/contracts/verifiers/bfv/honk/`:
   - In `--write` mode: overwrites the committed `.sol` files.
   - In `--check` mode: diffs the freshly generated content against the committed `.sol` and exits
     non-zero on any drift, printing the offending files and a fix recipe.

### When `--check` (or `--write`) fails

There are two distinct failure modes — the error output tells you which one:

**1. Target preset and committee not built** — the generator refuses up front because
`dist/circuits/<preset>/<committee>/.build-stamp.json` is missing or reports a different preset. The
committed verifier root is pinned to `insecure-64/minimum`; non-canonical pairs use their own
subdirectories under `honk/<preset>/<committee>/`.

To fix:

```bash
pnpm build:circuits --preset insecure-64 --committee minimum
# then retry the original command
```

**2. Drift between committed verifiers and current circuit VKs** — the canonical preset is built but
the bytes don't match. Typical causes:

- You ran `pnpm build:circuits` against a different Noir/bb version than the one that produced the
  committed verifiers (see `crates/zk/prover/versions.json` for the pinned versions).
- A circuit was changed without regenerating the committed Solidity files.

To fix:

1. Verify your `nargo` / `bb` versions match `crates/zk/prover/versions.json`.
2. Run `pnpm build:circuits --preset insecure-64 --committee minimum`.
3. Run `pnpm generate:verifiers --preset insecure-64 --committee minimum --write`.
4. Run the same build and generate commands for each non-canonical pair.
5. Commit the resulting diff under `packages/interfold-contracts/contracts/verifiers/bfv/honk/`.

### Options

The `generate:verifiers` script in package.json passes `--circuits` with the on-chain used list.

- `--check` - Verify committed verifiers match current VKs (no writes). Exits non-zero on drift.
- `--write` - Write/overwrite committed verifiers. Default when neither `--check` nor `--write` is
  passed.
- `--circuits <list>` - Circuit names, comma-separated. Omit to generate all.
- `--group <groups>` - Circuit groups (comma-separated: dkg,threshold,recursive_aggregation)
- `--clean` - Remove existing verifier directory before generating (write mode only)
- `--no-compile` - Don't compile circuits automatically (fail if not already compiled)
- `--no-clean-targets` - Don't delete nargo target dirs before generating verifiers
- `--dry-run` - Show what would be generated without doing anything
- `-h, --help` - Show help message

### Prerequisites

- `nargo` - Noir compiler ([install](https://noir-lang.org/docs/installation))
- `bb` - Barretenberg CLI for proof system operations

### Output Example

```
🔮 Generating Solidity verifiers from Noir circuits...

   Found 2 circuit(s)

   ✓ recursive_aggregation/dkg_aggregator → DkgAggregatorVerifier.sol
   ✓ recursive_aggregation/decryption_aggregator → DecryptionAggregatorVerifier.sol

✅ Generated 2 Solidity verifier(s) in:
   packages/interfold-contracts/contracts/verifiers/bfv/honk/
```

### Integration

Generated verifiers are automatically:

- Compiled with aggressive size optimization (`runs: 1` in Hardhat config)
- Deployed via `pnpm deploy` (integrated into main deployment flow)
- Saved to `deployed_contracts.json`
- Verified on block explorers via `pnpm verify:contracts`

### Notes

- Verifier contracts are large (~24KB) due to pairing cryptography
- Library linking (e.g., `ZKTranscriptLib`) is handled automatically during deployment
- Generated files are excluded from linting (`.solhintignore`)
