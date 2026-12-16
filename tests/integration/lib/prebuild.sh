#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/../../.." && pwd)"
INTEGRATION_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
INTEGRATION_NOIR="${INTEGRATION_DIR}/.interfold/noir"
VERSIONS_JSON="${ROOT_DIR}/crates/zk/prover/versions.json"

echo ""
echo "PREBUILDING BINARIES..."
echo ""
(cd "$ROOT_DIR" && cargo build --locked -p e3-tests --bin fake_encrypt --bin pack_e3_params)
echo ""
echo "FINISHED PREBUILDING BINARIES"
echo ""

if ! command -v jq >/dev/null 2>&1; then
  echo "jq is required to pin noir/version.json for integration ZK fixtures" >&2
  exit 1
fi
if ! command -v bb >/dev/null 2>&1; then
  echo "bb is required to build source-aligned integration circuits" >&2
  exit 1
fi

REQUIRED_BB="$(jq -r '.required_bb_version' "$VERSIONS_JSON")"
REQUIRED_CIRCUITS="$(jq -r '.required_circuits_version' "$VERSIONS_JSON")"
# Nodes treat a bb that reports another version as not installed and download the pinned one,
# which replaces this fixture's noir folder. Circuits built with another bb do not match either.
LOCAL_BB="$(bb --version)"
if [[ "$LOCAL_BB" != "$REQUIRED_BB" ]]; then
  echo "bb on PATH is ${LOCAL_BB}, integration fixtures need ${REQUIRED_BB} ($(command -v bb))" >&2
  exit 1
fi

# Match ZkConfig's pin for this build; the local fixture's digest is not a release pin.
install_pin="$(jq -r '.circuits_checksums[.required_circuits_version] // empty' "$VERSIONS_JSON")"
if [[ -n "${E3_CIRCUITS_ARCHIVE_SHA256:-}" ]]; then
  if [[ ! "$E3_CIRCUITS_ARCHIVE_SHA256" =~ ^[[:xdigit:]]{64}$ ]]; then
    echo "E3_CIRCUITS_ARCHIVE_SHA256 must be a SHA-256 digest" >&2
    exit 1
  fi
  prover_version="$(cd "$ROOT_DIR" && cargo metadata --locked --no-deps --format-version 1 |
    jq -er '.packages[] | select(.name == "e3-zk-prover") | .version')"
  if [[ "$prover_version" == "$REQUIRED_CIRCUITS" ]]; then
    install_pin="$(printf '%s' "$E3_CIRCUITS_ARCHIVE_SHA256" | tr '[:upper:]' '[:lower:]')"
  fi
fi

echo ""
echo "PREPARING ZK CIRCUITS..."
echo ""

presets=(insecure-64)
source_circuits="$ROOT_DIR/dist/circuits"
if [[ "${FULL_PROOF_AGGREGATION:-false}" == "true" ]]; then
  # `insecure-lbfv` feeds the l-BFV scenario leg (`trbfv_scenario_lbfv_insecure`).
  presets+=(secure-8192 insecure-lbfv)
  # Compatible pulls validate the published catalogue. A checkout that changes the VK catalogue has
  # no published archive yet, so it builds the integration pairs from its own sources instead.
  if ! pull_log="$(cd "$ROOT_DIR" && pnpm store:circuits pull --compatible 2>&1)"; then
    printf '%s\n' "$pull_log" >&2
    if ! grep -q 'No published circuit artifacts match the checkout VK catalogue' <<<"$pull_log"; then
      exit 1
    fi
    echo "No published archive matches this VK catalogue; building the integration pairs from source"
    # insecure-64 is built last, so `circuits/bin` holds the pair that the verifier check reads.
    for preset in secure-8192 insecure-lbfv insecure-64; do
      (cd "$ROOT_DIR" && pnpm build:circuits --preset "$preset" --committee minimum)
    done
  else
    printf '%s\n' "$pull_log"
  fi
  (cd "$ROOT_DIR" && pnpm build:circuits \
    --preset insecure-64 \
    --committee minimum \
    --hydrate-bin-only \
    --no-clean-targets)
  # `--check`: verify the committed Honk Solidity verifiers in
  # packages/interfold-contracts/contracts/verifiers/bfv/honk/ match the
  # freshly-built circuits' recursive VKs. Fails loudly on drift instead of
  # silently rewriting committed contracts mid-test. If this errors, run
  # `pnpm generate:verifiers --write` and commit the diff.
  (cd "$ROOT_DIR" && pnpm check:verifiers --no-compile --no-clean-targets)
else
  # Skipping aggregation changes execution, not installation: the node still checks a complete pair.
  # Let the builder reuse a source-matched pair without rebuilding over the checkout's dist tree.
  build_dir="$(mktemp -d "${TMPDIR:-/tmp}/interfold-prebuild.XXXXXXXX")"
  trap 'rm -rf "$build_dir"' EXIT
  if [[ -d "$source_circuits/insecure-64/minimum" ]]; then
    mkdir -p "$build_dir/insecure-64"
    cp -R "$source_circuits/insecure-64/minimum" "$build_dir/insecure-64/"
  fi
  source_circuits="$build_dir"
  (cd "$ROOT_DIR" && pnpm build:circuits --preset insecure-64 --committee minimum \
    --skip-if-built --output "$source_circuits")
fi

# Check the installer's inventory before replacing a previous fixture: the shared artifacts, plus
# the trBFV and l-BFV artifacts of the protocol paths each preset serves.
prover_dir="$ROOT_DIR/crates/zk/prover"
for preset in "${presets[@]}"; do
  inventories=("$prover_dir/required-artifacts.json")
  for path in $(jq -er --arg preset "$preset" '.[$preset][]' "$prover_dir/preset-protocol-paths.json"); do
    inventories+=("$prover_dir/required-artifacts-$path.json")
  done
  while IFS= read -r artifact; do
    if [[ ! -f "$source_circuits/$preset/minimum/$artifact" ]]; then
      echo "missing required integration circuit: $preset/minimum/$artifact" >&2
      exit 1
    fi
  done < <(jq -er '.[]' "${inventories[@]}")
done

rm -rf "${INTEGRATION_NOIR}/circuits"
mkdir -p "${INTEGRATION_NOIR}/bin"
for preset in "${presets[@]}"; do
  mkdir -p "${INTEGRATION_NOIR}/circuits/$preset"
  cp -R "$source_circuits/$preset/minimum" "${INTEGRATION_NOIR}/circuits/$preset/"
done

source "$SCRIPT_DIR/utils.sh"
(cd "$ROOT_DIR" && pnpm store:circuits checksums --dir "${INTEGRATION_NOIR}/circuits")

jq -e --arg bb "$REQUIRED_BB" --arg circuits "$REQUIRED_CIRCUITS" --arg pin "$install_pin" --args '
  if (.files | length) == 0 then error("empty integration circuit inventory") else
    {bb_version: $bb, circuits_version: $circuits,
     circuits_configurations: ($ARGS.positional | map([., "minimum"])),
     circuits: (.files | with_entries(.value = {file: .key, checksum: .value}))}
    + (if $pin == "" then {} else {circuits_install_pin: $pin} end)
  end' "${presets[@]}" < "${INTEGRATION_NOIR}/circuits/checksums.json" \
  > "${INTEGRATION_NOIR}/version.json"
cp "$(command -v bb)" "${INTEGRATION_NOIR}/bin/bb"
chmod +x "${INTEGRATION_NOIR}/bin/bb"

# The upgrade reset scenario keeps this output for the candidate. The stamp lets it refuse a noir
# folder that a released binary's setup replaced.
noir_digest "$INTEGRATION_NOIR" >"${INTEGRATION_DIR}/.interfold/prebuild-noir.sha256"

echo "Staged source-aligned integration circuits under ${INTEGRATION_NOIR}/circuits"
echo "Pinned noir version.json (bb=${REQUIRED_BB}, circuits=${REQUIRED_CIRCUITS})"
echo ""
echo "FINISHED BUILDING SOURCE-ALIGNED ZK CIRCUITS"
echo ""
