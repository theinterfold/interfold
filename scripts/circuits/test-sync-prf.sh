#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/../.."
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
if [[ $# == 0 ]]; then
  python3 circuits/experiments/sync-prf-x3/stage.py lib "$scratch/x3-lib"
  (cd "$scratch/x3-lib" && nargo fmt --check && nargo test core::synchronized::prf::x3)
  shapes=(x3-vector x3-vector-tail-one x3-vector-tail-two x3-vector-micro x3-vector-secure-moduli
          x3-vector-insecure-micro x3-vector-insecure-small x3-vector-insecure-medium x3-vector-secure-medium-moduli)
elif [[ $# == 1 && $1 == --micro-x3 ]]; then
  shapes=(x3-vector-insecure-micro x3-vector-secure-micro)
elif [[ $# == 1 && $1 == --small-x3 ]]; then
  shapes=(x3-vector-insecure-small x3-vector-secure-small)
elif [[ $# == 1 && $1 == --medium-x3 ]]; then
  shapes=(x3-vector-insecure-medium x3-vector-secure-medium-moduli)
else
  echo "Usage: $0 [--micro-x3|--small-x3|--medium-x3]" >&2
  exit 2
fi
for shape in "${shapes[@]}"; do
  cargo run --locked -p e3-zk-samples --example sync_prf -- "$shape" "$scratch/$shape"
  (
    cd "$scratch/$shape"
    for input in v*-owner*.toml; do
      echo "Checking native mask: $shape/$input"
      nargo execute -p "${input%.toml}"
    done
  )
done
