#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/../.."
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
python3 circuits/experiments/sync-prf-x3/stage.py lib "$scratch/x3-lib"
(cd "$scratch/x3-lib" && nargo fmt --check && nargo test core::synchronized::prf::x3)
for shape in vector vector-micro vector-secure-moduli \
             x3-vector x3-vector-tail-one x3-vector-tail-two x3-vector-micro x3-vector-secure-moduli; do
  cargo run --locked -p e3-zk-samples --example sync_prf -- "$shape" "$scratch/$shape"
  (
    cd "$scratch/$shape"
    for input in v*-owner*.toml; do
      echo "Checking native mask: $shape/$input"
      nargo execute -p "${input%.toml}"
    done
  )
done
