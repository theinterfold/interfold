#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-3.0-only
#
# Usage: scripts/circuits/pull-or-build.sh PRESET...
#
# Pull the published circuit archive that matches the checkout's VK catalogue. A checkout that
# changes the catalogue has no published archive yet. In that case only, build the Minimum pair of
# each PRESET from the checkout, in the given order. The last preset stays active in
# `circuits/bin`. Any other pull failure stops the script.
set -euo pipefail

ROOT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$ROOT_DIR"

if pull_log="$(pnpm store:circuits pull --compatible 2>&1)"; then
  printf '%s\n' "$pull_log"
  exit 0
fi
printf '%s\n' "$pull_log" >&2
if ! grep -q 'No published circuit artifacts match the checkout VK catalogue' <<<"$pull_log"; then
  exit 1
fi

echo "No published archive matches this VK catalogue; building the Minimum pairs from source: $*"
for preset in "$@"; do
  pnpm build:circuits --preset "$preset" --committee minimum
done
