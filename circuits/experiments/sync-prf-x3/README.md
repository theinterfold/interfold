# Commitment-bound x3 C6

The standalone Minimum leaves and the offline Micro graph use the normal synchronized witness and
public ABI with the
[x3 transcript](../../../docs/architecture/proof-statements.md#synchronized-prf-and-experimental-c6).
Existing requests and saved contributions use the legacy PRF.

The frozen artifact checksum includes Noir source text and debug metadata as well as ACIR. To keep
it reproducible, `stage.py` copies the canonical entry point and library to a new directory and
replaces just the C6 mask call there. The replacement consumes the ciphertext commitment already
checked by C6. Run `python3 stage.py sync-secure-8192 NEW_DIRECTORY` from this directory to inspect
or compile the secure Minimum leaf.

## Minimum leaves

From the repository root with the pinned Nargo and bb:

```bash
pnpm test:sync-prf
export E3_CUSTOM_BB="$(command -v bb)" E3_ZK_PROVER_SKIP_FIXTURE_BUILD=1
cargo test --locked -p e3-trbfv --test synchronized_dkg x3_native_partials_match_c6_proofs -- --exact --ignored
```

Set `E3_SYNC_SECURE_QUALIFICATION=1` on the last command for degree 8192; the default is 64. The
test uses synthetic encrypted inputs, proves both designated owners, then recompiles the
experimental and legacy C6s in separate temporary directories. The rebuilt x3 key must verify each
proof; the key matching the frozen Minimum pin must reject it.

## Offline Micro graph

Micro has nine parties. Its five designated decryptors (zero-based `[0,5,6,7,8]`) open shares of one
`Enc(19) + Enc(18)` ciphertext. `prove` renders both Micro profile modules in a private Noir
library: the outer reads the degree-64 module's `T` and C6 row width even for a secure proof.
`verify` starts with fresh sources and replays the seven exported proofs without witnesses. It
checks the ordered rows, all 50 plaintext coefficients, both outer child pins, and rejection of each
x3 C6 by the independently rebuilt legacy Micro key from
[#2598](https://github.com/theinterfold/interfold/pull/2598).

With the pinned Nargo and bb, run from the repository root:

```bash
export E3_CUSTOM_BB="$(command -v bb)" E3_ZK_PROVER_SKIP_FIXTURE_BUILD=1
pnpm test:sync-prf --micro-x3  # compare every owner's entire mask at both degrees
cargo build --locked --release -p e3-zk-benchmarks --example micro_x3
export E3_SYNC_CANDIDATE_PROFILE=sync-insecure-64  # or sync-secure-8192
export E3_MICRO_X3_EXPORT="$PWD/micro-x3-$E3_SYNC_CANDIDATE_PROFILE"  # must be new
for action in prove verify; do
  python3 scripts/circuits/guard-proof-rss.py target/release/examples/micro_x3 \
    "$action" "$E3_SYNC_CANDIDATE_PROFILE" "$E3_MICRO_X3_EXPORT"
done
```

The export contains public proofs, signals, sample commitments, the outer VK and `bb gates` output.
Witness time includes reading the compiled circuit and converting the prepared inputs; proving time
measures the BB adapter separately. Neither measures request latency.

To replay the public outer proof on an in-process EVM with solc 0.8.28:

```bash
pnpm exec tsx scripts/circuits/render-sync-honk.ts "$E3_MICRO_X3_EXPORT"
pnpm -C packages/interfold-contracts exec hardhat --config hardhat.qualification.config.ts \
  test mocha --no-compile test/SynchronizedMicroX3.spec.ts
```

The generated outer verifier is identical to the historical Micro outer. The x3 C6 pin is a
different **public input**. This standalone call does not authorize that pin for any request.
