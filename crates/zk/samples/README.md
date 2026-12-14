# e3-zk-samples

## Purpose

This unpublished crate supplies cryptographically valid artificial BFV data for tests and
development benchmarks. Its samples are not live application inputs.

Free functions under `dkg` and `threshold` construct keys, ciphertexts, shares, and plaintexts. They
return the production input types from `e3-zk-witness`. Configuration stays in `e3-zk-config`;
witness preparation, encoding, and commitments stay in `e3-zk-witness`.

Constructors reuse supplied parameters or circuit configurations. The share-encryption constructor
needs both threshold sharing parameters and DKG encryption parameters. C7 uses the supplied message
prefix width and verifies that threshold decryption recovers the encrypted sample message.

C6 retains the first `T+1` dealers for recipient zero; its public key includes all `N` dealers. C7
retains all `N` dealer contributions but collects only `T+1` reconstructing recipients. Each sample
call reuses share-management and noise setup. Each dealer receives fresh noise and Shamir
randomness. C2 uses `N` as its ciphertext count. C3 accepts an explicit count; C4/C6/C7 use the
preset's `z`, and C1 uses its configured bound.

All consumers use this package through `[dev-dependencies]`, with one exception: the unpublished
development benchmark crate `e3-zk-benchmarks` links it as a normal dependency because its
executable itself prepares the samples. `pnpm check:repository` enforces this boundary, including
renamed and target-specific dependencies, and allows that runtime use only for `e3-zk-benchmarks`.
No test-support feature exists in the production libraries.

`pnpm bench:circuits` sends these samples through production preparation, Noir execution, and proof
adapters. `--export-toml` writes debug ABI inputs inside the benchmark run directory. Static
configuration generation belongs to `pnpm build:circuits`.

### Synchronized PRF conformance and sizing

`pnpm test:sync-prf` checks each owner's Noir mask against `CommitmentX3` in the locked `fhe.rs`.
Cases include both historical mixed-modulus tails and non-prefix sets. The Medium differential
checks all 23 owners at degree 64 and at degree 8 with the secure CRT moduli and full-width keys;
the latter is a mask test, not a degree-8192 C6. Bare sizing names and their `x3-` spelling both use
x3. The fixture uses synthetic keys and an isolated Nargo package outside artifact discovery. To
measure a single owner's mask with real proving, run from the root:

```sh
probe=$(mktemp -d)/prf
cargo run --locked -p e3-zk-samples --example sync_prf -- insecure-minimum "$probe"
cd "$probe"
nargo execute
bb gates -b target/sync_prf_probe.json -t noir-recursive
bb write_vk -b target/sync_prf_probe.json -t noir-recursive -o target
time bb prove -b target/sync_prf_probe.json -w target/sync_prf_probe.gz -k target/vk -t noir-recursive -o target
bb verify -k target/vk -p target/proof -i target/public_inputs -t noir-recursive
```

`secure-minimum`, `secure-micro` and `secure-small` select degree-8192 threshold parameters with the
respective committee dimensions. These probes expose an expected _synthetic_ mask for equality
checking; they measure neither a C6 statement nor an admitted secure profile. Report gate count and
proving time separately from compilation, witness solving, VK generation and verification. The
[historical sizing results](../../../circuits/benchmarks/synchronized-prf.md) name the revision and
tools for the pre-x3 probe, including its 26-round secure Small result.

## Map and use

| Location                                     | Responsibility                                                |
| -------------------------------------------- | ------------------------------------------------------------- |
| [dkg/](src/dkg), [threshold/](src/threshold) | Artificial per-circuit inputs using production witness types. |
| [smudging.rs](src/smudging.rs)               | Shared sample noise setup.                                    |
| [lib.rs](src/lib.rs)                         | Sample module exports.                                        |

Add this unpublished crate as a dev-dependency, then call the family's constructor with the same
parameters/configuration that production preparation consumes. Keep generated secrets local.
Benchmarks are the explicit normal-dependency exception; runtime fallbacks must not create samples.

## Tests

Run `cargo test --locked -p e3-zk-samples` for constructor behavior and
`cargo test --locked -p e3-zk-witness` for sample-to-preparation coverage. Use
`pnpm check:repository` for dependency containment. Successful artificial preparation is not a proof
or a release qualification. [AGENTS.md](AGENTS.md) owns editing constraints.
