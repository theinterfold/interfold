# Commitment-bound x3 C6

The standalone Minimum leaves and the offline Micro and Small graphs use the normal synchronized
witness and public ABI with the
[x3 transcript](../../../docs/architecture/proof-statements.md#synchronized-prf-and-experimental-c6).
New synchronized selections use the x3 request identity for the selected degree. An archived pre-x3
`sync-secure-8192/minimum` proof still identifies its original transcript and verifier.

The [shared C6](../../lib/src/core/synchronized/threshold_decryption.nr) calls x3 directly on the
ciphertext commitment it has opened. The request builder copies that library and renders the
selected committee's configuration IDs; it does not replace any code. Historical artifact checksums
also cover Noir source text and debug metadata. Use the archived verifier keys for pre-x3 proofs.

## Disabled x3 request definitions

`sync-x3-secure-8192` and rehearsal-only `sync-x3-insecure-64` use statement version
`interfold-bfv-v5-sync-prf-commitment-x3-v1`. Each has a separate ID for Minimum, Micro, Small and
Medium. A [request pin record](request-pins/) binds one exact ID to both verifier graphs. C6 and the
signed-DKG key commitments compile in the request ID. A proof made with an offline definition cannot
be moved into the request namespace, even when it uses x3 and the same BFV tuple.
`pnpm check:crypto-bindings` compares each record's source digest and tool versions without
rebuilding keys.

To reproduce a record without generating a witness, proof or archive, use the pinned Nargo and bb:

```bash
export E3_CUSTOM_BB="$(command -v bb)" E3_ZK_PROVER_SKIP_FIXTURE_BUILD=1
export HARDWARE_CONCURRENCY=4 RAYON_NUM_THREADS=4 BB_MSM_LEGACY=1
cargo build --locked -p e3-zk-benchmarks --example sync_x3
size=micro
profile=sync-x3-insecure-64
python3 scripts/circuits/guard-proof-rss.py target/debug/examples/sync_x3 \
  --committee "$size" request-pins "$profile" "$size.json"
diff "circuits/experiments/sync-prf-x3/request-pins/insecure-64-$size.json" "$size.json"
```

The secure records are named `request-pins/<committee>.json`. Use `BB_MSM_LEGACY=1` for the secure
Small rebuild with bb 6.0.0. Minimum and Micro use the direct dealer tree; secure Small's signed
publication below verifies its grouped tree. No x3 pair is admitted or packaged. The sample rosters
below are fixtures; a request derives its designated owners from its own confirmed H-roster.
[#2597](https://github.com/theinterfold/interfold/issues/2597) tracks decryption under the same
published key and reuse of the designated contributions across takeover and reopen.

### Medium request keys

Medium has 45 parties, 34 confirmed dealers and 23 designated owners. Each dealer joins all 132
non-self C3 rows as eleven four-recipient groups. Native degree-64 reconstruction recovered `37`
from the lowest 23 owners of a non-prefix roster. The
[degree-64 Medium record](request-pins/insecure-64-medium.json) reproduces the original four pins
from the renamed sources. With Nargo `1.0.0-rc.3` and bb `6.0.0`, C6 measured 335,924 gates and the
recipient join measured 28,158,576. The signed-publication and decryption EVM outers measured
26,041,369 and 18,373,512 gates, respectively. Both outer VKs have `logN = 25`, the bb 6.0.0 limit.
No end-to-end request proof, actor run or on-chain plaintext was measured for either Medium pair.

Secure Medium has its own request ID, 256-bit key transport and a 145-bit C6 noise bound (146 bits
shifted). The first compile stopped at the 32 GiB guard. A later run at `76fa4138` under a 42 GiB
guard compiled and keyed the unchunked C6 (`logN = 25`); owner 0's 14,656-byte proof verified with
all 44 public fields. The [secure Medium record](request-pins/medium.json) binds that C6 key, C7, C5
and the signed-DKG tree to the same request ID. The
[key build on #2616](https://github.com/theinterfold/interfold/pull/2616) took 49m 40s under a 42
GiB guard, peaking at 38.72 GiB. It reproduced the archived C6 key byte for byte and used it to
verify the saved proof. Running `request-pins` by itself derives keys; it does not replay a proof.

The [v0.8.0 key rebuild](medium-request-keys.json) reproduced the request record byte for byte in
56m 12s at 32.78 GiB peak sampled RSS. The manifest records all eleven roles, distinguishing the DKG
and threshold `share_decryption` keys. The C6 checksum matches the historical receipt. The original
proof and public inputs were unavailable for another replay.

To repeat the key build, use the tool versions and environment above and run
`target/debug/examples/sync_x3 --committee medium request-pins sync-x3-secure-8192 medium.json`
under a 42 GiB process-tree limit. The example's 32 GiB guard is too low for this pair. Compare
`medium.json` with `request-pins/medium.json`; the builder prints each role's bb VK hash and the
SHA-256 of its VK bytes.

### Small signed-DKG publication

The following checks the grouped setup off-chain. `request-dkg` compiles the ten roles for the exact
Small request ID. The signed fixture verifies all 756 non-self C3 rows, the fourteen dealer and
fourteen recipient joins, C5 and the publication against the generated keys. Only public proofs,
signatures, commitments and verifier material are exported.

```bash
work="$(mktemp -d "$HOME/small-x3-dkg.XXXXXXXX")"
export E3_CUSTOM_BB="$(command -v bb)" E3_ZK_PROVER_SKIP_FIXTURE_BUILD=1
export HARDWARE_CONCURRENCY=4 RAYON_NUM_THREADS=4 BB_MSM_LEGACY=1
cargo build --locked --release -p e3-zk-benchmarks --example sync_x3
export E3_X3_DKG_ARTIFACTS="$work/keys" E3_SYNC_CANDIDATE_DKG_EXPORT="$work/proofs"
python3 scripts/circuits/guard-proof-rss.py target/release/examples/sync_x3 \
  --committee small request-dkg sync-x3-secure-8192 "$E3_X3_DKG_ARTIFACTS"
python3 scripts/circuits/guard-proof-rss.py cargo test --locked --release -p e3-trbfv \
  --test synchronized_dkg candidate::signed_publication_candidate -- --exact --ignored --nocapture
export E3_X3_DKG_REBUILD="$work/rebuild"
python3 scripts/circuits/guard-proof-rss.py target/release/examples/sync_x3 \
  --committee small request-dkg sync-x3-secure-8192 "$E3_X3_DKG_REBUILD"
cargo test --locked -p e3-zk-prover --lib small_publication_checks_installed_group_and_c5_keys -- --ignored
pnpm evm:build
pnpm -C packages/interfold-contracts exec hardhat --config hardhat.qualification.config.ts \
  test mocha --no-compile test/SynchronizedSmallX3Dkg.spec.ts
```

The default MSM in bb 6.0.0 hit its allocation assertion while proving secure Small C2 on macOS. The
alternative MSM selects another implementation in the same pinned binary. The replay uses the
independently rebuilt verifier and tree, the pinned solc 0.8.28, and the saved publication and
fourteen consents. It checks both the generated verifier and the production wrapper with its
compiled-in request pins. It requires no node store or live request and does not qualify decryption
under the published key.

## Minimum leaves

From the repository root with the pinned Nargo and bb:

```bash
pnpm test:sync-prf
export E3_CUSTOM_BB="$(command -v bb)" E3_ZK_PROVER_SKIP_FIXTURE_BUILD=1
cargo test --locked -p e3-trbfv --test synchronized_dkg x3_native_partials_match_c6_proofs -- --exact --ignored
```

The last command uses degree 8192 and the x3 Minimum request ID. It proves both designated owners,
then verifies each proof against an independently rebuilt x3 C6 key and checks rejection under the
archived pre-x3 key. The degree-64 test vectors are offline transcript comparisons.

## Offline Micro graph

Micro has nine parties. Its five designated decryptors (zero-based `[0,5,6,7,8]`) open shares of one
`Enc(19) + Enc(18)` ciphertext. `prove` renders both Micro profile modules in a private Noir
library: the outer reads the degree-64 module's `T` and C6 row width even for a secure proof.
`verify` starts with fresh sources and replays the seven exported proofs without witnesses. It
checks the ordered rows, all 50 plaintext coefficients, both outer child pins, and rejection of each
x3 C6 by the archived Micro key from [#2598](https://github.com/theinterfold/interfold/pull/2598).

With the pinned Nargo and bb, run from the repository root:

```bash
export E3_CUSTOM_BB="$(command -v bb)" E3_ZK_PROVER_SKIP_FIXTURE_BUILD=1
pnpm test:sync-prf --micro-x3  # compare every owner's entire mask at both degrees
cargo build --locked --release -p e3-zk-benchmarks --example sync_x3
export E3_SYNC_CANDIDATE_PROFILE=sync-x3-insecure-64  # or sync-x3-secure-8192
export E3_MICRO_X3_EXPORT="$PWD/micro-x3-$E3_SYNC_CANDIDATE_PROFILE"  # must be new
for action in prove verify; do
  python3 scripts/circuits/guard-proof-rss.py target/release/examples/sync_x3 \
    "$action" "$E3_SYNC_CANDIDATE_PROFILE" "$E3_MICRO_X3_EXPORT"
done
```

For an x3 export made before the request IDs existed, pass its original `sync-insecure-64` or
`sync-secure-8192` identity to `verify`. `prove` only accepts x3 request profiles. The export
contains public proofs, signals, sample commitments, the outer VK and `bb gates` output. Witness
time includes reading the compiled circuit and converting the prepared inputs; proving time measures
the BB adapter separately. Neither measures request latency.

To replay the public outer proof on an in-process EVM with solc 0.8.28:

```bash
pnpm exec tsx scripts/circuits/render-sync-honk.ts "$E3_MICRO_X3_EXPORT"
E3_X3_EXPORT="$E3_MICRO_X3_EXPORT" E3_SYNC_CANDIDATE_COMMITTEE=micro \
  pnpm -C packages/interfold-contracts exec hardhat --config hardhat.qualification.config.ts \
    test mocha --no-compile test/SynchronizedX3Decryption.spec.ts
```

The generated outer verifier is identical to the historical Micro outer. The x3 C6 pin is a
different **public input**. This standalone call does not authorize that pin for any request.

## Offline Small graph

Small uses 19 committee slots. All 14 dealers `[0,6,…,18]` contribute to the key for one
`Enc(19) + Enc(18)` ciphertext. A C6 opens that entire roster but evaluates masks only over the
designated ten `[0,6,…,14]`. C7 consumes ten 24-field rows and 50 plaintext coefficients; the outer
prepends two child VK hashes. The four remaining dealers do not produce decryption proofs.

```bash
export E3_CUSTOM_BB="$(command -v bb)" E3_ZK_PROVER_SKIP_FIXTURE_BUILD=1
pnpm test:sync-prf --small-x3
cargo build --locked --release -p e3-zk-benchmarks --example sync_x3
export E3_SYNC_CANDIDATE_COMMITTEE=small E3_SYNC_CANDIDATE_PROFILE=sync-x3-insecure-64  # or sync-x3-secure-8192
export E3_X3_EXPORT="$PWD/small-x3-$E3_SYNC_CANDIDATE_PROFILE"  # must be new
if [[ "$E3_SYNC_CANDIDATE_PROFILE" == sync-x3-secure-8192 ]]; then
  export BB_MSM_LEGACY=1
fi
for action in prove verify; do
  python3 scripts/circuits/guard-proof-rss.py target/release/examples/sync_x3 \
    --committee small "$action" "$E3_SYNC_CANDIDATE_PROFILE" "$E3_X3_EXPORT"
done
pnpm exec tsx scripts/circuits/render-sync-honk.ts "$E3_X3_EXPORT"
pnpm -C packages/interfold-contracts exec hardhat --config hardhat.qualification.config.ts \
  test mocha --no-compile test/SynchronizedX3Decryption.spec.ts
```

For secure Small, the default MSM in bb 6.0.0 hit an internal allocation bound while writing the C6
key. `BB_MSM_LEGACY=1` selects the
[alternate multi-scalar multiplication implementation in that binary](https://github.com/AztecProtocol/aztec-packages/blob/0219f11d8133970df3974fe5ae65e006bf8c193a/barretenberg/cpp/src/barretenberg/ecc/scalar_multiplication/README.md).
The C6 transcript and native shares still use x3.

`verify` independently rebuilds the x3 C6 and canonical C7 and outer, then replays all twelve
proofs. The
[historical degree-64 Small manifest](../../qualification/sync-insecure-64/small/manifest.json) pins
the legacy C6 used for rejection and the generic Small outer used at both degrees. Secure Small's
[legacy C6](https://github.com/theinterfold/interfold/pull/2598) needed 26 rounds; bb 6.0.0
supports 25. There is no same-profile legacy key or secure Small legacy decryption manifest. On a
secure replay the degree-64 Small legacy C6 is a **cross-profile** rejection control; the secure C7
pin comes from rebuilding the secure source. Current exports also check both child keys against the
selected x3 request record.
