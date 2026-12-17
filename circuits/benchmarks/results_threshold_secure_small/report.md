# Historical threshold BFV host measurements

On one Apple M4 Pro worker, preparing a C3 witness took **659 ms** in the pinned host. Using the
host's existing exact transform for the four products brought that to **81 ms**, with the same
coefficients, quotients and commitments. It also took more than twice as many allocation requests.
Converting the resulting witness to a JSON value took another **93 ms** in a separate measurement.

The [40 raw records](native.jsonl) come from isolated builds of [V1 `f9651a2`][v1] with its
[original lockfile][lock] and [fhe.rs `e454a38`][fork]. The current
[Rust benchmark](../../../crates/zk/benchmarks/README.md#threshold-bfv-host-work) uses the same
public fixture and checks its fingerprints. Linking the development benchmark crate changes the
dependency graph and can affect binary size, allocation sizes and timings. `exact`, internal
traces and commitment reuse below describe separate experiments on disposable builds.

The original driver, collector and independent arithmetic checks are in a local archive,
`plico-6-original.patch` (SHA-256
`447cffffe124840880662a163f2157ecac6bacca7b87d3fbfdd086fe69399eb6`), based on Plico
`2103926e46b3112058607940992cfc6b040903b0d51dc78253f1b3d6cbf13c11`. Reproducing the internal
traces, reuse experiments and process RSS measurements requires that archive. The Cargo benchmark
checks the pinned digests in memory and prints text. It does not regenerate the JSONL or rerun
the original export mutation tests.

## Original build record

- Apple M4 Pro, 14 CPU cores, 48 GiB RAM, macOS 27.2.1 (26B131), `aarch64-apple-darwin`, Python
  3.9.6. Rust `ed61e7d7e`, LLVM 21.1.2, Cargo `ea2d97820`, libprotoc 34.1. Release, frozen, empty
  `RUSTFLAGS`, no host CPU tuning or compiler wrapper. No core affinity.
- The original driver was a binary of `e3-zk-witness` in the archive. The fork used
  `experimental-mbfv` and the [native transform][ntt]. Both optional transform feature paths are
  disabled. The host uses `e3-safe` with `taceo-poseidon2` 0.2.1. The source review also covers the
  helpers; package names alone cannot establish provenance.
- 26 direct dependencies, 142 additional distinct packages, counting normal and build edges by
  package and version. [features.txt](features.txt) records the full tree including features.
  SHA-256 on this host: `febd78e2a80bd9572c45840713933d7dd52614b1cfc3c85636b1496c9a25d7cd`.
  `Cargo.lock`: `e6e0da5e84a434fe65b8418d0125d593e34c0299abd4c6828ac09879d5dd55ca`.
- With an empty target directory and populated source cache, `v1` took 14.128 s to compile and link,
  producing 2,392,016 bytes. `exact` took 3.869 s with dependencies already built, producing
  2,394,640 bytes. One observation each; only the first is a cold build. Sizes include the driver.
  Graph checks and instrumentation are outside these times. We collected `diagnostics` in a separate
  build, checking the same source files, lock and feature tree.

## What we checked

The fixture uses [secure-16384][profile] and [Small][small]: six ordered threshold primes (313-bit
product), plaintext 65,537; two transport primes (109-bit product), transport plaintext
4,503,599,637,200,897. There are 19 parties, degree 9, and 14 contributors in a full authorized
deal. This fixture generates **one** dealer's shares for all 19. It uses [V1 sample
settings][smudge] with 19 accepted participants, 5,000 inputs, depth 3 and λ = 45. The key and
opening examples use this single dealer's secret and noise. They do not measure assembling the
14-party aggregate.

The driver resets `StdRng` (locked `rand` 0.9.5) on each repetition. Seeds 1–5 select the secret,
both [share distributions][shares] including smudging, the ℓ-BFV key, relinearization key and
encryption respectively. Recipient `p` uses seed `100+p` for its transport key pair and
`1000+12p+2i+k` for [encryption and coins][coins] on limb `i` and kind `k` (key 0, noise 1). These
indices start at zero. The fork samples the keys, errors, shares and coins. Repetition measures
variation on a fixed input. Only one draw is represented.

Before collecting samples, we checked the serial V1 export with independent integer arithmetic and
required the same 52,342,153 bytes at both worker counts in both builds. SHA-256:
`fcdf2a3e62ed6ddbedd883ae05333c73a61f280864c611b0889a26face7d8cee`.

- Check scalar multiplication against wide integer remainder and the Shoup table against integer
  division. Multiply a dense polynomial by `X` through each transform. Check the shift and
  **negated** wrap as well as a round trip.
- Use integer arithmetic to interpolate at zero on coordinates `1,2,4,6,8,9,12,14,17,19`. Evaluate
  each basis polynomial once, then apply those weights to all 98,304 entries. Compare each recovered
  key coefficient to the original. Independently interpolate the ten partials, use direct CRT and
  exact C7 rounding on all 16,384 coefficients, and require `(2+3X)² = 4+12X+9X²`, including its
  zero tail.
- For one C3 row, bind the original share, recipient, limb and 2,048-coefficient chunk size. Check
  the [operand bounds][bounds], message, carry and both ciphertext components on both primes. For
  C6, check key, noise and partial against the native inputs, six full relations and six ascending
  50-coefficient prefixes. The witness stores full polynomials in descending order. For each signed
  product, translate to nonnegative digits, multiply packed integers, fold modulo `X¹⁶³⁸⁴ + 1` and
  undo the translation. The oracle rejects any ordinary product that could carry between 128-bit
  digits. Derive centered `d` and signed `r` from `d = value + qr`.
- Recompute all five host commitments and pin the serial values. Compare the combined operations'
  complete JSON values with the individual witnesses. Independently of encryption, derive all 216
  ordered pairs of commitments from the original keys and rows and check their SHA-256
  `b0aa00f49ad486fbeebf511017e562bbe7f7bd4631714fcbd7a212cc5dbfe17a`. The dealer checks this
  sequence and runs V1's integer assertions on every row. Only the first row gets the full
  independent C3 arithmetic check. Digest compatibility here uses the pinned host. Independent SAFE
  vectors remain a separate obligation.

The original checks rejected 32 mutations of the real export, including a quotient change that
leaves the residue untouched. The timed driver checks its retained first answers. Warm outputs go
through `black_box` and drop; the large exports and independent checks stay outside the timers.

## Reading the numbers

Use one pool of one or four workers, including nested work. In each process the first call retains
its output for checks or for the next operation. `ns` records that first time, then the warm
repetitions **including output destruction**. The first `parameters` call starts after process and
pool creation. Earlier operations may have populated caches by the time a later timer starts.

The V1 and exact suites run twice in opposite process order, with three warm calls per pass. The
reuse suite and the `roots` probes run once each with three warm calls per worker count. Times below
are warm median milliseconds; parentheses give median absolute deviation (MAD) where shown.
Throughput is `10⁹ / median_ns` operations per second at this concurrency. Serial V1 medians by pass
were 657.95 and 659.27 ms for C3, 1,575.24 and 1,579.93 ms for interpolation. Four-worker `split`
varied from 681.20 to 760.79 ms by pass. These two runs don't establish a regression threshold.

### Fork and setup

| Operation                                                |                 1 worker |                4 workers |
| -------------------------------------------------------- | -----------------------: | -----------------------: |
| Parameter pair, first call                               |                    42.21 |                    44.10 |
| Parameter pair, warm                                     |                    40.60 |                    42.83 |
| Six transform plans                                      |                    3.124 |                    3.315 |
| Six forward transforms / pointwise products / inverses   |    0.288 / 0.108 / 0.313 |    0.292 / 0.111 / 0.321 |
| Six in-place forward and inverse pairs                   |                    0.588 |                    0.592 |
| Barrett / Shoup preparation / Shoup, one limb            | 0.0165 / 0.1154 / 0.0096 | 0.0174 / 0.1302 / 0.0097 |
| Transport key pair                                       |                     1.22 |                     1.23 |
| ℓ-BFV public key / relinearization key from one secret   |            17.45 / 55.07 |            17.77 / 56.80 |
| Encrypt `2+3X` / square and [relinearize][rlk]           |             6.72 / 23.88 |             6.81 / 24.71 |
| Share key and fresh smudging noise (`split`)             |          1,772.91 (1.93) |           706.30 (27.11) |
| [Interpolate][interpolate] six key limbs to big integers |          1,577.58 (8.89) |            424.32 (3.62) |
| [Recover and decode][recover] ten native partials        |          1,589.77 (2.42) |            434.07 (1.46) |

This table uses the `v1` suite. Slashes separate independent probes. The three individual transform
stages each copy six rows. The in-place pair has no copy or pointwise work. All use the fork's
existing order; no root remapping occurs. [Scalar rows][scalar] each output 16,384 words. Prepared
Shoup multiplication borrows the table. The first square and relinearization took 71.33 / 74.05 ms
at one / four workers. The two recovery rows start with different data and return different
representations.

### Witnesses

`v1` executes the pinned [C3] and [C6] `Inputs::compute` unchanged. The two transport or six
threshold limbs still run through their original parallel iterators. `exact` changes just the
[quadratic multiplication][quadratic] in `product_for_fold` to the [existing exact helper's NTT
branch][exact] and aborts on fallback. It pads the already folded result back to `2n−1` coefficients
for the original additions, fold and signed division. The two builds share the same checks, packing,
commitments and cleanup. Credit that algorithm change once.

| Warm ms                |          V1 · 1 |     Exact · 1 |        V1 · 4 |     Exact · 4 |
| ---------------------- | --------------: | ------------: | ------------: | ------------: |
| C3 witness             |   659.26 (1.32) |  81.39 (0.28) | 363.00 (0.16) |  70.28 (0.40) |
| Encrypt row through C3 |          662.19 |         82.59 |        364.70 |         72.13 |
| C6 witness             | 1,163.10 (1.82) | 289.06 (0.69) | 563.21 (0.81) | 264.58 (1.50) |
| Partial through C6     |        1,164.07 |        290.28 |        564.82 |        267.15 |
| C3 JSON value          |           94.87 |         93.23 |         93.96 |         94.82 |
| C6 JSON value          |          203.77 |        205.87 |        210.03 |        211.27 |

The combined rows have their own timers. `encrypt_row` alone (1.62 ms serial) encodes the source,
encrypts and copies the key and coins into circuit data. `partial` alone (1.37 ms) copies synthetic
noise, transforms the key and computes the partial. `convert_c6` (0.39 ms) clones the ciphertext and
converts three native inputs to CRT polynomials. Both witness rows include the host's remaining
conversions and checks. `to_json` builds the prover's input value; it excludes text output, backend
ABI encoding and proving.

### What remains after multiplication?

The diagnostic builds used a disposable copy. `trace` times the statements in the exact path on one
worker. The `parts` records follow the first and combined witness calls in execution order. Each
array lists individual calls in order; `primes` and `fields` are counts, all other entries are
nanoseconds. Instrumentation changes instruction order and temporary lifetimes. Use the original
binaries for job times. `drop_factors` and SAFE `finish` isolate two cleanup steps. Other temporary
drops remain in the job times. A zero-duration `finish` is below the resolution of this probe; it
doesn't establish whether a compiler preserved a wipe.

The product trace separates the input bound and plan lookup, descending to ascending conversion,
conversion to auxiliary residues, two forward transforms, pointwise product, inverse, dropping the
transformed factors, signed CRT lift and reversal, fold, and exact subtraction and division. The
bound `n·max|a|·max|b|` needs at most 68 bits for the ternary C3 factor and 117 bits for C6's
centered threshold pair. Both fit the helper's two 62-bit primes. It chooses by inspecting the
coefficients and caches contexts. This experiment on public data cannot qualify that choice for
secrets. Each product makes one lookup. The first C3 call builds the shared auxiliary context on its
first lookup. Each product transforms both operands, including the repeated C3 factor, on both
primes. That gives 16 forward and 8 inverse prime transforms for C3, 24 and 12 for C6. The host runs
four or six exact divisions of a full polynomial, respectively.

For example, the first C3 bound check and plan lookup took 1.820 ms; the next three took 0.141–0.154
ms each. In that same trace, each pair of forward transforms took 0.185–0.193 ms, while lifting and
reversing each product took 2.890–3.011 ms. In the first C6 trace, packing the two ciphertext
components took 1.667 ms. Absorbing and squeezing them took 64.658 and 64.788 ms, followed by 0.009
ms for their parent. These are individual observations from the instrumented build.

| Host commitment          | Actual calls per witness and input lengths in fields | Serial V1 ms, including packing |
| ------------------------ | ---------------------------------------------------- | ------------------------------: |
| C3 transport PK          | 1 × 16,384                                           |                           39.90 |
| C3 message               | 8 × 519, then a 14-field parent                      |                           10.16 |
| C6 aggregate key / noise | 1 × 24,576 each                                      |                   60.46 / 60.31 |
| C6 ciphertext            | 2 × 24,576, then a 2-field parent                    |                          120.02 |

These are direct probes on the converted rows. The trace separates [packing], parent assembly, [tag
and sponge initialization][tag], absorb and squeeze, and finish. Each [host hash][hash] starts a new
transcript, including the parents formed from the actual children. C3 uses ten tags and C6 five. In
the raw arrays the C3 hashes are PK, chunks 0–7, root. C6 hashes are key, noise, ciphertext
components 0 and 1, parent. `pack` groups both PK components in a single interval and both
ciphertext components in a single interval. For each nonempty input of length `m` the [rate-three
sponge][sponge] makes `ceil(m/3)` permutations through the single squeeze. The lengths above imply
6,851 permutations for C3 and 32,769 for C6. The [C3 circuit][c3out] commits the ciphertext. The [C6
circuit][c6out] commits the native prefix; the host prepares it. Neither circuit runs here.

### Dealer and memory

The driver starts with the dealer secret, parameters, C3 configuration and 18 recipient keys. It
generates both sets of 19 shares, encrypts six key and six noise rows for each remote recipient and
computes 216 C3 witnesses. It streams one row at a time, keeping 216 pairs of commitments. Dealer
index 18 has local shares and no self-encryption. The matrices drop inside the timer. This measures
that bounded host job; it excludes C0–C2 proofs, local delivery, publication, persistence and
networking. The ordering and sink are choices of this driver. The upstream witness functions keep
their original schedules.

| 216-row dealer | First s | Warm s | Warm rows/s | Requests, millions | Requested GiB | Peak live MiB | RSS MiB |
| -------------- | ------: | -----: | ----------: | -----------------: | ------------: | ------------: | ------: |
| V1 · 1         |  146.03 | 144.70 |        1.49 |              99.39 |         13.76 |         100.2 |   147.7 |
| Exact · 1      |   19.16 |  19.31 |       11.18 |             212.65 |         17.45 |         101.9 |   147.4 |
| V1 · 4         |   79.60 |  80.03 |        2.70 |              99.39 |         13.76 |         107.4 |   166.2 |
| Exact · 4      |   16.01 |  15.89 |       13.59 |             212.65 |         17.45 |         109.2 |   154.6 |

Each dealer has **one first call and one warm call**. Each hashes 18 keys 12 times apiece and
computes 216 message trees: 2,160 SAFE calls. These observations show the cost of the repeated work.
They give no estimate of dealer dispersion. The warm run retains the first call's commitment pairs.

In the separate [heap build](../../../crates/zk/benchmarks/benches/threshold/heap.rs), one first
call per operation records
`[successful requests, requested bytes, live at entry, peak live, live at return]` across the pool.
Reallocation counts its full new request and adjusts live bytes by the size change. Peaks include
earlier retained results, scratch and copies. They exclude stacks, allocator overhead, transient
allocator-internal moves and foreign allocations. `rss_bytes` is the whole child's high-water mark
(`wait4`), including setup. Use the dedicated dealer process for dealer RSS. The table uses RSS from
the latency builds. The suite keeps many fixtures alive together.

| First call · 1 worker |  Requests | Requested MiB | Peak above entry MiB | Retained MiB |
| --------------------- | --------: | ------------: | -------------------: | -----------: |
| V1 interpolate        | 3,137,351 |        250.93 |                 3.00 |         3.00 |
| V1 recover and decode | 3,150,105 |        314.94 |                33.29 |         0.75 |
| V1 C3                 |   437,514 |         57.07 |                16.69 |         9.44 |
| Exact C3              |   962,622 |         77.95 |                18.45 |        11.20 |
| V1 C6                 | 1,180,066 |         99.01 |                24.25 |        19.51 |
| Exact C6              | 1,671,682 |        120.76 |                24.00 |        19.51 |
| C3 JSON, either build | 2,322,469 |        127.40 |                19.95 |        18.27 |
| C6 JSON, either build | 5,015,457 |        276.03 |                46.30 |        39.70 |

Retained bytes are live at return minus live at entry. The first exact C3 includes auxiliary plan
creation. The counters use atomics; discard all timings from that build. Normal Rust drops and the
reference's own clearing run in both builds. All driver copies and exports are public and may
persist. These runs give no evidence of complete secret erasure.

### Where reuse would be charged

The separate reuse experiment measured how much host work remains with prepared values on the same
immutable, synthetic input. It uses the exact helper throughout. All cases still produce the full
witness. For one C3 and one C6 it compares the prepared commitments and the full witness JSON to
fresh results. For each dealer variant, an untimed pass recomputes both commitments from **every
returned witness** and checks the ordered pairs against the original keys and messages. This catches
encrypting the next recipient's row while returning the saved root for the intended row. These
checks cannot establish a right to encrypt or open. Each opening replays public data.

The fresh rows here run in the same diagnostic binary as the reuse rows. Each witness time starts
with the stated inputs in hand. Earlier work has its own timer. The last column counts host SAFE
calls inside that timer.

| Warm median ms                               | 1 worker | 4 workers | Calls |
| -------------------------------------------- | -------: | --------: | ----: |
| Prepare one transport key and its commitment |    41.71 |     41.13 |     1 |
| C3, fresh                                    |    81.55 |     69.70 |    10 |
| C3 with prepared key                         |    40.01 |     27.82 |     9 |
| C3 with prepared key and C2 root             |    29.35 |     17.75 |     0 |
| Prepare both C4 commitments                  |   127.93 |    123.26 |     2 |
| Compute the output commitment                |   128.21 |    124.59 |     3 |
| C6, fresh                                    |   294.49 |    262.60 |     5 |
| C6 with C4 commitments                       |   176.86 |    139.09 |     3 |
| C6 with C4 and output commitments            |    48.86 |     17.39 |     0 |

- C0: converting and hashing 18 public keys in a separate batch took 770.74 / 214.85 ms with one /
  four workers. C2: producing the 216 tagged roots from the two sets of shares took 2,208.31 /
  587.67 ms (three warm samples each). `prepared` charges the 18 key preparations inside the dealer
  and still hashes each message during C3. `bound` also makes all 216 roots up front in the same
  pool and carries them into C3. Both retain copies of the converted keys and pay for owned witness
  copies. Each does 18 PK and 216 message commitments (1,962 SAFE calls). Moving a root earlier can
  change the schedule without saving a hash.
- C4: `c4_anchors` includes copying, reversing, centering and hashing both aggregate inputs.
  `check_output` converts and commits the two ciphertext components. Both costs sit outside a C6
  call that already has those values. The caller still owes any [guest evaluation][guest], receipt
  verification, exact-byte checks, admission and durable reservation. A restore needs the original
  authorization and fresh checks on the restored material.

These dealer timers include all preparation, the split and 216 encrypted witnesses. As above, each
has one first and one warm observation.

| 216-row dealer | First s | Warm s | Warm rows/s | Requests, millions | Requested GiB | Peak live MiB | RSS MiB |
| -------------- | ------: | -----: | ----------: | -----------------: | ------------: | ------------: | ------: |
| `prepared` · 1 |   11.61 |  11.53 |       18.74 |             212.65 |         17.13 |         137.9 |   191.0 |
| `bound` · 1    |   11.40 |  11.38 |       18.98 |             212.65 |         17.26 |         137.9 |   169.5 |
| `prepared` · 4 |    7.31 |   7.25 |       29.78 |             212.65 |         17.13 |         145.2 |   197.7 |
| `bound` · 4    |    5.64 |   5.62 |       38.44 |             212.65 |         17.26 |         145.2 |   193.2 |

With four workers, moving the roots into a parallel batch brought the observed warm time from 7.25
to 5.62 s. With one worker the times were close. Keeping the converted keys costs 2,097,376 live
bytes per recipient in `prepare_key`. Peak live memory for both four-worker schedules reached 145.2
MiB, compared with 109.2 MiB when the exact helper prepared keys afresh on each row.

### Unavailable comparisons

There are no measured rows for the real C0/C2/C4 proof flows, an authenticated 14-contributor setup,
verified output admission, restore, one-use persistence, prover ABI bytes, proof generation or
verification, or complete node memory. Browser WASM size and execution, OpenVM cycles and peak guest
memory, and cross-machine results also remain unmeasured. No speedup or release threshold applies to
these rows. There is no permutation change here. A comparison must hold the transcript, reuse policy
and worker count fixed.

[v1]: https://github.com/theinterfold/interfold/tree/f9651a2a8286e9f22043233615f53d39f5b93284
[lock]:
  https://github.com/theinterfold/interfold/blob/f9651a2a8286e9f22043233615f53d39f5b93284/Cargo.lock
[fork]: https://github.com/gnosisguild/fhe.rs/tree/e454a38f4425176ba828f46682bddf68d86ea45a
[ntt]:
  https://github.com/gnosisguild/fhe.rs/blob/e454a38f4425176ba828f46682bddf68d86ea45a/crates/fhe-math/src/ntt/native.rs#L60-L161
[scalar]:
  https://github.com/gnosisguild/fhe.rs/blob/e454a38f4425176ba828f46682bddf68d86ea45a/crates/fhe-math/src/zq/mod.rs#L131-L207
[bounds]:
  https://github.com/theinterfold/interfold/blob/f9651a2a8286e9f22043233615f53d39f5b93284/crates/zk/config/src/dkg/share_encryption.rs#L314-L369
[profile]:
  https://github.com/theinterfold/interfold/blob/f9651a2a8286e9f22043233615f53d39f5b93284/crates/bfv/params/src/constants.rs#L115-L139
[small]:
  https://github.com/theinterfold/interfold/blob/f9651a2a8286e9f22043233615f53d39f5b93284/crates/committee/src/lib.rs#L118-L122
[smudge]:
  https://github.com/theinterfold/interfold/blob/f9651a2a8286e9f22043233615f53d39f5b93284/crates/zk/samples/src/smudging.rs#L13-L36
[shares]:
  https://github.com/gnosisguild/fhe.rs/blob/e454a38f4425176ba828f46682bddf68d86ea45a/crates/fhe/src/trbfv/shares.rs#L118-L163
[coins]:
  https://github.com/gnosisguild/fhe.rs/blob/e454a38f4425176ba828f46682bddf68d86ea45a/crates/fhe/src/bfv/keys/public_key.rs#L170-L224
[rlk]:
  https://github.com/gnosisguild/fhe.rs/blob/e454a38f4425176ba828f46682bddf68d86ea45a/crates/fhe/src/lbfv/keys/relinearization_key.rs#L204-L251
[interpolate]:
  https://github.com/gnosisguild/fhe.rs/blob/e454a38f4425176ba828f46682bddf68d86ea45a/crates/fhe/src/trbfv/shamir.rs#L175
[recover]:
  https://github.com/gnosisguild/fhe.rs/blob/e454a38f4425176ba828f46682bddf68d86ea45a/crates/fhe/src/trbfv/ss/decryption.rs#L114-L224
[c3]:
  https://github.com/theinterfold/interfold/blob/f9651a2a8286e9f22043233615f53d39f5b93284/crates/zk/witness/src/dkg/share_encryption.rs#L90-L360
[c6]:
  https://github.com/theinterfold/interfold/blob/f9651a2a8286e9f22043233615f53d39f5b93284/crates/zk/witness/src/threshold/share_decryption.rs#L87-L230
[quadratic]:
  https://github.com/theinterfold/interfold/blob/f9651a2a8286e9f22043233615f53d39f5b93284/crates/polynomial/src/polynomial.rs#L77-L123
[exact]:
  https://github.com/theinterfold/interfold/blob/f9651a2a8286e9f22043233615f53d39f5b93284/crates/zk/witness/src/negacyclic.rs#L44-L133
[packing]:
  https://github.com/theinterfold/interfold/blob/f9651a2a8286e9f22043233615f53d39f5b93284/crates/zk/witness/src/packing.rs#L28-L95
[hash]:
  https://github.com/theinterfold/interfold/blob/f9651a2a8286e9f22043233615f53d39f5b93284/crates/zk/witness/src/commitments.rs#L270-L280
[tag]:
  https://github.com/theinterfold/interfold/blob/f9651a2a8286e9f22043233615f53d39f5b93284/crates/safe/src/lib.rs#L103-L122
[sponge]:
  https://github.com/theinterfold/interfold/blob/f9651a2a8286e9f22043233615f53d39f5b93284/crates/safe/src/lib.rs#L131-L241
[c3out]:
  https://github.com/theinterfold/interfold/blob/f9651a2a8286e9f22043233615f53d39f5b93284/circuits/lib/src/core/dkg/share_encryption.nr#L492-L510
[c6out]:
  https://github.com/theinterfold/interfold/blob/f9651a2a8286e9f22043233615f53d39f5b93284/circuits/lib/src/core/threshold/share_decryption.nr#L208-L239
[guest]:
  https://github.com/theinterfold/interfold/blob/f9651a2a8286e9f22043233615f53d39f5b93284/crates/program/compute-provider/src/secure_process.rs#L7-L18
