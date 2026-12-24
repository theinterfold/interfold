# Cryptographic proof contracts

Owners: [Noir library](../../circuits/lib/src/),
[recursive circuits](../../circuits/bin/recursive_aggregation/),
[Chonk circuits](../../circuits/bin/chonk/), [Rust configuration](../../crates/zk/config/) and
[witness preparation](../../crates/zk/witness/), and
[BFV wrappers](../../packages/interfold-contracts/contracts/verifiers/). These constraints survive
implementation refactors. A passing witness is not a soundness argument, and a code citation or
audit remediation is not completeness evidence.

## Statement chain

| Proof   | Statement                                                                                                                                                                                 |
| ------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| C0      | BFV share-encryption public key is committed, and every coefficient is centred modulo its `q_i`. Key generation is deliberately not proven; see the note below.                           |
| C1      | Threshold public share derives from SK; integer smudging bound is enforced; output commits to SK, PK, and ESM residues.                                                                   |
| C2a/C2b | Correct Shamir splitting of SK/ESM, linked to C1 secrets. Proven as a chunk chain whose final proof keeps C2's commitments.                                                               |
| C3a/C3b | Correct recipient encryption of those shares under the C0 key, linked to C2 messages.                                                                                                     |
| C4a/C4b | The H selected received shares open their C2 commitments and form the normalized summed SK/ESM anchors. Proven one CRT limb per proof under a final proof that keeps C4's commitment.     |
| C5      | Aggregate PK derives from exactly the H canonical dealer shares.                                                                                                                          |
| C6      | The decryption share derives from the anchored SK/ESM and ciphertext, in one canonical E3 domain. Full `d` enters Fiat-Shamir; the C7-facing commitment binds the configured native tail. |
| C7      | Exactly T+1 distinct ordered shares reconstruct every claimed message coefficient, including zeros.                                                                                       |

This table names the trBFV chain. l-BFV has no C1/C5: PK/RLK row generation and aggregation replace
them, linked to C2a's secret root, and C2b chunk leaves prove their own lifted ESM bound.
[DKG](dkg.md#l-bfv-generation-collection-and-publication) describes the V2 chain and key envelope.
**C0 does not prove key generation.** A party can publish a bounded key it holds no secret for, such
as a copy of another party's key or zero. That key only receives the shares dealt to its owner:
dealers draw fresh encryption randomness per recipient and limb, C4 aggregates plaintext shares
pinned to C2 commitments rather than decrypting in-circuit, and accusations come only from failed
proofs or cross-proof commitment mismatches, never from a recipient failing to decrypt. A bad key
therefore exposes or loses only its owner's shares, which a corrupt party could publish or withhold
anyway. If encryption randomness is ever shared across recipients or recipients can blame dealers
for undecryptable shares, C0 must prove `pk0 = -pk1 * s + e` with `s` and `e` bounded as key
generation samples them; the equation alone holds for `s = 0`, `e = pk0`.

[DKG](dkg.md) defines identities, multiplicity, and roster links;
[threshold decryption](threshold-decryption.md) defines the domain and final verifier checks. Both
final verifiers are mandatory. The runtime `skip_proof_aggregation` setting works only with
`test-only-skip-proof-aggregation`; production rejects it. Test placeholders retain roster/domain
fields but production verifiers reject their proof bytes. There is no request-level bypass.

The table above describes the admitted SS chain. The isolated synchronized leaves below do not
replace its statements or authorize synchronized execution.

The release workflow puts the proof-skip feature only in
`interfold-test-only-skip-proof-aggregation-linux-x86_64`. Every release archive checks its compiled
`rev --features` against its declared build features. The install script and `interfold update`
select normal platform archives, never the test-only archive. It is for tests/CI, not production.

## Integer constraints inside a field

A relation `lifted = residue + quotient * q` alone binds nothing: q is invertible in the proof
field. Bound the lifted integer, residues, quotients, and all other operands so their sum cannot
wrap the field. Put bounds on the quantity they describe, not a representation with a smaller range.

C1's smudging bound belongs on `e_sm_lifted`; on secure presets it exceeds every CRT prime, so
checking each residue against it is vacuous. Residues use `(q_i-1)/2`; quotients also have bounds.
C1 commits to the residues C2b splits, not the lift. The shared `PK_GENERATION_BIT_E_SM` and
`SHARE_COMPUTATION_E_SM_BIT_SECRET` use the same modulus width. A per-residue bound cannot replace
the lifted integer check (IF-005), even if an optimization branch predates that repair.

ct0 and C3 use `e0` directly in the reduced identity, with bounded reduction quotients and operands.
DKG `error1_variance <= 16` keeps `e0_bound = 2 * variance` (20 for both presets) below every
`q_i/2`; witness generation asserts this. Raising it enters a different uniform-sampler bound and
requires reconsidering the assumption. C3 and user-data-encryption `k1` are non-centered `[0,t-1]`
residues; Rust witnesses, Noir equations, and asymmetric quotient bounds must agree. The workspace
pins fhe.rs v0.8.0, with separate native decryption paths for SS and synchronized requests. Do not
substitute synchronized partials or local noise for the SS statement. The additive smudging contract
is `2^(lambda+1) * degree * B_C`, with preset/committee-specific bounds generated from the matching
Rust sampler. The preset search (`crates/bfv/params/src/search`) sizes `q` with the same smudging
bound and, for `b == 20`, `b_chi == 1`, and tabulated `d`, a lattice-estimator 128-bit ceiling
(`search::security`). Other inputs use the formula fallback and print a warning; see
[`crates/bfv/params/README.md`](../../crates/bfv/params/README.md) for the limitation;
`search_reproduces_secure_presets` and `search_reproduces_insecure_presets` keep its moduli,
plaintext moduli, and `ERROR1_VARIANCE` equal to the preset constants.

Every prover-chosen modular quotient needs a bound. Division/rounding are verified with a quotient
bound plus the unique remainder interval, not trusted because a hint computed them. In particular:

- `ModU64::div_mod` must check `result * divisor == dividend (mod modulus)` (IF-001).
- `ModU128::reduce_mod` does **not** constrain the quotient and so does not pin a prover-controlled
  remainder. It currently serves constant-only `bin/config`; `Polynomial::eval_mod` has no callers.
  Use `reduce_mod_bounded`/`inv_mod_bounded` for witness inputs, or repair and propagate bit widths
  through the primitive's arithmetic first. A remainder interval alone is insufficient.
- C7 derives u through bounded interpolation and Garner reconstruction, not witnessed `u_global` or
  CRT quotients. Its inverse and reduction hints are bounded. `rounded_decode` constrains quotient
  and remainder and compares every message coefficient (IF-002/IF-012). Every input to those helpers
  needs a quotient under `BIT_K` or valid inputs cannot be proven: the Lagrange products are reduced
  after every factor, so each quotient stays below the largest party id. Unreduced, the product of
  the other ids reaches `n!/(n-T)!` (about 2^35 at 19 parties).
- The C7 rounded decode `round(t*u/Q)` with t mapped to zero must remain equivalent to the modular
  reference decode `-Q^-1 * (t*u mod Q) mod t`. Keep the boundary assertions; historical exhaustive
  comparison across 44 parameter pairs is evidence for that reformulation, not every future tuple.

Reducing identities modulo `X^N+1` deletes the cyclotomic quotient; it does not delete the need for
real integer bounds. `negacyclic_kernel` evaluates the reduced product at one point without
witnessing the product. Bounds may transfer through an injective opening rather than be repeated.
C4's centered reduction uses one bounded division and a q-wide centered interval, with carry bounded
by H (`AGGREGATION_BIT_CARRY = 8`, H < 256). It avoids assumptions that all moduli straddle the same
power of two. C5's sum quotient uses `SUM_BIT_CARRY = 8` with H <= 128; its aggregate key still
needs an explicit bound.

When every other operand of an identity is exactly bounded, the integer identity already fixes its
quotient; the quotient's bound only has to rule out wraparound. C1's `r` and `e_sm` CRT quotients,
C6's `r`, and the user-encryption legs' `r` use the window `[-2^BIT, 2^BIT)`, one assert per
coefficient. Their generated bound arrays then only document the honest range, and `bin/config`
checks that each `BIT` covers its array. Bound-1 witnesses (C1 `sk`, C3 and user-encryption `u`) use
`c^3 = c`.

## Synchronized PRF and experimental C6

Both secure and rehearsal C6 use the
[x3 gadget](../../circuits/lib/src/core/synchronized/prf/x3.nr). `pnpm test:sync-prf` compares
individual owners' masks to `CommitmentX3` in the locked fhe.rs. Directed keys come from the
authenticated bundle and map from 32 little-endian bytes to the BN254 scalar field. In the
[x3 transcript](../../circuits/experiments/sync-prf-x3/README.md), `ctx-cmt` absorbs
`[|S|, S..., 0, 2, L, N, ciphertext_commitment]` with sorted one-based owners after C6 opens the
commitment to both components. `eval-x3` squeezes `ceil(N/3)` fields per CRT limb and writes their
low base-q digits in ascending coefficient order. A group never crosses a limb boundary. For a full
group, the circuit bounds the three digits and the high quotient and enforces
`high*q³ + r2*q² + r1*q + r0 <= p-1` before accepting the field equality. Each tail digit uses
canonical division. Directed outputs accumulate before one bounded reduction per coefficient.

The [archived pre-x3 proofs](../../circuits/qualification/README.md) instead used `ctx`/`eval` with
native coefficient rows and one squeezed field per coefficient. Switching to x3 changes each owner's
mask and the C6 VK. Only the fixed-set sizes retain the original public ABI. The disabled
`sync-x3-secure-8192` and `sync-x3-insecure-64` definitions select x3 by the request's full
configuration ID. The decryption wrapper selects both the C6 and C7 pins by that ID. C6 binds the ID
in its compiled statement; C7 does not use it and can share a VK across configuration IDs. Archived
proofs keep their original suite and pins; retired profiles cannot generate new shares. Activation
requires review of the mapping bias across all outputs and queries: for a full group, `m = q³`,
`r = p mod m`, and the distance from uniform is `r(m-r)/(p*m)` for a uniform squeezed field. For the
three secure threshold moduli in order, this is about 2^-79.20, 2^-79.63 and 2^-79.45. At degree
8192 each limb uses 2730 full groups and a two-digit tail (`m = q²`). Summing the distances over all
three limbs gives a mapping-bias bound of about 2^-66.42 per directed key evaluation. The `S = T+1`
designated owners use `S(S-1)` distinct directed keys: 2, 20, 90 and 506 for Minimum through Medium.
The corresponding per-request bounds are about 2^-65.4, 2^-62.1, 2^-59.9 and 2^-57.4. These are
bounds on the digit mapping under uniform squeezes, not security estimates for the entire PRF. They
assume **one ciphertext and one designated set per DKG key**, including across restart or takeover.
Replaying a saved contribution for the same ciphertext and designated owners is not a new query.
Changing the decryptor set is a new query, as is changing the ciphertext; either requires a separate
bound. Cancellation of final shares cannot establish individual-mask parity.

For [owner replacement](threshold-decryption.md#replacing-designated-owners), count **every**
authorized set, even if no valid proof reaches the chain. An owner that withholds its bundle can
combine its own share with the other releases and privately finish that attempt. The
[smudging review](https://github.com/theinterfold/interfold/issues/2462#issuecomment-7293015073)
allows `k` attempts with independent noise per owner per attempt and one draw per slot. For the
reviewed secure additive setting (at most 100,000 inputs), its bound is `k · 2^-45`; the five and
twelve attempt caps give about 42.7 and 41.4 bits respectively. Reconstruction uses the noise of one
complete set only. No extra ciphertext or repeated set is covered.

Separately, the sorted set changes the x3 context. Count a directed key once per distinct set using
it, including overlapping rosters. At the caps, Small uses at most `5 × 10 × 9 = 450` directed
evaluations and Medium `12 × 23 × 22 = 6072`. Under the same uniform-squeeze assumption, the sum of
the per-evaluation digit-mapping bounds is at most about `450 · 2^-66.42` and `6072 · 2^-66.42`,
respectively. These are conditional accounting limits. They do not establish the PRF assumption for
adaptive set selection, fresh directed keys across DKGs, or agreement across forks. The
multi-attempt x3 argument and finality model still require independent review.

Full-field quotient hints must reconstruct an integer in `[0, p-1]`, not just the same scalar-field
value. At the maximal quotient, the remainder must also be at most `(p-1) % q`; ordinary quotient
and remainder ranges alone would admit an alias offset by p. Deferring per-peer mask reductions must
retain accumulator and final-quotient bounds. Neither optimization changes the PRF transcript.

This PRF context does not authenticate the Interfold E3 or DKG key provenance. For secure Minimum
the request and signed registry authority bind the configuration, committee and both proof graphs.
The [offline graphs](../../circuits/experiments/sync-prf-x3/README.md#offline-small-graph) check
five, ten and 23 C6 proofs for Micro, Small and Medium respectively, their C7 rows and the
EVM-target outer against a locally generated key. Each Small row still opens all 14 dealer IDs; ten
decrypt. Both child pins are checked against separately built keys. The offline checks do not bind
the graph to a signed key publication or a mined request, or qualify repeated decryption.

The disabled
[`sync-x3-insecure-64/minimum` C6](../../circuits/bin/synchronized/threshold/share_decryption/src/main.nr)
opens the full C4 SK and bidirectional H-wide bundle. It derives the one-based PRF/Shamir set from
the first T+1 rows of the public, strictly ordered zero-based H roster. Only a designated owner may
contribute. C6 opens both components of the level-zero ciphertext and directly checks every native
coefficient of `d = λ · c1 · sk + e + mask` in the negacyclic ring. The direct product and integer
widths are for degree 64 only. One bounded integer per coefficient supplies the same noise across
every CRT limb. Its bound comes from the profile's native noise calculator; this does not prove how
or when the host sampled it.

The fixed-set public fields are
`(setup[2], owner, roster[H], E3 decryption domain[2], aggregate SK, key bundle, ciphertext)`
followed by `(d commitment, c0 component commitment)`. The new `d` anchor covers **all** native
ascending coefficients, not the SS prefix. The c0 anchor is the component hash already inside the
ciphertext commitment, in centered descending order.

For Small and Medium x3, `interfold-bfv-v5-sync-prf-commitment-x3-masked-v2` inserts one public
`designated_mask` after the ciphertext commitment and before the two outputs. This also applies to
attempt zero. Bits at positions H and above must be zero and exactly T+1 bits must be set. C6
selects owners in increasing roster position, checks membership and derives the one-based
coordinates from the selected **party IDs**. C7 requires that mask and those owners in order in its
full C6 rows. The recursive proof binds these wider rows. The wrapper matches every selected SK and
key bundle to its H position and accepts only the implicit prefix or a registry-authorized mask for
this E3. Permanent removal makes the mask unique in the confirmed history; the attempt number is
explicit in signatures and local allocation bindings, and implicit in the proof via that mask.

The synchronized
[Minimum C7](../../circuits/bin/synchronized/threshold/decrypted_shares_aggregation/src/main.nr)
exposes exactly T+1 **complete C6 public rows**, in order, followed by the published native
plaintext coefficients. Row `i` must belong to `roster[i]`; setup, full H roster, E3 domain,
ciphertext and c0 must match across rows. Each raw share opens its own C6 `d` commitment; the single
c0 opens the common component commitment. C7 sums native residues with c0 once, then uses the
existing Garner reconstruction and rounded decode. All coefficients enter the openings even though
only the protocol's plaintext prefix is published.

`pnpm rust:test:sync-dkg:proofs` includes a real native C4/C6/C7 case. It compares the C7 public
prefix byte-for-byte to independently verified C6 proofs and rejects a substitution from another
independently proved set on the same ciphertext.

The isolated
[Minimum decryption aggregator](../../circuits/bin/synchronized/recursive_aggregation/decryption_aggregator/src/main.nr)
directly verifies both designated C6 proofs and the C7 proof. Each `noir-recursive` ZK leaf is
verified against its slice of one public C7 statement; there is no separately supplied copy of the
C6 rows. The two public child-key pins use bb's Poseidon2 hash of the actual VK fields. The final
`evm` proof exposes `(C6 VK hash, C7 VK hash, complete C7 statement)`. These are the only
descendants: this definition uses neither the SS sequential fold nor any SS VK.

The [native verifier](../../crates/zk/prover/src/synchronized/decryption.rs) compares both pins with
local synchronized artifacts; it checks the roster, setup, domain, ciphertext, designated SK/bundle
anchors and plaintext against independent expectations before verifying the outer proof. A generated
Honk verifier alone authenticates no chain state. The isolated
[synchronized Solidity wrapper](../../packages/interfold-contracts/contracts/verifiers/bfv/SynchronizedDecryptionVerifier.sol)
selects both child VK hashes and the row dimensions by its immutable configuration ID. It requires
that ID on the v1 authority and resolves the published committee hash from its fixed registry by E3
ID. It checks every designated row against the published setup, roster and SK/bundle columns, and
checks the lifecycle-supplied domain, SAFE ciphertext commitment and hash of the 400-byte
little-endian plaintext. The recursive proof authenticates the share and `c0` openings. The
historical Minimum rehearsal froze its wrapper at request creation on a private deployment.

At `sync-insecure-64/minimum`, bb 6.0.0 measured 2,242,265 gates for the outer circuit. Its
generated Solidity verifier (solc 0.8.28) accepted the real 76-field statement and rejected a
changed plaintext coefficient. This measurement covers the archived degree-64 definition only. The
current ignored `threshold_decryption::` test uses secure x3 Minimum.

The
[secure Minimum C6](../../circuits/bin/synchronized_secure/threshold/share_decryption/src/main.nr)
uses the same public contract, with 256-bit directed keys and degree-8192 threshold parameters. Its
private product is the centered negacyclic `c1 * sk` in descending coefficient order. C6 absorbs the
profile, a separate product tag, the checked SK and `c1` commitments and **all** product fields
before deriving its evaluation point. Each limb must match the negacyclic kernel at that point. This
probabilistic polynomial identity replaces the degree-64 quadratic loop; it does not replace any PRF
evaluation or per-coefficient noise/share check. Signed local noise uses one field per coefficient
(`0 <= shifted <= 2B`), not a `u64` or independent CRT draws. For the fixed parameters,
`N*q^3 + B + 2q` and the signed quotient times `q` both fit below the scalar modulus. The private
evaluation challenge and integer argument require independent cryptographic review. Secure C7 shares
the same sum/decode implementation. A common outer verifier shape does not imply interchangeable
child VK pins. Both profiles use the
[same C6 opening checks](../../circuits/lib/src/core/synchronized/threshold_decryption.nr) before
their respective product and noise constraints. `CircuitName::DecryptionAggregator` alone does not
distinguish this layout from SS: dispatch on the authenticated profile and committee before decoding
the public statement or choosing keys.

### Synchronized DKG leaves

The two synchronized Minimum profiles use the same C0–C5 and draft setup/publication statements.
`sync-sources` generates the secure DKG entrypoints from the degree-64 statements with the secure
threshold and transport configuration. C0 and C3 reuse the SS arithmetic with the separate transport
parameters. C1 proves a bounded threshold-key contribution without SS's dealt smudging branch. C2
proves the existing degree-T sharing relation, then commits the native packed messages and an N-wide
outgoing-key root. C4 opens those packed messages, extracts incoming keys, and commits the centered
sum of unpacked SK residues plus a bidirectional H-wide key bundle. **C4 does not prove a BFV
decryption equation.**

Public fields flatten in declaration order; return values follow inputs:

| Leaf | Public inputs                                                                                                  | Public outputs                                               |
| ---- | -------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------ |
| C0   | none                                                                                                           | transport PK commitment                                      |
| C1   | setup binding `[2]`, zero-based dealer                                                                         | SK, threshold PK commitments                                 |
| C2   | setup binding `[2]`, dealer, expected SK commitment                                                            | packed message commitments `[N][L_threshold]`, outgoing root |
| C3   | expected transport PK, packed message commitments                                                              | ciphertext commitment                                        |
| C4   | setup binding `[2]`, recipient, dealer IDs `[H]`, expected outgoing root, expected messages `[H][L_threshold]` | aggregate SK, key-bundle commitments                         |

The profile ID is the profile/committee crypto-config ID split into high/low 128-bit big-endian
limbs, compiled into these packages. `SetupBinding = [u128; 2]` is an opaque **caller-supplied**
context: the leaves only bound it, not derive or authenticate it. The draft `interfold:sync-dkg:v1`
SAFE domain uses a leading absorbed role (directed key 1, outgoing root 2, bundle 3, C1 challenge 4,
dealer batch 5). Key commitments absorb all 32 bytes as separate fields, not the PRF's lossy
key-to-field map. Directed keys bind profile, context, N, key width, dealer and recipient. The root
orders all N recipients. The bundle binds its owner, aggregate SK, exact sorted H dealer IDs and
both key directions for each; outgoing keys are indexed by full-committee ID, not roster position.
Own incoming/outgoing keys must agree. H is not trimmed to the designated T+1 set. The generic C4
opening supports H≤N, while the current recursive joins require H<N. The supported profile fixes N=3
and H=2; H=N is not an admitted configuration. Broadening that boundary requires new recursive and
publication qualification, not just the generic C4 constraint.

Before runtime use, reviewed recursive joins must authenticate the canonical E3-derived context and
H-roster, connect C1's SK to C2, C2's exact recipient/CRT message to C3 and C4, C3's key to C0 and
ciphertext to the signed transport, and the owner's C2 outgoing root to C4. C6 must open the same
aggregate SK and bundle. A consistent context/dealer substitution can produce a valid isolated leaf
with different public fields/outputs; it is not evidence of authentication. Canonical context
derivation now has a [draft native owner](dkg.md#exchange-and-verification-boundaries), and keyshare
checks signed transport and complete C2-batch openings. The draft joins below add recursive
enforcement of child consistency, not chain authority or registry publication authorization. The
draft Minimum C6 consumes the two C4 commitments without an ESM placeholder. The joins,
root/bundle/batch schema and setup derivation require protocol review before consumers freeze them.

`pnpm rust:test:sync-dkg:proofs` exercises the actual typed encoders and native encrypted transport,
including non-prefix H, self/outside-H recipients, real private-input leaf and join/publication
proofs, altered public fields and malformed witnesses. Its provenance child verifies independently
valid but mismatched children before checking their rejection by the parent. The publication case
also checks the real EVM proof through the draft Solidity wrapper. It does not qualify registry
publication/attestations, recovery, secure-profile, replacement-set or repeated-decryption behavior.

The [keyshare preparation proof test](../../crates/orchestration/keyshare/README.md#tests)
additionally starts from production native generation and encrypted runtime work plans, exercises
the C1/C2/C4 request adapters, and verifies their leaf proofs, including self/outside-H recipients.
Native keyshare tests cover saved key/bundle validation, exact work-plan reload and authenticated
rejection before slot reservation. The explicit recovery qualification also joins reopened runtime
artifacts through C5/publication verification in Rust and Solidity, comparing independently
recovered/native C1/C4/key/batch expectations. Its complementary durable-log replay case uses
synthetic statements. Neither qualifies hard-crash recovery, whole-node startup or live registry
execution of the synchronized protocol.

### Synchronized provenance joins

The synchronized `NodeFold` is a **dealer join**, not the SS C0–C4 node fold. It verifies C1, C2 and
exactly `(N−1)×L_THRESHOLD` ZK C3 proofs in recipient/CRT order, omitting self without a dummy
proof. It joins C1's SK to C2, every non-self C2 message to C3, and every encrypted CRT row to the
same recipient key. It exports context/dealer, descendant VK hash, threshold PK, outgoing root,
N-wide messages, recipient keys and ciphertexts. Self C3 slots are zero; self C2 messages remain
present.

For Small, a direct dealer circuit with 54 C3 proofs exceeds bb 6's recursive round limit. Three
dealer-local group proofs each verify six non-self recipients' complete CRT rows. Each group exposes
the C3 VK hash and the ordered triples of recipient-key, message and ciphertext commitments. The
dealer verifies those exact triples and supplies them to the same C1/C2/C3 join. The grouped dealer
tree is `VK_HASH(C1,C2,C3Group,C3)`; both intermediate and leaf keys are anchored. The group has no
serialized role. Medium uses eleven groups of four non-self recipients: `11 × 4 × 3` verifies all
132 C3 rows per dealer without padding. A group or dealer VK from Small cannot replace the Medium
entry in the tree. `NodeFold` remains the signed dealer join.

The synchronized `NodesFold` is a **per-recipient setup join**, not an SS sequential accumulator or
the C5/publication wrapper. It verifies H dealer joins plus that recipient's C0, C2 and C4. Its
public inputs are the expected descendant-tree hash, setup binding, recipient and exact sorted
H-roster. Each H-row's C2 message at the full-committee recipient slot must equal C4's opening for
every threshold CRT row. Every non-self dealer's C3 key must equal the recipient's C0; the dealer
join has already constrained this across all encrypted rows. C4's outgoing root must equal the
recipient's own C2, including for recipients outside H. A selected recipient's own C2 messages/root
must also equal its dealer join. The return is H threshold-PK commitments, aggregate-SK commitment
and bidirectional key-bundle commitment, together with a commitment to the complete H ordered dealer
public rows. That batch anchor includes the exact C2 messages/roots and C3 key/ciphertext
commitments; a matching threshold PK alone does not identify the successful randomized fan-out. Its
SAFE payload is
`[5, profile[2], setup_binding[2], N, KEY_BITS, H, L_THRESHOLD, flatten(H complete dealer public rows)]`
in the existing DKG domain. Proof bytes are not hashed: reproving the same public contribution does
not replace the batch. Those commitments are a draft handoff, not a C6 witness.

For Minimum, dealer IO is **3 inputs/24 outputs**; recipient IO is **6/5**. These layouts are
profile-specific; no serialized identity or SS layout changes. Minimum and Micro use the direct
dealer tree `VK_HASH(C1,C2,C3)`. At every size, `setup = VK_HASH(NodeFold,dealer,C0,C2,C4)`. All H
dealer hashes must agree, and the recipient circuit compares the complete setup hash with input
zero. The verifier derives that expected hash from its local artifact keys, never from the received
proof. Pinning only NodeFold's VK would leave its private leaf VKs unanchored. The C0 commitment
authenticates neither a recipient identity nor possession of its secret key. The runtime must
independently admit the recipient's signed C0 under its full-committee owner; recipient execution
must use its locally planned C0 slot. Recursive consistency with a caller-supplied C0 alone is
insufficient.

The explicit prover API checks request-derived binding, recipient, roster, exact field layouts and
genealogy before returning verified setup commitments. It also requires the caller's previously
admitted C4 aggregate-SK/bundle, dealer-batch and selected C1/C5 threshold-key commitments to match;
candidate outputs cannot supply their own authority. It does **not** authenticate those expected
values or caller-supplied chain context/roster, or replace signature admission. A different
consistently selected setup is not rejected without canonical external authority. These joins prove
neither C4's BFV decryption equation nor publication authority. See
[threshold decryption](threshold-decryption.md) for the actor/writer qualification and its limits.

The typed local definition executor reuses these proof/verification owners. Recipient results must
match independently supplied setup/owner and C1/C4/batch anchors; publication results must also
match the independently aggregated native PK. Invalid context, witness inputs or independent
expectations are permanent parameter errors, including malformed external child-proof shapes against
the loaded ABI. Incompatible locally generated proof shapes or a loaded ABI with the wrong canonical
fan-out are local failures. Independent statement mismatches take precedence over local genealogy
failures. Unusable local VK fields or inconsistent verifier-key genealogy, missing artifacts/process
failures, malformed generated public signals and cryptographic rejection of a locally generated
proof remain local generation failures, not peer-invalid verdicts. Insecure synchronized requests
fail admission before artifact access; isolated qualification invokes the definition API explicitly,
without a production bypass flag.

### Synchronized C5/publication boundary

C5 reuses the bounded public-key aggregation statement with the synchronized profile's threshold
parameters and CRS. The final `DkgAggregator` verifies exactly H recipient setup proofs in the
selected dealer order and one C5 proof. All recipient rows must name the same context, roster,
complete descendant tree, threshold keys and **dealer batch**; C5 opens those exact ordered keys. It
needs no N-wide C4 set and no SS smudging placeholder.

The full setup pin is `VK_HASH(NodesFold, setup-descendants)`; C5's non-ZK VK is pinned separately.
The final EVM public inputs are these two pins, setup binding `[2]` and dealer IDs `[H]`. Outputs
are batch, threshold keys `[H]`, aggregate SK anchors `[H]`, key bundles `[H]` and aggregate PK
commitment: **6 inputs/8 outputs** at H=2, or **6+4H** total fields. No ESM lane is reinterpreted.

Rust verification compares the native expected PK commitment, admitted C1/C4/batch anchors and
canonical context/roster before returning a read-only handoff. The isolated
`SynchronizedDkgPublicationVerifier` recomputes the setup binding from chain ID, configured
Interfold/configuration ID, full E3 ID and raw-address committee hash, checks the expected roster,
batch/PK and complete VK pins, then verifies the EVM proof. Its constructor selects the setup-tree
and C5 pins by the full synchronized Minimum configuration ID (insecure or secure) and rejects
mismatched deployment arguments or noncanonical N/H. The registry checks both immutable pins when
establishing the signing context and when publishing. The controller freezes its address as the
synchronized request's PK route; the registry calls the signed entry rather than
`IPkVerifier.verify`. The SS registry's ESM field cannot stand in for a bundle.

### Synchronized registry authority

`publishSynchronizedCommittee` uses the request's frozen controller, configuration ID, full
canonical committee and proof wrapper, never publication-supplied deployment facts or the registry's
current global SS attestation verifier. A final proof alone is insufficient: **all H selected
recipients**, not a T+1 shortcut or all N members, must sign the same setup, ordered roster, dealer
batch and aggregate PK, each with its own full-committee party ID and SK/key-bundle anchors. Every
signer must still be active at publication. The roster is strictly increasing full-committee IDs;
H-row positions do not replace them. The batch binds the proof's complete selected contributions and
threshold-key rows.

The EIP-712 domain is `InterfoldSynchronizedDkgAttestation`, version `"1"`, with chain ID and the
request-frozen proof-wrapper address as `verifyingContract`. The struct additionally binds the
registry, **full uint256 E3 ID**, configuration ID and setup binding.
`rosterHash = keccak256(abi.encode(uint256[] partyIds))`, including ABI offset and length, not a
packed address hash. Exact field types/order are owned by
[`SynchronizedDkgAttestationLib`](../../packages/interfold-contracts/contracts/lib/SynchronizedDkgAttestationLib.sol);
no SS signature/domain or ESM commitment is reused.

At request time `SynchronizedDkgContextEstablished` supplies that domain from the frozen request
wrapper, separately from the SS context event. Native EIP-712 encoding has an independent ethers
digest/signature vector with an E3 ID above 2²⁰⁰, and rejects high-S/non-EVM signature encodings
rather than normalizing them.

The registry stores
[Authority v1](../../packages/interfold-contracts/contracts/interfaces/ISynchronizedDkgPublication.sol)
in append-only storage, with the three commitment columns in selected H order, and emits the full
authority for replay. Version zero means absent, including for SS publications. The existing
canonical-key callback still enforces lifecycle deadlines; its rejection atomically rolls back
authority and key writes. The ordinary SS entry rejects the synchronized identity. SS publication
checks, anchors and existing ERC-165 identities are preserved; linked `DkgPublicationLib` owns both
publication paths to fit EIP-170 under the normal compiler settings.

The shared native projection requires confirmed request/context, authority and proof observations to
agree on configuration, setup binding, ordered roster, batch and every commitment column. It does
not reverify a confirmed chain proof or obtain authority from gossip, an aggregation intent or an
opportunistic registry read. Terminal history removes the retained setup/context and key bytes, with
the existing snapshot-hydration roster exception. Unsupported context/authority versions fail
recovery and signal fatal event-pipeline health live, closing subsequent admission without creating
authority. This does not synchronously cancel fanout of the already-admitted event.

Mock-proof registry tests establish consent/rollback/storage behavior, not proof soundness. The
prepared recovery suite also uses an actual generated verifier and a locally deployed registry, with
native H signatures, authority readback, chain PK chunks and a reopened confirmed journal. The
finalized selection/controller lifecycle in that suite are test harnesses below admission. From that
registry checkpoint the decryption actors produce signed C6s, C7 and a request-bound final proof,
and the writer effect submits the resulting plaintext. This does not establish admitted whole-node
startup, reorg/hard-crash assurance or a source-bound release. The domain, authority schema and
deployment/rollback decisions remain unratified protocol interfaces requiring human cryptographic
and compatibility review.

## Commitments, packing, and Fiat-Shamir

Packing uses shared carriers `acc = acc * radix + (v + base)`. A digit overflowing its slot can
cancel into its neighbor and preserve the carrier. Therefore one hash can have several coefficient
openings unless every digit fits its slot. A `u64` cast is not enough when `base` leaves less than
64 usable bits (the old C2b case).

**Injectivity is not canonicality.** `pack_checked` pins `digit < radix`; it transfers an upstream
creating circuit's canonical bound because the opening must equal the committed value. It does not
create a canonical bound where no upstream statement proves one. C1's originating `pk0` and C5's
unanchored `pk0_agg` need explicit centered bounds. C0 bounds its key, so C3 opens it checked and
inherits the bound; an out-of-range key fails its owner's C0, not every dealer's C3. C0 does not
prove correct key generation or possession of a secret key. C5's per-party keys and C4's received C2
shares likewise inherit through checked openings. C4 normalizes its derived aggregate in circuit; it
does not need a second opened-witness bound. Run the binding check **before** commitment comparison.

User encryption has no upstream circuit for its key. ct0 opens `pk0` with checked digits, which
rules out wraparound but not a non-canonical key; the exact centred bound comes from C5 only through
the committee-key anchor. Any program accepting `user_data_encryption` proofs must compare their
`pk_commitment` with the committee key, as CRISP does. ct1 hard-codes `pk1` as the CRS that C5
commits as `pk1_agg`, so only keys on the default-seed CRP, which every committee key is, can be
proven. Both legs read one `u` witness: ct0 bounds and commits it, and ct1 reuses that commitment
(`execute_with_u_commitment`), which is sound only with the commitment of the same `u` it reads.

The review class is **every prover-chosen witness entering the sponge**, not only commitments opened
from another circuit. C2a/C2b, C4, C5, and three C6 openings were the IF-011 class. IF-013
additionally found direct `flatten` inputs (C6 d and C3 ciphertexts) and commitments created inside
ct0/ct1. Use `flatten_checked`/checked commitment helpers unless another constraint already makes
packing injective. Creating a commitment is not an exemption.

Once the transcript uniquely fixes the witness before gamma, the polynomial evaluation argument can
force a value to equal a canonical identity. That is why C6 d needs injectivity rather than another
explicit bound. C1 pk0 and C5 aggregate pk0 are not determined that way. A reduced integer identity
still needs genuine bounds on its operands; the two arguments are not interchangeable.

C6 absorbs already-checked SK/ESM/ciphertext commitments rather than paying again to absorb all
their coefficients. This is sound only while those openings stay checked. Keep the native-tail
witness binding: deriving it caused an unexplained Noir
`bug: Brillig function call isn't properly covered by a manual constraint` diagnostic. A solved
witness, including under `--silence-warnings`, does not make that diagnostic acceptable. C3's scaled
rounding carry z is a prover witness with `BIT_Z` and `[0,t)` checks, not an in-circuit unchecked
hint; retain negative tests for inflated/deflated carries. The committed insecure-64 and secure-8192
configurations both enable the scaled-quotient branch. Tests using the current insecure artifacts
can enter it; a reused archive must be checked independently. Secure bounds and witness sizes still
need secure-parameter coverage.

The CRISP ballot relation is a narrow exception: plain packing can preserve a coefficient-aligned
linear relation across equal-width carriers when all commitments have bounded openings fixed
elsewhere. [CRISP](encrypted-computation.md#ballot-proof-and-selection) explains why a one-point
check or following a parent's commitment without its bytes destroys that exemption. Do not
generalize it.

`packing_layout` rejects group size one: it saves no sponge absorption and still pays range checks.
Keep `pack`/`pack_checked` equivalence tests because they duplicate layout arithmetic. Never replace
a missing circuit constraint with a comment claiming another circuit established it.

## Rust configuration and preparation

`e3-zk-config` owns static bounds, widths, and public layouts. `Configs::new` retains an existing
BFV parameter owner; constructors check the ring, CRT basis, and sampler profile. C3 and user
encryption share derived `k0is` across bounds, rendering, and preparation. Configuration needs no
witness, sample, secret key, or prover.

`e3-zk-witness` owns production inputs, commitments, preparation, and canonical Noir JSON. Workers
pass concrete configurations through `Provable::Config`, reusing C6/C7 configurations across
ciphertext indices. User encryption prepares from the exact typed ciphertext and intermediates;
`encrypt_and_prepare` encrypts once and returns both ciphertext and Inputs. Preserve lifted-e0 ct0
correction and separate `r`/`r_ct1` JSON quotients.

Those quotient names describe unchunked trBFV. Chunked user encryption retains `r1is`/`p1is`, full
lifted `e0`, and PK/ciphertext component commitments. Do not replace that witness shape with the
unchunked API while moving crates. The generic SDK selects the tree by the requested protocol path:
l-BFV presets use the chunked tree and trBFV presets use the single circuit.

The unpublished `e3-zk-samples` owns artificial inputs. Production consumers use dev-dependencies;
the unpublished benchmark runner is the only normal-dependency exception. `pnpm check:repository`
enforces aliases and target-specific tables. The builder depends on witness/config, not samples.

C7 host preparation checks the canonical committee, exactly T+1 shares, strictly increasing
one-based recipient IDs, and level-zero contexts. Small uses 10 C7 shares, not C5's H=14.
Preparation reads/pads the configured native ascending message prefix; Noir owns interpolation and
CRT reconstruction. Host validation is not a substitute for those circuit constraints.

## Recursive trust and exported values

The sequential nodes fold keeps `(leaf, fold, kernel)` VK hashes constant across predecessors. The
kernel proves the chain's first leaves at their slots; every fold step carries its predecessor's
rows forward, the kernel's included, and adds up to three leaves to empty slots. The first step
verifies the kernel; continuation verifies the fold; the final consumer binds the declared fold hash
to the verified VK. C3ab covers both complete C3 chains. Node-fold covers child folds and their
nested keys. DKG aggregation requires one node-tree hash across every selected row.

`nodes_fold_kernel` and `nodes_fold` verify three `node_fold` proofs per step
(`lib::math::nodes_fold`); a row must be all zero before it is written. An empty place in a step
carries slot `H`: it must still verify a `node_fold` proof but writes nothing, and the prover pads
with `total_slots`, which equals the circuit's `H`. Each node statement carries every party's rows,
so a fourth node takes a step past 2^22 (4.28M gates at n = 39; three nodes are 3.71M at n = 45).
The aggregator streams the steps: each `NodesFoldStepRequest` takes the next slots in canonical
order once all their proofs are buffered, and `nodes_fold_step_len` fixes that count so the
dispatcher and its response handler agree without extra state. A chain of at most three nodes splits
one and the rest, so it never ends on the kernel.

C3 chains run over Chonk (`lib::math::chonk`). A stack is `c3_chonk_app`, which verifies
`C3_CHONK_LEAVES` (24) C3 proofs, then the init, tail and hiding kernels; `c3_chonk_tube` verifies
the stack's Chonk proof as a rollup proof, and `c3_chonk_accumulate` merges an accumulator or tube
on the left with a tube on the right. `c3ab_fold` verifies each chain's last accumulator as a root
rollup, which closes its IPA claim. Every stage verifies against a witness key and appends that
key's hash to the data it passes on, so each tube or accumulator exposes seven key hashes: its own,
the tube, the hiding kernel's Chonk key, then C3, app, init and tail. Merging requires equal keys on
both sides; `c3ab_fold` hashes each chain's seven keys into the C3 tree, which the anchor pins. The
Chonk and Mega key hashes are Barretenberg's Poseidon2 hash of the key fields, which the builder
writes beside `write_vk --scheme chonk --circuit_kind app|kernel|hiding` output (bb 6 derives app,
kernel and hiding keys against separate Mega flavors). A chain has at least two stacks, so it ends
on an accumulator, and `c3ab_fold` rejects a chain that ends on a bare tube.

The l-BFV path uses the same kernels, tube and accumulator with `c3_chonk_app_chunked`, whose
`share_encryption_chunked` leaves also expose their party and modulus. The app requires both to
match each real leaf's slot (`party * L_THRESHOLD + modulus`); the sentinel place is not checked.
`c3ab_fold_chunked` closes both chains as `c3ab_fold` does and exports the C3 manifest
`hash(C3a key, C3b key, C3a leaf, C3b leaf, C3a chain, C3b chain)` for `node_fold_chunked`.

Slot indices are private app witnesses; only the rows they place are public. A place with nothing to
verify carries the sentinel slot `C3_SLOTS` and writes nothing. Its proof position still needs a
proof that verifies under the leaf key; the prover repeats the stack's first leaf, but the circuit
does not require that choice, and the place adds no row. Within a stack every written slot must be
empty, and merging rejects a slot filled on both sides, so no row is overwritten or duplicated.

A decryption's C6 proofs run over the same Chonk stack design, all in one stack: `c6_chonk_app`
verifies all `T + 1` of them, checks they share the first leaf's domain and places their sk, esm, ct
and d commitments by slot (`lib::math::c6_chonk_rows`), so `T + 1` must stay within the stack's
ECCVM bound (24 C3-sized proofs). `c6_chonk_tube` verifies the stack as a rollup proof and
`c6_chonk_root` closes its IPA claim. A root rollup closes exactly two claims, so the root takes the
tube twice under the tube key and states only the first; its final IPA check fails unless both
claims are valid. The root ends by exposing the hash of the tube's seven key hashes before the data.
The decryption aggregator verifies the root and requires `hash(root key, key-list hash)` to equal
the anchored C6 tree, and the ciphertext commitment in every slot, so no slot stays empty. The C6
tree anchor keeps the retired `c6_fold` artifact path, which `BfvDecryptionVerifier` deployments
read.

The trust tree uses ordered SAFE `DS_VK_HASH` hashing:

```text
C2a chain  = hash(sk_share_computation_chain, sk_share_computation_chain_last)
C2b chain  = hash(e_sm_share_computation_chain, e_sm_share_computation_chain_last)
C2 tree    = hash(C2a, C2a chain, C2b, C2b chain)
C3 chain   = hash(c3_chonk_accumulate, c3_chonk_tube, hiding kernel, C3, app, init, tail)
C3 tree    = hash(C3a chain, C3b chain)
l-BFV C3   = hash(c3_chonk_accumulate, c3_chonk_tube, hiding kernel, chunked C3, chunked app,
                  init, tail)
C4 chain   = hash(share_decryption_limb_0, share_decryption_limb_1, share_decryption_limb_2)
C4 tree    = hash(C4a, C4 chain, C4b, C4 chain)
node tree  = hash(C0, C1, c2ab_fold, C2 tree, c3ab_fold, C3 tree, c4ab_fold, C4 tree)
nodes tree = hash(nodes_fold, nodes_fold_kernel, node_fold, node tree)
C6 chain   = hash(c6_chonk_tube, c6_chonk_tube, hiding kernel, C6, app, init, tail)
C6 tree    = hash(c6_chonk_root, C6 chain)
```

Final public input zero is the complete nodes/C6 tree, pinned immutably from `.vk_tree_hash`, not
the immediate `.vk_hash`; public input one separately pins C5/C7. A prover-declared unanchored hash
does not establish trust. [Circuit artifacts](circuit-artifacts.md) owns generation and deployment.

`node_fold::assert_c3_recipient_keys` must pin every non-self recipient limb to limb zero and match
C3a/C3b in each slot. DKG links the exported limb-zero key to that recipient's C0. Merely matching
the two C3 chains lets later limbs encrypt under another key (IF-014). The own slot is exempt
because its key comes from C0. The missing constraint was established by source review and a
negative test, not an end-to-end threshold bypass demonstration.

Before BFV verification, wrappers require canonical BN254 field encodings; message coefficients must
also fit 64 bits. The output width is exactly 50 u64 coefficients across Noir
`MAX_MSG_NON_ZERO_COEFFS`, `e3-zk-config`, and Solidity `MESSAGE_COEFFS_COUNT`. The builder emits
the Noir value from the Rust constant; its shared-material test compares rendered Noir/Solidity
widths with that constant. C6/C7 preparation uses the same native ascending prefix selected by
`config.max_msg_non_zero_coeffs`; a nondefault host width requires matching ABIs and consumers.
Canonical field checks do not prove parameter-specific plaintext-modulus bounds because the wrapper
does not store t.

## Chunked C2

C2 is split by coefficient range so each chunk proof stays within 2^22 gates at secure-8192. Each
share commitment is one SAFE sponge over the share's packed coefficients, highest degree first. A
chunk runs C2's per-coefficient checks (Shamir finite differences, share ranges, the `sk` column
equal across limbs) and continues every party's sponge from a carried `(state, absorb_pos)`. The
absorb loop reads only that carried pair, so continuing one ABSORB `[ABSORB | total, 1]` across
chunks computes exactly the unchunked commitment, and C1, C3, C4 and the node fold are unchanged. A
full chunk holds whole packing carriers and whole sponge blocks, so every chunk starts each sponge
at a known position; only the last may end on a partial carrier. At degree 8192 C2a and C2b each
take six chunks of 1368 coefficients (the last 1352); C2b's are the larger because it also hashes
every secret limb.

Each chunk proves `h_out` from `h_in`, hashes of every carried sponge
(`DS_SHARE_COMPUTATION_CHAIN_STATE`). The final `sk_share_computation` or `e_sm_share_computation`
circuit verifies every chunk, pinning each key by place (the last place takes the last-chunk key,
every other place the full-chunk key), links them, starts the chain from fresh sponges, ends it on
the commitments it returns, and opens C1's secret commitment exactly as the unchunked C2 did. The
chunks also absorb the secret column into a chain sponge (`DS_SHARE_COMPUTATION_CHAIN_SECRET`), and
the final circuit requires the opened secret to hash to that digest, so the shares are dealt from
C1's secret.

The final proof exposes the hash of the two chunk keys as its last public field. `c2ab_fold` folds
it into the VK tree above. A peer verifying a C2 proof directly must compare it with its own chunk
keys (`zk_verify_share_proof_bundle`); the proof alone does not pin them.

The chunk circuits are proven non-ZK and only verified inside the final circuit, so the build
publishes them in the `default` variant alone; the final circuits keep every variant.

## Chunked C4

C4's openings and sums are independent per CRT limb, and the aggregate commitment C6 reads is one
SAFE sponge over the normalized limbs in order. So limb `l`'s proof runs C4's statement for that
limb (`aggregate_limb`: open every honest party's limb-`l` share commitment with checked packing,
sum, reverse and center) and continues the aggregate sponge from the state limb `l - 1` left; the
last limb squeezes the unchunked C4 commitment. Each limb packs into its own carriers and can start
mid-block, and its start position follows from the limb index, so each limb has its own circuit.

The final `share_decryption` circuit verifies the three limb proofs, each with its own key, links
them from the fresh aggregate sponge (`DS_SHARE_DECRYPTION_CHAIN_STATE`), and returns the aggregate
commitment then the hash of the limb keys. `c4ab_fold` folds that hash into the VK tree; a peer
verifying a C4 directly compares it with its own limb keys (`zk_verify_share_proof_bundle`). The
limb circuits are proven non-ZK and only verified inside the final circuit, so the build publishes
them in the `default` variant alone.

## l-BFV and user-encryption recursive anchors

For l-BFV, the legacy manifest has 15 entries with no C1, and the independent V2 manifest has 11. Do
not equate corresponding legacy/V2 VKs. Its C3 entries are the accumulator key (slot 10), the
chunked C3 key (11) and the l-BFV C3 chain hash (13), which the builder writes as
`c3ab_fold_chunked.vk_tree_hash` in archives that serve l-BFV; `dkg_aggregator_v2` rebuilds the C3
manifest from them. Each row kernel starts at row zero; a fold accepts only the next row, and
terminal consumers require the final configured row. Generation PK rows open fixed CRS commitments;
RLK rows open fixed URS and CRS commitments and bind both output components. All prover-chosen
secret, error, quotient, and key data must reach the transcript before challenge derivation.
Aggregation opens the creator's range-checked packed carriers and normalizes their sum in circuit;
checked openings and canonical carry windows remain necessary.

Every chunked user-encryption descendant VK reaches an anchor: identity outputs the leaf hash; the
leg manifest hashes `(identity, leaf, pk_ct)` in that order; the wrapper exports
`hash(top_level, manifest)` for each leg. The wrapper's public outputs are
`(ct0_vk_chain, ct1_vk_chain, pk_commitment, ct_commitment, k1_commitment)`; consumers compare both
chains, not just top-level VKs (the SDK's `getUserDataEncryptionVkChains` returns the expected
values). The wrapper requires one shared `u` root. ct0 rebuilds the complete `k1` root before
exporting its whole-polynomial commitment. Leaves, identity circuits opening private `u`, and the
ct0 top-level opening private `k1` require the ZK recursive target. The trBFV single encryption
circuit has no recursive children, shares one `u`, and hard-codes the CRS `pk1`; restoring a `pk1is`
witness would require a checked opening again.

The l-BFV wide C7 follows bounded interpolation and mixed-radix Garner reconstruction, not unbounded
CRT quotient witnesses. Secure-16384 decode uses U384 for the numerator, including `u = Q-1`; U256
or field arithmetic silently loses the required integer width.

## Evidence and change review

- [Noir helpers](../../circuits/lib/src/math/) and
  [recursive circuit tests](../../circuits/bin/recursive_aggregation/),
  [Chonk circuits](../../circuits/bin/chonk/) own range, packing, recipient, and recursion
  constraints. `pnpm noir:test` exercises the selected configuration; use real secure witnesses and
  unit branches for secure-only paths. Scan execution output for `bug:` as well as exit failures.
  Compilation alone is not a proof check.
- [BFV wrapper tests](../../packages/interfold-contracts/test/BfvDecryptionVerifier.spec.ts),
  [PK tests](../../packages/interfold-contracts/test/BfvPkVerifier.spec.ts), and
  [VK integration](../../packages/interfold-contracts/test/BfvVkBindingIntegration.spec.ts) own
  contract anchors. `pnpm rust:test:proofs` exercises real recursive proofs with prepared artifacts.
- Measure gate changes at every committee size, not only H=2: constant work and H-scaled work can
  trade places. Rebuild the intended preset after a gate sweep; restoring source config does not
  restore `target/` or compiled artifacts and can produce misleading ABI length failures.
- CRISP browser proving has `srsSize: 2**21`. Crossing 2,097,152 gates stops proving, not merely
  slows it. Measure `user_data_encryption` and ballot circuits before shipping added constraints;
  soundness repairs cannot be dropped to meet the ceiling.

[History](protocol-history.md) retains finding IDs and evidence scope, not current audit assurance.
The compute path, Rust witnesses, OpenVM guest/prover, and receipt verifiers were not covered by the
two scoped Zenith Solidity audits. See
[audit scope](../../packages/interfold-contracts/audits/README.md).
