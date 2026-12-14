# Synchronized proof candidates

The **Minimum** manifests identify the two parts of the same signed request: DKG publication and
decryption of one ciphertext by two designated parties. Select by the request's full
`cryptoConfigId`, committee, circuit group/role and verifier target. These archived pre-x3 records
identify the original proofs and substitution controls. Neither pair is installable or admitted.

The `c6.vk` files beside the historical manifests are public recursive keys for negative controls.
Replay checks each key against the selected manifest before using it. They contain no circuit or
witness for generating legacy shares.

The [Minimum coexistence rehearsal](minimum-coexistence.md) records the tested SS archives,
post-#2542 synchronized proofs, verifier routing and remaining qualification limits.

In both profiles the local registry accepted a signed DKG publication and the request's decryption
verifier accepted the matching plaintext proof. Both wrappers select pins by full configuration ID.
The DKG constructor requires the supplied setup-tree and C5 pins to match the nine-role manifest;
the decryption wrapper uses its recorded C6 and C7 pins. Each manifest records its outer VK and
generated Solidity checksum.

[Archived Minimum replay](../../crates/zk/benchmarks/README.md#synchronized-minimum) checks only the
saved decryption proof. To inspect its original builder, use
`git log -1 --format=%H -- circuits/qualification/PROFILE/minimum/FILE` (replace `PROFILE` and
`FILE` with the profile and manifest names) to find that revision, including after a squash merge.
`sourceHash` identifies the builder's selected inputs, including shared sources; it is neither a Git
commit nor a VK pin. Full circuit JSON includes debug information. Compare the key pins, targets and
rendered verifier to identify cryptographic artifacts across source revisions.

Both Minimum profiles use the same decryption outer source. Its `T` and C6 row width come from the
generated degree-64 Minimum configuration: they describe the designated set and public row, not the
polynomial degree. Reuse is valid only while both profiles have that exact public **shape**: two
child VK hashes, then the exact ordered C7 fields. A consumer must compare both pins with
independently selected artifacts and verify the confirmed setup, roster, domain, ciphertext,
SK/key-bundle commitments and plaintext. The outer Honk verifier alone cannot authenticate any of
that chain state. No release counter or deployment changes here. Activation, rollback and
fresh-noise/retry policy require separate review.

The two `micro/manifest.json` files are the original **legacy** standalone decryption records from
[#2598](https://github.com/theinterfold/interfold/pull/2598). The
[Micro x3 experiment](../experiments/sync-prf-x3/README.md#offline-micro-graph) uses them to check
the old C6 key, C7, and outer. Their configuration IDs do not identify x3, and neither manifest is
an install or request route.

The [degree-64 Small manifest](sync-insecure-64/small/manifest.json) is also unchanged from #2598.
Its outer has the same public layout as secure Small. Its legacy C6 and C7 pins are degree-specific;
there is no secure Small legacy decryption manifest. See the
[offline Small x3 graph](../experiments/sync-prf-x3/README.md#offline-small-graph) for the
comparison and replay rules.
