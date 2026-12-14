# Commitment-bound x3 C6

The standalone Minimum C6 leaves use the normal synchronized witness and public ABI with the
[x3 transcript](../../../docs/architecture/proof-statements.md#synchronized-prf-and-draft-minimum-c6).
Neither entry point belongs to an installable artifact graph. Existing requests and saved
contributions use the legacy PRF.

The frozen artifact checksum includes Noir source text and debug metadata as well as ACIR. To keep
it reproducible, `stage.py` copies the canonical entry point and library to a new directory and
replaces just the C6 mask call there. The replacement consumes the ciphertext commitment already
checked by C6. Run `python3 stage.py sync-secure-8192 NEW_DIRECTORY` from this directory to inspect
or compile the exact sources used by the secure experiment.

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
