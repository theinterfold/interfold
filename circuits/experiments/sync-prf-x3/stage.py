#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-3.0-only
"""Stage x3 outside the installed graph; frozen Noir JSON embeds even the source text."""
import argparse
from pathlib import Path
import shutil


HERE = Path(__file__).resolve().parent
CIRCUITS = HERE.parents[1]
PROFILES = {"sync-insecure-64": "synchronized", "sync-secure-8192": "synchronized_secure"}


def stage(mode: str, dest: Path) -> None:
    source = CIRCUITS / "lib"
    statement = Path("src/core/synchronized/threshold_decryption.nr")
    original = (source / statement).read_text()
    legacy = "prf::mask(ids, ct, qis.map(|q| q as u64), plus, minus)"
    x3 = """prf::x3::mask::<N, L, T, SHARE_BIT, SHARE_BIT>(
        ids,
        expected_ct,
        qis.map(|q| q as u64),
        plus,
        minus,
    )"""
    if original.count(legacy) != 1:
        raise ValueError(f"review the changed C6 mask call in {statement}")
    dest.mkdir(exist_ok=True)
    if any(dest.iterdir()):
        raise FileExistsError(f"staging requires a new or empty directory: {dest}")

    lib = dest if mode in ("lib", "legacy-lib") else dest / "lib"
    lib.mkdir(exist_ok=True)
    shutil.copyfile(source / "Nargo.toml", lib / "Nargo.toml")
    shutil.copytree(source / "src", lib / "src")
    if mode == "legacy-lib":
        return
    (lib / statement).write_text(original.replace(legacy, x3))
    prf = lib / statement.parent / "prf.nr"
    with prf.open("a") as out:
        out.write("\npub mod x3;\n")
    modules = prf.parent / "prf"
    modules.mkdir(exist_ok=True)
    shutil.copyfile(HERE / "x3.nr", modules / "x3.nr")

    if mode != "lib":
        entry = CIRCUITS / "bin" / PROFILES[mode] / "threshold/share_decryption"
        shutil.copytree(entry / "src", dest / "src")
        # Same package name as CircuitJob, with a dependency on this private copy of lib.
        shutil.copyfile(HERE / "Nargo.toml.in", dest / "Nargo.toml")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["lib", "legacy-lib", *PROFILES])
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    stage(args.mode, args.destination)
