// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! Circuit fixtures for the multi-node trBFV scenarios: which committee the local circuits were
//! built for, and a [`ZkBackend`] installed from them (or downloaded when no local build exists).
//! Staging and provenance belong to `e3-zk-build`; admission and installation to `e3-zk-prover`.

use anyhow::{ensure, Context, Result};
use e3_committee::CiphernodesCommitteeSize;
use e3_fhe_params::BfvPreset;
use e3_test_support::find_bb;
use e3_zk_prover::test_utils::{get_tempdir, workspace_root};
use e3_zk_prover::{BBPath, ZkBackend};
use std::path::{Path, PathBuf};

/// The committee `circuits/bin` was built for, from its build stamp. A checkout without a build
/// uses `Minimum`, the default of `pnpm build:circuits`, whose circuits are also the first
/// download.
pub fn active_committee() -> CiphernodesCommitteeSize {
    let stamp = e3_zk_build::read_active_stamp(workspace_root())
        .expect("circuits/bin/.active-preset.json is invalid; rebuild with `pnpm build:circuits`");
    match stamp {
        Some(stamp) => stamp.committee.parse().unwrap_or_else(|error| {
            panic!(
                "circuits/bin/.active-preset.json has committee={:?}: {error}",
                stamp.committee
            )
        }),
        None => {
            let fallback = CiphernodesCommitteeSize::Minimum;
            eprintln!(
                "circuits/bin/.active-preset.json not found; defaulting to {fallback}. \
                 Run `pnpm build:circuits --committee <name>` to make this deterministic."
            );
            fallback
        }
    }
}

/// A circuits tree holding `{preset}/{committee}` that can be installed without a download:
/// `dist/circuits` when it is current for the pair, else `circuits/bin` staged into `scratch`.
/// `None` when neither is.
fn local_circuits(
    root: &Path,
    preset: &str,
    committee: &str,
    scratch: &Path,
) -> Result<Option<PathBuf>> {
    let pair = Path::new(preset).join(committee);
    let dist = root.join("dist/circuits");
    if e3_zk_build::dist_current(&dist.join(&pair), preset, committee, None)? {
        return Ok(Some(dist));
    }
    if e3_zk_build::bin_current(root, preset, committee, None)? {
        let staged = scratch.join("circuits");
        e3_zk_build::stage_bin(root, &staged.join(&pair))?;
        e3_zk_build::write_checksums(&staged)?;
        return Ok(Some(staged));
    }
    Ok(None)
}

/// Create a ZkBackend for integration tests of `preset` and `committee`.
/// Installs the pair's current local circuits (`dist/circuits`, else a staged `circuits/bin`) when
/// a local bb is found, as CI does. Otherwise calls `ensure_installed()` to download bb + circuits.
/// A request benchmark supplies its selected archive and BB; neither may fall back to another.
pub async fn setup_test_zk_backend(
    preset: BfvPreset,
    committee: CiphernodesCommitteeSize,
    selected_archive: Option<&Path>,
) -> Result<(ZkBackend, tempfile::TempDir)> {
    let temp = get_tempdir()?;
    let noir_dir = temp.path().join("noir");
    let preset_dir = preset.artifacts_dir();
    let committee_dir = committee.as_str();
    let (local, custom_bb) = match selected_archive {
        Some(archive) => (
            Some(archive.to_owned()),
            Some(PathBuf::from(
                std::env::var_os("E3_CUSTOM_BB").context("missing request benchmark BB")?,
            )),
        ),
        None => (
            local_circuits(
                workspace_root(),
                &preset_dir,
                committee_dir,
                &temp.path().join("staged"),
            )?,
            find_bb().await,
        ),
    };
    let bb = match &custom_bb {
        Some(bb) => BBPath::Custom(bb.clone()),
        None => BBPath::Default(noir_dir.join("bin").join("bb")),
    };
    let backend = ZkBackend::new(
        bb,
        noir_dir.join("circuits"),
        noir_dir.join("work").join("test_node"),
    );
    if let Some(bb) = &custom_bb {
        let version = backend
            .verify_bb()
            .await
            .context("run local bb --version")?;
        ensure!(
            version == backend.config.required_bb_version,
            "local bb is {version}, tests need {} ({})",
            backend.config.required_bb_version,
            bb.display()
        );
    }
    match (local, &custom_bb) {
        (Some(circuits), Some(_)) => {
            backend
                .install_circuits_dir(&circuits, &[(&preset_dir, committee_dir)])
                .await
                .with_context(|| {
                    format!(
                        "install local circuits for {preset_dir}/{committee_dir} from {}; a \
                         current tree must carry a complete checksums.json (`pnpm store:circuits \
                         checksums --dir <tree>`), or be removed",
                        circuits.display()
                    )
                })?;
        }
        _ => {
            println!(
                "No usable local circuits and bb for {preset_dir}/{committee_dir} (need dist/circuits or circuits/bin \
                 built for it, and bb on PATH or E3_CUSTOM_BB); downloading via ensure_installed()..."
            );
            backend
                .ensure_installed()
                .await
                .context("download ZK backend for integration tests")?;
        }
    }
    Ok((backend, temp))
}

/// Check the private copy after the installer has verified its files against its own manifest.
pub(super) fn verified_request_archive(
    installed: &Path,
    preset: &str,
    committee: &str,
    selected: &serde_json::Value,
) -> Result<serde_json::Value> {
    let path = installed
        .join(preset)
        .join(committee)
        .join(".build-stamp.json");
    let mut stamp: serde_json::Value = serde_json::from_slice(
        &std::fs::read(&path)
            .with_context(|| format!("read installed stamp {}", path.display()))?,
    )?;
    ensure!(
        stamp["preset"] == preset && stamp["committee"] == committee,
        "wrong installed request pair"
    );
    stamp["manifest_sha256"] = e3_zk_build::checksum(&installed.join("checksums.json"))?.into();
    ensure!(
        &stamp == selected,
        "SS request archive changed: selected {selected}, installed {stamp}"
    );
    Ok(stamp)
}

#[tokio::test]
async fn ss_request_checks_the_installed_stamp_and_manifest_against_the_parent() -> Result<()> {
    use serde_json::json;
    use std::fs;

    let temp = tempfile::tempdir()?;
    let archive = temp.path().join("archive");
    let pair = archive.join("secure-8192/minimum");
    let required: Vec<PathBuf> = serde_json::from_slice(&fs::read(
        workspace_root().join("crates/zk/prover/required-artifacts.json"),
    )?)?;
    for artifact in &required {
        let dest = pair.join(artifact);
        fs::create_dir_all(dest.parent().unwrap())?;
        fs::write(dest, b"fixture")?;
    }
    let file = pair.join(".build-stamp.json");
    let stamp = json!({"preset":"secure-8192","committee":"minimum","sourceHash":"first","builtAt":"original"});
    fs::write(&file, stamp.to_string())?;
    e3_zk_build::write_checksums(&archive)?;
    let mut selected = stamp.clone();
    selected["manifest_sha256"] = e3_zk_build::checksum(&archive.join("checksums.json"))?.into();
    let backend = ZkBackend::new(
        BBPath::Custom(temp.path().join("bb")),
        temp.path().join("node/circuits"),
        temp.path().join("node/work"),
    );
    let install = || backend.install_circuits_dir(&archive, &[("secure-8192", "minimum")]);
    let check =
        || verified_request_archive(&backend.circuits_dir, "secure-8192", "minimum", &selected);
    install().await?;
    assert_eq!(check()?, selected);
    let mut other = stamp.clone();
    other["builtAt"] = "rebuilt".into();
    fs::write(&file, other.to_string())?;
    assert_eq!(
        check()?,
        selected,
        "changing dist must not change the private install"
    );
    install().await?;
    assert!(check().is_err());
    fs::write(&file, stamp.to_string())?;
    fs::write(pair.join(&required[0]), b"replacement")?;
    e3_zk_build::write_checksums(&archive)?;
    install().await?;
    assert!(check().is_err());
    Ok(())
}
