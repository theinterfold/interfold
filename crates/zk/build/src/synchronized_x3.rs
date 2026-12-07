// SPDX-License-Identifier: LGPL-3.0-only

//! Private, source-built synchronized candidates. No active selectors, release stamps or installation.

use crate::{artifacts, checksum, identity, publication_keys, run};
use anyhow::{ensure, Context, Result};
use e3_committee::CiphernodesCommitteeSize;
use e3_fhe_params::BfvProfile;
use e3_zk_config::{synchronized::Configs, CircuitName};
use serde_json::json;
use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
    process::Command,
    time::Instant,
};

/// A library with a fixed committee and profile IDs. Historical offline comparisons
/// deliberately compile the x3 C6 with a legacy ID; this is separate from request compilation.
pub struct StagedSources {
    root: PathBuf,
    directory: tempfile::TempDir,
    committee: CiphernodesCommitteeSize,
    profile: BfvProfile,
}

/// Render both modules: several recursive entry points import the degree-64 dimensions even for
/// secure proofs. Preserve the measured secure graphs' historical companion module byte for byte.
pub(super) fn library_configs(
    profile: BfvProfile,
    committee: CiphernodesCommitteeSize,
) -> Result<[Configs; 2]> {
    use BfvProfile::*;
    let profiles = match (profile, committee) {
        (SyncDecX3Insecure64, _) | (SyncDecX3Secure8192, CiphernodesCommitteeSize::Medium) => {
            [SyncDecX3Insecure64, SyncDecX3Secure8192]
        }
        (SyncDecX3Secure8192, _) => [SyncDecInsecure64, SyncDecX3Secure8192],
        (SyncDecSecure8192 | SyncDecInsecure64, _) => [SyncDecInsecure64, SyncDecSecure8192],
        _ => anyhow::bail!("expected a synchronized profile, got {profile}"),
    };
    let config = |profile: BfvProfile| {
        if profile.supports_committee(committee) {
            Configs::for_profile(profile, committee)
        } else {
            Configs::for_offline_candidate(profile, committee)
        }
    };
    Ok([config(profiles[0])?, config(profiles[1])?])
}

impl StagedSources {
    /// Render the same private library for standalone witness/verification tests and request builds.
    pub fn library(&self) -> PathBuf {
        self.directory.path().join("circuits/lib")
    }

    pub fn new(
        root: &Path,
        committee: CiphernodesCommitteeSize,
        profile: BfvProfile,
        use_x3: bool,
    ) -> Result<Self> {
        ensure!(
            use_x3 || !profile.is_sync_x3(),
            "cannot stage legacy C6 for an x3 request"
        );
        let configs = library_configs(profile, committee)?;
        let directory = tempfile::tempdir()?;
        let lib = directory.path().join("circuits/lib");
        fs::create_dir(lib.parent().unwrap())?;
        run(Command::new("python3")
            .arg(root.join("circuits/experiments/sync-prf-x3/stage.py"))
            .arg(if use_x3 { "lib" } else { "legacy-lib" })
            .arg(&lib))?;
        for config in configs {
            let source = config.source_path();
            fs::write(
                lib.join(Path::new(&source).strip_prefix("circuits/lib")?),
                config.render()?,
            )?;
        }
        Ok(Self {
            root: root.into(),
            directory,
            committee,
            profile,
        })
    }

    /// Compile one entry point and key its declared target in a private variant directory.
    pub fn compile(
        &self,
        bb: &Path,
        variant_dir: &Path,
        profile: BfvProfile,
        role: CircuitName,
    ) -> Result<PathBuf> {
        // Historical comparisons stage both pre-x3 modules together. An x3 request must
        // never compile under another request's staged companion module.
        ensure!(
            profile == self.profile
                || (self.profile == BfvProfile::SyncDecSecure8192
                    && profile == BfvProfile::SyncDecInsecure64),
            "profile {profile} differs from the staged synchronized parameters"
        );
        let variant = role
            .synchronized_variant()
            .context("missing synchronized target")?;
        let relative = Path::new("circuits/bin").join(
            role.source_path_for_committee(profile, self.committee)
                .context("missing synchronized entry point")?,
        );
        let source = self.root.join(&relative);
        let staging = tempfile::tempdir()?;
        let package = staging.path().join(relative);
        fs::create_dir_all(package.join("src"))?;
        fs::copy(source.join("src/main.nr"), package.join("src/main.nr"))?;
        let mut manifest: toml::Value =
            toml::from_str(&fs::read_to_string(source.join("Nargo.toml"))?)?;
        let lib = self.library();
        manifest["dependencies"]["lib"]["path"] = toml::Value::String(lib.to_string_lossy().into());
        fs::write(package.join("Nargo.toml"), toml::to_string(&manifest)?)?;
        let start = Instant::now();
        run(Command::new("nargo").arg("compile").current_dir(&package))?;
        let dest = variant_dir.join(role.dir_path());
        fs::create_dir_all(&dest)?;
        let name = format!("{}.json", role.as_str());
        let compiled = dest.join(&name);
        fs::copy(package.join("target").join(name), &compiled)?;
        artifacts::sanitize_paths(&compiled)?;
        run(Command::new(bb)
            .args(["write_vk", "-t", variant.verifier_target(), "-b"])
            .arg(&compiled)
            .arg("-o")
            .arg(&package))?;
        fs::copy(package.join("vk"), compiled.with_extension("vk"))?;
        let hash = fs::read(package.join("vk_hash"))?;
        ensure!(hash.len() == 32, "invalid VK hash length");
        fs::write(compiled.with_extension("vk_hash"), &hash)?;
        eprintln!(
            "{profile}/{} {role}: compiled and keyed in {:.2}s; VK 0x{}",
            self.committee,
            start.elapsed().as_secs_f64(),
            hex::encode(hash)
        );
        Ok(compiled)
    }
}

/// Compile the whole graph for its exact request. Publish the directory only after deriving
/// the recursive tree from the built key bytes and rendering Solidity from the EVM key.
pub fn build_request_dkg(root: &Path, cfg: &Configs, bb: &Path, output: &Path) -> Result<()> {
    ensure!(cfg.profile.is_sync_x3(), "expected the x3 request profile");
    let namespace = cfg.profile.artifacts_dir_for_committee(cfg.committee)?;
    ensure!(!output.exists(), "request-dkg requires a new directory");
    let (noir, bb_pin) = identity::toolchain(root)?;
    for (program, version) in [(Path::new("nargo"), &noir), (bb, &bb_pin)] {
        let observed = run(Command::new(program).arg("--version"))?;
        ensure!(
            crate::reports_version(&observed, version),
            "{} must be version {version}; observed {}",
            program.display(),
            observed.trim()
        );
    }
    let sources = StagedSources::new(root, cfg.committee, cfg.profile, true)?;
    let parent = output
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let staging = tempfile::tempdir_in(parent)?;
    let pair = staging.path().join(namespace);
    let mut keys = HashMap::new();
    let mut records = Vec::new();
    for role in CircuitName::synchronized_dkg(cfg.committee) {
        let variant = role
            .synchronized_variant()
            .context("missing synchronized target")?;
        let compiled = sources.compile(bb, &pair.join(variant.as_str()), cfg.profile, role)?;
        let vk = compiled.with_extension("vk");
        let hash: [u8; 32] = fs::read(compiled.with_extension("vk_hash"))?
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid VK hash length"))?;
        let mut record = json!({
            "path": format!("{}/{}", variant.as_str(), role.dir_path()),
            "target": variant.verifier_target(), "role": role.as_str(),
            "circuitSha256": checksum(&compiled)?, "vkSha256": checksum(&vk)?,
            "vkHash": format!("0x{}", hex::encode(hash)),
        });
        if role == CircuitName::DkgAggregator {
            let dir = compiled.parent().unwrap().canonicalize()?;
            run(Command::new("pnpm")
                .args(["exec", "tsx", "scripts/circuits/render-sync-honk.ts"])
                .arg(&dir)
                .arg(role.as_str())
                .env("E3_CUSTOM_BB", bb)
                .current_dir(root))?;
            record["soliditySha256"] = checksum(&dir.join("SynchronizedHonk.sol"))?.into();
        } else {
            keys.insert(role, (fs::read(vk)?, hash));
        }
        records.push(record);
    }
    let keys = publication_keys(cfg.committee, &keys)?;
    let record = json!({
        "profile": cfg.profile.name(), "committee": cfg.committee.as_str(),
        "cryptoConfigId": cfg.profile.crypto_config_id(cfg.committee)?,
        "scope": "candidate-dkg-keys", "circuits": records,
        "setupTreeHash": format!("0x{}", hex::encode(keys.tree()?)),
        "c5KeyHash": format!("0x{}", hex::encode(keys.c5.hash)),
    });
    fs::write(
        staging.path().join("source-build.json"),
        serde_json::to_vec_pretty(&record)?,
    )?;
    fs::rename(staging.path(), output)?;
    Ok(())
}
