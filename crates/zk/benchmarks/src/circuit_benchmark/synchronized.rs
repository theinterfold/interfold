// SPDX-License-Identifier: LGPL-3.0-only

//! Read-only replay of archived, pre-x3 Minimum proofs. Resolve the saved identity verbatim.
use super::{artifacts, noir_pin, protocol, resolve, run_logged, write_json, Options};
use anyhow::{ensure, Context, Result};
use e3_committee::CiphernodesCommitteeSize::Minimum;
use e3_fhe_params::BfvProfile;
use e3_zk_config::{CircuitName, CircuitVariant};
use serde_json::{json, Value};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

const ROLES: [CircuitName; 3] = CircuitName::SYNCHRONIZED_DECRYPTION;

/// Stage the exact recorded bytes in a private prover namespace. Never install a disabled pair.
fn stage(root: &Path, export: &Path, dest: &Path, profile: BfvProfile) -> Result<Value> {
    let source = export.join("candidate");
    let manifest = protocol::read_json(&source.join("manifest.json"))?;
    let pinned = root
        .join("circuits/qualification")
        .join(profile.name())
        .join("minimum")
        .join("manifest.json");
    ensure!(
        manifest == protocol::read_json(&pinned)?,
        "candidate differs from {}",
        pinned.display()
    );
    let circuits = manifest["circuits"]
        .as_array()
        .context("missing candidate circuits")?;
    ensure!(
        manifest["scope"] == "decryption-only"
            && manifest["formatVersion"] == 1
            && manifest["admissionEnabled"] == false
            && manifest["profile"] == profile.name()
            && manifest["committee"] == Minimum.as_str()
            && manifest["cryptoConfigId"] == profile.crypto_config_id(Minimum)?.to_string()
            && manifest["nargo"] == noir_pin(root)?
            && circuits.len() == ROLES.len(),
        "wrong candidate identity or role count"
    );
    for (&role, entry) in ROLES.iter().zip(circuits) {
        let variant = role
            .synchronized_variant()
            .context("not a candidate role")?;
        let relative = format!("{}/{}", variant.as_str(), role.dir_path());
        ensure!(
            entry["role"] == role.as_str()
                && entry["path"] == relative
                && entry["target"] == variant.verifier_target(),
            "wrong candidate role or variant for {role}"
        );
        let directory = dest.join(&relative);
        fs::create_dir_all(&directory)?;
        let copy = |file: &str| -> Result<PathBuf> {
            let output = directory.join(file);
            fs::copy(source.join(&relative).join(file), &output)?;
            Ok(output)
        };
        let compiled = copy(&format!("{}.json", role.as_str()))?;
        let vk = copy(&format!("{}.vk", role.as_str()))?;
        let pin = fs::read(copy(&format!("{}.vk_hash", role.as_str()))?)?;
        ensure!(
            pin.len() == 32
                && entry["vkHash"] == format!("0x{}", hex::encode(&pin))
                && entry["vkSha256"] == artifacts::digest(&vk)?
                && entry["circuitSha256"] == artifacts::digest(&compiled)?,
            "candidate digest or VK pin mismatch: {role}"
        );
        let document = protocol::read_json(&compiled)?;
        ensure!(
            document["noir_version"]
                .as_str()
                .is_some_and(|v| e3_zk_build::reports_version(
                    v,
                    manifest["nargo"].as_str().unwrap()
                )),
            "wrong compiled Noir version: {role}"
        );
        if variant == CircuitVariant::Evm {
            ensure!(
                entry["soliditySha256"] == artifacts::digest(&copy("SynchronizedHonk.sol")?)?,
                "wrong generated Solidity verifier for {role}"
            );
        }
    }
    Ok(manifest)
}

fn validate_variant(options: &Options) -> Result<()> {
    ensure!(
        options.variant == "recursive",
        "synchronized candidates have a fixed variant for each role: recursive leaves and an EVM outer"
    );
    Ok(())
}

fn gas(
    root: &Path,
    output: &Path,
    candidate: &Path,
    manifest: &Value,
    summary: &Value,
) -> Result<()> {
    let cfg = &summary["benchmark_config"];
    ensure!(
        cfg["mode"] == manifest["profile"]
            && cfg["committee"] == manifest["committee"]
            && cfg["sourceHash"] == manifest["sourceHash"],
        "saved proof configuration does not match the candidate"
    );
    let proof: protocol::ProofArtifact =
        serde_json::from_value(summary["folded_artifacts"]["decryption_aggregator"].clone())?;
    let measures = protocol::artifact_measures(&proof)?;
    let input = output.join("integration_summary.json");
    write_json(&input, summary)?;
    let result = (|| {
        let path = output.join("evm_verify_gas.json");
        run_logged(
            Command::new("pnpm")
                .args([
                    "exec",
                    "hardhat",
                    "run",
                    "--no-compile",
                    "scripts/benchmarkSynchronizedGas.ts",
                    "--network",
                    "hardhat",
                ])
                .current_dir(root.join("packages/interfold-contracts"))
                .env("BENCHMARK_FOLDED_JSON", &input)
                .env(
                    "BENCHMARK_SYNC_HONK",
                    candidate
                        .join(manifest["circuits"][2]["path"].as_str().unwrap())
                        .join("SynchronizedHonk.sol"),
                )
                .env("BENCHMARK_GAS_OUTPUT", &path),
            &output.join("evm-replay.log"),
        )?;
        let doc = protocol::read_json(&path)?;
        ensure!(
            doc["profile"] == cfg["mode"],
            "wrong EVM verifier configuration"
        );
        doc["verify_gas"]["dec"]
            .as_u64()
            .filter(|&v| v > 0)
            .context("missing decryption verifier gas")
    })();
    write_json(
        &output.join("crisp_verify_gas.json"),
        &json!({"scope":"synchronized-decryption","complete":result.is_ok(),"verify_gas":{"dec":result.as_ref().ok()},"artifacts":{"dec":measures},"error":result.as_ref().err().map(|e| format!("{e:#}"))}),
    )?;
    result.map(|_| ())
}

pub(super) fn replay(root: &Path, output: &Path, input: &Path, options: &Options) -> Result<()> {
    let saved = || -> Result<()> {
        validate_variant(options)?;
        let summary = protocol::read_json(&if input.is_dir() {
            input.join("integration_summary.json")
        } else {
            input.into()
        })?;
        let mode = summary["benchmark_config"]["mode"]
            .as_str()
            .context("missing saved profile")?;
        ensure!(
            matches!(mode, "sync-insecure-64" | "sync-secure-8192")
                && options.mode.as_deref().unwrap_or(mode) == mode
                && options.preset.as_deref().unwrap_or(&mode[5..]) == &mode[5..]
                && summary["benchmark_config"]["committee"]
                    .as_str()
                    .unwrap_or("minimum")
                    == "minimum"
                && options.committee.as_deref().unwrap_or("minimum") == "minimum",
            "replay selection differs from saved candidate"
        );
        let profile = mode.parse()?;
        let work = tempfile::tempdir_in(output)?;
        let stamp = stage(
            root,
            &resolve(
                root,
                options
                    .candidate
                    .as_deref()
                    .context("specify --candidate")?,
            ),
            work.path(),
            profile,
        )?;
        gas(root, output, work.path(), &stamp, &summary)
    };
    let result = saved();
    let path = output.join("crisp_verify_gas.json");
    if let Err(error) = &result {
        if !path.exists() {
            write_json(
                &path,
                &json!({"scope": "synchronized-decryption", "complete": false, "verify_gas": {"dec": null}, "error": format!("{error:#}")}),
            )?;
        }
    }
    result
}
