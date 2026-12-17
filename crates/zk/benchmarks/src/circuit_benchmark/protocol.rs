// SPDX-License-Identifier: LGPL-3.0-only

use super::{
    artifacts,
    records::{calldata_gas, Stage},
    run_logged, write_json,
};
use anyhow::{bail, Context, Result};
use e3_committee::CiphernodesCommitteeSize;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    process::Command,
    time::Instant,
};

#[derive(Clone, Debug)]
pub(crate) struct Configuration {
    pub mode: String,
    pub preset: String,
    pub committee: CiphernodesCommitteeSize,
    pub jobs: usize,
    pub bb_binary: Option<PathBuf>,
}

pub(super) enum Input<'a> {
    SsActors,
    X3Actors {
        profile: e3_fhe_params::BfvProfile,
        request_pins: &'a serde_json::Value,
        test: &'a str,
    },
    SavedSs(&'a serde_json::Value),
}

#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct Outcome {
    pub measurement: Stage,
    pub error: Option<String>,
}
impl Outcome {
    fn export_failure(&mut self, error: &anyhow::Error) {
        self.measurement.success = Some(false);
        self.error = Some(format!("{error:#}"));
    }
    fn pending() -> Self {
        Self {
            measurement: Stage::unmeasured("external_command_wall"),
            error: None,
        }
    }
    fn execute(&mut self, command: &mut Command, log: &Path) -> Result<()> {
        let start = Instant::now();
        let result = run_logged(command, log);
        self.measurement.finish(start.elapsed(), &result);
        self.error = result.as_ref().err().map(|error| format!("{error:#}"));
        result
    }

    fn actor_export(
        &mut self,
        command: &mut Command,
        output: &Path,
        validate: impl FnOnce(&serde_json::Value) -> Result<()>,
    ) -> Result<FoldedArtifacts> {
        self.execute(command, &output.join("integration.log"))?;
        let export = read_json(&output.join("integration_summary.json")).and_then(|document| {
            validate(&document)?;
            if summary(&document)["benchmark_config"]["proof_aggregation_enabled"] != true {
                bail!("Integration export has proof aggregation disabled");
            }
            folded(&document)
        });
        if let Err(error) = &export {
            self.export_failure(error);
        }
        export
    }
}

#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct ProofArtifact {
    pub proof_hex: String,
    pub public_inputs_hex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compiled_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vk_sha256: Option<String>,
}
#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct FoldedArtifacts {
    pub dkg_aggregator: ProofArtifact,
    pub decryption_aggregator: ProofArtifact,
}
#[derive(Debug, Default, Deserialize, Serialize)]
pub(crate) struct VerifyGas {
    pub dkg: Option<u64>,
    pub dec: Option<u64>,
}
#[derive(Debug, Serialize)]
pub(crate) struct ArtifactMeasures {
    pub proof_size_bytes: usize,
    pub public_inputs_size_bytes: usize,
    pub calldata_gas_proof: u64,
    pub calldata_gas_public_inputs: u64,
    pub calldata_gas_total: u64,
}

pub(crate) fn artifact_measures(artifact: &ProofArtifact) -> Result<ArtifactMeasures> {
    let proof = hex::decode(
        artifact
            .proof_hex
            .strip_prefix("0x")
            .unwrap_or(&artifact.proof_hex),
    )
    .context("Invalid proof hex")?;
    let public = hex::decode(
        artifact
            .public_inputs_hex
            .strip_prefix("0x")
            .unwrap_or(&artifact.public_inputs_hex),
    )
    .context("Invalid public-input hex")?;
    if proof.is_empty() || public.is_empty() || !public.len().is_multiple_of(32) {
        bail!("Folded proof and 32-byte-aligned public inputs must be nonempty");
    }
    Ok(ArtifactMeasures {
        proof_size_bytes: proof.len(),
        public_inputs_size_bytes: public.len(),
        calldata_gas_proof: calldata_gas(&proof),
        calldata_gas_public_inputs: calldata_gas(&public),
        calldata_gas_total: calldata_gas(&proof) + calldata_gas(&public),
    })
}

pub(crate) fn read_json(path: &Path) -> Result<serde_json::Value> {
    serde_json::from_slice(&fs::read(path).with_context(|| format!("Read {}", path.display()))?)
        .with_context(|| format!("Parse {}", path.display()))
}
pub(crate) fn summary(document: &serde_json::Value) -> &serde_json::Value {
    if document["integration_summary"].is_object() {
        &document["integration_summary"]
    } else {
        document
    }
}

pub(crate) fn folded(document: &serde_json::Value) -> Result<FoldedArtifacts> {
    let document = summary(document);
    let artifacts: FoldedArtifacts =
        serde_json::from_value(if document["folded_artifacts"].is_object() {
            document["folded_artifacts"].clone()
        } else {
            document.clone()
        })
        .context("Missing folded DKG/decryption artifacts")?;
    artifact_measures(&artifacts.dkg_aggregator)?;
    artifact_measures(&artifacts.decryption_aggregator)?;
    Ok(artifacts)
}

/// The artifact archive that a benchmark label runs on, or `None` for an unknown label.
fn archive_of(label: &str) -> Option<&'static str> {
    match label {
        "insecure" | "insecure-64" => Some("insecure-64"),
        "insecure-lbfv" => Some("insecure-lbfv"),
        "secure" | "secure-8192" => Some("secure-8192"),
        "secure-16384" => Some("secure-16384"),
        _ => None,
    }
}

/// The benchmark mode of an artifact archive.
fn mode_of(archive: &str) -> &'static str {
    if archive.starts_with("secure-") {
        "secure"
    } else {
        "insecure"
    }
}

pub(crate) fn configuration(
    document: &serde_json::Value,
    mode: Option<&str>,
    preset: Option<&str>,
    committee: Option<&str>,
    jobs: usize,
) -> Result<Configuration> {
    let document = summary(document);
    let cfg = &document["benchmark_config"];
    // An export names its archive in `bfv_preset_subdir` (or a folded document in `preset`); its
    // `mode` is the scenario label, which is `insecure`/`secure` for trBFV and the archive's name
    // for an l-BFV run.
    let labelled = cfg["mode"]
        .as_str()
        .map(|label| {
            archive_of(label).with_context(|| format!("Exported mode {label} is not supported"))
        })
        .transpose()?;
    let subdir = cfg["bfv_preset_subdir"]
        .as_str()
        .or_else(|| document["preset"].as_str())
        .map(|name| {
            archive_of(name)
                .filter(|archive| *archive == name)
                .with_context(|| format!("Exported preset {name} is not an artifact archive"))
        })
        .transpose()?;
    if labelled
        .zip(subdir)
        .is_some_and(|(label, subdir)| label != subdir)
    {
        bail!("Exported preset disagrees with its benchmark mode");
    }
    let requested_archive = preset
        .map(|name| {
            archive_of(name)
                .filter(|archive| *archive == name)
                .with_context(|| format!("Replay preset {name} is not an artifact archive"))
        })
        .transpose()?;
    if let (Some(requested), Some(stored)) = (requested_archive, subdir.or(labelled)) {
        if requested != stored {
            bail!("Replay preset {requested} disagrees with exported preset {stored}");
        }
    }
    let exported = subdir.or(labelled).or(requested_archive);
    let stored_mode = exported.map(mode_of);
    if let (Some(requested), Some(stored)) = (mode, stored_mode) {
        if requested != stored {
            bail!("Replay mode {requested} disagrees with exported mode {stored}");
        }
    }
    let mode = mode
        .or(stored_mode)
        .context("Specify --mode for an export without preset metadata")?;
    let default_archive = match mode {
        "insecure" => "insecure-64",
        "secure" => "secure-8192",
        _ => bail!("Mode must be insecure or secure"),
    };
    let preset = exported.unwrap_or(default_archive);
    let counts = CiphernodesCommitteeSize::ALL.into_iter().find(|committee| {
        let values = committee.values();
        cfg["committee_n"].as_u64() == Some(values.n as u64)
            && cfg["committee_t"].as_u64() == Some(values.threshold as u64)
            && cfg["committee_h"].as_u64() == Some(values.h as u64)
    });
    let stored_committee = match cfg["committee"]
        .as_str()
        .or_else(|| document["committee"].as_str())
    {
        // The archived name alone cannot distinguish this shape from a future Large committee.
        Some("large") if counts == Some(CiphernodesCommitteeSize::Medium) => counts,
        Some(name) => Some(name.parse::<CiphernodesCommitteeSize>()?),
        None => counts,
    };
    let requested = committee
        .map(str::parse::<CiphernodesCommitteeSize>)
        .transpose()?;
    if stored_committee.is_none()
        && ["committee_n", "committee_t", "committee_h"]
            .iter()
            .any(|key| !cfg[*key].is_null())
    {
        bail!("Exported committee counts do not identify a supported committee");
    }
    if let (Some(requested), Some(stored)) = (requested, stored_committee) {
        if requested != stored {
            bail!("Replay committee disagrees with exported committee");
        }
    }
    if let Some(stored) = stored_committee {
        let values = stored.values();
        for (key, expected) in [
            ("committee_n", values.n),
            ("committee_t", values.threshold),
            ("committee_h", values.h),
        ] {
            if !cfg[key].is_null() && cfg[key].as_u64() != Some(expected as u64) {
                bail!("Exported {key} disagrees with its named committee");
            }
        }
    }
    let committee = requested
        .or(stored_committee)
        .context("Specify --committee for an export without committee metadata")?;
    Ok(Configuration {
        mode: mode.into(),
        preset: preset.into(),
        committee,
        jobs,
        bb_binary: None,
    })
}

pub(crate) fn validate_active(root: &Path, cfg: &Configuration) -> Result<serde_json::Value> {
    let committee = cfg.committee.to_string();
    let policy = e3_zk_build::build_pairs(root)?;
    if !policy
        .iter()
        .any(|pair| pair[0] == cfg.preset && pair[1] == committee)
    {
        bail!("Unsupported artifact pair: {}/{committee}", cfg.preset);
    }
    let active = read_json(&root.join("circuits/bin/.active-preset.json"))?;
    if active["preset"] != cfg.preset || active["committee"] != committee {
        bail!("SS integration requires active {}/{committee}; select its existing artifacts with pnpm build:circuits --preset {} --committee {committee} --hydrate-bin-only", cfg.preset, cfg.preset);
    }
    let dist = root.join("dist/circuits");
    let stamp = artifacts::validate_pair(&dist, &cfg.preset, &committee)?;
    if active["sourceHash"] != stamp["sourceHash"] {
        bail!(
            "Active circuits and archived {}/{committee} have different source hashes",
            cfg.preset
        );
    }
    let manifest = read_json(&dist.join("checksums.json"))?;
    if manifest["algorithm"] != "sha256" {
        bail!("Artifact manifest must use sha256");
    }
    for artifact in e3_zk_build::required_artifacts(&cfg.preset) {
        let relative = format!("{}/{committee}/{artifact}", cfg.preset);
        let expected = manifest["files"][&relative]
            .as_str()
            .with_context(|| format!("Manifest does not cover {relative}"))?;
        if artifacts::digest(&dist.join(&relative))? != expected {
            bail!("Artifact checksum mismatch: {relative}");
        }
    }
    Ok(stamp)
}

/// The scenario runner picks its parameter family from `BENCHMARK_MODE` alone: `insecure` and
/// `secure` run trBFV, and the l-BFV presets are named by their archive.
fn scenario_label(cfg: &Configuration) -> &str {
    match cfg.preset.as_str() {
        "insecure-lbfv" | "secure-16384" => &cfg.preset,
        _ => &cfg.mode,
    }
}

fn release_test(root: &Path, bb: &Path, target: &[&str], test: &str) -> Command {
    let mut command = Command::new("cargo");
    command
        .args(["test", "--locked", "--release", "-p"])
        .args(target)
        .arg(test)
        .args([
            "--",
            "--ignored",
            "--exact",
            "--nocapture",
            "--test-threads=1",
        ])
        .current_dir(root)
        .env("E3_CUSTOM_BB", bb);
    command
}

pub(super) fn keyshare_command(root: &Path, bb: &Path, test: &str) -> Command {
    let mut command = release_test(root, bb, &["e3-keyshare", "--lib"], test);
    command.env(
        "RUST_MIN_STACK",
        std::env::var_os("RUST_MIN_STACK").unwrap_or_else(|| "16777216".into()),
    );
    command
}

fn system_command(root: &Path, cfg: &Configuration, test: &str) -> Result<Command> {
    let bb = cfg
        .bb_binary
        .as_deref()
        .context("Integration requires the runner's validated BB selection")?;
    let mut command = release_test(root, bb, &["e3-tests", "--test", "integration"], test);
    command
        .env("BENCHMARK_MODE", scenario_label(cfg))
        .env("CIPHERNODE_SKIP_PROOF_AGGREGATION", "false")
        .env("BENCHMARK_MULTITHREAD_JOBS", cfg.jobs.to_string());
    Ok(command)
}

pub(crate) fn integration_command(
    root: &Path,
    output: &Path,
    cfg: &Configuration,
) -> Result<Command> {
    let mut command = system_command(root, cfg, "benchmark_trbfv_actor")?;
    command
        .env(
            "BENCHMARK_FOLDED_OUTPUT",
            output.join("folded_artifacts.json"),
        )
        .env(
            "BENCHMARK_SUMMARY_OUTPUT",
            output.join("integration_summary.json"),
        );
    Ok(command)
}

/// A child can mine the expected result and then fail during shutdown or gas estimation.
pub(super) fn run_request(
    command: &mut Command,
    output: &Path,
    validate: impl FnOnce(&serde_json::Value) -> Result<()>,
) -> Result<()> {
    let path = output.join("request_receipt.json");
    let child = run_logged(
        command.env("E3_BENCHMARK_REQUEST_OUTPUT", &path),
        &output.join("request.log"),
    );
    let receipt = read_json(&path).and_then(|saved| validate(&saved));
    write_json(
        &output.join("request_outcome.json"),
        &serde_json::json!({
            "complete": child.is_ok() && receipt.is_ok(),
            "command_succeeded": child.is_ok(),
            "command_error": child.as_ref().err().map(|e| format!("{e:#}")),
            "receipt_valid": receipt.is_ok(),
            "receipt_error": receipt.as_ref().err().map(|e| format!("{e:#}")),
        }),
    )?;
    child.and(receipt)
}

pub(super) fn request(
    root: &Path,
    output: &Path,
    cfg: &Configuration,
    archive: &Path,
    archive_stamp: &serde_json::Value,
) -> Result<()> {
    validate_active(root, cfg)?;
    run_request(
        system_command(root, cfg, "benchmark_ss_cli_request")?
            .env("E3_BENCHMARK_REQUEST_ARCHIVE", archive)
            .env(
                "E3_BENCHMARK_ARCHIVE_STAMP",
                serde_json::to_string(archive_stamp)?,
            )
            .env(
                "RUST_MIN_STACK",
                std::env::var_os("RUST_MIN_STACK").unwrap_or_else(|| "16777216".into()),
            ),
        output,
        |saved| {
            anyhow::ensure!(
                saved["profile"] == format!("ss-{}", cfg.preset)
                    && saved["plaintext"] == 37
                    && saved["committee"] == "minimum",
                "missing SS Minimum request outcome"
            );
            anyhow::ensure!(
                &saved["artifact_stamp"] == archive_stamp,
                "SS request receipt does not identify the selected circuit archive"
            );
            Ok(())
        },
    )
}

pub(crate) fn evm_command(
    root: &Path,
    output: &Path,
    folded_path: &Path,
    cfg: &Configuration,
) -> Command {
    let mut command = Command::new("pnpm");
    command
        .args([
            "hardhat",
            "run",
            "scripts/benchmarkGasFromRaw.ts",
            // Chain 1, the chain the integration run binds its V2 DKG proof to.
            "--network",
            "benchmark",
        ])
        .current_dir(root.join("packages/interfold-contracts"))
        .env("BENCHMARK_RAW_DIR", output.join("raw"))
        .env("BENCHMARK_GAS_OUTPUT", output.join("evm_verify_gas.json"))
        .env("BENCHMARK_FOLDED_JSON", folded_path)
        .env("BENCHMARK_PRESET", &cfg.preset)
        .env("BENCHMARK_COMMITTEE", cfg.committee.to_string());
    command
}

#[derive(Serialize)]
struct Results {
    schema_version: u32,
    artifact_stamp: serde_json::Value,
    source: &'static str,
    verify_gas: VerifyGas,
    artifacts: BTreeMap<String, ArtifactMeasures>,
    integration: Outcome,
    replay: Outcome,
    error: Option<String>,
    complete: bool,
}

pub(super) fn collect(
    root: &Path,
    output: &Path,
    cfg: &Configuration,
    gas: bool,
    input: Input<'_>,
) -> Result<()> {
    let mut results = Results {
        schema_version: 2,
        artifact_stamp: serde_json::Value::Null,
        source: match input {
            Input::SsActors => "integration_and_evm_measurements",
            Input::SavedSs(_) => "saved_folded_proof_evm_replay",
            Input::X3Actors { .. } => "local_signed_dkg_actor_run",
        },
        verify_gas: VerifyGas::default(),
        artifacts: BTreeMap::new(),
        integration: Outcome::pending(),
        replay: Outcome::pending(),
        error: None,
        complete: false,
    };
    let result = (|| -> Result<()> {
        results.artifact_stamp = match input {
            Input::X3Actors { request_pins, .. } => request_pins.clone(),
            _ => validate_active(root, cfg)?,
        };
        let artifacts = match input {
            Input::SavedSs(document) => {
                let artifacts = folded(document)?;
                write_json(&output.join("integration_summary.json"), summary(document))?;
                artifacts
            }
            Input::SsActors => results.integration.actor_export(
                &mut integration_command(root, output, cfg)?,
                output,
                |document| {
                    let exported = configuration(
                        document,
                        Some(&cfg.mode),
                        None,
                        Some(cfg.committee.as_str()),
                        cfg.jobs,
                    )?;
                    anyhow::ensure!(
                        exported.preset == cfg.preset,
                        "Integration ran the {} scenario, not {}",
                        exported.preset,
                        cfg.preset
                    );
                    Ok(())
                },
            )?,
            Input::X3Actors { test, profile, .. } => {
                anyhow::ensure!(!gas, "the x3 actor benchmark ends at local plaintext");
                let bb = cfg
                    .bb_binary
                    .as_deref()
                    .context("missing validated BB for x3 actors")?;
                results.integration.actor_export(
                    keyshare_command(root, bb, test)
                        .env("BENCHMARK_MODE", profile.name())
                        .env("E3_ZK_PROVER_SKIP_FIXTURE_BUILD", "1")
                        .env(
                            "BENCHMARK_SUMMARY_OUTPUT",
                            output.join("integration_summary.json"),
                        ),
                    output,
                    |document| {
                        super::x3_actors::validate_export(document, profile, cfg.committee, test)
                    },
                )?
            }
        };
        results
            .artifacts
            .insert("dkg".into(), artifact_measures(&artifacts.dkg_aggregator)?);
        results.artifacts.insert(
            "dec".into(),
            artifact_measures(&artifacts.decryption_aggregator)?,
        );
        let folded_path = output.join("folded_artifacts.json");
        let mut folded_document = serde_json::json!({ "preset": cfg.preset, "committee": cfg.committee.to_string(), "folded_artifacts": artifacts });
        // A V2 DKG proof is bound to the run's chain, E3 and committee; the replay needs them.
        let saved = read_json(&output.join("integration_summary.json"))?;
        let replay_context = &summary(&saved)["replay_context"];
        if !replay_context.is_null() {
            folded_document["replay_context"] = replay_context.clone();
        }
        write_json(&folded_path, &folded_document)?;
        if !gas {
            results.complete = true;
            return Ok(());
        }
        results.replay.execute(
            &mut evm_command(root, output, &folded_path, cfg),
            &output.join("evm-replay.log"),
        )?;
        let export = (|| -> Result<VerifyGas> {
            let evm = read_json(&output.join("evm_verify_gas.json"))?;
            if evm["bfv_preset"] != cfg.preset || evm["bfv_committee"] != cfg.committee.to_string()
            {
                bail!("EVM replay returned another artifact configuration");
            }
            let gas: VerifyGas = serde_json::from_value(evm["verify_gas"].clone())?;
            if gas.dkg.is_none() || gas.dec.is_none() {
                bail!("EVM replay omitted DKG or decryption verifier gas");
            }
            Ok(gas)
        })();
        if let Err(error) = &export {
            results.replay.export_failure(error);
        }
        let evm = export?;
        results.verify_gas.dkg = evm.dkg;
        results.verify_gas.dec = evm.dec;
        results.complete = true;
        Ok(())
    })();
    if let Err(error) = &result {
        if results.integration.error.is_none() && results.replay.error.is_none() {
            results.replay.error = Some(format!("{error:#}"));
        }
        results.error = Some(format!("{error:#}"));
        results.complete = false;
    }
    write_json(&output.join("protocol_results.json"), &results)?;
    write_json(&output.join("crisp_verify_gas.json"), &results)?;
    result
}

pub(crate) fn replay(
    root: &Path,
    output: &Path,
    input: &Path,
    mode: Option<&str>,
    preset: Option<&str>,
    committee: Option<&str>,
) -> Result<()> {
    let result = (|| -> Result<()> {
        let path: PathBuf = if input.is_dir() {
            input.join("integration_summary.json")
        } else {
            input.to_path_buf()
        };
        let document = read_json(&path)?;
        let cfg = configuration(&document, mode, preset, committee, 1)?;
        folded(&document)?;
        collect(root, output, &cfg, true, Input::SavedSs(&document))
    })();
    if let Err(error) = &result {
        if !output.join("protocol_results.json").exists() {
            let document = serde_json::json!({"schema_version":2,"complete":false,"source":"saved_folded_proof_evm_replay","verify_gas":{"dkg":null,"dec":null},"replay":{"measurement":{"success":false,"time_seconds":null,"metric":"external_command_wall"},"error":format!("{error:#}")}});
            write_json(&output.join("protocol_results.json"), &document)?;
            write_json(&output.join("crisp_verify_gas.json"), &document)?;
        }
    }
    result
}
