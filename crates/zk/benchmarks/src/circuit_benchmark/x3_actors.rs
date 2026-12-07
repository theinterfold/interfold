// SPDX-License-Identifier: LGPL-3.0-only

//! The Minimum and Micro x3 actor tests build their own pinned circuits below request admission.

use super::{
    artifacts, new_output, protocol,
    records::{RunMetadata, Stage},
    render_saved, resolve, run, write_json, Options,
};
use anyhow::{ensure, Context, Result};
use e3_committee::CiphernodesCommitteeSize;
use e3_fhe_params::BfvProfile;
use e3_zk_config::{synchronized::verifier::X3RequestPins, CircuitVariant};
use serde_json::Value;
use std::{path::Path, process::Command};

pub(super) const PROFILE: BfvProfile = BfvProfile::SyncDecX3Secure8192;

pub(super) fn is_actor_mode(mode: Option<&str>) -> bool {
    mode == Some(PROFILE.name())
}

pub(super) fn execute(root: &Path, options: &Options) -> Result<()> {
    let committee: CiphernodesCommitteeSize = options
        .committee
        .as_deref()
        .context("select --committee minimum or micro for the x3 actor protocol")?
        .parse()?;
    ensure!(
        options.command == "protocol"
            && matches!(
                committee,
                CiphernodesCommitteeSize::Minimum | CiphernodesCommitteeSize::Micro
            ),
        "{PROFILE} supports protocol --committee minimum or micro (local actors)"
    );
    ensure!(
        options.input.is_none()
            && options.summary.is_none()
            && options.gas_json.is_none()
            && options.candidate.is_none()
            && options.artifacts.is_none(),
        "the x3 actor run builds its own private circuits"
    );
    ensure!(
        options.circuit.is_empty()
            && !options.leaf_only
            && !options.witness_only
            && !options.bench_compile
            && !options.bench_vk
            && !options.export_toml
            && !options.skip_gates
            && options.variant == "recursive"
            && options.multithread_jobs == 1,
        "the x3 actor run requires the complete graph, fixed proof variants and serial jobs"
    );
    let test = format!(
        "actors::threshold_keyshare::tests::{committee}_syncdec_x3_signed_dkg_to_plaintext"
    );
    if options.dry_run {
        println!("{PROFILE}/{committee}: e3-keyshare --lib {test} (ignored, exact, release)");
        return Ok(());
    }

    let request_pins = protocol::read_json(&root.join(format!(
        "circuits/experiments/sync-prf-x3/request-pins/{committee}.json"
    )))?;
    let (_, embedded) = X3RequestPins::RECORDS
        .into_iter()
        .find(|(size, _)| *size == committee)
        .with_context(|| format!("missing {committee} request pins"))?;
    let provenance = e3_zk_build::x3_request_provenance(root, committee)?;
    ensure!(
        request_pins == serde_json::from_str::<Value>(embedded)?
            && request_pins["provenance"] == provenance,
        "{committee} x3 sources or tool pins differ from the request definition"
    );
    let bb = artifacts::bb_binary(options.bb.as_deref().map(|p| resolve(root, p)).as_deref())?;
    let version = run(Command::new(&bb).arg("--version"))?;
    let bb_pin = provenance["bb"].as_str().context("missing bb version")?;
    ensure!(
        e3_zk_build::reports_version(&version, bb_pin),
        "bb must be {bb_pin}; observed {}",
        version.trim()
    );
    let output = new_output(root, options)?;
    let metadata = RunMetadata::new(
        root,
        PROFILE.name(),
        PROFILE.name(),
        committee,
        CircuitVariant::Recursive,
        request_pins,
        &bb,
        &version,
        provenance["nargo"]
            .as_str()
            .context("missing Noir version")?,
        Stage::unmeasured("canonical_build_command_wall"),
        options,
    )?;
    write_json(&output.join("benchmark_run_meta.json"), &metadata)?;
    let cfg = protocol::Configuration {
        mode: PROFILE.name().into(),
        preset: PROFILE.name().into(),
        committee,
        jobs: 1,
        bb_binary: Some(bb),
    };
    let result = protocol::collect(
        root,
        &output,
        &cfg,
        false,
        protocol::Input::X3Actors {
            request_pins: &metadata.artifact_stamp,
            test: &test,
        },
    );
    render_saved(&output)?;
    println!("Protocol output: {}", output.display());
    result
}

pub(super) fn validate_export(
    document: &Value,
    committee: CiphernodesCommitteeSize,
    test: &str,
) -> Result<()> {
    let cfg = &document["benchmark_config"];
    let shape = committee.values();
    ensure!(
        document["integration_test"] == test.rsplit("::").next().unwrap()
            && cfg["mode"] == PROFILE.name()
            && cfg["committee"] == committee.as_str()
            && cfg["crypto_config_id"] == PROFILE.crypto_config_id(committee)?.to_string()
            && cfg["committee_n"] == shape.n
            && cfg["committee_h"] == shape.h
            && cfg["committee_t"] == shape.threshold
            && cfg["keyshare_actors"] == shape.n,
        "integration export is not the selected {committee} x3 actor test"
    );
    let checked = &document["actor_result"];
    let owners: Vec<u32> = serde_json::from_value(checked["owners"].clone())?;
    ensure!(
        checked["plaintext"] == 37
            && checked["consents"] == shape.h
            && owners.len() == shape.threshold + 1
            && owners.windows(2).all(|pair| pair[0] < pair[1])
            && owners.iter().all(|&owner| (owner as usize) < shape.n)
            && checked["dealers"] == checked["owners"],
        "missing {committee} plaintext or confirmed roster contributions"
    );
    let is_digest = |value: &Value| {
        value.as_str().is_some_and(|s| {
            hex::decode_to_slice(s.strip_prefix("0x").unwrap_or(s), &mut [0; 32]).is_ok()
        })
    };
    ensure!(
        checked["e3_id"].as_str().is_some_and(|id| !id.is_empty())
            && checked["chain_id"].is_u64()
            && is_digest(&checked["confirmed_public_key_hash"])
            && is_digest(&checked["ciphertext_commitment"]),
        "missing {committee} request or key/ciphertext binding"
    );
    for role in ["dkg_aggregator", "decryption_aggregator"] {
        let artifact = &document["folded_artifacts"][role];
        ensure!(
            is_digest(&artifact["vk_sha256"]) && is_digest(&artifact["compiled_sha256"]),
            "missing {committee} {role} artifact identity"
        );
    }
    let phases = document["phase_timings"]
        .as_array()
        .context("missing actor phase timings")?;
    ensure!(
        !phases.is_empty()
            && phases.iter().all(|phase| phase["metric"] == "wall_clock"
                && phase["label"]
                    .as_str()
                    .is_some_and(|label| !label.is_empty())
                && phase["seconds"].as_f64().is_some_and(|s| s >= 0.0)),
        "invalid actor phase timings"
    );
    Ok(())
}
