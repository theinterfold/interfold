// SPDX-License-Identifier: LGPL-3.0-only

//! Exercise the public CLI and its export contract without launching a prover.

use anyhow::Result;
use e3_committee::CiphernodesCommitteeSize::Micro;
use e3_fhe_params::BfvProfile;
use serde_json::{json, Value};
use std::{env, fs, os::unix::fs::PermissionsExt, path::Path, process::Command};

fn executable(path: &Path, script: &str) -> Result<()> {
    fs::write(path, script)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
    Ok(())
}

#[test]
fn insecure_alias_dry_run_defaults_to_the_minimum_x3_actor_test() -> Result<()> {
    let child = Command::new(env!("CARGO_BIN_EXE_e3-zk-benchmarks"))
        .args(["protocol", "--mode", "sync-insecure-64", "--dry-run"])
        .output()?;
    assert!(
        child.status.success(),
        "{}",
        String::from_utf8_lossy(&child.stderr)
    );
    let stdout = std::str::from_utf8(&child.stdout)?;
    assert!(stdout.contains("sync-x3-insecure-64/minimum:"), "{stdout}");
    assert!(
        stdout.contains(
            "actors::threshold_keyshare::tests::minimum_syncdec_x3_signed_dkg_to_plaintext"
        ),
        "{stdout}"
    );
    Ok(())
}

#[test]
fn micro_protocol_requires_a_successful_exact_child_and_its_checked_public_export() -> Result<()> {
    let profile = BfvProfile::SyncDecX3Secure8192;
    check_micro_protocol(profile.name(), profile, BfvProfile::SyncDecX3Insecure64)
}

#[test]
fn insecure_alias_runs_the_degree_64_x3_child_and_checks_its_export() -> Result<()> {
    check_micro_protocol(
        "sync-insecure-64",
        BfvProfile::SyncDecX3Insecure64,
        BfvProfile::SyncDecX3Secure8192,
    )
}

fn check_micro_protocol(mode: &str, profile: BfvProfile, other_profile: BfvProfile) -> Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path();
    let bb = dir.join("selected bb");
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let (_, bb_pin) = e3_zk_build::pinned_toolchain(&root)?;
    executable(
        &bb,
        &format!("#!/bin/sh\n[ \"$1\" = --version ] && echo '{bb_pin}'\n"),
    )?;
    executable(
        &dir.join("cargo"),
        r#"#!/bin/sh
set -eu
[ "$*" = "test --locked --release -p e3-keyshare --lib actors::threshold_keyshare::tests::${EXPECTED_COMMITTEE}_syncdec_x3_signed_dkg_to_plaintext -- --ignored --exact --nocapture --test-threads=1" ]
[ "$E3_CUSTOM_BB" = "$EXPECTED_BB" ]
[ "$BENCHMARK_MODE" = "$EXPECTED_MODE" ]
[ "$E3_ZK_PROVER_SKIP_FIXTURE_BUILD" = 1 ]
cat "$FIXTURE" > "$BENCHMARK_SUMMARY_OUTPUT"
exit "$CHILD_EXIT"
"#,
    )?;
    let paths = env::join_paths(
        std::iter::once(dir.to_path_buf()).chain(env::split_paths(&env::var_os("PATH").unwrap())),
    )?;
    let digest = "ae".repeat(32);
    let proof = json!({"proof_hex":"0x01", "public_inputs_hex":format!("0x{}", "00".repeat(32)),
        "compiled_sha256":digest, "vk_sha256":digest});
    let summary = json!({
        "integration_test": "micro_syncdec_x3_signed_dkg_to_plaintext",
        "benchmark_config": {"mode":profile.name(), "committee":"micro", "crypto_config_id":profile.crypto_config_id(Micro)?.to_string(),
            "committee_n":9, "committee_h":5, "committee_t":4, "keyshare_actors":9, "proof_aggregation_enabled":true},
        "actor_result": {"e3_id":"synthetic", "chain_id":31337, "confirmed_public_key_hash":format!("0x{digest}"), "ciphertext_commitment":format!("0x{digest}"),
            "owners":[0,2,4,6,8], "dealers":[0,2,4,6,8], "consents":5, "plaintext":37},
        "phase_timings": [{"label":"fixture interval", "seconds":2.5, "metric":"wall_clock"}],
        "folded_artifacts":{"dkg_aggregator":proof,"decryption_aggregator":proof},
    });
    let fixture = dir.join("summary.json");
    let run = |committee: &str, output: &Path, child_exit: &str| {
        Command::new(env!("CARGO_BIN_EXE_e3-zk-benchmarks"))
            .args(["protocol", "--mode", mode, "--committee", committee, "--bb"])
            .arg(&bb)
            .arg("--output")
            .arg(output)
            .env("EXPECTED_BB", bb.canonicalize()?)
            .env("EXPECTED_MODE", profile.name())
            .env("EXPECTED_COMMITTEE", committee)
            .env("PATH", &paths)
            .env("FIXTURE", &fixture)
            .env("CHILD_EXIT", child_exit)
            .output()
    };
    let valid = serde_json::to_string(&summary)?;
    fs::write(&fixture, &valid)?;
    let success = dir.join("successful run");
    let child = run("micro", &success, "0")?;
    assert!(
        child.status.success(),
        "{}",
        String::from_utf8_lossy(&child.stderr)
    );
    let read = |path| -> Result<Value> { Ok(serde_json::from_slice(&fs::read(path)?)?) };
    let folded = read(success.join("folded_artifacts.json"))?;
    assert_eq!(folded["preset"], profile.name());
    assert_eq!(folded["folded_artifacts"], summary["folded_artifacts"]);
    let outcome = read(success.join("protocol_results.json"))?;
    assert_eq!(outcome["complete"], true);
    assert!(outcome["verify_gas"]["dec"].is_null());
    assert!(!success.join("evm-replay.log").exists());
    let report = fs::read_to_string(success.join("report.md"))?;
    assert!(report.contains("| fixture interval | wall_clock | 2.500000 |"));
    assert!(report.contains("| plaintext | 37 |"));
    assert!(!run("micro", &success, "0")?.status.success());

    let mismatched = dir.join("Micro export for Minimum run");
    assert!(!run("minimum", &mismatched, "0")?.status.success());
    let result = read(mismatched.join("protocol_results.json"))?;
    assert_eq!(result["complete"], false);
    assert!(result["integration"]["error"]
        .as_str()
        .unwrap()
        .contains("not the selected minimum x3 actor test"));
    assert!(!mismatched.join("folded_artifacts.json").exists());

    let mut wrong_id = summary.clone();
    wrong_id["benchmark_config"]["crypto_config_id"] =
        json!(other_profile.crypto_config_id(Micro)?.to_string());
    let mut wrong_owners = summary;
    wrong_owners["actor_result"]["owners"] = json!([0, 2, 4, 6, 6]);
    for (name, code, export) in [
        ("child failed", "1", valid),
        ("wrong request ID", "0", serde_json::to_string(&wrong_id)?),
        ("wrong owners", "0", serde_json::to_string(&wrong_owners)?),
        ("truncated", "0", "{".into()),
    ] {
        fs::write(&fixture, export)?;
        let output = dir.join(name);
        assert!(
            !run("micro", &output, code)?.status.success(),
            "accepted invalid case: {name}"
        );
        assert_eq!(
            read(output.join("protocol_results.json"))?["complete"],
            false
        );
        assert!(!output.join("folded_artifacts.json").exists());
        assert!(
            fs::read_to_string(output.join("report.md"))?.contains("Actor benchmark incomplete")
        );
    }
    Ok(())
}
