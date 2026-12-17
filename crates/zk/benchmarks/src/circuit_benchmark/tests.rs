// SPDX-License-Identifier: LGPL-3.0-only
#![allow(unused_imports)]

use super::*;
use records::{Record, Stage};
use selection::{Case, Config};

#[test]
fn configured_leaf_selection_rejects_unknown_or_restricted_cases() {
    let config: Config = serde_json::from_str(include_str!(
        "../../../../../circuits/benchmarks/config.json"
    ))
    .unwrap();
    assert_eq!(
        config
            .select_for_preset("secure", "secure-8192", &[])
            .unwrap()
            .len(),
        18
    );
    assert_eq!(
        config
            .select_for_preset("insecure", "insecure-64", &[])
            .unwrap()
            .len(),
        17
    );
    assert!(config
        .select_for_preset("insecure", "insecure-64", &["config".into()])
        .is_err());
    assert!(config
        .select_for_preset("secure", "secure-8192", &["threshold/missing".into()])
        .is_err());
    assert_eq!(
        config
            .select_for_preset(
                "secure",
                "secure-8192",
                &["threshold/user_data_encryption".into()],
            )
            .unwrap(),
        [Case::Ude]
    );
    // The legs are proven inside one circuit; there is no standalone leg to select.
    assert!(config
        .select_for_preset(
            "secure",
            "secure-8192",
            &["threshold/user_data_encryption_ct0".into()],
        )
        .is_err());
}

#[test]
fn x3_only_selects_complete_actor_protocols() {
    let temp = tempfile::tempdir().unwrap();
    let output = temp.path().join("not-created");
    for (operation, committee, extra, valid) in [
        ("protocol", "micro", vec![], true),
        ("protocol", "minimum", vec![], true),
        ("protocol", "small", vec![], true),
        ("protocol", "medium", vec![], true),
        ("protocol", "large", vec![], false),
        ("request", "minimum", vec![], false),
        ("request", "micro", vec![], false),
        ("gas", "micro", vec![], false),
        ("run", "micro", vec![], false),
        ("protocol", "micro", vec!["--witness-only"], false),
        (
            "protocol",
            "micro",
            vec!["--candidate", "legacy-export"],
            false,
        ),
        ("protocol", "micro", vec!["--multithread-jobs", "2"], false),
    ] {
        let options = Options::parse_from(
            [
                "bench",
                operation,
                "--mode",
                "sync-x3-secure-8192",
                "--committee",
                committee,
                "--dry-run",
                "--bb",
                "/absent-bb",
                "--output",
                output.to_str().unwrap(),
            ]
            .into_iter()
            .chain(extra),
        );
        assert_eq!(execute(&root(), &options).is_ok(), valid);
        assert!(!output.exists());
    }
}

#[test]
fn ordinary_syncdec_selects_the_x3_actor_protocol_without_a_legacy_export() {
    for mode in ["sync-secure-8192", "sync-insecure-64"] {
        let options = Options::parse_from([
            "bench",
            "protocol",
            "--mode",
            mode,
            "--committee",
            "micro",
            "--dry-run",
        ]);
        execute(&root(), &options).unwrap();
    }
}

#[test]
fn ss_request_selects_only_complete_minimum_runs() {
    for (args, valid) in [
        (vec!["--committee", "minimum"], true),
        (vec!["--committee", "micro"], false),
        (vec!["--leaf-only"], false),
        (vec!["--candidate", "/unused"], false),
    ] {
        let options = Options::parse_from(
            ["bench", "request", "--dry-run", "--mode", "secure"]
                .into_iter()
                .chain(args),
        );
        assert_eq!(execute(&root(), &options).is_ok(), valid);
    }
}

#[test]
fn synchronized_replay_preserves_wrong_profile_failure_without_running_tools() {
    let temp = tempfile::tempdir().unwrap();
    let input = temp.path().join("summary.json");
    let output = temp.path().join("replay");
    write_json(
        &input,
        &serde_json::json!({"benchmark_config": {"mode":"sync-secure-8192"}}),
    )
    .unwrap();
    let options = Options::parse_from([
        "bench",
        "replay",
        "--input",
        input.to_str().unwrap(),
        "--output",
        output.to_str().unwrap(),
        "--candidate",
        "no-artifacts",
        "--mode",
        "sync-insecure-64",
    ]);
    let error = execute(temp.path(), &options).unwrap_err();
    assert!(error.to_string().contains("replay selection differs"));
    let gas = protocol::read_json(&output.join("crisp_verify_gas.json")).unwrap();
    assert_eq!(gas["complete"], false);
    assert!(gas["verify_gas"]["dec"].is_null());
    assert!(!output.join("evm-replay.log").exists());
}

#[test]
fn synchronized_replay_rejects_variant_before_staging_the_candidate() {
    let temp = tempfile::tempdir().unwrap();
    let input = temp.path().join("summary.json");
    write_json(
        &input,
        &serde_json::json!({"benchmark_config": {"mode": "sync-insecure-64"}}),
    )
    .unwrap();
    for variant in ["invalid", "default", "evm"] {
        let options = Options::parse_from([
            "bench",
            "replay",
            "--input",
            "summary.json",
            "--output",
            variant,
            "--candidate",
            "absent",
            "--variant",
            variant,
        ]);
        let error = execute(temp.path(), &options).unwrap_err();
        assert!(error.to_string().contains("variant"), "{error:#}");
        let gas =
            protocol::read_json(&temp.path().join(variant).join("crisp_verify_gas.json")).unwrap();
        assert_eq!(gas["complete"], false);
        assert_eq!(gas["error"], error.to_string());
    }
}

#[test]
fn l_bfv_presets_select_only_the_circuits_their_archives_serve() {
    let config: Config = serde_json::from_str(include_str!(
        "../../../../../circuits/benchmarks/config.json"
    ))
    .unwrap();
    let selected = |mode, preset| -> Vec<String> {
        config
            .select_for_preset(mode, preset, &[])
            .unwrap()
            .into_iter()
            .map(Case::path)
            .collect()
    };
    // C3, C4 and C7 are selected under the names the production adapters resolve.
    let chunked = [
        "lbfv/dkg/share_encryption_chunked",
        "lbfv/dkg/share_decryption_chunked",
        "lbfv/threshold/decrypted_shares_aggregation_wide",
    ];
    let legacy = [
        "dkg/share_encryption",
        "dkg/share_decryption",
        "threshold/decrypted_shares_aggregation",
    ];
    let insecure = selected("insecure", "insecure-lbfv");
    assert_eq!(insecure.len(), 14);
    assert!(insecure.contains(&"lbfv/threshold/rlk_generation".to_string()));
    assert!(!insecure.contains(&"dkg/sk_share_computation".to_string()));
    for path in chunked {
        assert!(insecure.contains(&path.to_string()), "{path}");
    }
    for path in legacy {
        assert!(!insecure.contains(&path.to_string()), "{path}");
    }

    let secure = selected("secure", "secure-16384");
    assert_eq!(secure.len(), 12);
    for path in chunked {
        assert!(secure.contains(&path.to_string()), "{path}");
    }
    for trbfv_only in legacy.into_iter().chain([
        "threshold/user_data_encryption",
        "threshold/pk_generation",
        "threshold/pk_aggregation",
    ]) {
        assert!(!secure.contains(&trbfv_only.to_string()), "{trbfv_only}");
    }
    // C6 is the same circuit on every path, so its bare entry selects it for every preset.
    for (mode, preset) in [
        ("insecure", "insecure-64"),
        ("insecure", "insecure-lbfv"),
        ("secure", "secure-8192"),
        ("secure", "secure-16384"),
    ] {
        assert!(selected(mode, preset).contains(&"threshold/share_decryption".to_string()));
    }
    for preset in ["insecure-64", "secure-8192"] {
        let mode = if preset == "insecure-64" {
            "insecure"
        } else {
            "secure"
        };
        let trbfv = selected(mode, preset);
        for path in legacy {
            assert!(trbfv.contains(&path.to_string()), "{preset} {path}");
        }
        for path in chunked {
            assert!(!trbfv.contains(&path.to_string()), "{preset} {path}");
        }
    }
    assert!(!selected("insecure", "insecure-64")
        .iter()
        .any(|path| path.starts_with("lbfv/")));
}

#[test]
fn every_accepted_preset_lists_its_cases_on_the_real_build_policy() {
    for (mode, preset, committee) in [
        ("insecure", "insecure-64", "minimum"),
        ("insecure", "insecure-lbfv", "minimum"),
        ("secure", "secure-8192", "minimum"),
        ("secure", "secure-16384", "small"),
    ] {
        let options = clap::Parser::parse_from([
            "benchmark",
            "list",
            "--mode",
            mode,
            "--preset",
            preset,
            "--committee",
            committee,
        ]);
        execute(&root(), &options).unwrap_or_else(|error| panic!("{preset}: {error:#}"));
    }
    // The insecure default is the trBFV archive, as on `main`.
    let options = clap::Parser::parse_from(["benchmark", "list", "--committee", "minimum"]);
    execute(&root(), &options).unwrap();
    for (mode, preset) in [
        ("insecure", "insecure"),
        ("insecure", "secure-16384"),
        ("secure", "insecure-lbfv"),
    ] {
        let options = clap::Parser::parse_from([
            "benchmark",
            "list",
            "--mode",
            mode,
            "--preset",
            preset,
            "--committee",
            "minimum",
        ]);
        assert!(execute(&root(), &options).is_err(), "{mode} {preset}");
    }
}

#[test]
fn report_reloads_child_status_separately_from_mined_evidence() -> Result<()> {
    let good = r#"{"plaintext":37,"plaintext_tx":"mined","submission_to_receipt_seconds":null}"#;
    for (bytes, exit, valid) in [
        (good, 0, true),
        (good, 1, true),
        (r#"{"plaintext":38,"plaintext_tx":"mined"}"#, 0, false),
        ("truncated", 0, false),
        ("", 1, false),
    ] {
        let temp = tempfile::tempdir()?;
        let output = temp.path();
        let mut child = Command::new("sh");
        child
            .args([
                "-c",
                r#"
                if [ -n "$1" ]; then printf %s "$1" > "$E3_BENCHMARK_REQUEST_OUTPUT"; fi
                exit "$2"
            "#,
                "child",
                bytes,
            ])
            .arg(exit.to_string());
        let run = protocol::run_request(&mut child, output, |saved| {
            anyhow::ensure!(saved["plaintext"] == 37, "unexpected plaintext");
            Ok(())
        });
        assert_eq!(run.is_ok(), exit == 0 && valid);
        render_saved(output)?;
        let report = output.join("later.md");
        report::command(output, Some(&report), None, None)?;
        let text = fs::read_to_string(report)?;
        assert_eq!(text, fs::read_to_string(output.join("report.md"))?);
        assert!(text.contains(&format!("| complete | {} |", run.is_ok())));
        assert!(text.contains(&format!("| command_succeeded | {} |", exit == 0)));
        assert!(text.contains(&format!("| receipt_valid | {valid} |")));
        if bytes.contains("mined") {
            assert!(text.contains("| plaintext_tx | mined |"));
        }
        if bytes == good {
            assert!(text.contains("| submission_to_receipt_seconds | N/A |"));
        }
        if !bytes.is_empty() {
            assert_eq!(
                fs::read_to_string(output.join("request_receipt.json"))?,
                bytes
            );
        }
    }
    Ok(())
}

#[test]
fn chunk_and_limb_cases_always_run_in_the_default_variant() {
    use e3_zk_config::{CircuitName, CircuitVariant};
    for chunk in [
        CircuitName::SkShareComputationChain,
        CircuitName::SkShareComputationChainLast,
        CircuitName::ESmShareComputationChain,
        CircuitName::ESmShareComputationChainLast,
        CircuitName::DkgShareDecryptionLimb0,
        CircuitName::DkgShareDecryptionLimb1,
        CircuitName::DkgShareDecryptionLimb2,
    ] {
        for requested in [
            CircuitVariant::Recursive,
            CircuitVariant::Default,
            CircuitVariant::Evm,
        ] {
            let case = Case::Named(chunk);
            assert_eq!(case.variant(requested), CircuitVariant::Default);
            let record = Record::new(case, "insecure", case.variant(requested));
            assert_eq!(record.variant, "default");
        }
    }
    // Every other case, the final C2 and C4 circuits included, runs in the requested variant.
    for case in [
        Case::Named(CircuitName::SkShareComputation),
        Case::Named(CircuitName::ESmShareComputation),
        Case::Named(CircuitName::DkgShareDecryption),
        Case::Named(CircuitName::PkBfv),
        Case::Ude,
    ] {
        assert_eq!(
            case.variant(CircuitVariant::Recursive),
            CircuitVariant::Recursive
        );
    }
}

#[test]
fn saved_graph_outcome_distinguishes_a_failed_join_from_a_successful_leaf_run() -> Result<()> {
    use e3_zk_config::{CircuitName, CircuitVariant};
    let [_, leaf, outer] = CircuitName::SYNCHRONIZED_DECRYPTION;
    for (last, error) in [
        (leaf, None),
        (outer, Some("outer public signals differ from C7")),
    ] {
        let output = tempfile::tempdir()?;
        let raw = output.path().join("raw");
        fs::create_dir(&raw)?;
        let mut record = Record::new(
            Case::Named(leaf),
            "sync-secure-8192",
            CircuitVariant::Recursive,
        );
        record.verification.success = Some(true);
        write_json(&raw.join("c7.json"), &record)?;
        let complete = error.is_none();
        write_json(
            &output.path().join("graph_outcome.json"),
            &serde_json::json!({
                "last_requested_circuit": last.dir_path(), "complete": complete, "error": error,
            }),
        )?;
        let data = report::load(output.path(), None, None)?;
        assert_eq!(data.leaves.len(), 1);
        let text = report::render(&data)?;
        assert!(text.contains(&format!("| complete | {complete} |")));
        assert!(text.contains(&format!("| last_requested_circuit | {} |", last.dir_path())));
        assert_eq!(
            text.contains("outer public signals differ from C7"),
            !complete
        );
    }
    Ok(())
}

#[test]
fn unmeasured_and_failed_stages_are_distinct_and_calldata_uses_actual_bytes() {
    let mut record = Record::new(Case::Ude, "secure", e3_zk_config::CircuitVariant::Recursive);
    let before = serde_json::to_value(&record).unwrap();
    assert!(before["execution"]["time_seconds"].is_null());
    assert!(before["proof_size_bytes"].is_null());
    let failure: anyhow::Result<()> = Err(anyhow::anyhow!("execution failed"));
    record
        .execution
        .finish(std::time::Duration::from_millis(25), &failure);
    assert_eq!(record.execution.success, Some(false));
    assert_eq!(record.execution.time_seconds, Some(0.025));
    record.proof_bytes(&[0, 1, 0xff], &[0]);
    assert_eq!(record.proof_size_bytes, Some(3));
    assert_eq!(record.public_inputs_size_bytes, Some(1));
    assert_eq!(record.calldata_gas_total, Some(40));
    let mut unmeasured = Stage::unmeasured("optional_vk");
    let success: anyhow::Result<()> = Ok(());
    unmeasured.finish(std::time::Duration::ZERO, &success);
    assert_eq!(unmeasured.time_seconds, Some(0.0));
    assert_eq!(unmeasured.success, Some(true));
}

#[test]
fn ude_projection_preserves_ct1_quotient_name_and_rejects_missing_material() {
    let mut document: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../../crates/zk/prover/tests/fixtures/dummy.json"
    ))
    .unwrap();
    document["abi"]["parameters"] = serde_json::json!([{ "name": "r_ct1", "type": { "kind": "field" }, "visibility": "private" }]);
    let compiled = e3_zk_prover::CompiledCircuit::from_json(&document.to_string()).unwrap();
    let inputs =
        inputs::project_ude(&serde_json::json!({ "r": 7, "r_ct1": 19 }), &compiled).unwrap();
    assert_eq!(inputs.len(), 1);
    assert_eq!(
        inputs["r_ct1"],
        noirc_abi::input_parser::InputValue::Field(acir::FieldElement::from(19_u128))
    );
    assert!(
        inputs::project_ude(&serde_json::json!({ "r": 7 }), &compiled)
            .unwrap_err()
            .to_string()
            .contains("r_ct1")
    );
}

#[test]
fn artifact_pair_validation_rejects_wrong_dimensions_and_gate_parsing_rejects_missing_counts() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join("secure-8192/micro");
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join(".build-stamp.json"),
        r#"{"preset":"secure-8192","committee":"minimum","sourceHash":"published"}"#,
    )
    .unwrap();
    assert!(artifacts::validate_pair(temp.path(), "secure-8192", "micro").is_err());
    fs::write(
        dir.join(".build-stamp.json"),
        r#"{"preset":"secure-8192","committee":"micro","sourceHash":"older-source"}"#,
    )
    .unwrap();
    assert_eq!(
        artifacts::validate_pair(temp.path(), "secure-8192", "micro").unwrap()["sourceHash"],
        "older-source"
    );
    assert_eq!(
        artifacts::gate_counts(r#"{"functions":[{"circuit_size":1024,"acir_opcodes":17}]}"#)
            .unwrap(),
        (1024, Some(17))
    );
    assert!(artifacts::gate_counts(r#"{"functions":[{}]}"#).is_err());
}

#[test]
fn failed_external_command_preserves_logs_and_is_not_a_successful_measurement() {
    let temp = tempfile::tempdir().unwrap();
    let log = temp.path().join("job.log");
    let result = run_logged(
        Command::new("/bin/sh").args(["-c", "echo 'stage failed' >&2; exit 17"]),
        &log,
    );
    assert!(result.unwrap_err().to_string().contains("stage failed"));
    assert!(fs::read_to_string(log).unwrap().contains("stage failed"));
}

#[test]
fn report_reads_both_schemas_without_relabeling_metrics_or_confusing_ude_legs() {
    let mut current = Record::new(
        Case::Ude,
        "insecure",
        e3_zk_config::CircuitVariant::Recursive,
    );
    current.proof_generation.time_seconds = Some(0.0);
    current.proof_generation.success = Some(true);
    current.proof_bytes(&[1, 2, 3], &[0; 32]);
    let historical_leg = |leg: &str, prove: f64, proof: u64| serde_json::json!({"circuit_name":format!("user_data_encryption_{leg}"),"circuit_path":format!("circuits/bin/threshold/user_data_encryption_{leg}"),"execution":{"success":true,"time_seconds":2.0},"proof_generation":{"success":true,"time_seconds":prove,"proof_size_bytes":proof},"verification":{"success":true,"time_seconds":0.125,"public_inputs_size_bytes":32}});
    let leaves = vec![
        report::parse_leaf(serde_json::to_value(current).unwrap()).unwrap(),
        report::parse_leaf(historical_leg("ct0", 1.5, 3)).unwrap(),
        report::parse_leaf(historical_leg("ct1", 7.5, 11)).unwrap(),
    ];
    let data = report::Data {
        leaves,
        metadata: serde_json::json!({"shared_preparations":[{"id":"ude","preparation":{"metric":"production_encryption_and_preparation_wall","time_seconds":0.25,"success":true}}]}),
        integration: serde_json::Value::Null,
        gas: serde_json::json!({"verify_gas":{"user":123}}),
        graph_outcome: serde_json::Value::Null,
        request: serde_json::Value::Null,
        request_outcome: serde_json::Value::Null,
        files: vec![],
    };
    let rendered = report::render(&data).unwrap();
    assert!(rendered.contains("production_bb_adapter_wall") && rendered.contains("isolated_nargo"));
    assert!(rendered.contains("proof bytes: 14") && rendered.contains("prove time: 9.000000"));
    // Π_user takes the one-circuit UDE leaf's sizes, never a historical leg's.
    assert!(rendered.contains("| Π_user | 3 | 32 | 123 |"));
    assert_eq!(
        rendered
            .matches("| ude | production_encryption_and_preparation_wall | 0.250000 | true |")
            .count(),
        1
    );
}

#[test]
fn report_excludes_failed_schema_two_phase_durations() {
    let mut failed = Record::new(
        Case::Ude,
        "insecure",
        e3_zk_config::CircuitVariant::Recursive,
    );
    let failure: anyhow::Result<()> = Err(anyhow::anyhow!("phase failed"));
    for stage in [
        &mut failed.preparation,
        &mut failed.compilation,
        &mut failed.execution,
        &mut failed.vk_generation,
        &mut failed.proof_generation,
        &mut failed.verification,
    ] {
        stage.finish(std::time::Duration::from_secs(3), &failure);
    }
    failed.error = Some("phase failed".into());
    let mut successful = Record::new(
        Case::Named(e3_zk_config::CircuitName::PkGeneration),
        "insecure",
        e3_zk_config::CircuitVariant::Recursive,
    );
    successful.proof_generation.success = Some(true);
    successful.proof_generation.time_seconds = Some(0.0);
    successful.verification.success = Some(true);
    successful.verification.time_seconds = Some(1.0);
    let data = report::Data {
        leaves: [failed, successful]
            .into_iter()
            .map(|record| report::parse_leaf(serde_json::to_value(record).unwrap()).unwrap())
            .collect(),
        metadata: serde_json::Value::Null,
        integration: serde_json::Value::Null,
        gas: serde_json::Value::Null,
        graph_outcome: serde_json::Value::Null,
        request: serde_json::Value::Null,
        request_outcome: serde_json::Value::Null,
        files: vec![],
    };
    let rendered = report::render(&data).unwrap();
    assert!(rendered.contains("| threshold/user_data_encryption | external_bb_prove_wall | N/A | N/A | N/A | N/A | N/A | N/A | failed |"));
    assert!(rendered.contains("| threshold/pk_generation | production_bb_adapter_wall | N/A | N/A | N/A | N/A | 0.000000 | 1.000000 | verified |"));
}

#[test]
fn report_only_uses_saved_data_and_does_not_overwrite_its_input() {
    let temp = tempfile::tempdir().unwrap();
    let saved = temp.path().join("saved");
    fs::create_dir_all(saved.join("raw")).unwrap();
    let record = Record::new(
        Case::Ude,
        "insecure",
        e3_zk_config::CircuitVariant::Recursive,
    );
    write_json(&saved.join("raw/ct1.json"), &record).unwrap();
    let output = temp.path().join("report.md");
    let options = clap::Parser::parse_from([
        "benchmark",
        "report",
        "--input",
        saved.to_str().unwrap(),
        "--output",
        output.to_str().unwrap(),
    ]);
    // The supplied repository has no tools, stamps, policy, or Cargo manifest.
    execute(&temp.path().join("absent-repository"), &options).unwrap();
    assert!(fs::read_to_string(&output)
        .unwrap()
        .contains("external_bb_prove_wall"));
    assert!(execute(&temp.path().join("absent-repository"), &options).is_err());
    assert_eq!(report::load(&saved, None, None).unwrap().leaves.len(), 1);
}

#[test]
fn actor_report_rejects_mixed_runs_before_writing() -> Result<()> {
    use serde_json::json;
    let temp = tempfile::tempdir()?;
    let base = temp.path();
    let saved = base.join("integration_summary.json");
    let gas = base.join("crisp_verify_gas.json");
    let other = base.join("override.json");
    let output = base.join("report.md");
    let mode = "sync-x3-secure-8192";
    let summary = json!({"benchmark_config":{"mode":mode}, "actor_result":{"e3_id":"first"}});
    write_json(
        &base.join("benchmark_run_meta.json"),
        &json!({"benchmark_mode":mode}),
    )?;
    write_json(&saved, &summary)?;
    write_json(&gas, &json!({"complete":true}))?;

    let mut second = summary.clone();
    second["actor_result"]["e3_id"] = json!("second");
    write_json(&other, &second)?;
    assert!(report::command(base, Some(&output), Some(&other), None).is_err());
    write_json(&other, &json!({"complete":false}))?;
    assert!(report::command(base, Some(&output), None, Some(&other)).is_err());

    second["benchmark_config"]["mode"] = json!("sync-x3-insecure-64");
    write_json(&saved, &second)?;
    let error = report::command(base, Some(&output), None, None).unwrap_err();
    assert!(error.to_string().contains("sync-x3-insecure-64"));
    assert!(!output.exists());

    write_json(&saved, &summary)?;
    report::command(base, Some(&output), Some(&saved), Some(&gas))?;
    assert!(fs::read_to_string(output)?.contains("| e3_id | first |"));
    Ok(())
}

#[test]
fn replay_identifies_historical_medium_by_its_full_shape() {
    let mut doc = serde_json::json!({"benchmark_config": {
        "mode": "secure", "committee": "large", "committee_n": 45, "committee_h": 34, "committee_t": 22
    }});
    let select = |doc: &serde_json::Value, name| protocol::configuration(doc, None, None, name, 1);
    assert_eq!(
        select(&doc, Some("medium")).unwrap().committee,
        CiphernodesCommitteeSize::Medium
    );
    assert!(select(&doc, Some("large")).is_err());
    doc["benchmark_config"]["committee_h"] = serde_json::json!(33);
    assert!(select(&doc, None).is_err());
    assert!(select(
        &serde_json::json!({"preset": "secure-8192", "committee": "large"}),
        None
    )
    .is_err());
}

#[test]
fn an_insecure_64_export_replays_on_the_insecure_64_pair() {
    let doc = serde_json::json!({"benchmark_config":{"mode":"insecure","bfv_preset_subdir":"insecure-64","committee_n":3,"committee_h":2,"committee_t":1}});
    let cfg = protocol::configuration(&doc, None, None, None, 1).unwrap();
    assert_eq!(cfg.preset, "insecure-64");
}

#[test]
fn an_l_bfv_export_replays_on_its_own_archive() {
    for (mode, archive, replay_mode) in [
        ("insecure-lbfv", "insecure-lbfv", "insecure"),
        ("secure-16384", "secure-16384", "secure"),
    ] {
        let doc = serde_json::json!({"benchmark_config":{"mode":mode,"bfv_preset_subdir":archive,"committee_n":3,"committee_h":2,"committee_t":1}});
        let cfg = protocol::configuration(&doc, None, None, None, 1).unwrap();
        assert_eq!(
            (cfg.mode.as_str(), cfg.preset.as_str()),
            (replay_mode, archive)
        );
    }
    let doc = serde_json::json!({"benchmark_config":{"mode":"insecure","bfv_preset_subdir":"insecure-lbfv","committee_n":3,"committee_h":2,"committee_t":1}});
    assert!(protocol::configuration(&doc, None, None, None, 1).is_err());
    let doc = serde_json::json!({"benchmark_config":{"mode":"insecure","bfv_preset_subdir":"insecure","committee_n":3,"committee_h":2,"committee_t":1}});
    assert!(protocol::configuration(&doc, None, None, None, 1).is_err());
}

#[test]
fn the_integration_scenario_is_named_by_the_l_bfv_archive() {
    for (mode, preset, label) in [
        ("insecure", "insecure-64", "insecure"),
        ("secure", "secure-8192", "secure"),
        ("insecure", "insecure-lbfv", "insecure-lbfv"),
        ("secure", "secure-16384", "secure-16384"),
    ] {
        let cfg = protocol::Configuration {
            mode: mode.into(),
            preset: preset.into(),
            committee: e3_committee::CiphernodesCommitteeSize::Minimum,
            jobs: 1,
            bb_binary: Some(PathBuf::from("/validated/bb")),
        };
        let command = protocol::integration_command(Path::new("."), Path::new("."), &cfg).unwrap();
        let scenario = command
            .get_envs()
            .find(|(name, _)| *name == "BENCHMARK_MODE")
            .and_then(|(_, value)| value)
            .unwrap();
        assert_eq!(scenario, label);
    }
}

#[test]
fn replay_rejects_bad_proofs_and_wrong_configuration_before_evm_execution() {
    let doc = serde_json::json!({"benchmark_config":{"mode":"insecure","bfv_preset_subdir":"insecure-64","committee_n":3,"committee_h":2,"committee_t":1},"folded_artifacts":{"dkg_aggregator":{"proof_hex":"0x01","public_inputs_hex":"0x00"},"decryption_aggregator":{"proof_hex":"0x01","public_inputs_hex":"0x00"}}});
    assert!(protocol::configuration(&doc, Some("secure"), None, None, 1).is_err());
    assert!(protocol::configuration(&doc, None, None, Some("micro"), 1).is_err());
    // The standalone folded file carries its pair at the top level, outside the summary.
    let x3 = serde_json::json!({"preset": "sync-x3-secure-8192", "committee": "micro"});
    assert!(protocol::configuration(&x3, Some("secure"), None, Some("micro"), 1).is_err());
    assert!(protocol::folded(&doc).is_err());
    let temp = tempfile::tempdir().unwrap();
    let input = temp.path().join("summary.json");
    write_json(&input, &doc).unwrap();
    let output = temp.path().join("replay");
    fs::create_dir_all(output.join("raw")).unwrap();
    assert!(protocol::replay(
        &temp.path().join("absent-repository"),
        &output,
        &input,
        None,
        None,
        None
    )
    .is_err());
    let result = protocol::read_json(&output.join("protocol_results.json")).unwrap();
    assert_eq!(result["complete"], false);
    assert!(result["verify_gas"]["dkg"].is_null());
    assert!(!output.join("evm-replay.log").exists());
}

fn protocol_root() -> tempfile::TempDir {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    for directory in [
        "scripts/circuits",
        "circuits/bin",
        "dist/circuits/secure-8192/minimum",
        "output",
    ] {
        fs::create_dir_all(root.join(directory)).unwrap();
    }
    write_json(
        &root.join("scripts/circuits/build-pairs.json"),
        &serde_json::json!([["secure-8192", "minimum"]]),
    )
    .unwrap();
    let stamp = serde_json::json!({"preset":"secure-8192","committee":"minimum","sourceHash":"transport-fixture"});
    write_json(&root.join("circuits/bin/.active-preset.json"), &stamp).unwrap();
    write_json(
        &root.join("dist/circuits/secure-8192/minimum/.build-stamp.json"),
        &stamp,
    )
    .unwrap();
    let mut files = serde_json::Map::new();
    for artifact in e3_zk_build::required_artifacts("secure-8192") {
        let relative = format!("secure-8192/minimum/{artifact}");
        let path = root.join("dist/circuits").join(&relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, artifact.as_bytes()).unwrap();
        files.insert(
            relative,
            serde_json::Value::String(e3_zk_build::checksum(&path).unwrap()),
        );
    }
    write_json(
        &root.join("dist/circuits/checksums.json"),
        &serde_json::json!({"algorithm":"sha256","files":files}),
    )
    .unwrap();
    temp
}

fn saved_proof_input(root: &Path) -> std::path::PathBuf {
    let input = root.join("saved.json");
    let artifact = serde_json::json!({"proof_hex":"0x01", "public_inputs_hex":format!("0x{}", "00".repeat(32))});
    write_json(&input, &serde_json::json!({"benchmark_config":{"mode":"secure","committee":"minimum"},"folded_artifacts":{"dkg_aggregator":artifact,"decryption_aggregator":artifact}})).unwrap();
    input
}

fn stub_hardhat(root: &Path, verify_gas: serde_json::Value) {
    fs::create_dir_all(root.join("packages/interfold-contracts")).unwrap();
    let report = serde_json::json!({"bfv_preset":"secure-8192","bfv_committee":"minimum","verify_gas":verify_gas});
    let script = format!(
        "node -e \"require('fs').writeFileSync(process.env.BENCHMARK_GAS_OUTPUT, JSON.stringify({}))\" --",
        report.to_string().replace('"', "\\\"")
    );
    write_json(
        &root.join("packages/interfold-contracts/package.json"),
        &serde_json::json!({"scripts":{"hardhat":script}}),
    )
    .unwrap();
}

#[test]
fn replay_records_dkg_and_decryption_verifier_gas_from_the_evm_replay() {
    let temp = protocol_root();
    let root = temp.path();
    stub_hardhat(root, serde_json::json!({"dkg":100,"dec":200}));
    let output = root.join("replayed");
    fs::create_dir_all(&output).unwrap();
    protocol::replay(root, &output, &saved_proof_input(root), None, None, None).unwrap();
    let result = protocol::read_json(&output.join("protocol_results.json")).unwrap();
    assert_eq!(result["complete"], true);
    assert_eq!(result["verify_gas"]["dkg"], 100);
    assert_eq!(result["verify_gas"]["dec"], 200);
    assert_eq!(result["replay"]["measurement"]["success"], true);
    assert!(result["replay"]["error"].is_null());
}

#[test]
fn replay_rejects_an_evm_replay_that_omits_decryption_verifier_gas() {
    let temp = protocol_root();
    let root = temp.path();
    stub_hardhat(root, serde_json::json!({"dkg":100}));
    let output = root.join("replayed");
    fs::create_dir_all(&output).unwrap();
    let error =
        protocol::replay(root, &output, &saved_proof_input(root), None, None, None).unwrap_err();
    assert!(format!("{error:#}").contains("omitted DKG or decryption verifier gas"));
    let result = protocol::read_json(&output.join("protocol_results.json")).unwrap();
    assert_eq!(result["complete"], false);
    assert!(result["replay"]["error"].is_string());
}

#[test]
fn integration_launcher_delivers_full_proof_controls_and_structured_export_paths() {
    use std::os::unix::fs::PermissionsExt;
    let temp = tempfile::tempdir().unwrap();
    let bin = temp.path().join("bin");
    fs::create_dir_all(&bin).unwrap();
    let executable = bin.join("cargo");
    fs::write(&executable, "#!/bin/sh\n[ \"$1\" = test ] || exit 1\n[ \"$CIPHERNODE_SKIP_PROOF_AGGREGATION\" = false ] || exit 2\n[ \"$BENCHMARK_MODE\" = secure ] || exit 3\n[ \"$BENCHMARK_MULTITHREAD_JOBS\" = 3 ] || exit 4\ncase \" $* \" in *' --release '*' benchmark_trbfv_actor -- --ignored --exact '*) ;; *) exit 5 ;; esac\nprintf '{\"synthetic_transport_fixture\":true}' > \"$BENCHMARK_SUMMARY_OUTPUT\"\nprintf '{\"synthetic_transport_fixture\":true}' > \"$BENCHMARK_FOLDED_OUTPUT\"\n").unwrap();
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o755)).unwrap();
    let output = temp.path().join("outputs with spaces");
    fs::create_dir_all(&output).unwrap();
    let cfg = protocol::Configuration {
        mode: "secure".into(),
        preset: "secure-8192".into(),
        committee: e3_committee::CiphernodesCommitteeSize::Micro,
        jobs: 3,
        bb_binary: Some(PathBuf::from("/validated/bb")),
    };
    let mut command = protocol::integration_command(temp.path(), &output, &cfg).unwrap();
    command.env("PATH", bin);
    run_logged(&mut command, &output.join("launch.log")).unwrap();
    assert_eq!(
        protocol::read_json(&output.join("integration_summary.json")).unwrap()
            ["synthetic_transport_fixture"],
        true
    );
    assert!(output.join("folded_artifacts.json").is_file());
}

#[test]
fn config_loader_binds_the_compiled_digest_and_pair_not_the_active_stamp() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let directory = root.join("circuits/bin/config/target");
    fs::create_dir_all(&directory).unwrap();
    fs::write(
        directory.parent().unwrap().join("Nargo.toml"),
        "[package]\nname = \"validate_secure_configs\"\ntype = \"bin\"\nauthors = []\n",
    )
    .unwrap();
    let compiled = directory.join("validate_secure_configs.json");
    fs::write(
        &compiled,
        include_str!("../../../../../crates/zk/prover/tests/fixtures/dummy.json"),
    )
    .unwrap();
    let stale = directory.join("config.json");
    fs::write(&stale, b"unrelated stale config artifact").unwrap();
    let document: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../../crates/zk/prover/tests/fixtures/dummy.json"
    ))
    .unwrap();
    let compiler_version = document["noir_version"]
        .as_str()
        .unwrap()
        .split('+')
        .next()
        .unwrap();
    let fixture_hash = document["hash"].as_str().unwrap();
    let stamp = serde_json::json!({"schema_version":1,"preset":"secure-8192","committee":"minimum","compiled_sha256":artifacts::digest(&compiled).unwrap(),"compiler_version":document["noir_version"],"sourceHash":"original-config-sources","source_origin":"fresh_local_noir_compile","vk_sha256":{}});
    write_json(&directory.join(".config-benchmark.json"), &stamp).unwrap();
    write_json(&root.join("circuits/bin/.active-preset.json"), &serde_json::json!({"preset":"secure-8192","committee":"micro","sourceHash":"different-hydrated-build"})).unwrap();
    let backend = e3_zk_prover::ZkBackend::new(
        e3_zk_prover::BBPath::Custom(root.join("bb")),
        root.join("dist/circuits"),
        root.join("work"),
    );
    let prover = e3_zk_prover::ZkProver::new(&backend);
    let load = |pair, need_vk| {
        artifacts::load(
            root,
            &prover,
            pair,
            Case::Config,
            e3_zk_config::CircuitVariant::Recursive,
            compiler_version,
            need_vk,
        )
    };
    assert!(load("secure-8192/micro", false)
        .unwrap_err()
        .to_string()
        .contains("does not identify"));
    let (_, loaded, vk, identity) = load("secure-8192/minimum", false).unwrap();
    assert_eq!(loaded, compiled);
    assert_eq!(vk, directory.join("validate_secure_configs.vk_noir"));
    assert_eq!(
        fs::read(&stale).unwrap(),
        b"unrelated stale config artifact"
    );
    assert_eq!(
        identity.source_stamp["sourceHash"],
        "original-config-sources"
    );
    fs::write(&vk, b"unbound-old-key").unwrap();
    assert!(load("secure-8192/minimum", true)
        .unwrap_err()
        .to_string()
        .contains("not bound"));
    let generated = root.join("generated-vk");
    fs::write(&generated, b"fresh-key").unwrap();
    artifacts::bind_config_vk(
        root,
        &compiled,
        e3_zk_config::CircuitVariant::Recursive,
        &generated,
        &vk,
    )
    .unwrap();
    assert!(load("secure-8192/minimum", true).is_ok());
    let altered = include_str!("../../../../../crates/zk/prover/tests/fixtures/dummy.json")
        .replace(fixture_hash, &format!("{fixture_hash}0"));
    fs::write(&compiled, altered).unwrap();
    assert!(load("secure-8192/minimum", false)
        .unwrap_err()
        .to_string()
        .contains("digest differs"));
}

#[test]
fn final_c2_loader_rejects_chunk_artifacts_from_another_build() {
    use e3_zk_config::CircuitName;
    let temp = tempfile::tempdir().unwrap();
    let dist = temp.path().join("dist/circuits");
    let pair = dist.join("insecure-64/minimum");
    fs::create_dir_all(&pair).unwrap();
    write_json(
        &pair.join(".build-stamp.json"),
        &serde_json::json!({"preset":"insecure-64","committee":"minimum","sourceHash":"published"}),
    )
    .unwrap();
    let compiled = include_str!("../../../../../crates/zk/prover/tests/fixtures/dummy.json");
    let document: serde_json::Value = serde_json::from_str(compiled).unwrap();
    let noir = document["noir_version"]
        .as_str()
        .unwrap()
        .split('+')
        .next()
        .unwrap();
    let mut files = serde_json::Map::new();
    for (circuit, extensions) in [
        (CircuitName::SkShareComputation, &["json", "vk"][..]),
        (
            CircuitName::SkShareComputationChain,
            &["json", "vk", "vk_hash"][..],
        ),
        (
            CircuitName::SkShareComputationChainLast,
            &["json", "vk", "vk_hash"][..],
        ),
    ] {
        for extension in extensions {
            let relative = format!(
                "insecure-64/minimum/default/{}/{}.{extension}",
                circuit.dir_path(),
                circuit.as_str()
            );
            let path = dist.join(&relative);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(
                &path,
                if *extension == "json" {
                    compiled
                } else {
                    "key"
                },
            )
            .unwrap();
            files.insert(relative, artifacts::digest(&path).unwrap().into());
        }
    }
    write_json(
        &dist.join("checksums.json"),
        &serde_json::json!({"algorithm":"sha256","files":files}),
    )
    .unwrap();
    let backend = e3_zk_prover::ZkBackend::new(
        e3_zk_prover::BBPath::Custom(temp.path().join("bb")),
        dist.clone(),
        temp.path().join("work"),
    );
    let prover = e3_zk_prover::ZkProver::new(&backend);
    let load = || {
        artifacts::load(
            temp.path(),
            &prover,
            "insecure-64/minimum",
            Case::Named(CircuitName::SkShareComputation),
            e3_zk_config::CircuitVariant::Default,
            noir,
            true,
        )
    };
    load().unwrap();
    let last = CircuitName::SkShareComputationChainLast;
    let last_hash = pair.join(format!(
        "default/{}/{}.vk_hash",
        last.dir_path(),
        last.as_str()
    ));
    fs::write(&last_hash, "another build's key").unwrap();
    let error = format!("{:#}", load().unwrap_err());
    assert!(
        error.contains("sk_share_computation_chain_last.vk_hash"),
        "{error}"
    );
    fs::write(&last_hash, "key").unwrap();

    // A chunk the manifest covers, compiled by another Noir.
    let full = CircuitName::SkShareComputationChain;
    let relative = format!(
        "insecure-64/minimum/default/{}/{}.json",
        full.dir_path(),
        full.as_str()
    );
    let mut other = document.clone();
    other["noir_version"] = "0.0.1".into();
    fs::write(dist.join(&relative), serde_json::to_vec(&other).unwrap()).unwrap();
    files.insert(
        relative.clone(),
        artifacts::digest(&dist.join(&relative)).unwrap().into(),
    );
    write_json(
        &dist.join("checksums.json"),
        &serde_json::json!({"algorithm":"sha256","files":files}),
    )
    .unwrap();
    let error = format!("{:#}", load().unwrap_err());
    assert!(error.contains("Noir version 0.0.1"), "{error}");
}

#[test]
#[ignore = "requires pinned nargo; compiles one tiny temporary config package, not the circuit matrix"]
fn fresh_config_compilation_records_local_sources_not_hydrated_source_identity() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let package = root.join("circuits/bin/config");
    fs::create_dir_all(package.join("src")).unwrap();
    fs::create_dir_all(root.join("circuits/lib")).unwrap();
    fs::write(
        root.join("circuits/lib/Nargo.toml"),
        "[package]\nname = \"lib\"\ntype = \"lib\"\nauthors = []\n",
    )
    .unwrap();
    fs::write(
        package.join("Nargo.toml"),
        "[package]\nname = \"validate_secure_configs\"\ntype = \"bin\"\nauthors = []\n",
    )
    .unwrap();
    fs::write(package.join("src/main.nr"), "fn main() {}\n").unwrap();
    fs::create_dir_all(package.join("target")).unwrap();
    let stale = package.join("target/config.json");
    fs::write(&stale, b"unrelated stale config artifact").unwrap();
    write_json(&root.join("circuits/bin/.active-preset.json"), &serde_json::json!({"preset":"secure-8192","committee":"minimum","sourceHash":"old-archived-source"})).unwrap();
    let noir_pin = noir_pin(&super::root()).unwrap();
    artifacts::compile_config(root, "secure-8192/minimum", &noir_pin).unwrap();
    let stamp = protocol::read_json(&package.join("target/.config-benchmark.json")).unwrap();
    assert_eq!(stamp["source_origin"], "fresh_local_noir_compile");
    assert_ne!(stamp["sourceHash"], "old-archived-source");
    assert_eq!(stamp["sourceHash"].as_str().unwrap().len(), 64);
    assert_eq!(
        stamp["compiled_sha256"],
        artifacts::digest(&package.join("target/validate_secure_configs.json")).unwrap()
    );
    let backend = e3_zk_prover::ZkBackend::new(
        e3_zk_prover::BBPath::Custom(root.join("bb")),
        root.join("dist/circuits"),
        root.join("work"),
    );
    let prover = e3_zk_prover::ZkProver::new(&backend);
    let (_, compiled, vk, identity) = artifacts::load(
        root,
        &prover,
        "secure-8192/minimum",
        Case::Config,
        e3_zk_config::CircuitVariant::Recursive,
        &noir_pin,
        false,
    )
    .unwrap();
    assert_eq!(
        compiled,
        package.join("target/validate_secure_configs.json")
    );
    assert_eq!(vk, package.join("target/validate_secure_configs.vk_noir"));
    assert_eq!(identity.source_stamp, stamp);
    assert_eq!(
        fs::read(&stale).unwrap(),
        b"unrelated stale config artifact"
    );
}

#[test]
fn integration_child_uses_validated_bb_even_when_path_selects_another_binary() {
    use std::os::unix::fs::PermissionsExt;
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let bin = root.join("bin");
    fs::create_dir_all(&bin).unwrap();
    let selected = root.join("selected bb");
    for (path, script) in [
        (&selected, "#!/bin/sh\nprintf '5.2.0\\n'\n"),
        (&bin.join("bb"), "#!/bin/sh\nprintf 'wrong-version\\n'\n"),
        (
            &bin.join("cargo"),
            "#!/bin/sh\nversion=$(\"${E3_CUSTOM_BB:-bb}\" --version)\n[ \"$version\" = 5.2.0 ] || exit 7\nprintf '%s' \"$E3_CUSTOM_BB\" > \"$BENCHMARK_SUMMARY_OUTPUT\"\n",
        ),
    ] {
        // A writer child prevents concurrent test spawns from inheriting a writable script FD,
        // which can make execve fail with ETXTBSY on Linux even after fs::write returns.
        let written = Command::new("/bin/sh")
            .args(["-c", "printf '%s' \"$2\" > \"$1\"", "write-fixture"])
            .arg(path)
            .arg(script)
            .status()
            .unwrap();
        assert!(written.success());
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let selected = artifacts::bb_binary(Some(&selected)).unwrap();
    let observed = run(Command::new(&selected).arg("--version")).unwrap();
    assert!(e3_zk_build::reports_version(&observed, "5.2.0"));
    let cfg = protocol::Configuration {
        mode: "insecure".into(),
        preset: "insecure-64".into(),
        committee: e3_committee::CiphernodesCommitteeSize::Minimum,
        jobs: 1,
        bb_binary: Some(selected.clone()),
    };
    let mut command = protocol::integration_command(root, root, &cfg).unwrap();
    command.env("PATH", &bin);
    run_logged(&mut command, &root.join("child.log")).unwrap();
    assert_eq!(
        fs::read_to_string(root.join("integration_summary.json")).unwrap(),
        selected.to_string_lossy()
    );
    let mut without_forwarding = protocol::integration_command(root, root, &cfg).unwrap();
    without_forwarding
        .env_remove("E3_CUSTOM_BB")
        .env("PATH", &bin);
    assert!(run_logged(&mut without_forwarding, &root.join("negative-control.log")).is_err());
}

#[test]
fn l_bfv_artifacts_load_from_the_flat_published_directory() {
    use e3_zk_config::{CircuitName, CircuitVariant};
    let temp = tempfile::tempdir().unwrap();
    let dist = temp.path().join("dist/circuits");
    let pair = dist.join("insecure-lbfv/minimum");
    fs::create_dir_all(&pair).unwrap();
    write_json(
        &pair.join(".build-stamp.json"),
        &serde_json::json!({"preset":"insecure-lbfv","committee":"minimum","sourceHash":"published"}),
    )
    .unwrap();
    let compiled = include_str!("../../../../../crates/zk/prover/tests/fixtures/dummy.json");
    let document: serde_json::Value = serde_json::from_str(compiled).unwrap();
    let noir = document["noir_version"]
        .as_str()
        .unwrap()
        .split('+')
        .next()
        .unwrap();
    let circuit = CircuitName::RlkGeneration;
    // The builder publishes `{variant}/{group}/{name}`, without the `lbfv/` package prefix.
    assert_eq!(circuit.package_path(), "lbfv/threshold/rlk_generation");
    let mut files = serde_json::Map::new();
    for extension in ["json", "vk"] {
        let relative = format!(
            "insecure-lbfv/minimum/recursive/{}/{}.{extension}",
            circuit.dir_path(),
            circuit.as_str()
        );
        let path = dist.join(&relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, if extension == "json" { compiled } else { "key" }).unwrap();
        files.insert(relative, artifacts::digest(&path).unwrap().into());
    }
    write_json(
        &dist.join("checksums.json"),
        &serde_json::json!({"algorithm":"sha256","files":files}),
    )
    .unwrap();
    let backend = e3_zk_prover::ZkBackend::new(
        e3_zk_prover::BBPath::Custom(temp.path().join("bb")),
        dist,
        temp.path().join("work"),
    );
    let prover = e3_zk_prover::ZkProver::new(&backend);
    artifacts::load(
        temp.path(),
        &prover,
        "insecure-lbfv/minimum",
        Case::Named(circuit),
        CircuitVariant::Recursive,
        noir,
        true,
    )
    .unwrap();
}

#[test]
fn replay_rejects_a_preset_that_disagrees_with_the_saved_export() {
    let export = |archive: &str| serde_json::json!({"benchmark_config":{"mode":"insecure","bfv_preset_subdir":archive,"committee_n":3,"committee_h":2,"committee_t":1}});
    let saved = export("insecure-64");
    let error = protocol::configuration(&saved, None, Some("insecure-lbfv"), None, 1).unwrap_err();
    assert!(
        error.to_string().contains("disagrees with exported preset"),
        "{error:#}"
    );
    assert!(protocol::configuration(&saved, None, Some("secure-8192"), None, 1).is_err());
    assert!(protocol::configuration(&saved, None, Some("insecure"), None, 1).is_err());
    let cfg = protocol::configuration(&saved, None, Some("insecure-64"), None, 1).unwrap();
    assert_eq!(cfg.preset, "insecure-64");
    // Without an explicit preset the export's own metadata selects the archive.
    let cfg = protocol::configuration(&export("insecure-64"), None, None, None, 1).unwrap();
    assert_eq!(cfg.preset, "insecure-64");

    // The command line refuses the disagreement before any tool runs.
    let temp = tempfile::tempdir().unwrap();
    let input = temp.path().join("summary.json");
    let output = temp.path().join("replay");
    write_json(&input, &saved).unwrap();
    let options = Options::parse_from([
        "bench",
        "replay",
        "--input",
        input.to_str().unwrap(),
        "--output",
        output.to_str().unwrap(),
        "--preset",
        "insecure-lbfv",
    ]);
    let error = execute(temp.path(), &options).unwrap_err();
    assert!(
        error.to_string().contains("Replay preset insecure-lbfv"),
        "{error:#}"
    );
    assert!(!output.join("evm-replay.log").exists());
}

#[test]
fn selected_c3_c4_and_c7_cases_prepare_with_the_circuit_their_adapters_resolve() {
    use e3_zk_config::CircuitName;
    let backend = e3_zk_prover::ZkBackend::new(
        e3_zk_prover::BBPath::Custom("/absent/bb".into()),
        "/absent/circuits".into(),
        "/absent/work".into(),
    );
    let prover = e3_zk_prover::ZkProver::new(&backend);
    let compiled = e3_zk_prover::CompiledCircuit::from_json(include_str!(
        "../../../../../crates/zk/prover/tests/fixtures/dummy.json"
    ))
    .unwrap();
    let config: Config = serde_json::from_str(include_str!(
        "../../../../../circuits/benchmarks/config.json"
    ))
    .unwrap();
    // The trBFV C4 is a limb chain over artifacts, so only its C3 and C7 are prepared here.
    for (preset_name, preset, circuits) in [
        (
            "insecure-lbfv",
            e3_fhe_params::BfvPreset::InsecureThresholdLbfv,
            vec![
                CircuitName::ShareEncryptionChunked,
                CircuitName::DkgShareDecryptionChunked,
                CircuitName::DecryptedSharesAggregationWide,
            ],
        ),
        (
            "insecure-64",
            e3_fhe_params::BfvPreset::InsecureThreshold64,
            vec![
                CircuitName::ShareEncryption,
                CircuitName::DecryptedSharesAggregation,
            ],
        ),
    ] {
        let material =
            inputs::Material::new(preset, e3_committee::CiphernodesCommitteeSize::Minimum).unwrap();
        for circuit in circuits {
            let path = circuit.package_path();
            let case = config
                .select_for_preset("insecure", preset_name, std::slice::from_ref(&path))
                .unwrap()[0];
            assert_eq!(case, Case::Named(circuit));
            let mut record = Record::new(case, "insecure", e3_zk_config::CircuitVariant::Default);
            inputs::prepare(
                &material,
                case,
                &compiled,
                &prover,
                &format!("{preset_name}/minimum"),
                &mut None,
                &mut Vec::new(),
                &mut record,
            )
            .unwrap_or_else(|error| panic!("{preset_name} {path}: {error:#}"));
            assert_eq!(record.preparation.success, Some(true), "{path}");
        }
    }
}
