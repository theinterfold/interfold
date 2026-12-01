// SPDX-License-Identifier: LGPL-3.0-only

//! Export the checked SS Minimum request and replay its mined verifier subcalls for gas estimates.

use super::super::{
    assertions::{check_cli_request, mined_cli_plaintext},
    runner::request::{observe, CHAIN_ID},
};
use alloy::{
    primitives::{keccak256, Address, Bytes, B256},
    providers::{DynProvider, Provider},
    rpc::types::TransactionRequest,
};
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

/// Replay the exact successful verifier subcall as a standalone estimate after stopping the timer.
async fn verifier_gas(
    provider: &DynProvider,
    tx: B256,
    verifier: Address,
    signature: &str,
) -> Result<u64> {
    let trace: Value = provider
        .client()
        .request(
            "debug_traceTransaction",
            (tx, json!({"tracer":"callTracer"})),
        )
        .await?;
    let selector = &keccak256(signature).to_string()[..10];
    let mut frames = vec![&trace];
    while let Some(frame) = frames.pop() {
        if frame["to"]
            .as_str()
            .is_some_and(|addr| addr.eq_ignore_ascii_case(&verifier.to_string()))
            && frame["input"]
                .as_str()
                .is_some_and(|input| input.starts_with(selector))
        {
            ensure!(frame["error"].is_null(), "mined verifier call failed");
            let input: Bytes = serde_json::from_value(frame["input"].clone())?;
            return Ok(provider
                .estimate_gas(
                    TransactionRequest::default()
                        .to(verifier)
                        .input(input.into()),
                )
                .await?);
        }
        if let Some(calls) = frame["calls"].as_array() {
            frames.extend(calls);
        }
    }
    anyhow::bail!("no {signature} call to frozen verifier {verifier} in {tx}")
}

fn write_receipt(path: &Path, record: &Value) -> Result<()> {
    let temp = tempfile::NamedTempFile::new_in(path.parent().context("missing receipt parent")?)?;
    serde_json::to_writer_pretty(temp.as_file(), record)?;
    temp.as_file().sync_all()?;
    temp.persist(path)?;
    Ok(())
}

async fn save_request_receipt(
    path: &Path,
    mut record: Value,
    confirmed_owners: impl std::future::Future<Output = Result<Vec<u64>>>,
    estimates: [(&str, impl std::future::Future<Output = Result<u64>>); 2],
) -> Result<()> {
    write_receipt(path, &record)?;
    record["owners"] = json!(confirmed_owners.await?);
    write_receipt(path, &record)?;
    let mut result = Ok(());
    for (field, estimate) in estimates {
        match estimate.await {
            Ok(gas) => record[field] = gas.into(),
            Err(error) => {
                record[field] = Value::Null;
                record[format!("{field}_error")] = format!("{error:#}").into();
                result = Err(error.context(field.to_owned()));
            }
        }
        write_receipt(path, &record)?;
    }
    println!("{record}");
    result
}

pub async fn run() -> Result<()> {
    let path = PathBuf::from(
        std::env::var_os("E3_BENCHMARK_REQUEST_OUTPUT").context("missing receipt output")?,
    );
    let (_anvil, provider, observed) = observe().await?;
    let (output, plaintext) = mined_cli_plaintext(
        &observed.plaintext,
        observed.controller,
        observed.requested.e3Id,
    )?;
    let frozen = &observed.requested.e3;
    let end = observed.plaintext_at;
    let record = json!({
        "profile": observed.profile.name(),
        "artifact_stamp": observed.artifact_stamp,
        "committee": "minimum",
        "chain_id": CHAIN_ID,
        "controller": observed.controller,
        "registry": observed.registry,
        "crypto_config_id": observed.requested.cryptoConfigId,
        "e3_id": observed.requested.e3Id.to_string(),
        "canonical_committee": observed.committee,
        "pk_verifier": frozen.pkVerifier,
        "decryption_verifier": frozen.decryptionVerifier,
        "fold_attestation_verifier": observed.fold_attestation,
        "rotated_decryption_default": observed.rotated_to,
        "plaintext": plaintext,
        "ciphertext_commitment": observed.commitment,
        "cli_invocation_to_receipt_seconds": end.seconds_since(observed.invoked),
        "submission_to_receipt_seconds": observed.submitted.and_then(|at| end.seconds_since(at)),
        "submission_to_published_key_seconds": observed.submitted.and_then(|at| observed.key_at.seconds_since(at)),
        "published_key_to_ciphertext_seconds": observed.ciphertext_at.seconds_since(observed.key_at),
        "ciphertext_to_plaintext_seconds": end.seconds_since(observed.ciphertext_at),
        "request_tx": observed.request.transaction_hash,
        "request_gas": observed.request.gas_used,
        "dkg_tx": observed.dkg.transaction_hash,
        "dkg_gas": observed.dkg.gas_used,
        "last_key_chunk_tx": observed.last_chunk_tx,
        "ciphertext_tx": observed.ciphertext.transaction_hash,
        "ciphertext_gas": observed.ciphertext.gas_used,
        "plaintext_tx": observed.plaintext.transaction_hash,
        "plaintext_gas": observed.plaintext.gas_used,
    });
    save_request_receipt(
        &path,
        record,
        async {
            let state = observed.final_state(&provider).await?;
            check_cli_request(&observed, &output, &state)
        },
        [
            (
                "standalone_dkg_verifier_gas",
                verifier_gas(
                    &provider,
                    observed.dkg.transaction_hash,
                    frozen.pkVerifier,
                    "verify(uint256,uint256,address[],bytes32,bytes32,bytes)",
                ),
            ),
            (
                "standalone_decryption_verifier_gas",
                verifier_gas(
                    &provider,
                    observed.plaintext.transaction_hash,
                    frozen.decryptionVerifier,
                    "verify(uint256,bytes32,bytes32,bytes32,bytes32,bytes)",
                ),
            ),
        ],
    )
    .await
}

#[tokio::test]
async fn failed_final_read_leaves_the_mined_ss_receipt_without_claiming_owners() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("request_receipt.json");
    let mined = json!({"plaintext": 37, "plaintext_tx": "mined", "plaintext_gas": 42});
    let final_checks = async {
        assert_eq!(
            serde_json::from_slice::<Value>(&std::fs::read(&path)?)?,
            mined
        );
        anyhow::bail!("getE3 failed after mining")
    };
    let estimate = || async { anyhow::bail!("unexpected gas estimate") };
    let error = save_request_receipt(
        &path,
        mined.clone(),
        final_checks,
        [("dkg", estimate()), ("dec", estimate())],
    )
    .await
    .unwrap_err();
    assert!(format!("{error:#}").contains("getE3 failed after mining"));
    assert_eq!(
        serde_json::from_slice::<Value>(&std::fs::read(path)?)?,
        mined
    );
    Ok(())
}

#[tokio::test]
async fn failed_estimate_preserves_the_mined_receipt_and_the_other_estimate() -> Result<()> {
    use std::fs;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("request_receipt.json");
    let mined = json!({"plaintext_tx": "mined", "submission_to_receipt_seconds": null});
    for failed in ["dkg", "dec"] {
        let initial_receipt = std::cell::OnceCell::new();
        let estimate = |field: &'static str| {
            let (path, mined, initial_receipt) = (&path, &mined, &initial_receipt);
            async move {
                let saved: Value = serde_json::from_slice(&fs::read(path)?)?;
                assert_eq!(saved["plaintext_tx"], mined["plaintext_tx"]);
                if field == "dkg" {
                    assert_eq!(saved["owners"], json!([0, 2]));
                    initial_receipt.set(fs::File::open(path)?).unwrap();
                } else {
                    assert!(
                        saved.get("dkg").is_some(),
                        "DKG estimate was not saved first"
                    );
                }
                ensure!(field != failed, "RPC unavailable");
                Ok(123)
            }
        };
        let error = save_request_receipt(
            &path,
            mined.clone(),
            async { Ok(vec![0, 2]) },
            [("dkg", estimate("dkg")), ("dec", estimate("dec"))],
        )
        .await
        .unwrap_err();
        assert!(format!("{error:#}").contains("RPC unavailable"));
        // A reader that opened the confirmed receipt still sees the pre-estimate document.
        let mut confirmed = mined.clone();
        confirmed["owners"] = json!([0, 2]);
        assert_eq!(
            serde_json::from_reader::<_, Value>(initial_receipt.into_inner().unwrap())?,
            confirmed
        );
        let saved: Value = serde_json::from_slice(&fs::read(&path)?)?;
        assert_eq!(saved[if failed == "dkg" { "dec" } else { "dkg" }], 123);
        assert_eq!(saved.get(failed), Some(&Value::Null));
        assert_eq!(saved[format!("{failed}_error")], "RPC unavailable");
        assert_eq!(saved["plaintext_tx"], "mined");
        assert_eq!(
            saved.get("submission_to_receipt_seconds"),
            Some(&Value::Null)
        );
    }
    Ok(())
}
