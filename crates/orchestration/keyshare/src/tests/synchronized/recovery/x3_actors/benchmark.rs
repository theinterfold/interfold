// SPDX-License-Identifier: LGPL-3.0-only

//! Public observations from the checked actor run, in the SS integration summary format.

use super::{Duration, Proof, Result, ZkProver};
use alloy::primitives::{hex, keccak256};
use anyhow::Context;
use e3_events::SynchronizedDkgPublicationReady;
use e3_zk_config::CircuitVariant;
use serde_json::{json, Value};
use std::{env, fs::File, num::NonZeroU64};

pub(super) fn plaintext_flow_timeout() -> Result<Duration> {
    let Some(value) = env::var_os("BENCHMARK_PLAINTEXT_FLOW_TIMEOUT_SECS") else {
        return Ok(Duration::from_secs(2 * 60 * 60));
    };
    let seconds = value
        .to_str()
        .and_then(|value| value.parse::<NonZeroU64>().ok())
        .context(
            "BENCHMARK_PLAINTEXT_FLOW_TIMEOUT_SECS must be a positive whole number of seconds",
        )?;
    Ok(Duration::from_secs(seconds.get()))
}

pub(in super::super) struct CheckedPlaintext {
    pub value: u64,
    pub owners: Vec<u32>,
    pub ciphertext_commitment: [u8; 32],
    pub proof: Proof,
}

#[derive(Default)]
pub(in super::super) struct Timings(Vec<Value>);

impl Timings {
    pub fn record(&mut self, label: &str, duration: Duration) {
        self.0.push(
            json!({"label": label, "metric": "wall_clock", "seconds": duration.as_secs_f64()}),
        );
    }

    pub fn export(
        self,
        dkg: &SynchronizedDkgPublicationReady,
        plaintext: &CheckedPlaintext,
        actor_count: usize,
        prover: &ZkProver,
    ) -> Result<()> {
        let Some(path) = env::var_os("BENCHMARK_SUMMARY_OUTPUT") else {
            return Ok(());
        };
        let profile = dkg.params_profile;
        let committee = dkg.committee_size;
        let shape = committee.values();
        let namespace = profile.artifacts_dir_for_committee(committee)?;
        let artifact = |proof: &Proof| -> Result<Value> {
            let role = proof.circuit;
            let directory = prover
                .circuits_dir(CircuitVariant::Evm, &namespace)
                .join(role.dir_path());
            let compiled = directory.join(format!("{}.json", role.as_str()));
            Ok(json!({
                "proof_hex": hex::encode_prefixed(&*proof.data),
                "public_inputs_hex": hex::encode_prefixed(&*proof.public_signals),
                "compiled_sha256": e3_zk_build::checksum(&compiled)?,
                "vk_sha256": e3_zk_build::checksum(&compiled.with_extension("vk"))?,
            }))
        };
        let summary = json!({
            "integration_test": format!("{committee}_syncdec_x3_signed_dkg_to_plaintext"),
            "benchmark_config": {
                "mode": profile.name(), "committee": committee.as_str(),
                "crypto_config_id": dkg.context.setup.crypto_config_id.to_string(),
                "committee_n": shape.n, "committee_h": shape.h, "committee_t": shape.threshold,
                "keyshare_actors": actor_count, "proof_aggregation_enabled": true,
                "network_model": "in_process_bus", "testmode_harness": true,
            },
            "actor_result": {
                "e3_id": dkg.e3_id.e3_id(), "chain_id": dkg.e3_id.chain_id(),
                "confirmed_public_key_hash": keccak256(&*dkg.expected.public_key),
                "dealers": dkg.expected.dealers, "consents": dkg.consents.len(),
                "owners": plaintext.owners, "ciphertext_commitment": hex::encode_prefixed(plaintext.ciphertext_commitment),
                "plaintext": plaintext.value,
            },
            "phase_timings": self.0,
            "folded_artifacts": {
                "dkg_aggregator": artifact(&dkg.proof)?,
                "decryption_aggregator": artifact(&plaintext.proof)?,
            },
        });
        serde_json::to_writer_pretty(
            File::create_new(&path).with_context(|| format!("Create {path:?}"))?,
            &summary,
        )?;
        Ok(())
    }
}
