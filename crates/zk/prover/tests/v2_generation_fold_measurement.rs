// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

mod common;

use std::{env, fs, io::Write, path::PathBuf};

use common::{find_bb, secure_lbfv_cache_dir, secure_lbfv_committee};
use e3_events::{CircuitName, CircuitVariant, Proof};
use e3_fhe_params::{build_pair_for_preset, lbfv_crs_seed, lbfv_urs_seed, BfvPreset};
use e3_utils::utility_types::ArcBytes;
use e3_zk_prover::test_utils::load_vk_artifacts;
use e3_zk_prover::BBPath;
use e3_zk_prover::LbfvPkAggregationCircuit;
use e3_zk_prover::{
    prove_lbfv_aggregation_fold_step_for_preset, prove_lbfv_generation_fold_step_for_preset,
    prove_lbfv_pk_generation_row, prove_rlk_generation_row, Provable, ZkBackend, ZkProver,
};
use e3_zk_samples::lbfv_proof_domain::sample_lbfv_proof_domain;
use e3_zk_witness::threshold::lbfv_pk_aggregation::LbfvPkAggregationCircuitData;
use e3_zk_witness::threshold::pk_generation::LbfvPkGenerationAdapter;

use e3_zk_prover::RlkAggregationCircuit;
use e3_zk_witness::threshold::rlk_aggregation::{
    RlkAggregationCircuitData, RlkAggregationComponent,
};
use e3_zk_witness::threshold::rlk_generation::RlkGenerationAdapter;

use fhe::bfv::{CommonRandomPolyVec, SecretKey};
use fhe::trlbfv::{PublicKeyShare, RelinKeyShare};

const ARTIFACT_ROOT_ENV: &str = "INTERFOLD_SECURE_16384_ARTIFACTS";
const PROOF_CACHE_ENV: &str = "INTERFOLD_V2_PROOF_CACHE";

fn load_cached_proof(circuit: CircuitName, label: &str) -> Option<Proof> {
    let directory = secure_lbfv_cache_dir(PROOF_CACHE_ENV)?;
    let data = fs::read(directory.join(format!("{label}.proof"))).ok()?;
    let public_signals = fs::read(directory.join(format!("{label}.public"))).ok()?;
    Some(Proof::new(
        circuit,
        ArcBytes::from_bytes(&data),
        ArcBytes::from_bytes(&public_signals),
    ))
}

fn store_cached_proof(proof: &Proof, label: &str) {
    let Some(directory) = secure_lbfv_cache_dir(PROOF_CACHE_ENV) else {
        return;
    };
    fs::create_dir_all(&directory).expect("proof cache directory");
    let proof_data: &[u8] = proof.data.as_ref();
    let public_signals: &[u8] = proof.public_signals.as_ref();
    fs::write(directory.join(format!("{label}.proof")), proof_data).expect("cached proof");
    fs::write(directory.join(format!("{label}.public")), public_signals)
        .expect("cached public signals");
}

/// Encodes proofs as one record: per proof, a big-endian `u64` length and the bytes of its data,
/// then the same for its public signals.
fn encode_proof_record(proofs: &[&Proof]) -> Vec<u8> {
    let mut record = Vec::new();
    for proof in proofs {
        let (data, public_signals): (&[u8], &[u8]) =
            (proof.data.as_ref(), proof.public_signals.as_ref());
        for part in [data, public_signals] {
            record.extend_from_slice(&(part.len() as u64).to_be_bytes());
            record.extend_from_slice(part);
        }
    }
    record
}

/// Decodes a record written by `encode_proof_record`. A truncated, oversized, or otherwise
/// malformed record is `None`, so the caller treats it as a cache miss.
fn decode_proof_record(circuits: &[CircuitName], mut record: &[u8]) -> Option<Vec<Proof>> {
    let mut take = || -> Option<ArcBytes> {
        let (length, rest) = record.split_first_chunk::<8>()?;
        let length = usize::try_from(u64::from_be_bytes(*length)).ok()?;
        if rest.len() < length {
            return None;
        }
        let (bytes, rest) = rest.split_at(length);
        record = rest;
        Some(ArcBytes::from_bytes(bytes))
    };
    let mut proofs = Vec::with_capacity(circuits.len());
    for circuit in circuits {
        let data = take()?;
        let public_signals = take()?;
        proofs.push(Proof::new(*circuit, data, public_signals));
    }
    record.is_empty().then_some(proofs)
}

/// Loads proofs that were stored together, or `None` when any part is missing or undecodable.
fn load_cached_proofs(circuits: &[CircuitName], label: &str) -> Option<Vec<Proof>> {
    let directory = secure_lbfv_cache_dir(PROOF_CACHE_ENV)?;
    let record = fs::read(directory.join(format!("{label}.proofs"))).ok()?;
    decode_proof_record(circuits, &record)
}

/// Stores proofs that must be reused together as one record. The record is written to a unique
/// temporary file in the cache directory and renamed into place, so concurrent or interrupted runs
/// leave either a complete record or none; they never leave proofs from different samples.
fn store_cached_proofs(proofs: &[&Proof], label: &str) {
    let Some(directory) = secure_lbfv_cache_dir(PROOF_CACHE_ENV) else {
        return;
    };
    fs::create_dir_all(&directory).expect("proof cache directory");
    let mut staged = tempfile::NamedTempFile::new_in(&directory).expect("temporary cache record");
    staged
        .write_all(&encode_proof_record(proofs))
        .expect("cached proof record");
    staged
        .persist(directory.join(format!("{label}.proofs")))
        .expect("published cache record");
}

#[test]
fn a_damaged_proof_record_is_a_cache_miss() {
    let circuits = [CircuitName::LbfvPkGeneration, CircuitName::RlkGeneration];
    let proofs = [
        Proof::new(
            circuits[0],
            ArcBytes::from_bytes(&[1, 2, 3]),
            ArcBytes::from_bytes(&[4]),
        ),
        Proof::new(
            circuits[1],
            ArcBytes::from_bytes(&[]),
            ArcBytes::from_bytes(&[5, 6]),
        ),
    ];
    let record = encode_proof_record(&[&proofs[0], &proofs[1]]);
    let decoded = decode_proof_record(&circuits, &record).expect("a whole record decodes");
    assert_eq!(decoded, proofs);

    assert!(decode_proof_record(&circuits, &record[..record.len() - 1]).is_none());
    assert!(decode_proof_record(&circuits, &[record.as_slice(), &[0]].concat()).is_none());
    assert!(decode_proof_record(&circuits, &[]).is_none());
    // A length that cannot fit in memory must not allocate or panic.
    assert!(decode_proof_record(&circuits, &[0xff; 16]).is_none());
}

fn print_measurement(label: &str, proof: &Proof) {
    println!(
        "{label}: proof_bytes={}, public_signal_bytes={}, public_fields={}",
        proof.data.len(),
        proof.public_signals.len(),
        proof.public_signals.len() / 32
    );
}

#[tokio::test]
async fn secure_generation_fold_kernel_proves_and_verifies() {
    let Some(artifact_root) = env::var_os(ARTIFACT_ROOT_ENV).map(PathBuf::from) else {
        println!("skipping: {ARTIFACT_ROOT_ENV} is not set");
        return;
    };
    let Some(bb) = find_bb().await else {
        panic!("bb is required when {ARTIFACT_ROOT_ENV} is set");
    };
    let preset = BfvPreset::SecureThreshold16384;
    let committee_size = secure_lbfv_committee();
    let committee = committee_size.values();
    let artifacts_dir = preset.artifacts_dir_for_committee(committee_size.as_str());
    let required = artifact_root
        .join(&artifacts_dir)
        .join("recursive/threshold/lbfv_pk_generation/lbfv_pk_generation.json");
    if !required.is_file() {
        panic!("secure artifact is missing: {}", required.display());
    }

    let work = tempfile::tempdir().expect("temporary prover work directory");
    let backend = ZkBackend::new(BBPath::Default(bb), artifact_root, work.path().join("work"));
    let prover = ZkProver::new(&backend);

    let (params, _) = build_pair_for_preset(preset).expect("secure BFV parameters");
    let crp_a = CommonRandomPolyVec::from_seed(
        &params,
        lbfv_crs_seed(preset).expect("secure l-BFV CRS seed"),
    )
    .expect("l-BFV CRS");
    let crp_d1 = CommonRandomPolyVec::from_seed(
        &params,
        lbfv_urs_seed(preset).expect("secure l-BFV URS seed"),
    )
    .expect("l-BFV URS");
    let mut rng = rand::rng();
    let secret_key = SecretKey::random(&params, &mut rng);
    let public_key =
        PublicKeyShare::contribute_with_crp(&secret_key, &crp_a, &mut rng).expect("l-BFV PK");
    let (rlk_share, rlk_witness) = RelinKeyShare::contribute_with_crp_and_witness(
        &secret_key,
        &crp_d1,
        &crp_a,
        0,
        0,
        &mut rng,
    )
    .expect("l-BFV RLK");

    let domain = sample_lbfv_proof_domain();
    let pk_config =
        e3_zk_config::threshold::pk_generation::Configs::for_preset(preset, committee_size)
            .unwrap();
    let rlk_config = e3_zk_config::threshold::rlk_generation::RlkGenerationConfigs::for_preset(
        preset,
        committee_size,
    )
    .unwrap();
    let pk_data = LbfvPkGenerationAdapter::from_config(&pk_config)
        .expect("PK adapter")
        .row_data(committee.clone(), domain, 0, 0, &secret_key, &public_key)
        .expect("matching PK row");
    let rlk_data = RlkGenerationAdapter::from_config(&rlk_config)
        .expect("RLK adapter")
        .row_data(
            committee.clone(),
            domain,
            0,
            0,
            &secret_key,
            &rlk_share,
            &rlk_witness,
        )
        .expect("matching RLK row");

    let recursive_dir = prover.circuits_dir(CircuitVariant::Recursive, &artifacts_dir);
    let pk_vk = load_vk_artifacts(&recursive_dir, CircuitName::LbfvPkGeneration)
        .expect("public-key row VK");
    let rlk_vk = load_vk_artifacts(&recursive_dir, CircuitName::RlkGeneration).expect("RLK row VK");
    // The fold requires both rows to commit to the same secret key, so the two proofs are one
    // cache entry: either both come from the cache or both are generated from this key.
    let pair_label = format!(
        "generation_row_pair_{}_{}",
        pk_vk.key_hash.trim_start_matches("0x"),
        rlk_vk.key_hash.trim_start_matches("0x")
    );
    let generation_circuits = [CircuitName::LbfvPkGeneration, CircuitName::RlkGeneration];
    let (pk_proof, rlk_proof) =
        match load_cached_proofs(&generation_circuits, &pair_label).map(<[Proof; 2]>::try_from) {
            Some(Ok([pk_proof, rlk_proof])) => (pk_proof, rlk_proof),
            _ => {
                let pk_proof = prove_lbfv_pk_generation_row(
                    &prover,
                    &pk_config,
                    &pk_data,
                    "secure-v2-generation-fold",
                    &artifacts_dir,
                )
                .expect("PK generation proof");
                let rlk_proof = prove_rlk_generation_row(
                    &prover,
                    &rlk_config,
                    &rlk_data,
                    "secure-v2-generation-fold",
                    &artifacts_dir,
                )
                .expect("RLK generation row proof");
                store_cached_proofs(&[&pk_proof, &rlk_proof], &pair_label);
                (pk_proof, rlk_proof)
            }
        };
    print_measurement("lbfv_pk_generation", &pk_proof);
    assert!(prover
        .verify_proof_with_variant(
            &pk_proof,
            "secure-v2-generation-fold",
            0,
            CircuitVariant::Recursive,
            &artifacts_dir,
        )
        .expect("PK generation verification"));
    print_measurement("rlk_generation", &rlk_proof);
    assert!(prover
        .verify_proof_with_variant(
            &rlk_proof,
            "secure-v2-generation-fold",
            0,
            CircuitVariant::Recursive,
            &artifacts_dir,
        )
        .expect("RLK generation verification"));

    let generation_fold = prove_lbfv_generation_fold_step_for_preset(
        &prover,
        &pk_proof,
        &rlk_proof,
        None,
        0,
        preset,
        "secure-v2-generation-fold",
        &artifacts_dir,
    )
    .expect("generation fold kernel proof");
    print_measurement("lbfv_generation_fold_kernel", &generation_fold);
    assert_eq!(
        generation_fold.circuit,
        CircuitName::LbfvGenerationFoldKernel
    );
    assert!(prover
        .verify_fold_proof(
            &generation_fold,
            "secure-v2-generation-fold",
            0,
            &artifacts_dir,
        )
        .expect("generation fold kernel verification"));

    let pk_aggregation_config =
        e3_zk_config::threshold::lbfv_pk_aggregation::LbfvPkAggregationConfigs::for_preset(
            preset,
            committee_size,
        )
        .unwrap();
    let rlk_aggregation_config =
        e3_zk_config::threshold::rlk_aggregation::RlkAggregationConfigs::for_preset(
            preset,
            committee_size,
        )
        .unwrap();
    let pk_aggregation_data =
        e3_zk_samples::threshold::lbfv_pk_aggregation::generate_sample_for_row(
            preset,
            committee.clone(),
            0,
        )
        .expect("PK aggregation row");
    let mut rlk_aggregation_data =
        e3_zk_samples::threshold::rlk_aggregation::generate_sample_for_row(
            preset,
            committee.clone(),
            0,
            RlkAggregationComponent::D0,
        )
        .expect("RLK aggregation row");

    // A rebuilt aggregation circuit has a new VK; its proofs start a new cache entry and leave the
    // earlier campaign's proofs in place.
    let pk_aggregation_vk = load_vk_artifacts(&recursive_dir, CircuitName::LbfvPkAggregation)
        .expect("PK aggregation VK");
    let rlk_aggregation_vk =
        load_vk_artifacts(&recursive_dir, CircuitName::RlkAggregation).expect("RLK aggregation VK");
    let aggregation_namespace = format!(
        "{}_{}",
        pk_aggregation_vk.key_hash.trim_start_matches("0x"),
        rlk_aggregation_vk.key_hash.trim_start_matches("0x")
    );
    let pk_aggregation_label = format!("lbfv_pk_aggregation_{aggregation_namespace}");
    let pk_aggregation_proof = if let Some(cached) =
        load_cached_proof(CircuitName::LbfvPkAggregation, &pk_aggregation_label)
    {
        cached
    } else {
        let proof = LbfvPkAggregationCircuit
            .prove_with_variant(
                &prover,
                &pk_aggregation_config,
                &pk_aggregation_data,
                "secure-v2-aggregation-fold",
                CircuitVariant::Recursive,
                &artifacts_dir,
            )
            .expect("PK aggregation proof");
        store_cached_proof(&proof, &pk_aggregation_label);
        proof
    };
    print_measurement("lbfv_pk_aggregation", &pk_aggregation_proof);
    assert!(LbfvPkAggregationCircuit
        .verify_with_variant(
            &prover,
            &pk_aggregation_proof,
            "secure-v2-aggregation-fold",
            0,
            CircuitVariant::Recursive,
            &artifacts_dir,
        )
        .expect("PK aggregation verification"));

    // One proof per RLK component, over the same shares. The components are one cache entry, so a
    // run never mixes a cached component with one proved over a new sample.
    let rlk_aggregation_label = format!("rlk_aggregation_{aggregation_namespace}");
    let rlk_aggregation_circuits =
        [CircuitName::RlkAggregation; RlkAggregationComponent::ALL.len()];
    let rlk_aggregation_proofs =
        match load_cached_proofs(&rlk_aggregation_circuits, &rlk_aggregation_label) {
            Some(proofs) => proofs,
            None => {
                let mut proofs = Vec::new();
                for component in RlkAggregationComponent::ALL {
                    rlk_aggregation_data.component = component;
                    proofs.push(
                        RlkAggregationCircuit
                            .prove_with_variant(
                                &prover,
                                &rlk_aggregation_config,
                                &rlk_aggregation_data,
                                "secure-v2-aggregation-fold",
                                CircuitVariant::Recursive,
                                &artifacts_dir,
                            )
                            .expect("RLK aggregation proof"),
                    );
                }
                store_cached_proofs(&proofs.iter().collect::<Vec<_>>(), &rlk_aggregation_label);
                proofs
            }
        };
    for (component, proof) in RlkAggregationComponent::ALL
        .into_iter()
        .zip(&rlk_aggregation_proofs)
    {
        let name = format!("rlk_aggregation_{aggregation_namespace}_{component:?}").to_lowercase();
        print_measurement(&name, proof);
        assert!(RlkAggregationCircuit
            .verify_with_variant(
                &prover,
                proof,
                "secure-v2-aggregation-fold",
                0,
                CircuitVariant::Recursive,
                &artifacts_dir,
            )
            .expect("RLK aggregation verification"));
    }

    let aggregation_fold = prove_lbfv_aggregation_fold_step_for_preset(
        &prover,
        &pk_aggregation_proof,
        &rlk_aggregation_proofs[0],
        &rlk_aggregation_proofs[1],
        None,
        0,
        committee.h,
        preset,
        "secure-v2-aggregation-fold",
        &artifacts_dir,
    )
    .expect("aggregation fold kernel proof");
    print_measurement("lbfv_aggregation_fold_kernel", &aggregation_fold);
    assert_eq!(
        aggregation_fold.circuit,
        CircuitName::LbfvAggregationFoldKernel
    );
    assert!(prover
        .verify_fold_proof(
            &aggregation_fold,
            "secure-v2-aggregation-fold",
            0,
            &artifacts_dir,
        )
        .expect("aggregation fold kernel verification"));
}
