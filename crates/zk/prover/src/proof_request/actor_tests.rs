// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

use super::*;
use alloy::signers::local::PrivateKeySigner;
use anyhow::Result;
use e3_committee::CiphernodesCommitteeSize;
use e3_crypto::SensitiveBytes;
use e3_event_system::test_support::EventFixture;
use e3_events::{
    ComputeRequestErrorKind, ComputeRequestKind, DecryptedSharesAggregationProofRequest,
    DkgShareDecryptionProofRequest, E3Failed, E3Stage, EncryptionKey, Event,
    EventConstructorWithTimestamp, FailureReason, GetEvents, HistoryCollector,
    PkAggregationProofRequest, PkGenerationProofRequest, ShareComputationProofRequest,
    ShareEncryptionProofRequest, TakeEvents, ThresholdShare, ThresholdSharePending, Unsequenced,
    ZkError,
};
use e3_trbfv::{shares::BfvEncryptedShares, TrBFVError, TrBFVFailure};
use e3_utils::{utility_types::ArcBytes, OrderedSet, MAILBOX_LIMIT_LARGE};
use e3_zk_config::CircuitName;
use e3_zk_config::DkgInputType;

fn test_ctx(data: impl Into<InterfoldEventData>) -> EventContext<Sequenced> {
    EventContext::<Unsequenced>::from(data.into()).sequence(0)
}

async fn assert_no_events(history: &Addr<HistoryCollector<InterfoldEvent>>) -> Result<()> {
    actix::clock::sleep(std::time::Duration::from_millis(20)).await;
    assert!(history
        .send(GetEvents::<InterfoldEvent>::new())
        .await?
        .is_empty());
    Ok(())
}

#[actix::test]
async fn proof_dispatch_preserves_admitted_profiles_and_rejects_disabled_work() -> Result<()> {
    use e3_fhe_params::BfvProfile;
    let EventFixture { bus, history, .. } = EventFixture::new()?;
    let mut actor = ProofRequestActor::new(&bus, PrivateKeySigner::random(), true);
    for (index, profile) in [
        BfvProfile::SsInsecure64,
        BfvProfile::SsSecure8192,
        BfvProfile::SyncDecInsecure64,
    ]
    .into_iter()
    .enumerate()
    {
        let e3_id = E3id::new((index + 1).to_string(), 1);
        let event = EncryptionKeyPending {
            e3_id: e3_id.clone(),
            key: Arc::new(EncryptionKey::new(0, ArcBytes::from_bytes(&[1]))),
            params_profile: profile,
            committee_size: CiphernodesCommitteeSize::Minimum,
        };
        actor.handle_encryption_key_pending(TypedEvent::new(event.clone(), test_ctx(event)));
        request_aggregator_proofs(&mut actor, &e3_id, profile);
    }
    bus.flush_event_pipeline().await?;
    let events = history.send(GetEvents::<InterfoldEvent>::new()).await?;
    let profiles: Vec<_> = events
        .iter()
        .filter_map(|event| match event.get_data() {
            InterfoldEventData::ComputeRequest(ComputeRequest {
                request: ComputeRequestKind::Zk(kind),
                ..
            }) => match kind {
                ZkRequest::PkBfv(request) => Some(("C0", request.params_profile)),
                ZkRequest::PkAggregation(request) => Some(("C5", request.params_profile)),
                ZkRequest::DecryptedSharesAggregation(request) => {
                    Some(("C7", request.params_profile))
                }
                _ => None,
            },
            _ => None,
        })
        .collect();
    assert_eq!(
        profiles,
        [BfvProfile::SsInsecure64, BfvProfile::SsSecure8192]
            .into_iter()
            .flat_map(|profile| ["C0", "C5", "C7"].map(|circuit| (circuit, profile)))
            .collect::<Vec<_>>()
    );
    assert_eq!(actor.pending.len(), 2);
    assert_eq!(actor.pending_pk_aggregation.len(), 2);
    assert_eq!(actor.pending_aggregation.len(), 2);
    // Each disabled request is reported once. The disabled E3 produces nothing else.
    assert_eq!(events.len(), 9);
    let disabled_e3_id = E3id::new("3", 1);
    assert_eq!(
        interfold_errors(&events),
        ["C0", "C5", "C7"].map(|circuit| format!(
            "Skipping {circuit} proof generation for E3 {disabled_e3_id}: BFV profile sync-insecure-64 is disabled in this release"
        ))
    );
    Ok(())
}

fn interfold_errors(events: &[InterfoldEvent]) -> Vec<String> {
    events
        .iter()
        .filter_map(|event| match event.get_data() {
            InterfoldEventData::InterfoldError(error) => Some(error.message.clone()),
            _ => None,
        })
        .collect()
}

/// C5 names its committee by (n, h). A pair that names no committee cannot select artifacts, so
/// the node keeps no C5 work and reports the fault once instead of failing in the executor.
#[actix::test]
async fn c5_request_for_an_unknown_committee_is_reported_and_skipped() -> Result<()> {
    let EventFixture { bus, history, .. } = EventFixture::new()?;
    let mut actor = ProofRequestActor::new(&bus, PrivateKeySigner::random(), true);
    let e3_id = E3id::new("46", 1);
    let c5 = PkAggregationProofPending {
        e3_id: e3_id.clone(),
        proof_request: PkAggregationProofRequest {
            keyshare_bytes: vec![],
            aggregated_pk_bytes: ArcBytes::from_bytes(&[1]),
            params_profile: e3_fhe_params::BfvProfile::SsInsecure64,
            committee_n: 4,
            committee_h: 2,
            committee_threshold: 1,
        },
        public_key: ArcBytes::from_bytes(&[1]),
        nodes: OrderedSet::new(),
    };
    actor.handle_pk_aggregation_proof_pending(TypedEvent::new(c5.clone(), test_ctx(c5)));
    bus.flush_event_pipeline().await?;

    let events = history.send(GetEvents::<InterfoldEvent>::new()).await?;
    assert_eq!(events.len(), 1);
    assert_eq!(
        interfold_errors(&events),
        [format!(
            "Skipping C5 proof generation for E3 {e3_id}: Unknown committee size for (n=4, h=2)"
        )]
    );
    assert!(actor.pending_pk_aggregation.is_empty());
    assert!(actor.pk_aggregation_correlation.is_empty());
    Ok(())
}

#[actix::test]
async fn c0_compute_error_preserves_pending_work_without_failing_the_round() -> Result<()> {
    let EventFixture { bus, history, .. } = EventFixture::new()?;
    let mut actor = ProofRequestActor::new(&bus, PrivateKeySigner::random(), true);
    let e3_id = E3id::new("44", 1);
    let correlation_id = CorrelationId::new();

    actor.pending.insert(
        correlation_id,
        PendingProofRequest {
            e3_id: e3_id.clone(),
            key: Arc::new(EncryptionKey::new(7, ArcBytes::from_bytes(&[1]))),
        },
    );

    actor.handle_compute_request_error(TypedEvent::new(
        ComputeRequestError::new(
            ComputeRequestErrorKind::Zk(ZkError::ProofGenerationFailed("boom".to_string())),
            ComputeRequest::zk(
                ZkRequest::PkBfv(PkBfvProofRequest::new(
                    ArcBytes::from_bytes(&[1]),
                    e3_fhe_params::BfvProfile::SsInsecure64,
                    e3_committee::CiphernodesCommitteeSize::Minimum,
                )),
                correlation_id,
                e3_id.clone(),
            ),
        ),
        test_ctx(E3Failed {
            e3_id: e3_id.clone(),
            failed_at_stage: E3Stage::CommitteeFinalized,
            reason: FailureReason::DKGInvalidShares,
        }),
    ));

    assert_no_events(&history).await?;
    assert!(actor.pending.contains_key(&correlation_id));

    Ok(())
}

#[actix::test]
async fn c0_signing_error_preserves_work_without_failing_the_round() -> Result<()> {
    let EventFixture { bus, history, .. } = EventFixture::new()?;
    let mut actor = ProofRequestActor::new(&bus, PrivateKeySigner::random(), true);
    let e3_id = E3id::new("not-a-uint256", 1);
    let correlation_id = CorrelationId::new();
    actor.pending.insert(
        correlation_id,
        PendingProofRequest {
            e3_id: e3_id.clone(),
            key: Arc::new(EncryptionKey::new(7, ArcBytes::from_bytes(&[1]))),
        },
    );

    actor.handle_pk_bfv_response(
        &correlation_id,
        Proof::new(
            CircuitName::PkBfv,
            ArcBytes::from_bytes(&[1]),
            ArcBytes::from_bytes(&[2]),
        ),
        &test_ctx(E3Failed {
            e3_id,
            failed_at_stage: E3Stage::CommitteeFinalized,
            reason: FailureReason::DKGInvalidShares,
        }),
    );

    assert_no_events(&history).await?;
    assert!(actor.pending.contains_key(&correlation_id));

    Ok(())
}

/// An incorrectly typed worker failure must still correlate to the pending request without being
/// converted into evidence of invalid committee data.
#[actix::test]
async fn c0_trbfv_compute_error_preserves_pending_work() -> Result<()> {
    let EventFixture { bus, history, .. } = EventFixture::new()?;
    let mut actor = ProofRequestActor::new(&bus, PrivateKeySigner::random(), true);
    let e3_id = E3id::new("46", 1);
    let correlation_id = CorrelationId::new();

    actor.pending.insert(
        correlation_id,
        PendingProofRequest {
            e3_id: e3_id.clone(),
            key: Arc::new(EncryptionKey::new(7, ArcBytes::from_bytes(&[1]))),
        },
    );

    actor.handle_compute_request_error(TypedEvent::new(
        ComputeRequestError::new(
            ComputeRequestErrorKind::TrBFV(TrBFVError::GenPkShareAndSkSss(
                TrBFVFailure::from_error(&anyhow::anyhow!("pool died")),
            )),
            ComputeRequest::zk(
                ZkRequest::PkBfv(PkBfvProofRequest::new(
                    ArcBytes::from_bytes(&[1]),
                    e3_fhe_params::BfvProfile::SsInsecure64,
                    e3_committee::CiphernodesCommitteeSize::Minimum,
                )),
                correlation_id,
                e3_id.clone(),
            ),
        ),
        test_ctx(E3Failed {
            e3_id: e3_id.clone(),
            failed_at_stage: E3Stage::CommitteeFinalized,
            reason: FailureReason::DKGInvalidShares,
        }),
    ));

    assert_no_events(&history).await?;
    assert!(actor.pending.contains_key(&correlation_id));

    Ok(())
}

#[actix::test]
async fn own_c0_reaches_the_node_fold_before_encryption_key_created() -> Result<()> {
    let EventFixture { bus, history, .. } = EventFixture::new()?;
    let mut actor = ProofRequestActor::new(&bus, PrivateKeySigner::random(), true);
    let e3_id = E3id::new("47", 1);
    let correlation_id = CorrelationId::new();
    actor.pending.insert(
        correlation_id,
        PendingProofRequest {
            e3_id: e3_id.clone(),
            key: Arc::new(EncryptionKey::new(7, ArcBytes::from_bytes(&[1]))),
        },
    );
    let proof = Proof::new(
        CircuitName::PkBfv,
        ArcBytes::from_bytes(&[1]),
        ArcBytes::from_bytes(&[2]),
    );
    let ec = test_ctx(E3Failed {
        e3_id,
        failed_at_stage: E3Stage::CommitteeFinalized,
        reason: FailureReason::DKGInvalidShares,
    });

    // No ThresholdSharePending has arrived, so no seq layout exists yet.
    actor.handle_pk_bfv_response(&correlation_id, proof.clone(), &ec);

    actix::clock::sleep(std::time::Duration::from_millis(20)).await;
    let events = history.send(GetEvents::<InterfoldEvent>::new()).await?;
    let c0 = events.iter().position(|event| {
        matches!(event.get_data(), InterfoldEventData::DKGInnerProofReady(ready)
            if ready.seq == 0 && ready.proof == proof)
    });
    let key = events.iter().position(|event| {
        matches!(
            event.get_data(),
            InterfoldEventData::EncryptionKeyCreated(_)
        )
    });
    // EncryptionKeyCreated can end key collection, so C0 must be logged before it.
    assert!(matches!((c0, key), (Some(c0), Some(key)) if c0 < key));
    Ok(())
}

fn threshold_share_pending(e3_id: E3id, marker: u8) -> ThresholdSharePending {
    let sensitive = || SensitiveBytes::from_encrypted(&[]);
    let share_request = |dkg_input_type| ShareComputationProofRequest {
        synchronized: None,
        secret_raw: sensitive(),
        secret_sss_raw: sensitive(),
        dkg_input_type,
        params_profile: e3_fhe_params::BfvProfile::SsInsecure64,
        committee_size: CiphernodesCommitteeSize::Minimum,
    };

    ThresholdSharePending {
        e3_id,
        full_share: Arc::new(ThresholdShare {
            party_id: 0,
            pk_share: ArcBytes::from_bytes(&[marker]),
            sk_sss: BfvEncryptedShares::default(),
            esi_sss: vec![],
        }),
        proof_request: PkGenerationProofRequest {
            synchronized: None,
            pk0_share: ArcBytes::from_bytes(&[marker]),
            sk: sensitive(),
            eek: sensitive(),
            e_sm: Some(sensitive()),
            params_profile: e3_fhe_params::BfvProfile::SsInsecure64,
            committee_size: CiphernodesCommitteeSize::Minimum,
        },
        sk_share_computation_request: share_request(DkgInputType::SecretKey),
        e_sm_share_computation_request: Some(share_request(DkgInputType::SmudgingNoise)),
        sk_share_encryption_requests: vec![],
        e_sm_share_encryption_requests: vec![],
        recipient_party_ids: vec![0],
        own_sk_share_raw: sensitive(),
        own_esi_shares_raw: vec![sensitive()],
    }
}

fn share_encryption_request(
    dkg_input_type: DkgInputType,
    recipient_party_id: usize,
    row_index: usize,
    esi_index: usize,
) -> ShareEncryptionProofRequest {
    ShareEncryptionProofRequest {
        share_row_raw: SensitiveBytes::from_encrypted(&[]),
        ciphertext_raw: ArcBytes::from_bytes(&[]),
        recipient_pk_raw: ArcBytes::from_bytes(&[]),
        u_rns_raw: SensitiveBytes::from_encrypted(&[]),
        e0_rns_raw: SensitiveBytes::from_encrypted(&[]),
        e1_rns_raw: SensitiveBytes::from_encrypted(&[]),
        dkg_input_type,
        params_profile: e3_fhe_params::BfvProfile::SsInsecure64,
        committee_size: CiphernodesCommitteeSize::Minimum,
        recipient_party_id,
        row_index,
        esi_index,
    }
}

fn recovered_threshold_proofs(e3_id: E3id, count: usize) -> HashMap<E3id, BTreeMap<usize, Proof>> {
    let proofs = (1..=count)
        .map(|seq| {
            let circuit = match seq {
                1 => CircuitName::PkGeneration,
                2 => CircuitName::SkShareComputation,
                3 => CircuitName::ESmShareComputation,
                _ => CircuitName::ShareEncryption,
            };
            (
                seq,
                Proof::new(
                    circuit,
                    ArcBytes::from_bytes(&[seq as u8]),
                    ArcBytes::from_bytes(&[seq as u8 + 10]),
                ),
            )
        })
        .collect();
    HashMap::from([(e3_id, proofs)])
}

fn decryption_share_proofs_pending(e3_id: E3id) -> DecryptionShareProofsPending {
    let request = |dkg_input_type| DkgShareDecryptionProofRequest {
        synchronized: None,
        sk_bfv: SensitiveBytes::from_encrypted(&[]),
        honest_ciphertexts_raw: vec![],
        num_honest_parties: 0,
        num_moduli: 0,
        own_plaintext_idx: None,
        own_share_raw: None,
        dkg_input_type,
        params_profile: e3_fhe_params::BfvProfile::SsInsecure64,
        committee_size: CiphernodesCommitteeSize::Minimum,
    };
    DecryptionShareProofsPending {
        e3_id,
        party_id: 0,
        node: "0x00".into(),
        sk_request: request(DkgInputType::SecretKey),
        esm_requests: vec![request(DkgInputType::SmudgingNoise)],
    }
}

#[actix::test]
async fn c4_proof_replacement_rejects_stale_correlation_and_mixed_statement() -> Result<()> {
    use alloy::primitives::Address;
    use e3_events::{
        DkgDealer, SynchronizedDkgContext, SynchronizedProofContext, SynchronizedShareDecryption,
    };
    use e3_fhe_params::BfvProfile;
    use e3_request::canonical_key::{C4Proposal, SynchronizedDkgSelection};
    use e3_trbfv::synchronized::{PrfKey, SealedPrfKeys};
    use e3_zk_config::synchronized::Configs;
    let EventFixture { bus, history, .. } = EventFixture::new()?;
    let profile = BfvProfile::SyncDecX3Insecure64;
    let size = CiphernodesCommitteeSize::Minimum;
    let mut signers = (1..=3)
        .map(|id| format!("{id:064x}").parse())
        .collect::<Result<Vec<PrivateKeySigner>, _>>()?;
    signers.sort_by_key(|s| s.address());
    let committee = signers.iter().map(|s| s.address()).collect::<Vec<_>>();
    let mut actor = ProofRequestActor::new(&bus, signers[0].clone(), true);
    let keys = actor.canonical_keys.clone();
    let id = E3id::new("2630", 1);
    let controller = Address::repeat_byte(3);
    let wrapper = Address::repeat_byte(4);
    let context = SynchronizedProofContext {
        party_id: 0,
        setup: e3_committee_hash::DkgSetupContext {
            interfold_address: controller,
            committee_hash: e3_committee_hash::hash_committee_addresses(&committee),
            crypto_config_id: profile.crypto_config_id(size)?,
        },
    };
    keys.watch_c4_wrapper(1, wrapper)?;
    keys.remember_synchronized_selection(
        id.clone(),
        SynchronizedDkgSelection {
            params_profile: profile,
            committee_size: size,
            interfold_address: controller,
            committee,
        },
    )?;
    keys.remember_synchronized_context(
        id.clone(),
        SynchronizedDkgContext {
            registry: Address::repeat_byte(5),
            verifying_contract: wrapper,
            crypto_config_id: context.setup.crypto_config_id.0,
        },
    )?;
    let config = Configs::for_profile(profile, size)?;
    let binding = crate::synchronized::request_binding(&config, &context, &id)?;
    let cipher = e3_crypto::Cipher::from_password("c4-test").await?;
    let outgoing = (0..3)
        .map(|_| PrfKey::from_bytes(profile, [0; 32]))
        .collect::<Result<Vec<_>>>()?;
    let sealed = SealedPrfKeys::seal(profile, binding, 0, &outgoing, &cipher)?;
    let job = |last| {
        let mut job = decryption_share_proofs_pending(id.clone());
        job.node = signers[0].address().to_string();
        job.esm_requests.clear();
        job.sk_request.params_profile = profile;
        job.sk_request.synchronized = Some(SynchronizedShareDecryption {
            context: context.clone(),
            dealer_ids: vec![0, last],
            expected_outgoing_root: [0; 32],
            expected_commitments: vec![vec![[0; 32]; config.threshold.moduli().len()]; 2],
            outgoing_keys: sealed.clone(),
        });
        TypedEvent::new(job.clone(), test_ctx(job))
    };
    let advance = |last| -> Result<()> {
        let proposal = C4Proposal {
            parent: keys.c4_round(&id).map(|p| p.digest).unwrap_or_default(),
            deadline: 500,
            dealers: [0, last]
                .into_iter()
                .map(|party_id| DkgDealer {
                    party_id,
                    contribution_hash: [1 + party_id as u8; 32],
                })
                .collect(),
        };
        let digest = keys.c4_approval_digest(&id, &proposal)?;
        keys.remember_c4_round(id.clone(), wrapper, proposal, digest, 100 + last)
    };
    let proof = |last, root| {
        let circuit = CircuitName::DkgShareDecryption;
        let mut fields = vec![
            [0; 32];
            config.public_inputs(circuit).unwrap()
                + config.public_outputs(circuit).unwrap()
        ];
        fields[0][16..].copy_from_slice(&binding[0].to_be_bytes());
        fields[1][16..].copy_from_slice(&binding[1].to_be_bytes());
        fields[4][31] = last;
        fields[5][31] = root;
        Proof::new(
            circuit,
            ArcBytes::from_bytes(&[1]),
            ArcBytes::from_bytes(&fields.concat()),
        )
    };
    actor.dispatch_decryption_proofs(job(1));
    assert!(actor.pending_decryption.is_empty());
    advance(1)?;
    actor.dispatch_decryption_proofs(job(1));
    let old = *actor.decryption_correlation.keys().next().unwrap();
    advance(2)?;
    let ec = job(2).get_ctx().clone();
    actor.handle_decryption_proof_response(&old, proof(1, 0), &ec);
    actor.dispatch_decryption_proofs(job(2));
    actor.dispatch_decryption_proofs(job(1));
    assert_eq!(actor.decryption_correlation.len(), 1);
    let fresh = *actor.decryption_correlation.keys().next().unwrap();
    assert_ne!(old, fresh);
    actor.handle_decryption_proof_response(&old, proof(1, 0), &ec);
    actor.handle_decryption_proof_response(&fresh, proof(1, 0), &ec);
    actor.handle_decryption_proof_response(&fresh, proof(2, 1), &ec);
    assert!(actor.pending_decryption[&id].sk_proof.is_none());
    actor.handle_decryption_proof_response(&fresh, proof(2, 0), &ec);
    bus.flush_event_pipeline().await?;
    let signed = history
        .send(GetEvents::<InterfoldEvent>::new())
        .await?
        .into_iter()
        .filter_map(|event| match event.into_data() {
            InterfoldEventData::DecryptionKeyShared(message) => {
                Some(message.signed_sk_decryption_proof.payload.proof)
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(signed, [proof(2, 0)]);
    Ok(())
}

/// Requests the C0, C4, C5 and C7 proofs of `e3_id`.
fn request_proofs(actor: &mut ProofRequestActor, e3_id: &E3id) {
    let c0 = EncryptionKeyPending {
        e3_id: e3_id.clone(),
        key: Arc::new(EncryptionKey::new(7, ArcBytes::from_bytes(&[1]))),
        params_profile: e3_fhe_params::BfvProfile::SsInsecure64,
        committee_size: CiphernodesCommitteeSize::Minimum,
    };
    let c4 = decryption_share_proofs_pending(e3_id.clone());
    actor.handle_encryption_key_pending(TypedEvent::new(c0.clone(), test_ctx(c0)));
    actor.handle_decryption_share_proofs_pending(TypedEvent::new(c4.clone(), test_ctx(c4)));
    request_aggregator_proofs(actor, e3_id, e3_fhe_params::BfvProfile::SsInsecure64);
}

fn request_aggregator_proofs(
    actor: &mut ProofRequestActor,
    e3_id: &E3id,
    params_profile: e3_fhe_params::BfvProfile,
) {
    let c5 = PkAggregationProofPending {
        e3_id: e3_id.clone(),
        proof_request: PkAggregationProofRequest {
            keyshare_bytes: vec![],
            aggregated_pk_bytes: ArcBytes::from_bytes(&[1]),
            params_profile,
            committee_n: 3,
            committee_h: 2,
            committee_threshold: 1,
        },
        public_key: ArcBytes::from_bytes(&[1]),
        nodes: OrderedSet::new(),
    };
    let c7 = AggregationProofPending {
        e3_id: e3_id.clone(),
        proof_request: DecryptedSharesAggregationProofRequest {
            d_share_polys: vec![],
            plaintext: vec![],
            params_profile,
            threshold_m: 1,
            threshold_n: 3,
            committee_size: CiphernodesCommitteeSize::Minimum,
        },
        plaintext: vec![],
        shares: vec![],
    };
    actor.handle_pk_aggregation_proof_pending(TypedEvent::new(c5.clone(), test_ctx(c5)));
    actor.handle_aggregation_proof_pending(TypedEvent::new(c7.clone(), test_ctx(c7)));
}

fn e3_failed(e3_id: E3id) -> InterfoldEvent {
    InterfoldEvent::<Unsequenced>::new_with_timestamp(
        E3Failed {
            e3_id,
            failed_at_stage: E3Stage::CommitteeFinalized,
            reason: FailureReason::DKGInvalidShares,
        }
        .into(),
        None,
        1u64.into(),
        None,
        e3_events::EventSource::Local,
    )
    .into_sequenced(1)
}

#[actix::test]
async fn restart_reuses_complete_persisted_threshold_proofs() -> Result<()> {
    let EventFixture { bus, history, .. } = EventFixture::new()?;
    let e3_id = E3id::new("45", 1);
    let mut actor = ProofRequestActor::new(&bus, PrivateKeySigner::random(), true)
        .with_recovered_inner_proofs(recovered_threshold_proofs(e3_id.clone(), 3));
    let event = threshold_share_pending(e3_id.clone(), 0x11);

    actor.handle_threshold_share_pending(
        TypedEvent::new(event.clone(), test_ctx(event)),
        &mut Context::new(),
    );

    actix::clock::sleep(std::time::Duration::from_millis(20)).await;
    let events = history.send(GetEvents::<InterfoldEvent>::new()).await?;
    assert!(events
        .iter()
        .all(|event| !matches!(event.get_data(), InterfoldEventData::ComputeRequest(_))));
    assert!(actor.pending_threshold.is_empty());
    assert!(actor.threshold_correlation.is_empty());
    assert!(actor.completed_threshold.contains(&e3_id));
    Ok(())
}

#[actix::test]
async fn restart_dispatches_only_missing_threshold_proofs() -> Result<()> {
    let EventFixture { bus, history, .. } = EventFixture::new()?;
    let e3_id = E3id::new("partially-recovered-threshold", 1);
    let mut actor = ProofRequestActor::new(&bus, PrivateKeySigner::random(), true)
        .with_recovered_inner_proofs(recovered_threshold_proofs(e3_id.clone(), 2));
    let event = threshold_share_pending(e3_id.clone(), 0x11);
    let mut ctx = Context::new();

    actor.handle_threshold_share_pending(TypedEvent::new(event.clone(), test_ctx(event)), &mut ctx);
    assert_eq!(actor.pending_threshold[&e3_id].total_received(), 2);
    assert_eq!(actor.threshold_correlation.len(), 1);

    // Dispatch runs on the actor.
    let _actor = ctx.run(actor);
    actix::clock::sleep(std::time::Duration::from_millis(20)).await;
    let events = history.send(GetEvents::<InterfoldEvent>::new()).await?;
    let requests = events
        .iter()
        .filter(|event| matches!(event.get_data(), InterfoldEventData::ComputeRequest(_)))
        .count();
    assert_eq!(requests, 1);
    Ok(())
}

#[actix::test]
async fn threshold_shares_carry_each_recipients_c3_proofs_in_row_order() -> Result<()> {
    const ROWS: usize = 8;
    const NOISE_SHARES: usize = 2;
    const C3_START: usize = 4;
    let EventFixture { bus, history, .. } = EventFixture::new()?;
    let e3_id = E3id::new("2587", 1);
    let mut plan = threshold_share_pending(e3_id.clone(), 0x11);
    let recipient_share = e3_trbfv::shares::BfvEncryptedShare::default();
    let encrypted: BfvEncryptedShares = serde_json::from_value(
        serde_json::json!({ "shares": [null, recipient_share, recipient_share] }),
    )?;
    let full_share = Arc::make_mut(&mut plan.full_share);
    full_share.sk_sss = encrypted.clone();
    full_share.esi_sss = vec![encrypted; NOISE_SHARES];
    plan.own_esi_shares_raw = vec![SensitiveBytes::from_encrypted(&[]); NOISE_SHARES];
    plan.recipient_party_ids = vec![0, 1, 2];

    // Interleave both recipients and reverse row and noise indices. Replaying proofs in request
    // order must still publish each recipient's C3a by row and C3b by (noise index, row).
    for row in (0..ROWS).rev() {
        for recipient in [1, 2] {
            let sk = share_encryption_request(DkgInputType::SecretKey, recipient, row, 0);
            plan.sk_share_encryption_requests.push(sk);
            for esi in (0..NOISE_SHARES).rev() {
                let esm =
                    share_encryption_request(DkgInputType::SmudgingNoise, recipient, row, esi);
                plan.e_sm_share_encryption_requests.push(esm);
            }
        }
    }
    // The recovered fixture tags each proof with its sequence number. Keep the corresponding
    // request slots so we can identify the signed proofs in the published envelopes.
    let slots: Vec<_> = plan
        .sk_share_encryption_requests
        .iter()
        .chain(&plan.e_sm_share_encryption_requests)
        .map(|r| {
            (
                r.dkg_input_type,
                r.recipient_party_id,
                r.esi_index,
                r.row_index,
            )
        })
        .collect();
    let mut actor =
        ProofRequestActor::new(&bus, PrivateKeySigner::random(), true).with_recovered_inner_proofs(
            recovered_threshold_proofs(e3_id, C3_START - 1 + slots.len()),
        );
    actor.handle_threshold_share_pending(
        TypedEvent::new(plan.clone(), test_ctx(plan)),
        &mut Context::new(),
    );
    bus.flush_event_pipeline().await?;
    let events = history.send(GetEvents::<InterfoldEvent>::new()).await?;
    let mut shares: Vec<_> = events
        .iter()
        .filter_map(|event| match event.get_data() {
            InterfoldEventData::ThresholdShareCreated(share) => Some(share),
            _ => None,
        })
        .collect();
    shares.sort_by_key(|share| share.target_party_id);
    assert_eq!(shares.len(), 2);
    let signed_slots = |proofs: &[SignedProofPayload]| {
        proofs
            .iter()
            .map(|p| slots[usize::from(p.payload.proof.data[0]) - C3_START])
            .collect::<Vec<_>>()
    };
    for (share, recipient) in shares.into_iter().zip([1, 2]) {
        assert_eq!(share.target_party_id, recipient as u64);
        let sk: Vec<_> = (0..ROWS)
            .map(|row| (DkgInputType::SecretKey, recipient, 0, row))
            .collect();
        let esm: Vec<_> = (0..NOISE_SHARES)
            .flat_map(|esi| {
                (0..ROWS).map(move |row| (DkgInputType::SmudgingNoise, recipient, esi, row))
            })
            .collect();
        assert_eq!(signed_slots(&share.signed_c3a_proofs), sk);
        assert_eq!(signed_slots(&share.signed_c3b_proofs), esm);
    }
    Ok(())
}

#[actix::test]
async fn invalid_protocol_plan_does_not_retire_existing_correlations() -> Result<()> {
    let EventFixture { bus, .. } = EventFixture::new()?;
    let e3_id = E3id::new("invalid-plan-replacement", 1);
    let mut actor = ProofRequestActor::new(&bus, PrivateKeySigner::random(), false);
    let mut ctx = Context::new();
    let valid = threshold_share_pending(e3_id.clone(), 0x11);
    actor.handle_threshold_share_pending(
        TypedEvent::new(valid.clone(), test_ctx(valid.clone())),
        &mut ctx,
    );
    let correlations: HashSet<_> = actor.threshold_correlation.keys().copied().collect();
    let mut invalid = valid;
    invalid.e_sm_share_computation_request = None;
    actor.handle_threshold_share_pending(
        TypedEvent::new(invalid.clone(), test_ctx(invalid)),
        &mut ctx,
    );
    assert_eq!(
        actor
            .threshold_correlation
            .keys()
            .copied()
            .collect::<HashSet<_>>(),
        correlations
    );
    assert!(actor.pending_threshold.contains_key(&e3_id));
    Ok(())
}

/// `ThresholdSharePending` holds admission capacity at least until the actor's handler returns, so
/// a C1-C3 plan larger than the admission window must still be dispatched in full, in plan order.
#[actix::test]
async fn a_work_plan_larger_than_the_admission_window_is_dispatched_in_full() -> Result<()> {
    let EventFixture { bus, history, .. } = EventFixture::new()?;
    let _actor = ProofRequestActor::setup(&bus, PrivateKeySigner::random(), false);
    // The admission window holds at most MAILBOX_LIMIT_LARGE events.
    let recipients = 1..=MAILBOX_LIMIT_LARGE / 2;
    let mut plan = threshold_share_pending(E3id::new("larger-than-the-window", 1), 0x11);
    plan.sk_share_encryption_requests = recipients
        .clone()
        .map(|party| share_encryption_request(DkgInputType::SecretKey, party, 0, 0))
        .collect();
    plan.e_sm_share_encryption_requests = recipients
        .map(|party| share_encryption_request(DkgInputType::SmudgingNoise, party, 0, 0))
        .collect();
    // The canonical seq order: C1, C2a, C2b, then the C3a and C3b rows.
    let planned: Vec<_> = [
        ZkRequest::PkGeneration(plan.proof_request.clone()),
        ZkRequest::ShareComputation(plan.sk_share_computation_request.clone()),
        ZkRequest::ShareComputation(plan.e_sm_share_computation_request.clone().unwrap()),
    ]
    .into_iter()
    .chain(
        plan.sk_share_encryption_requests
            .iter()
            .chain(&plan.e_sm_share_encryption_requests)
            .cloned()
            .map(ZkRequest::ShareEncryption),
    )
    .map(ComputeRequestKind::Zk)
    .collect();

    bus.publish_without_context(plan)?;

    let taken = history
        .send(TakeEvents::<InterfoldEvent>::with_per_evt_timeout(
            1 + planned.len(),
            std::time::Duration::from_secs(5),
        ))
        .await?;
    let requests: Vec<_> = taken
        .events
        .iter()
        .filter_map(|event| match event.get_data() {
            InterfoldEventData::ComputeRequest(data) => Some(data.request.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(requests, planned);
    Ok(())
}

#[actix::test]
async fn replayed_threshold_work_invalidates_old_correlations() -> Result<()> {
    let EventFixture { bus, history, .. } = EventFixture::new()?;
    let mut actor = ProofRequestActor::new(&bus, PrivateKeySigner::random(), false);
    let e3_id = E3id::new("duplicate-threshold", 1);
    let ec = test_ctx(E3Failed {
        e3_id: e3_id.clone(),
        failed_at_stage: E3Stage::CommitteeFinalized,
        reason: FailureReason::DKGInvalidShares,
    });
    let mut ctx = Context::new();

    actor.handle_threshold_share_pending(
        TypedEvent::new(threshold_share_pending(e3_id.clone(), 0x11), ec.clone()),
        &mut ctx,
    );
    let first_correlations = actor
        .threshold_correlation
        .keys()
        .copied()
        .collect::<Vec<_>>();
    assert_eq!(first_correlations.len(), 3);

    actor.handle_threshold_share_pending(
        TypedEvent::new(threshold_share_pending(e3_id.clone(), 0x22), ec.clone()),
        &mut ctx,
    );

    assert_eq!(actor.threshold_correlation.len(), 3);
    assert!(first_correlations
        .iter()
        .all(|correlation| !actor.threshold_correlation.contains_key(correlation)));
    let second_correlations = actor
        .threshold_correlation
        .keys()
        .copied()
        .collect::<HashSet<_>>();
    assert_eq!(
        &actor.pending_threshold[&e3_id].full_share.pk_share,
        &ArcBytes::from_bytes(&[0x22])
    );

    actor.handle_threshold_proof_response(
        &first_correlations[0],
        Proof::new(
            CircuitName::PkAggregation,
            ArcBytes::from_bytes(&[1]),
            ArcBytes::from_bytes(&[2]),
        ),
        &ec,
    );
    assert_eq!(actor.pending_threshold[&e3_id].total_received(), 0);

    // The replaced plan stops after the request already waiting for admission.
    let _actor = ctx.run(actor);
    actix::clock::sleep(std::time::Duration::from_millis(20)).await;
    let events = history.send(GetEvents::<InterfoldEvent>::new()).await?;
    let (old, new): (Vec<_>, Vec<_>) = events
        .iter()
        .filter_map(|event| match event.get_data() {
            InterfoldEventData::ComputeRequest(data) => Some(data.correlation_id),
            _ => None,
        })
        .partition(|correlation| first_correlations.contains(correlation));
    assert_eq!(old.len(), 1);
    assert_eq!(new.len(), 3);
    assert_eq!(new.into_iter().collect::<HashSet<_>>(), second_correlations);
    Ok(())
}

#[actix::test]
async fn threshold_requests_still_queued_when_the_e3_ends_are_dropped() -> Result<()> {
    let EventFixture { bus, history, .. } = EventFixture::new()?;
    let mut actor = ProofRequestActor::new(&bus, PrivateKeySigner::random(), false);
    let e3_id = E3id::new("ended-during-dispatch", 1);
    let plan = threshold_share_pending(e3_id.clone(), 0x11);
    let mut ctx = Context::new();

    actor.handle_threshold_share_pending(TypedEvent::new(plan.clone(), test_ctx(plan)), &mut ctx);
    actor.handle(e3_failed(e3_id), &mut ctx);

    // Only the request already waiting for admission goes out.
    let _actor = ctx.run(actor);
    actix::clock::sleep(std::time::Duration::from_millis(20)).await;
    let events = history.send(GetEvents::<InterfoldEvent>::new()).await?;
    let requests = events
        .iter()
        .filter(|event| matches!(event.get_data(), InterfoldEventData::ComputeRequest(_)))
        .count();
    assert_eq!(requests, 1);
    Ok(())
}

#[actix::test]
async fn c4_dispatch_before_the_seq_layout_is_held_until_threshold_share_pending() -> Result<()> {
    let EventFixture { bus, .. } = EventFixture::new()?;
    let mut actor = ProofRequestActor::new(&bus, PrivateKeySigner::random(), true);
    let e3_id = E3id::new("held-c4", 1);
    let c4 = decryption_share_proofs_pending(e3_id.clone());
    let layout = threshold_share_pending(e3_id, 0x11);

    actor.handle_decryption_share_proofs_pending(TypedEvent::new(c4.clone(), test_ctx(c4)));
    assert!(actor.decryption_correlation.is_empty());
    actor.handle_threshold_share_pending(
        TypedEvent::new(layout.clone(), test_ctx(layout)),
        &mut Context::new(),
    );

    // With no share encryptions C0-C3 take seqs 0-3, so C4a and C4b take 4 and 5.
    let mut seqs: Vec<_> = actor
        .decryption_correlation
        .values()
        .map(|(_, _, seq)| *seq)
        .collect();
    seqs.sort_unstable();
    assert_eq!(seqs, vec![4, 5]);
    Ok(())
}

#[actix::test]
async fn proof_requests_after_the_e3_ended_are_ignored() -> Result<()> {
    let EventFixture { bus, history, .. } = EventFixture::new()?;
    let mut actor = ProofRequestActor::new(&bus, PrivateKeySigner::random(), true);
    let e3_id = E3id::new("late-proof-work", 1);
    let plan = threshold_share_pending(e3_id.clone(), 0x11);
    let mut ctx = Context::new();

    actor.handle(e3_failed(e3_id.clone()), &mut ctx);
    actor.handle_threshold_share_pending(TypedEvent::new(plan.clone(), test_ctx(plan)), &mut ctx);
    request_proofs(&mut actor, &e3_id);

    assert!(actor.node_agg_meta.is_empty());
    assert!(actor.pending_threshold.is_empty());
    assert!(actor.held_decryption_pending.is_empty());
    assert!(actor.pending.is_empty());
    assert!(actor.pending_pk_aggregation.is_empty());
    assert!(actor.pending_aggregation.is_empty());
    let _actor = ctx.run(actor);
    assert_no_events(&history).await
}

#[actix::test]
async fn the_e3_end_forgets_its_proof_work() -> Result<()> {
    let EventFixture { bus, .. } = EventFixture::new()?;
    let e3_id = E3id::new("ended-proof-work", 1);
    let mut actor = ProofRequestActor::new(&bus, PrivateKeySigner::random(), true)
        .with_recovered_inner_proofs(recovered_threshold_proofs(e3_id.clone(), 3));
    let c4 = decryption_share_proofs_pending(e3_id.clone());
    actor
        .held_decryption_pending
        .insert(e3_id.clone(), TypedEvent::new(c4.clone(), test_ctx(c4)));
    actor.node_agg_meta.insert(
        e3_id.clone(),
        NodeAggregationMeta {
            party_id: 0,
            total_expected: 4,
            c4_proofs: 2,
        },
    );
    actor.completed_threshold.insert(e3_id.clone());
    // With the seq layout known, the C4 request is dispatched rather than held.
    request_proofs(&mut actor, &e3_id);

    actor.handle(e3_failed(e3_id), &mut Context::new());

    assert!(actor.recovered_inner_proofs.is_empty());
    assert!(actor.held_decryption_pending.is_empty());
    assert!(actor.node_agg_meta.is_empty());
    assert!(actor.completed_threshold.is_empty());
    assert!(actor.pending.is_empty());
    assert!(actor.decryption_correlation.is_empty());
    assert!(actor.pending_decryption.is_empty());
    assert!(actor.pk_aggregation_correlation.is_empty());
    assert!(actor.pending_pk_aggregation.is_empty());
    assert!(actor.aggregation_correlation.is_empty());
    assert!(actor.pending_aggregation.is_empty());
    Ok(())
}

/// Canonical key authority for `id` and a C6 request whose public inputs match it.
fn c6_fixture(
    id: &E3id,
) -> Result<(
    e3_request::canonical_key::CanonicalPublicKeys,
    e3_events::ShareDecryptionProofPending,
)> {
    use alloy::primitives::Address;
    use e3_bfv_client::{client::generate_public_key, compute_pk_commitment};
    use e3_events::{ShareDecryptionProofPending, ThresholdShareDecryptionProofRequest};
    use e3_fhe_params::{BfvParamSet, BfvPreset};
    use e3_request::canonical_key::{CanonicalPublicKey, CanonicalPublicKeys};
    let params = BfvParamSet::from(BfvPreset::InsecureThreshold64);
    let pk = generate_public_key(
        params.degree,
        params.plaintext_modulus,
        params.moduli.to_vec(),
    )?;
    let key = CanonicalPublicKey {
        pk_commitment: compute_pk_commitment(
            pk.clone(),
            params.degree,
            params.plaintext_modulus,
            params.moduli.to_vec(),
        )?,
        committee: vec![
            Address::repeat_byte(1),
            Address::repeat_byte(2),
            Address::repeat_byte(3),
        ],
        honest_committee: vec![Address::repeat_byte(1), Address::repeat_byte(3)],
        params_profile: e3_fhe_params::BfvProfile::SsInsecure64,
        committee_size: CiphernodesCommitteeSize::Minimum,
        interfold_address: Address::repeat_byte(9),
        dkg_anchors: e3_request::canonical_key::CanonicalDkgAnchors::SecretShared {
            sk_agg_commits: vec![],
            esm_agg_commits: vec![],
        },
    };
    let keys = CanonicalPublicKeys::default();
    keys.insert(id.clone(), key.clone())?;
    keys.remember_key(id, ArcBytes::from_bytes(&pk))?;
    let pending = ShareDecryptionProofPending {
        e3_id: id.clone(),
        party_id: 0,
        node: Address::repeat_byte(1).to_string(),
        decryption_share: vec![ArcBytes::from_bytes(&[4])],
        proof_request: ThresholdShareDecryptionProofRequest {
            ciphertext_bytes: vec![ArcBytes::from_bytes(&[5])],
            aggregated_pk_bytes: ArcBytes::from_bytes(&pk),
            sk_poly_sum: e3_crypto::SensitiveBytes::from_encrypted(&[2]),
            es_poly_sum: vec![e3_crypto::SensitiveBytes::from_encrypted(&[3])],
            d_share_bytes: vec![ArcBytes::from_bytes(&[4])],
            decryption_domain: key.domain(Address::ZERO),
            params_profile: key.params_profile,
            committee_size: key.committee_size,
        },
        redelivery: 0,
    };
    Ok((keys, pending))
}

#[test]
fn canonical_c6_repair_rejects_profile_changes_without_mutating_the_request() -> Result<()> {
    use e3_fhe_params::BfvProfile;
    let id = E3id::new("84", 1);
    let (keys, pending) = c6_fixture(&id)?;
    for profile in [BfvProfile::SsSecure8192, BfvProfile::SyncDecInsecure64] {
        let mut request = pending.proof_request.clone();
        request.params_profile = profile;
        request.aggregated_pk_bytes = ArcBytes::default();
        let original = request.clone();
        assert!(keys
            .repair_request(&id, &mut request)
            .unwrap_err()
            .to_string()
            .contains("profile"));
        assert_eq!(request, original);
        assert!(!keys.accepts_request(&id, &request));
    }
    Ok(())
}

#[actix::test]
async fn a_redelivered_c6_request_asks_for_the_proof_again() -> Result<()> {
    let EventFixture {
        bus,
        errors,
        history,
    } = EventFixture::new()?;
    let mut actor = ProofRequestActor::new(&bus, PrivateKeySigner::random(), true);
    let id = E3id::new("84", 1);
    let (keys, pending) = c6_fixture(&id)?;
    actor.canonical_keys = keys;
    let mut disabled = pending.clone();
    disabled.proof_request.params_profile = e3_fhe_params::BfvProfile::SyncDecInsecure64;
    actor.handle_share_decryption_proof_pending(TypedEvent::new(
        disabled.clone(),
        test_ctx(disabled),
    ));
    assert!(actor.pending_share_decryption.is_empty());
    assert!(actor.held_share_decryption.is_empty());
    // The disabled request is reported once and requests no proof.
    let skipped = [format!(
        "Skipping C6 proof generation for E3 {id}: BFV profile sync-insecure-64 is disabled in this release"
    )];
    bus.flush_event_pipeline().await?;
    let events = history.send(GetEvents::<InterfoldEvent>::new()).await?;
    assert_eq!(events.len(), 1);
    assert_eq!(interfold_errors(&events), skipped);
    let request = |redelivery| {
        let pending = e3_events::ShareDecryptionProofPending {
            redelivery,
            ..pending.clone()
        };
        TypedEvent::new(pending.clone(), test_ctx(pending))
    };
    let c6_request_ids = || async {
        actix::clock::sleep(std::time::Duration::from_millis(20)).await;
        let events = history.send(GetEvents::<InterfoldEvent>::new()).await?;
        anyhow::Ok(
            events
                .iter()
                .filter_map(|event| match event.get_data() {
                    InterfoldEventData::ComputeRequest(ComputeRequest {
                        request:
                            ComputeRequestKind::Zk(ZkRequest::ThresholdShareDecryption(request)),
                        correlation_id,
                        ..
                    }) => {
                        assert_eq!(request.params_profile, pending.proof_request.params_profile);
                        Some(*correlation_id)
                    }
                    _ => None,
                })
                .collect::<Vec<_>>(),
        )
    };

    let signed_redeliveries = || async {
        actix::clock::sleep(std::time::Duration::from_millis(20)).await;
        let events = history.send(GetEvents::<InterfoldEvent>::new()).await?;
        anyhow::Ok(
            events
                .iter()
                .filter_map(|event| match event.get_data() {
                    InterfoldEventData::DecryptionShareProofSigned(data) => Some(data.redelivery),
                    _ => None,
                })
                .collect::<Vec<_>>(),
        )
    };

    actor.handle_share_decryption_proof_pending(request(0));
    // A copy of the same request is a duplicate.
    actor.handle_share_decryption_proof_pending(request(0));
    assert_eq!(c6_request_ids().await?.len(), 1);

    // The keyshare redelivers its request with a fresh value, and a value replayed from before a
    // restart can come first. Each new value requests the proof again under a new ID; a copy of
    // the latest one is a duplicate.
    for redelivery in [6, 6, 1] {
        actor.handle_share_decryption_proof_pending(request(redelivery));
    }
    let ids = c6_request_ids().await?;
    assert_eq!(ids.len(), 3);
    assert_eq!(
        ids.iter().collect::<std::collections::HashSet<_>>().len(),
        3
    );

    // The answer to the latest request completes the proof, and the late answers to the earlier
    // ones are no orphans.
    let proof = Proof::new(
        CircuitName::ThresholdShareDecryption,
        ArcBytes::from_bytes(&[1]),
        ArcBytes::from_bytes(&[2]),
    );
    for id in [ids[2], ids[0], ids[1]] {
        actor.handle_share_decryption_proof_response(&id, vec![proof.clone()]);
    }
    assert_eq!(signed_redeliveries().await?, vec![1]);
    assert!(actor.share_decryption_correlation.is_empty());

    // A redelivery after completion means the keyshare missed the completion. Its answer is a
    // completion of its own, which EventBus deduplication passes.
    actor.handle_share_decryption_proof_pending(request(9));
    let ids = c6_request_ids().await?;
    assert_eq!(ids.len(), 4);
    actor.handle_share_decryption_proof_response(&ids[3], vec![proof]);
    assert_eq!(signed_redeliveries().await?, vec![1, 9]);
    // The redeliveries raised no error beyond the reported skip.
    assert_eq!(
        interfold_errors(&errors.send(GetEvents::<InterfoldEvent>::new()).await?),
        skipped
    );
    Ok(())
}

#[actix::test]
async fn a_c6_request_after_the_e3_ended_is_ignored() -> Result<()> {
    let EventFixture { bus, history, .. } = EventFixture::new()?;
    let mut actor = ProofRequestActor::new(&bus, PrivateKeySigner::random(), true);
    let id = E3id::new("84", 1);
    let (keys, pending) = c6_fixture(&id)?;
    actor.canonical_keys = keys;
    let actor = actor.start();
    let event = |data: InterfoldEventData, seq: u64| {
        InterfoldEvent::<Unsequenced>::new_with_timestamp(
            data,
            None,
            seq.into(),
            None,
            e3_events::EventSource::Local,
        )
        .into_sequenced(seq)
    };

    actor
        .send(event(
            e3_events::E3RequestComplete { e3_id: id.clone() }.into(),
            1,
        ))
        .await?;
    // A redelivery that the keyshare published before it saw the end arrives late.
    actor
        .send(event(
            e3_events::ShareDecryptionProofPending {
                redelivery: 7,
                ..pending
            }
            .into(),
            2,
        ))
        .await?;

    assert_no_events(&history).await
}

#[test]
fn finished_e3s_forget_the_oldest_beyond_the_bound() {
    let mut finished = FinishedE3s::default();
    for index in 0..=MAX_FINISHED_E3S {
        finished.insert(E3id::new(index.to_string(), 1));
    }
    finished.insert(E3id::new("1", 1));
    assert!(!finished.contains(&E3id::new("0", 1)));
    assert!(finished.contains(&E3id::new("1", 1)));
    assert!(finished.contains(&E3id::new(MAX_FINISHED_E3S.to_string(), 1)));
}

#[actix::test]
async fn replayed_c6_intent_is_repaired_before_deduplication() -> Result<()> {
    use e3_data::RepositoriesFactory;
    use e3_event_system::EventSystem;
    use e3_events::{
        AggregateConfig, AggregateId, EventConstructorWithTimestamp, EvmEventConfig,
        EvmEventConfigChain, HistoricalEvmEventsReceived, HistoricalNetSyncEventsReceived,
        NetReady,
    };
    use e3_request::RequestRouterCheckpoint;
    use e3_sync::SyncRepositoryFactory;
    use std::time::Duration;
    let id = E3id::new("83", 1);
    let (keys, pending) = c6_fixture(&id)?;
    let aggregate = AggregateId::new(1);
    let stored = EventSystem::new()
        .with_fresh_bus()
        .with_aggregate_config(AggregateConfig::new(HashMap::from([(
            aggregate,
            Duration::ZERO,
        )])));
    let old_bus = stored.handle()?.enable("retained-c6");
    old_bus.publish_without_context(pending.clone())?;
    old_bus.flush_event_pipeline().await?;
    let aggregate_config = AggregateConfig::new(HashMap::from([(aggregate, Duration::ZERO)]));
    let resumed = EventSystem::new()
        .with_fresh_bus()
        .with_aggregate_config(aggregate_config.clone());
    let bus = resumed.handle()?.enable("resumed-c6");
    let history = bus.history();
    let _actor = ProofRequestActor::setup_with_recovery(
        &bus,
        PrivateKeySigner::random(),
        false,
        HashMap::new(),
        keys.clone(),
    );
    let repositories = resumed.store()?.repositories();
    repositories
        .schema_version()
        .write_sync(&e3_sync::SCHEMA_VERSION)
        .await?;
    repositories
        .request_router_checkpoint()
        .write_sync(&RequestRouterCheckpoint::default())
        .await?;
    let evm_config = EvmEventConfig::from_config(std::collections::BTreeMap::from([(
        1,
        EvmEventConfigChain::new(0),
    )]));
    let evm_started = bus.wait_for(EventType::HistoricalEvmSyncStart);
    let net_started = bus.wait_for(EventType::HistoricalNetSyncStart);
    let history_sources = async {
        let event = evm_started.await?;
        let InterfoldEventData::HistoricalEvmSyncStart(start) = event.get_data() else {
            anyhow::bail!("expected EVM history request");
        };
        start
            .sender
            .as_ref()
            .unwrap()
            .send(HistoricalEvmEventsReceived::new(vec![], 1))
            .await?;
        net_started.await?;
        bus.publish_without_context(HistoricalNetSyncEventsReceived::new(vec![]))?;
        anyhow::Ok(())
    };
    let net_ready = async {
        Ok(InterfoldEvent::<Unsequenced>::new_with_timestamp(
            NetReady::new().into(),
            None,
            1,
            None,
            e3_events::EventSource::Local,
        )
        .into_sequenced(1))
    };
    let reader = stored.eventstore_reader()?.seq();
    actix::clock::timeout(Duration::from_secs(5), async {
        tokio::try_join!(
            e3_sync::sync_with_net_ready(
                &bus,
                &evm_config,
                &repositories,
                &aggregate_config,
                &reader,
                net_ready,
            ),
            history_sources,
        )
    })
    .await??;
    let mut corrected = pending.clone();
    keys.repair_request(&id, &mut corrected.proof_request)?;
    bus.publish_without_context(corrected.clone())?;
    bus.flush_event_pipeline().await?;
    let events = history.send(GetEvents::<InterfoldEvent>::new()).await?;
    let requests: Vec<_> = events
        .iter()
        .filter_map(|event| match event.get_data() {
            InterfoldEventData::ComputeRequest(data) => match &data.request {
                e3_events::ComputeRequestKind::Zk(ZkRequest::ThresholdShareDecryption(request)) => {
                    Some(request)
                }
                _ => None,
            },
            _ => None,
        })
        .collect();
    assert_eq!(
        requests.len(),
        1,
        "canonical replay and recovery must share one proof job"
    );
    assert_eq!(requests[0], &corrected.proof_request);
    Ok(())
}
