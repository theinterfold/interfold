// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! Node-level DKG proof collection. SS buffers C0–C4 for one [`ZkRequest::NodeDkgFold`];
//! the guarded synchronized dealer phase collects C1–C3 separately.

use std::collections::{BTreeMap, HashMap};

use actix::{Actor, Addr, Context, Handler};
use alloy::signers::local::PrivateKeySigner;
use anyhow::anyhow;
use e3_data::Repositories;
use e3_events::{
    BusHandle, ComputeRequest, ComputeRequestError, ComputeResponse, ComputeResponseKind,
    CorrelationId, DKGInnerProofReady, DKGRecursiveAggregationComplete, DkgFoldAttestationContext,
    DkgFoldAttestationContextEstablished, DkgFoldAttestationPayload, E3StageChanged, E3id, EType,
    ErrorDispatcher, EventContext, EventPublisher, EventSubscriber, EventType, InterfoldEvent,
    InterfoldEventData, LbfvKeyShareDocumentCreated, Proof, Sequenced, SignedDkgFoldAttestation,
    ThresholdSharePending, TypedEvent, ZkRequest, ZkResponse,
    DKG_FOLD_ATTESTATION_CONTEXT_SCHEMA_VERSION,
};
use e3_request::canonical_key::CanonicalPublicKeys;
use tracing::{debug, error, info, warn};

use crate::domain::node_dkg_fold::{DkgProofCollectionState, NodeDkgFoldMeta};
use crate::node_fold_public::extract_node_fold_agg_commits;
#[cfg(test)]
use recovery::{meta_repository, proof_repository};
use recovery::{NodeProofRecovery, NodeProofRecoveryIndex};

/// l-BFV generation-fold progress of one E3.
///
/// Memory only: the keyshare actor publishes its documents again after a restart, which rebuilds
/// the row proofs, and the fold restarts from row 0. Removed with the rest of the E3's state.
#[derive(Default)]
struct LbfvFoldState {
    pk_proofs: Vec<Proof>,
    rlk_proofs: Vec<Proof>,
    /// Accumulator proof over rows `0..next_row`; absent before row 0 is folded.
    accumulator: Option<Proof>,
    next_row: u32,
}

/// Local DKG collector with protocol-specific dispatch and recovery.
pub struct NodeProofAggregator {
    bus: BusHandle,
    signer: PrivateKeySigner,
    proof_aggregation_enabled: bool,
    /// Request-time registry and verifier for each E3.
    dkg_fold_attestation_contexts_by_e3: HashMap<E3id, DkgFoldAttestationContext>,
    /// Compatibility context for synthetic events without an on-chain context event.
    dkg_fold_attestation_contexts_by_chain: HashMap<u64, Option<DkgFoldAttestationContext>>,
    states: HashMap<E3id, DkgProofCollectionState>,
    fold_correlation: HashMap<CorrelationId, E3id>,
    /// l-BFV generation-fold progress by E3.
    lbfv_fold: HashMap<E3id, LbfvFoldState>,
    /// A completed local fold waiting for its request-time attestation context.
    pending_fold_proofs: HashMap<E3id, Proof>,
    pending_inner_proofs: HashMap<E3id, BTreeMap<usize, Proof>>,
    recovery_repositories: Option<Repositories>,
    recovery_index: NodeProofRecoveryIndex,
    canonical_keys: CanonicalPublicKeys,
    dealer: dealer::DealerCollection,
    recipient: recipient::RecipientCollection,
}

impl NodeProofAggregator {
    pub fn new(
        bus: &BusHandle,
        signer: PrivateKeySigner,
        dkg_fold_attestation_contexts_by_e3: HashMap<E3id, DkgFoldAttestationContext>,
        dkg_fold_attestation_contexts_by_chain: HashMap<u64, Option<DkgFoldAttestationContext>>,
        proof_aggregation_enabled: bool,
    ) -> Self {
        Self {
            bus: bus.clone(),
            signer,
            proof_aggregation_enabled,
            dkg_fold_attestation_contexts_by_e3,
            dkg_fold_attestation_contexts_by_chain,
            states: HashMap::new(),
            fold_correlation: HashMap::new(),
            pending_fold_proofs: HashMap::new(),
            pending_inner_proofs: HashMap::new(),
            lbfv_fold: HashMap::new(),
            recovery_repositories: None,
            recovery_index: NodeProofRecoveryIndex::default(),
            canonical_keys: CanonicalPublicKeys::default(),
            dealer: dealer::DealerCollection::default(),
            recipient: recipient::RecipientCollection::default(),
        }
    }

    fn with_recovery(
        mut self,
        repositories: Repositories,
        mut recovery: NodeProofRecovery,
    ) -> Self {
        for (e3_id, entry) in &recovery.index.entries {
            if entry.completed.is_some() {
                continue;
            }
            let proofs = recovery.proofs.remove(e3_id).unwrap_or_default();
            if let (Some(meta), Some(ec)) = (recovery.meta.remove(e3_id), &entry.last_ec) {
                self.states.insert(
                    e3_id.clone(),
                    DkgProofCollectionState::new(meta, proofs, ec.clone()),
                );
            } else if !proofs.is_empty() {
                self.pending_inner_proofs.insert(e3_id.clone(), proofs);
            }
        }
        self.recovery_index = recovery.index;
        self.recovery_repositories = Some(repositories);
        self
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn setup(
        bus: &BusHandle,
        signer: PrivateKeySigner,
        dkg_fold_attestation_contexts_by_e3: HashMap<E3id, DkgFoldAttestationContext>,
        dkg_fold_attestation_contexts_by_chain: HashMap<u64, Option<DkgFoldAttestationContext>>,
        proof_aggregation_enabled: bool,
        repositories: Repositories,
        recovery: NodeProofRecovery,
        canonical_keys: CanonicalPublicKeys,
        dealer: dealer::DealerCollection,
        recipient: recipient::RecipientCollection,
    ) -> Addr<Self> {
        let mut actor = Self::new(
            bus,
            signer,
            dkg_fold_attestation_contexts_by_e3,
            dkg_fold_attestation_contexts_by_chain,
            proof_aggregation_enabled,
        )
        .with_recovery(repositories, recovery);
        actor.canonical_keys = canonical_keys;
        actor.dealer = dealer;
        actor.recipient = recipient;
        let addr = actor.start();
        bus.subscribe(EventType::E3Requested, addr.clone().into());
        bus.subscribe(EventType::CommitteeFinalized, addr.clone().into());
        bus.subscribe(
            EventType::DkgFoldAttestationContextEstablished,
            addr.clone().into(),
        );
        bus.subscribe(EventType::ThresholdSharePending, addr.clone().into());
        bus.subscribe(
            EventType::SynchronizedRecipientInputsReady,
            addr.clone().into(),
        );
        bus.subscribe(
            EventType::SynchronizedDkgProofPublished,
            addr.clone().into(),
        );
        bus.subscribe(EventType::LbfvKeyShareDocumentCreated, addr.clone().into());
        bus.subscribe(EventType::DKGInnerProofReady, addr.clone().into());
        bus.subscribe(EventType::ComputeResponse, addr.clone().into());
        bus.subscribe(EventType::ComputeRequestError, addr.clone().into());
        bus.subscribe(EventType::EffectsEnabled, addr.clone().into());
        bus.subscribe(EventType::E3RequestComplete, addr.clone().into());
        bus.subscribe(EventType::E3Failed, addr.clone().into());
        bus.subscribe(EventType::E3StageChanged, addr.clone().into());
        bus.subscribe(EventType::EvmLogObserved, addr.clone().into());
        bus.subscribe(
            EventType::SynchronizedDkgContextEstablished,
            addr.clone().into(),
        );
        addr
    }
}

#[path = "dealer.rs"]
pub(crate) mod dealer;
#[path = "effects.rs"]
mod effects;
#[path = "handlers.rs"]
mod handlers;
#[path = "recipient.rs"]
pub(crate) mod recipient;
#[path = "recovery.rs"]
pub(crate) mod recovery;

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::primitives::Address;
    use anyhow::Result;
    use e3_committee::CiphernodesCommitteeSize;
    use e3_crypto::SensitiveBytes;
    use e3_event_system::test_support::EventFixture;
    use e3_events::{
        ComputeRequestErrorKind, ComputeRequestKind, Event, GetEvents, HistoryCollector,
        NodeDkgFoldRequest, PkGenerationProofRequest, ShareComputationProofRequest, TakeEvents,
        ThresholdShare, Unsequenced, ZkError,
    };
    use e3_fhe_params::BfvProfile;
    use e3_trbfv::shares::BfvEncryptedShares;
    use e3_zk_config::{CircuitName, DkgInputType};
    use std::collections::HashSet;
    use std::sync::Arc;

    fn test_ctx(data: impl Into<InterfoldEventData>) -> EventContext<Sequenced> {
        EventContext::<Unsequenced>::from(data.into()).sequence(0)
    }

    fn test_signer() -> PrivateKeySigner {
        "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
            .parse()
            .expect("test signer")
    }

    fn dummy_proof(seed: u8) -> Proof {
        Proof::new(
            CircuitName::PkAggregation,
            e3_utils::ArcBytes::from_bytes(&[seed]),
            e3_utils::ArcBytes::from_bytes(&[seed.wrapping_add(1)]),
        )
    }

    fn node_fold_proof(party_id: u64, n: usize, h: usize, l: usize) -> Proof {
        let field_count = crate::node_fold_public::node_fold_public_field_count(n, h, l);
        let mut fields = vec![[0_u8; 32]; field_count];
        fields[0][24..].copy_from_slice(&party_id.to_be_bytes());
        fields[field_count - 2] = [0x11; 32];
        fields[field_count - 1] = [0x22; 32];
        let public_signals = fields.into_iter().flatten().collect::<Vec<_>>();
        Proof::new(
            CircuitName::NodeFold,
            e3_utils::ArcBytes::from_bytes(&[0x33]),
            e3_utils::ArcBytes::from_bytes(&public_signals),
        )
    }

    async fn next_event(
        history: &Addr<HistoryCollector<InterfoldEvent>>,
    ) -> Result<InterfoldEvent> {
        let mut result = history.send(TakeEvents::<InterfoldEvent>::new(1)).await?;
        assert!(!result.timed_out, "timed out waiting for an event");
        Ok(result.events.pop().expect("expected one event"))
    }

    fn threshold_share_pending(e3_id: E3id, params_profile: BfvProfile) -> ThresholdSharePending {
        let sensitive = || SensitiveBytes::from_encrypted(&[]);
        let share_request = |dkg_input_type| ShareComputationProofRequest {
            synchronized: None,
            secret_raw: sensitive(),
            secret_sss_raw: sensitive(),
            dkg_input_type,
            params_profile,
            committee_size: CiphernodesCommitteeSize::Minimum,
        };
        ThresholdSharePending {
            e3_id,
            full_share: Arc::new(ThresholdShare {
                party_id: 0,
                pk_share: e3_utils::ArcBytes::from_bytes(&[1]),
                sk_sss: BfvEncryptedShares::default(),
                esi_sss: vec![],
            }),
            proof_request: PkGenerationProofRequest {
                synchronized: None,
                pk0_share: e3_utils::ArcBytes::from_bytes(&[1]),
                sk: sensitive(),
                eek: sensitive(),
                e_sm: Some(sensitive()),
                params_profile,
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

    /// A fold request under a profile that this build does not admit starts no fold. The node
    /// reports its own fault once and publishes nothing else.
    #[actix::test]
    async fn disabled_profile_reports_one_error_and_starts_no_fold() -> Result<()> {
        let EventFixture { bus, history, .. } = EventFixture::new()?;
        let mut aggregator =
            NodeProofAggregator::new(&bus, test_signer(), HashMap::new(), HashMap::new(), true);
        let e3_id = E3id::new("45", 1);
        let pending = threshold_share_pending(e3_id.clone(), BfvProfile::SyncDecInsecure64);

        aggregator
            .handle_threshold_share_pending(TypedEvent::new(pending.clone(), test_ctx(pending)));
        bus.flush_event_pipeline().await?;

        let events = history.send(GetEvents::<InterfoldEvent>::new()).await?;
        let errors: Vec<_> = events
            .iter()
            .filter_map(|event| match event.get_data() {
                InterfoldEventData::InterfoldError(error) => Some(error.message.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(
            errors,
            [format!(
                "Skipping DKG proof aggregation for E3 {e3_id}: BFV profile sync-insecure-64 is disabled in this release"
            )]
        );
        assert!(aggregator.states.is_empty());
        assert!(aggregator.recovery_index.entries.is_empty());
        Ok(())
    }

    #[actix::test]
    async fn request_context_events_survive_rotation_and_restart() -> Result<()> {
        let EventFixture { bus, .. } = EventFixture::new()?;
        let old_e3 = E3id::new("41", 1);
        let new_e3 = E3id::new("42", 1);
        let old_context = DkgFoldAttestationContext {
            registry: Address::repeat_byte(0x11),
            verifying_contract: Address::repeat_byte(0x12),
        };
        let new_context = DkgFoldAttestationContext {
            registry: Address::repeat_byte(0x21),
            verifying_contract: Address::repeat_byte(0x22),
        };
        let startup_contexts = HashMap::from([(1, Some(new_context))]);

        let mut aggregator = NodeProofAggregator::new(
            &bus,
            test_signer(),
            HashMap::new(),
            startup_contexts.clone(),
            true,
        );
        for (e3_id, context) in [(old_e3.clone(), old_context), (new_e3.clone(), new_context)] {
            let event = DkgFoldAttestationContextEstablished {
                schema_version: DKG_FOLD_ATTESTATION_CONTEXT_SCHEMA_VERSION,
                e3_id,
                context,
            };
            aggregator.handle_dkg_fold_attestation_context(TypedEvent::new(
                event.clone(),
                test_ctx(event),
            ));
        }

        let restored_contexts = aggregator.dkg_fold_attestation_contexts_by_e3;
        let restarted = NodeProofAggregator::new(
            &bus,
            test_signer(),
            restored_contexts,
            startup_contexts,
            true,
        );

        assert_eq!(
            restarted.dkg_fold_attestation_context_for(&old_e3),
            Some(old_context)
        );
        assert_eq!(
            restarted.dkg_fold_attestation_context_for(&new_e3),
            Some(new_context)
        );

        Ok(())
    }

    #[actix::test]
    async fn node_dkg_fold_compute_error_preserves_recovery_state() -> Result<()> {
        let EventFixture { bus, history, .. } = EventFixture::new()?;
        let mut aggregator =
            NodeProofAggregator::new(&bus, test_signer(), HashMap::new(), HashMap::new(), true);
        let e3_id = E3id::new("42", 1);
        let correlation_id = CorrelationId::new();

        aggregator.states.insert(
            e3_id.clone(),
            DkgProofCollectionState {
                meta: NodeDkgFoldMeta {
                    party_id: 7,
                    total_expected: 0,
                    sk_enc_count: 0,
                    e_sm_enc_count: 0,
                    sk_share_encryption_requests: Vec::new(),
                    e_sm_share_encryption_requests: Vec::new(),
                    committee_n: 0,
                    committee_h: 0,
                    n_moduli: 0,
                    params_profile: e3_fhe_params::BfvProfile::SsInsecure64,
                    committee_size: CiphernodesCommitteeSize::Minimum,
                },
                buffer: BTreeMap::new(),
                fold_correlation: Some(correlation_id),
                last_ec: test_ctx(DKGRecursiveAggregationComplete {
                    e3_id: e3_id.clone(),
                    party_id: 7,
                    aggregated_proof: None,
                    fold_attestation: None,
                }),
            },
        );
        aggregator
            .fold_correlation
            .insert(correlation_id, e3_id.clone());

        let request = ComputeRequest::zk(
            ZkRequest::NodeDkgFold(NodeDkgFoldRequest {
                c0_proof: dummy_proof(1),
                c1_proof: dummy_proof(2),
                c2a_proof: dummy_proof(3),
                c2b_proof: dummy_proof(4),
                c3a_inner_proofs: Vec::new(),
                c3b_inner_proofs: Vec::new(),
                c4a_proof: dummy_proof(5),
                c4b_proof: dummy_proof(6),
                c3_slot_indices_a: Vec::new(),
                c3_slot_indices_b: Vec::new(),
                c3_total_slots: 0,
                party_id: 7,
                params_profile: e3_fhe_params::BfvProfile::SsInsecure64,
                committee_size: CiphernodesCommitteeSize::Minimum,
            }),
            correlation_id,
            e3_id.clone(),
        );

        aggregator.handle_compute_request_error(TypedEvent::new(
            ComputeRequestError::new(
                ComputeRequestErrorKind::Zk(ZkError::ProofGenerationFailed("boom".to_string())),
                request,
            ),
            test_ctx(DKGRecursiveAggregationComplete {
                e3_id: e3_id.clone(),
                party_id: 7,
                aggregated_proof: None,
                fold_attestation: None,
            }),
        ));

        actix::clock::sleep(std::time::Duration::from_millis(20)).await;
        assert!(history
            .send(GetEvents::<InterfoldEvent>::new())
            .await?
            .is_empty());
        assert!(aggregator.states.contains_key(&e3_id));
        assert_eq!(
            aggregator.fold_correlation.get(&correlation_id),
            Some(&e3_id)
        );

        Ok(())
    }

    #[actix::test]
    async fn completed_fold_waits_for_attestation_context_without_failing_the_round() -> Result<()>
    {
        let EventFixture { bus, history, .. } = EventFixture::new()?;
        let mut aggregator =
            NodeProofAggregator::new(&bus, test_signer(), HashMap::new(), HashMap::new(), true);
        let e3_id = E3id::new("42", 1);
        let correlation_id = CorrelationId::new();
        let output_context = test_ctx(DKGRecursiveAggregationComplete {
            e3_id: e3_id.clone(),
            party_id: 1,
            aggregated_proof: None,
            fold_attestation: None,
        });
        aggregator.states.insert(
            e3_id.clone(),
            DkgProofCollectionState {
                meta: NodeDkgFoldMeta {
                    party_id: 1,
                    total_expected: 0,
                    sk_enc_count: 0,
                    e_sm_enc_count: 0,
                    sk_share_encryption_requests: Vec::new(),
                    e_sm_share_encryption_requests: Vec::new(),
                    committee_n: 3,
                    committee_h: 2,
                    n_moduli: 1,
                    params_profile: e3_fhe_params::BfvProfile::SsInsecure64,
                    committee_size: CiphernodesCommitteeSize::Minimum,
                },
                buffer: BTreeMap::new(),
                fold_correlation: Some(correlation_id),
                last_ec: output_context.clone(),
            },
        );
        aggregator
            .fold_correlation
            .insert(correlation_id, e3_id.clone());

        aggregator.handle_node_dkg_response(&correlation_id, node_fold_proof(1, 3, 2, 1));

        actix::clock::sleep(std::time::Duration::from_millis(20)).await;
        assert!(history
            .send(GetEvents::<InterfoldEvent>::new())
            .await?
            .is_empty());
        assert!(aggregator.states.contains_key(&e3_id));
        assert!(aggregator.pending_fold_proofs.contains_key(&e3_id));

        aggregator.try_dispatch_node_dkg_fold(&e3_id);
        actix::clock::sleep(std::time::Duration::from_millis(20)).await;
        assert!(history
            .send(GetEvents::<InterfoldEvent>::new())
            .await?
            .is_empty());

        let context = DkgFoldAttestationContext {
            registry: Address::repeat_byte(0x11),
            verifying_contract: Address::repeat_byte(0x12),
        };
        let event = DkgFoldAttestationContextEstablished {
            schema_version: DKG_FOLD_ATTESTATION_CONTEXT_SCHEMA_VERSION,
            e3_id: e3_id.clone(),
            context,
        };
        aggregator
            .handle_dkg_fold_attestation_context(TypedEvent::new(event.clone(), test_ctx(event)));

        let published = next_event(&history).await?;
        assert!(matches!(
            published.into_data(),
            InterfoldEventData::DKGRecursiveAggregationComplete(data)
                if data.e3_id == e3_id
                    && data.aggregated_proof.is_some()
                    && data.fold_attestation.is_some()
        ));
        assert!(!aggregator.states.contains_key(&e3_id));
        assert!(!aggregator.pending_fold_proofs.contains_key(&e3_id));

        Ok(())
    }

    #[actix::test]
    async fn early_inner_proof_is_prebuffered_until_collection_starts() -> Result<()> {
        let EventFixture { bus, history, .. } = EventFixture::new()?;
        let mut aggregator =
            NodeProofAggregator::new(&bus, test_signer(), HashMap::new(), HashMap::new(), true);
        let e3_id = E3id::new("43", 1);
        let early_proof = dummy_proof(10);

        aggregator.handle_inner_proof_ready(TypedEvent::new(
            DKGInnerProofReady {
                e3_id: e3_id.clone(),
                party_id: 7,
                proof: early_proof.clone(),
                seq: 0,
            },
            test_ctx(DKGInnerProofReady {
                e3_id: e3_id.clone(),
                party_id: 7,
                proof: early_proof.clone(),
                seq: 0,
            }),
        ));

        assert_eq!(
            aggregator
                .pending_inner_proofs
                .get(&e3_id)
                .map(BTreeMap::len),
            Some(1)
        );

        aggregator.initialize_collection_state(
            e3_id.clone(),
            NodeDkgFoldMeta {
                party_id: 7,
                total_expected: 6,
                sk_enc_count: 0,
                e_sm_enc_count: 0,
                sk_share_encryption_requests: Vec::new(),
                e_sm_share_encryption_requests: Vec::new(),
                committee_n: 0,
                committee_h: 0,
                n_moduli: 0,
                params_profile: e3_fhe_params::BfvProfile::SsInsecure64,
                committee_size: CiphernodesCommitteeSize::Minimum,
            },
            test_ctx(DKGRecursiveAggregationComplete {
                e3_id: e3_id.clone(),
                party_id: 7,
                aggregated_proof: None,
                fold_attestation: None,
            }),
        );

        assert!(!aggregator.pending_inner_proofs.contains_key(&e3_id));
        assert_eq!(
            aggregator
                .states
                .get(&e3_id)
                .map(|state| state.buffer.len()),
            Some(1)
        );

        for seq in 1..6 {
            let proof = dummy_proof((10 + seq) as u8);
            aggregator.handle_inner_proof_ready(TypedEvent::new(
                DKGInnerProofReady {
                    e3_id: e3_id.clone(),
                    party_id: 7,
                    proof: proof.clone(),
                    seq,
                },
                test_ctx(DKGInnerProofReady {
                    e3_id: e3_id.clone(),
                    party_id: 7,
                    proof,
                    seq,
                }),
            ));
        }

        let event = next_event(&history).await?;
        match event.into_data() {
            InterfoldEventData::ComputeRequest(request) => {
                assert_eq!(request.e3_id, e3_id);
                match request.request {
                    ComputeRequestKind::Zk(ZkRequest::NodeDkgFold(fold_request)) => {
                        assert_eq!(fold_request.c0_proof, early_proof);
                    }
                    other => panic!("expected NodeDkgFold request, got {other:?}"),
                }
            }
            other => panic!("expected ComputeRequest event, got {other:?}"),
        }

        assert!(aggregator
            .states
            .get(&e3_id)
            .and_then(|state| state.fold_correlation)
            .is_some());

        Ok(())
    }

    #[actix::test]
    async fn restart_loads_proofs_before_and_after_fold_metadata() -> Result<()> {
        let EventFixture { bus, .. } = EventFixture::new()?;
        let repositories = Repositories::in_mem();
        let e3_id = E3id::new("45", 1);
        let proof = dummy_proof(10);
        let ec = test_ctx(DKGInnerProofReady {
            e3_id: e3_id.clone(),
            party_id: 7,
            proof: proof.clone(),
            seq: 0,
        });
        let mut actor =
            NodeProofAggregator::new(&bus, test_signer(), HashMap::new(), HashMap::new(), true)
                .with_recovery(repositories.clone(), NodeProofRecovery::default());
        actor.persist_proof(&e3_id, 0, &proof, &ec)?;
        let pre_meta =
            NodeProofRecovery::load(&repositories, &HashSet::from([e3_id.clone()])).await?;
        assert_eq!(pre_meta.proofs[&e3_id][&0], proof);

        let meta = NodeDkgFoldMeta {
            party_id: 7,
            total_expected: 6,
            sk_enc_count: 0,
            e_sm_enc_count: 0,
            sk_share_encryption_requests: Vec::new(),
            e_sm_share_encryption_requests: Vec::new(),
            committee_n: 3,
            committee_h: 2,
            n_moduli: 1,
            params_profile: e3_fhe_params::BfvProfile::SsInsecure64,
            committee_size: CiphernodesCommitteeSize::Minimum,
        };
        actor.persist_meta(&e3_id, &meta, &ec)?;
        let recovered =
            NodeProofRecovery::load(&repositories, &HashSet::from([e3_id.clone()])).await?;
        let restarted =
            NodeProofAggregator::new(&bus, test_signer(), HashMap::new(), HashMap::new(), true)
                .with_recovery(repositories, recovered);
        assert_eq!(restarted.states[&e3_id].meta, meta);
        assert_eq!(restarted.states[&e3_id].buffer[&0], proof);
        assert!(restarted.states[&e3_id].fold_correlation.is_none());
        Ok(())
    }

    #[actix::test]
    async fn restart_dispatches_a_complete_unfinished_fold() -> Result<()> {
        let EventFixture { bus, history, .. } = EventFixture::new()?;
        let repositories = Repositories::in_mem();
        let e3_id = E3id::new("47", 1);
        let ec = test_ctx(DKGRecursiveAggregationComplete {
            e3_id: e3_id.clone(),
            party_id: 7,
            aggregated_proof: None,
            fold_attestation: None,
        });
        let meta = NodeDkgFoldMeta {
            party_id: 7,
            total_expected: 6,
            sk_enc_count: 0,
            e_sm_enc_count: 0,
            sk_share_encryption_requests: Vec::new(),
            e_sm_share_encryption_requests: Vec::new(),
            committee_n: 3,
            committee_h: 2,
            n_moduli: 1,
            params_profile: e3_fhe_params::BfvProfile::SsSecure8192,
            committee_size: CiphernodesCommitteeSize::Minimum,
        };
        let mut actor =
            NodeProofAggregator::new(&bus, test_signer(), HashMap::new(), HashMap::new(), true)
                .with_recovery(repositories.clone(), NodeProofRecovery::default());
        actor.persist_meta(&e3_id, &meta, &ec)?;
        for seq in 0..meta.total_expected {
            actor.persist_proof(&e3_id, seq, &dummy_proof(seq as u8), &ec)?;
        }

        let recovered =
            NodeProofRecovery::load(&repositories, &HashSet::from([e3_id.clone()])).await?;
        let mut restarted =
            NodeProofAggregator::new(&bus, test_signer(), HashMap::new(), HashMap::new(), true)
                .with_recovery(repositories, recovered);
        assert!(restarted.states[&e3_id].is_ready());
        restarted.resume_recovered();
        let event = next_event(&history).await?;
        let InterfoldEventData::ComputeRequest(request) = event.into_data() else {
            panic!("expected a resumed compute request");
        };
        assert_eq!(request.e3_id, e3_id);
        let ComputeRequestKind::Zk(ZkRequest::NodeDkgFold(fold)) = request.request else {
            panic!("expected a resumed node fold");
        };
        assert_eq!(fold.params_profile, meta.params_profile);
        Ok(())
    }

    #[actix::test]
    async fn restart_republishes_a_persisted_fold_output() -> Result<()> {
        let EventFixture { bus, history, .. } = EventFixture::new()?;
        let repositories = Repositories::in_mem();
        let e3_id = E3id::new("46", 1);
        let output = DKGRecursiveAggregationComplete {
            e3_id: e3_id.clone(),
            party_id: 7,
            aggregated_proof: None,
            fold_attestation: None,
        };
        let ec = test_ctx(output.clone());
        let mut actor =
            NodeProofAggregator::new(&bus, test_signer(), HashMap::new(), HashMap::new(), true)
                .with_recovery(repositories.clone(), NodeProofRecovery::default());
        let proof = dummy_proof(10);
        actor.persist_proof(&e3_id, 1, &proof, &ec)?;
        actor.persist_completed(&output, &ec)?;

        let recovered =
            NodeProofRecovery::load(&repositories, &HashSet::from([e3_id.clone()])).await?;
        assert_eq!(recovered.proofs[&e3_id][&1], proof);
        let mut restarted =
            NodeProofAggregator::new(&bus, test_signer(), HashMap::new(), HashMap::new(), true)
                .with_recovery(repositories, recovered);
        restarted.resume_recovered();
        assert_eq!(next_event(&history).await?.into_data(), output.into());
        Ok(())
    }

    #[actix::test]
    async fn startup_removes_recovery_payloads_for_terminal_e3s() -> Result<()> {
        let EventFixture { bus, .. } = EventFixture::new()?;
        let repositories = Repositories::in_mem();
        let e3_id = E3id::new("48", 1);
        let proof = dummy_proof(10);
        let ec = test_ctx(DKGInnerProofReady {
            e3_id: e3_id.clone(),
            party_id: 7,
            proof: proof.clone(),
            seq: 0,
        });
        let meta = NodeDkgFoldMeta {
            party_id: 7,
            total_expected: 1,
            sk_enc_count: 0,
            e_sm_enc_count: 0,
            sk_share_encryption_requests: Vec::new(),
            e_sm_share_encryption_requests: Vec::new(),
            committee_n: 3,
            committee_h: 2,
            n_moduli: 1,
            params_profile: e3_fhe_params::BfvProfile::SsInsecure64,
            committee_size: CiphernodesCommitteeSize::Minimum,
        };
        let mut actor =
            NodeProofAggregator::new(&bus, test_signer(), HashMap::new(), HashMap::new(), true)
                .with_recovery(repositories.clone(), NodeProofRecovery::default());
        actor.persist_meta(&e3_id, &meta, &ec)?;
        actor.persist_proof(&e3_id, 0, &proof, &ec)?;

        let recovered = NodeProofRecovery::load(&repositories, &HashSet::new()).await?;

        assert!(recovered.index.entries.is_empty());
        assert!(proof_repository(&repositories, &e3_id, 0)
            .read()
            .await?
            .is_none());
        assert!(meta_repository(&repositories, &e3_id)
            .read()
            .await?
            .is_none());
        Ok(())
    }
}
