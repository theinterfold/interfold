// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! Redrive of l-BFV aggregation requests whose response never arrived.

use super::super::effects::LBFV_ROW_CORRELATION_TIMEOUT_SECS;
use super::*;
use e3_events::{ComputeRequestKind, ZkRequest};

struct FixedClock(u64);

impl LbfvRetryClock for FixedClock {
    fn now_unix_secs(&self) -> u64 {
        self.0
    }
}

fn redrive_fixture(
    now: u64,
) -> Result<(
    PublicKeyAggregator,
    Addr<HistoryCollector<InterfoldEvent>>,
    E3id,
    e3_committee_hash::LbfvProofDomainContext,
)> {
    redrive_fixture_with_state(now, lbfv_generating_state(CorrelationId::new()))
}

fn redrive_fixture_with_state(
    now: u64,
    state: PublicKeyAggregatorState,
) -> Result<(
    PublicKeyAggregator,
    Addr<HistoryCollector<InterfoldEvent>>,
    E3id,
    e3_committee_hash::LbfvProofDomainContext,
)> {
    use crate::domain::lbfv_contribution_collection::tests::fixture;

    let fixture = fixture();
    let e3_id = fixture.state.e3_id.clone();
    let proof_domain = fixture.state.proof_domain;
    let (bus, rng, _seed, params, crp, _errors, history) =
        get_common_setup(Some(BfvPreset::InsecureThreshold64.into()))?;
    let aggregator = PublicKeyAggregator::new_with_lbfv_retry_clock(
        PublicKeyAggregatorParams {
            fhe: Arc::new(Fhe::new(params, crp, rng)),
            bus,
            e3_id: e3_id.clone(),
            params_profile: BfvProfile::SsSecure16384,
            committee_size: CiphernodesCommitteeSize::Minimum,
            dkg_fold_attestation_context: None,
            recovery: test_state(PublicKeyAggregatorRecoveryState::default()),
            lbfv_collection: None,
            repositories: Repositories::in_mem(),
            local_party_id: 0,
            lbfv_aggregation: None,
            lbfv_publication: None,
            initial_is_aggregator: true,
            initial_stage: E3Stage::None,
            effects_enabled: true,
        },
        test_state(state),
        Arc::new(FixedClock(now)),
    );
    Ok((aggregator, history, e3_id, proof_domain))
}

fn fold_row_zero_ready(
    e3_id: &E3id,
    proof_domain: e3_committee_hash::LbfvProofDomainContext,
    fold_correlation: Option<CorrelationId>,
) -> Result<LbfvAggregationStateV1> {
    let mut aggregation = LbfvAggregationStateV1::new(
        e3_id.clone(),
        proof_domain,
        vec![0, 1],
        BfvPreset::SecureThreshold16384,
    )?;
    aggregation.record_public_key_proof(0, dummy_proof(CircuitName::PkAggregation))?;
    for component in e3_zk_witness::threshold::rlk_aggregation::RlkAggregationComponent::ALL {
        aggregation.record_rlk_proof(0, component, dummy_proof(CircuitName::PkAggregation))?;
    }
    if let Some(correlation) = fold_correlation {
        aggregation.set_fold_correlation(correlation)?;
    }
    Ok(aggregation)
}

#[actix::test]
async fn redrive_republishes_a_timed_out_aggregation_fold() -> Result<()> {
    const NOW: u64 = 10_000;
    let (mut aggregator, history, e3_id, proof_domain) = redrive_fixture(NOW)?;
    let old = CorrelationId::new();
    let ec = test_ctx(EffectsEnabled::new());
    aggregator.replace_lbfv_aggregation(test_state(fold_row_zero_ready(
        &e3_id,
        proof_domain,
        Some(old),
    )?));
    aggregator.lbfv_aggregation_dispatch_at.insert(
        old,
        AggregationDispatch {
            at: NOW - LBFV_ROW_CORRELATION_TIMEOUT_SECS - 1,
            ec: ec.clone(),
        },
    );

    aggregator.redrive_lbfv_aggregation()?;

    let state = aggregator.lbfv_aggregation_state()?.expect("sidecar");
    let Some(new) = state.aggregation_fold_correlation else {
        anyhow::bail!("timed-out fold correlation was not re-dispatched");
    };
    assert_ne!(new, old);
    let event = next_event(&history).await?.into_data();
    assert!(
        matches!(
            event,
            InterfoldEventData::ComputeRequest(request)
            if matches!(
                request.request,
                ComputeRequestKind::Zk(ZkRequest::LbfvAggregationFold(ref fold))
                if fold.row_index == 0 && request.correlation_id == new
            )
        ),
        "expected the fold row-zero request under the new correlation"
    );
    Ok(())
}

#[actix::test]
async fn redrive_leaves_a_fresh_fold_correlation_alone() -> Result<()> {
    const NOW: u64 = 10_000;
    let (mut aggregator, history, e3_id, proof_domain) = redrive_fixture(NOW)?;
    let live = CorrelationId::new();
    let ec = test_ctx(EffectsEnabled::new());
    aggregator.replace_lbfv_aggregation(test_state(fold_row_zero_ready(
        &e3_id,
        proof_domain,
        Some(live),
    )?));
    aggregator.lbfv_aggregation_dispatch_at.insert(
        live,
        AggregationDispatch {
            at: NOW,
            ec: ec.clone(),
        },
    );

    aggregator.redrive_lbfv_aggregation()?;

    let state = aggregator.lbfv_aggregation_state()?.expect("sidecar");
    assert_eq!(state.aggregation_fold_correlation, Some(live));
    assert!(history
        .send(GetEvents::<InterfoldEvent>::new())
        .await?
        .is_empty());
    Ok(())
}

#[actix::test]
async fn v2_dispatch_redrives_a_missing_aggregation_fold() -> Result<()> {
    const NOW: u64 = 10_000;
    let (mut aggregator, history, e3_id, proof_domain) = redrive_fixture(NOW)?;
    // The cross-node fold is complete, but the aggregation fold was never
    // dispatched: the V2 probe must dispatch it first.
    let mut state = lbfv_generating_state(CorrelationId::new());
    let PublicKeyAggregatorState::GeneratingC5Proof {
        party_nodes,
        honest_party_ids,
        nodes_fold_accumulator,
        nodes_fold_completed_slots,
        ..
    } = &mut state
    else {
        unreachable!();
    };
    for party_id in [0, 1] {
        party_nodes.insert(party_id, Address::repeat_byte(party_id as u8).to_string());
        honest_party_ids.insert(party_id);
    }
    *nodes_fold_accumulator = Some(dummy_proof(CircuitName::NodesFoldV2));
    *nodes_fold_completed_slots = 2;
    aggregator.state = test_state(state);
    aggregator.replace_lbfv_aggregation(test_state(fold_row_zero_ready(
        &e3_id,
        proof_domain,
        None,
    )?));

    aggregator.try_dispatch_dkg_aggregation(&test_ctx(EffectsEnabled::new()))?;

    let event = next_event(&history).await?.into_data();
    assert!(
        matches!(
            event,
            InterfoldEventData::ComputeRequest(request)
            if matches!(
                request.request,
                ComputeRequestKind::Zk(ZkRequest::LbfvAggregationFold(ref fold))
                if fold.row_index == 0
            )
        ),
        "expected the V2 probe to dispatch the missing fold row-zero request"
    );
    // The final aggregation itself must wait for the fold chain.
    assert!(aggregator
        .lbfv_aggregation_state()?
        .is_some_and(|state| state.dkg_aggregation_correlation.is_none()));
    Ok(())
}

/// An aggregator whose node folds and row aggregation folds are all complete, ready for the final
/// aggregation. The operational keys are present only when `operational_keys` is set.
fn v2_ready_aggregator(
    operational_keys: bool,
) -> Result<(PublicKeyAggregator, Addr<HistoryCollector<InterfoldEvent>>)> {
    const NOW: u64 = 10_000;
    let (mut aggregator, history, e3_id, proof_domain) = redrive_fixture(NOW)?;
    // The l-BFV path proves no C5: the final aggregation needs only the cross-node fold and the
    // complete row aggregation fold.
    let mut state = lbfv_generating_state(CorrelationId::new());
    let PublicKeyAggregatorState::GeneratingC5Proof {
        party_nodes,
        dkg_node_proofs,
        honest_party_ids,
        nodes_fold_accumulator,
        nodes_fold_completed_slots,
        dkg_aggregation_correlation,
        c5_proof_pending,
        ..
    } = &mut state
    else {
        unreachable!();
    };
    assert!(c5_proof_pending.is_none());
    *dkg_aggregation_correlation = None;
    for party_id in [0, 1, 2] {
        party_nodes.insert(party_id, Address::repeat_byte(party_id as u8).to_string());
    }
    for party_id in [0, 1] {
        honest_party_ids.insert(party_id);
        dkg_node_proofs.insert(party_id, Some(dummy_proof(CircuitName::NodeFoldV2)));
    }
    *nodes_fold_accumulator = Some(dummy_proof(CircuitName::NodesFoldV2));
    *nodes_fold_completed_slots = 2;
    aggregator.state = test_state(state);
    let mut aggregation = LbfvAggregationStateV1::new(
        e3_id.clone(),
        proof_domain,
        vec![0, 1],
        BfvPreset::SecureThreshold16384,
    )?;
    for row in 0..aggregation.row_count()? as u32 {
        aggregation.record_public_key_proof(row, dummy_proof(CircuitName::PkAggregation))?;
        for component in e3_zk_witness::threshold::rlk_aggregation::RlkAggregationComponent::ALL {
            aggregation.record_rlk_proof(
                row,
                component,
                dummy_proof(CircuitName::PkAggregation),
            )?;
        }
        let correlation = CorrelationId::new();
        aggregation.set_fold_correlation(correlation)?;
        aggregation.complete_fold(correlation, dummy_proof(CircuitName::NodesFoldV2))?;
    }
    if operational_keys {
        aggregation.set_operational_keys(ArcBytes::from_bytes(&[1]), ArcBytes::from_bytes(&[2]))?;
    }
    aggregator.replace_lbfv_aggregation(test_state(aggregation));
    Ok((aggregator, history))
}

#[actix::test]
async fn v2_dispatch_does_not_wait_for_a_c5_proof() -> Result<()> {
    let (mut aggregator, history) = v2_ready_aggregator(true)?;

    aggregator.try_dispatch_dkg_aggregation(&test_ctx(EffectsEnabled::new()))?;

    let event = next_event(&history).await?.into_data();
    assert!(
        matches!(
            event,
            InterfoldEventData::ComputeRequest(request)
            if matches!(
                request.request,
                ComputeRequestKind::Zk(ZkRequest::DkgAggregationV2(ref dkg))
                if dkg.party_ids == vec![0, 1]
            )
        ),
        "expected DkgAggregationV2 without a C5 proof"
    );
    Ok(())
}

/// The response that completes the fold saves the operational keys. When that save fails, the
/// next readiness probe saves them again and goes on to the final aggregation.
#[actix::test]
async fn v2_dispatch_saves_missing_operational_keys_once_the_fold_is_complete() -> Result<()> {
    use fhe::bfv::{CommonRandomPolyVec, SecretKey};
    use fhe::trlbfv::{PublicKeyShare, RelinKeyShare};
    use fhe_traits::Serialize as _;

    let (mut aggregator, history) = v2_ready_aggregator(false)?;
    let preset = BfvPreset::SecureThreshold16384;
    let (params, _) = e3_fhe_params::build_pair_for_preset(preset)?;
    let crs =
        CommonRandomPolyVec::from_seed(&params, e3_fhe_params::lbfv_crs_seed(preset).unwrap())?;
    let urs =
        CommonRandomPolyVec::from_seed(&params, e3_fhe_params::lbfv_urs_seed(preset).unwrap())?;
    let mut rng = rand::rng();
    let mut shares = LbfvAcceptedShares {
        public_key: Vec::new(),
        relinearization_key: Vec::new(),
    };
    // One share per accepted party.
    for _ in 0..2 {
        let secret_key = SecretKey::random(&params, &mut rng);
        let public_key = PublicKeyShare::contribute_with_crp(&secret_key, &crs, &mut rng)?;
        let (rlk, _) = RelinKeyShare::contribute_with_crp_and_witness(
            &secret_key,
            &urs,
            &crs,
            0,
            0,
            &mut rng,
        )?;
        shares
            .public_key
            .push(ArcBytes::from_bytes(&public_key.to_bytes()));
        shares
            .relinearization_key
            .push(ArcBytes::from_bytes(&rlk.to_bytes()));
    }
    aggregator.lbfv_shares = Some(Arc::new(shares));

    aggregator.try_dispatch_dkg_aggregation(&test_ctx(EffectsEnabled::new()))?;

    assert!(aggregator.lbfv_aggregation_state()?.is_some_and(|state| {
        state.operational_public_key.is_some() && state.operational_rlk.is_some()
    }));
    assert!(matches!(
        next_event(&history).await?.into_data(),
        InterfoldEventData::ComputeRequest(request)
            if matches!(request.request, ComputeRequestKind::Zk(ZkRequest::DkgAggregationV2(_)))
    ));
    Ok(())
}

/// The final proof is saved and its publication did not leave. The redrive tick asks for a resume
/// event, because its own context can predate the snapshot cursor. The resume publishes the key
/// again and completes the aggregation under the event's fresh context.
#[actix::test]
async fn redrive_publishes_a_saved_final_proof_whose_publication_did_not_leave() -> Result<()> {
    const NOW: u64 = 10_000;
    let mut state = lbfv_generating_state(CorrelationId::new());
    let PublicKeyAggregatorState::GeneratingC5Proof {
        dkg_aggregation_correlation,
        ..
    } = &mut state
    else {
        unreachable!();
    };
    *dkg_aggregation_correlation = None;
    let (mut aggregator, history, e3_id, proof_domain) = redrive_fixture_with_state(NOW, state)?;
    let mut aggregation = fold_row_zero_ready(&e3_id, proof_domain, None)?;
    aggregation.dkg_aggregated_proof = Some(dummy_proof(CircuitName::DkgAggregatorV2));
    aggregator.replace_lbfv_aggregation(test_state(aggregation));
    let publication = lbfv_publication(e3_id.clone());
    aggregator.lbfv_publication = Some(test_state(LbfvPublicKeyPublicationStateV1 {
        schema_version: LBFV_PUBLICATION_SCHEMA_VERSION,
        e3_id,
        pending: Some(publication.clone()),
    }));
    aggregator.recovery = test_state(PublicKeyAggregatorRecoveryState {
        last_ec: Some(test_ctx(EffectsEnabled::new())),
        ..Default::default()
    });

    aggregator.redrive_lbfv_aggregation()?;
    actix::clock::sleep(Duration::from_millis(100)).await;

    let events = history.send(GetEvents::<InterfoldEvent>::new()).await?;
    assert!(matches!(
        aggregator.state.get(),
        Some(PublicKeyAggregatorState::GeneratingC5Proof { .. })
    ));
    let resume = events
        .iter()
        .find_map(|event| match event.get_data() {
            InterfoldEventData::AggregationResumed(resume) => {
                Some(TypedEvent::new(resume.clone(), event.get_ctx().clone()))
            }
            _ => None,
        })
        .expect("the tick asks for a resume event");
    aggregator.handle_aggregation_resume(resume)?;
    actix::clock::sleep(Duration::from_millis(100)).await;

    assert!(history
        .send(GetEvents::<InterfoldEvent>::new())
        .await?
        .iter()
        .any(|event| matches!(
            event.get_data(),
            InterfoldEventData::LbfvPublicKeyAggregated(event) if *event == publication
        )));
    assert!(matches!(
        aggregator.state.get(),
        Some(PublicKeyAggregatorState::Complete { .. })
    ));
    Ok(())
}

struct SnapshotSink;

impl Actor for SnapshotSink {
    type Context = Context<Self>;
}

impl Handler<e3_events::Insert> for SnapshotSink {
    type Result = ();
    fn handle(&mut self, _: e3_events::Insert, _: &mut Self::Context) {}
}

#[derive(Message)]
#[rtype(result = "()")]
struct Close;

impl Handler<Close> for SnapshotSink {
    type Result = ();
    fn handle(&mut self, _: Close, ctx: &mut Self::Context) {
        ctx.stop();
    }
}

/// A persisted state whose store has stopped accepting snapshot writes: every `try_mutate` on it
/// fails, as it does when the store mailbox rejects a write.
async fn state_with_closed_store(
    state: PublicKeyAggregatorState,
) -> Result<Persistable<PublicKeyAggregatorState>> {
    let sink = SnapshotSink.start();
    let store = DataStore::from_in_mem_with_buffer(&InMemStore::new(false).start(), sink.clone());
    let persisted = Repository::<PublicKeyAggregatorState>::new(store)
        .to_connector()
        .send(Some(state));
    sink.send(Close).await?;
    Ok(persisted)
}

/// The plan of a sealed collection fails to apply on its first attempt. The attempt keeps its
/// context, so that the redrive tick applies the sealed collection again.
#[actix::test]
async fn a_sealed_collection_whose_plan_fails_to_apply_is_retried() -> Result<()> {
    const NOW: u64 = 10_000;
    let state = lbfv_generating_state(CorrelationId::new());
    let (mut aggregator, _history, e3_id, proof_domain) = redrive_fixture(NOW)?;
    aggregator.state = state_with_closed_store(state.clone()).await?;
    let ec = test_ctx(EffectsEnabled::new());

    aggregator.install_sealed_lbfv_aggregation(
        test_state(fold_row_zero_ready(&e3_id, proof_domain, None)?),
        LbfvAcceptedShares {
            public_key: Vec::new(),
            relinearization_key: Vec::new(),
        },
        state,
        ec,
    );

    assert!(aggregator.sealed_lbfv_retry.is_some());
    Ok(())
}

/// A store that stops accepting snapshot writes makes one buffered node fold fail. The folds that
/// the drain had not reached stay buffered, and a later drain applies them.
#[actix::test]
async fn a_failed_early_node_fold_keeps_the_buffered_folds() -> Result<()> {
    const NOW: u64 = 10_000;
    let (mut aggregator, _history, e3_id, _) = redrive_fixture(NOW)?;
    let state = lbfv_generating_state(CorrelationId::new());
    aggregator.state = state_with_closed_store(state.clone()).await?;
    let fold = |party_id| {
        let event = DKGRecursiveAggregationComplete {
            e3_id: e3_id.clone(),
            party_id,
            aggregated_proof: None,
            fold_attestation: None,
        };
        TypedEvent::new(event.clone(), test_ctx(event))
    };
    aggregator.early_dkg_proofs = vec![fold(0), fold(1)];

    assert!(aggregator.apply_early_dkg_proofs().is_err());
    assert_eq!(aggregator.early_dkg_proofs.len(), 2);

    aggregator.state = test_state(state);
    aggregator.apply_early_dkg_proofs()?;
    assert!(aggregator.early_dkg_proofs.is_empty());
    assert!(matches!(
        aggregator.state.get(),
        Some(PublicKeyAggregatorState::GeneratingC5Proof { dkg_node_proofs, .. })
            if dkg_node_proofs.contains_key(&0) && dkg_node_proofs.contains_key(&1)
    ));
    Ok(())
}

#[actix::test]
async fn redrive_dispatches_ready_work_that_has_no_correlation() -> Result<()> {
    const NOW: u64 = 10_000;
    let (mut aggregator, history, e3_id, proof_domain) = redrive_fixture(NOW)?;
    let ec = test_ctx(EffectsEnabled::new());
    aggregator.recovery = test_state(PublicKeyAggregatorRecoveryState {
        last_ec: Some(ec),
        ..Default::default()
    });
    // The fold of row zero is ready, but its correlation was lost (a failed publish or snapshot
    // write). No correlation is left to time out.
    aggregator.replace_lbfv_aggregation(test_state(fold_row_zero_ready(
        &e3_id,
        proof_domain,
        None,
    )?));

    aggregator.redrive_lbfv_aggregation()?;

    let state = aggregator.lbfv_aggregation_state()?.expect("sidecar");
    let Some(new) = state.aggregation_fold_correlation else {
        anyhow::bail!("the redrive tick did not dispatch the fold without a correlation");
    };
    let event = next_event(&history).await?.into_data();
    assert!(
        matches!(
            event,
            InterfoldEventData::ComputeRequest(request)
            if matches!(
                request.request,
                ComputeRequestKind::Zk(ZkRequest::LbfvAggregationFold(ref fold))
                if fold.row_index == 0 && request.correlation_id == new
            )
        ),
        "expected the fold row-zero request under the new correlation"
    );

    // The next tick finds the live correlation and publishes nothing more.
    aggregator.redrive_lbfv_aggregation()?;
    let state = aggregator.lbfv_aggregation_state()?.expect("sidecar");
    assert_eq!(state.aggregation_fold_correlation, Some(new));
    Ok(())
}

#[actix::test]
async fn dispatch_and_redrive_stop_once_the_key_is_published() -> Result<()> {
    const NOW: u64 = 10_000;
    let (mut aggregator, history, e3_id, proof_domain) = redrive_fixture(NOW)?;
    let ec = test_ctx(EffectsEnabled::new());
    aggregator.recovery = test_state(PublicKeyAggregatorRecoveryState {
        last_ec: Some(ec.clone()),
        ..Default::default()
    });
    aggregator.replace_lbfv_aggregation(test_state(fold_row_zero_ready(
        &e3_id,
        proof_domain,
        None,
    )?));
    // Another aggregator published the canonical key: new proofs cannot settle it.
    aggregator.key_published = true;

    aggregator.try_dispatch_lbfv_aggregation_rows(&ec)?;
    aggregator.try_dispatch_lbfv_aggregation_fold(&ec)?;
    aggregator.try_dispatch_nodes_fold_step(&ec)?;
    aggregator.try_dispatch_dkg_aggregation(&ec)?;
    aggregator.redrive_lbfv_aggregation()?;

    let state = aggregator.lbfv_aggregation_state()?.expect("sidecar");
    assert_eq!(state.aggregation_fold_correlation, None);
    assert!(history
        .send(GetEvents::<InterfoldEvent>::new())
        .await?
        .is_empty());
    Ok(())
}

/// An actor that starts with effects enabled and the active role dispatches before any resume
/// runs. Its correlations are its own, so a later demotion and re-promotion keeps them.
#[actix::test]
async fn re_promotion_keeps_correlations_dispatched_before_any_resume() -> Result<()> {
    const NOW: u64 = 10_000;
    let mut state = lbfv_generating_state(CorrelationId::new());
    let PublicKeyAggregatorState::GeneratingC5Proof {
        dkg_aggregation_correlation,
        ..
    } = &mut state
    else {
        unreachable!();
    };
    *dkg_aggregation_correlation = None;
    let (mut aggregator, history, e3_id, proof_domain) = redrive_fixture_with_state(NOW, state)?;
    let ec = test_ctx(EffectsEnabled::new());
    aggregator.replace_lbfv_aggregation(test_state(fold_row_zero_ready(
        &e3_id,
        proof_domain,
        None,
    )?));

    aggregator.try_dispatch_lbfv_aggregation_fold(&ec)?;
    let live = aggregator
        .lbfv_aggregation_state()?
        .and_then(|state| state.aggregation_fold_correlation)
        .expect("the fold was dispatched");
    assert!(matches!(
        next_event(&history).await?.into_data(),
        InterfoldEventData::ComputeRequest(request) if request.correlation_id == live
    ));

    // Demotion keeps the work that this node started. Re-promotion resumes without clearing it.
    aggregator.is_aggregator = false;
    aggregator.is_aggregator = true;
    aggregator.resume_in_flight_work(ec)?;

    assert_eq!(
        aggregator
            .lbfv_aggregation_state()?
            .and_then(|state| state.aggregation_fold_correlation),
        Some(live)
    );
    Ok(())
}

#[actix::test]
async fn re_promotion_keeps_the_live_aggregation_correlations() -> Result<()> {
    const NOW: u64 = 10_000;
    let (mut aggregator, history, e3_id, proof_domain) = redrive_fixture(NOW)?;
    let ec = test_ctx(EffectsEnabled::new());
    let hydrated = CorrelationId::new();
    aggregator.replace_lbfv_aggregation(test_state(fold_row_zero_ready(
        &e3_id,
        proof_domain,
        Some(hydrated),
    )?));

    // A restart clears the correlation that storage holds and dispatches the fold again.
    aggregator.resume_in_flight_work(ec.clone())?;
    let live = aggregator
        .lbfv_aggregation_state()?
        .and_then(|state| state.aggregation_fold_correlation)
        .expect("the resume dispatched the fold again");
    assert_ne!(live, hydrated);
    assert!(matches!(
        next_event(&history).await?.into_data(),
        InterfoldEventData::ComputeRequest(request) if request.correlation_id == live
    ));

    // A promotion in the same process resumes again. The job still runs under `live`.
    aggregator.resume_in_flight_work(ec)?;
    assert_eq!(
        aggregator
            .lbfv_aggregation_state()?
            .and_then(|state| state.aggregation_fold_correlation),
        Some(live)
    );
    Ok(())
}
