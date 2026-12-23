// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

use super::*;
use crate::test_support::get_common_setup;
use crate::LBFV_PUBLICATION_SCHEMA_VERSION;
use crate::{LbfvContributionRepositoryFactory, PublicKeyRepositoryFactory};
use alloy::primitives::{Address, B256};
use e3_data::{AutoPersist, DataStore, InMemStore, PersistableData, Repositories, Repository};
use e3_event_system::test_support::EventFixture;
use e3_events::EventConstructorWithTimestamp;
use e3_events::{
    CommitteeMemberExpelled, ComputeRequestErrorKind, EffectsEnabled, GetEvents, HistoryCollector,
    LbfvKeyShareDocumentFetchFailureClass, LbfvKeyShareDocumentRole, ProofPayload, ProofType, Seed,
    TakeEvents, Unsequenced, ZkError,
};
use e3_fhe_params::BfvPreset;
use e3_zk_config::CircuitName;
use std::collections::{BTreeSet, HashMap};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

mod synchronized;

fn test_ctx(data: impl Into<InterfoldEventData>) -> EventContext<Sequenced> {
    EventContext::<Unsequenced>::from(data.into()).sequence(0)
}

fn test_state<T: PersistableData>(initial_state: T) -> Persistable<T> {
    let repo = Repository::<T>::new(DataStore::from_in_mem(&InMemStore::new(false).start()));
    repo.to_connector().send(Some(initial_state))
}

fn dummy_proof(circuit: CircuitName) -> Proof {
    Proof::new(
        circuit,
        ArcBytes::from_bytes(&[1]),
        ArcBytes::from_bytes(&[2]),
    )
}

fn lbfv_publication(e3_id: E3id) -> LbfvPublicKeyAggregated {
    let mut key_envelope = Vec::from(*b"IFLBFVKE");
    key_envelope.extend_from_slice(&3_u16.to_be_bytes());
    key_envelope.extend_from_slice(&0_u32.to_be_bytes());
    key_envelope.extend_from_slice(&1_u32.to_be_bytes());
    key_envelope.push(1);
    LbfvPublicKeyAggregated {
        pubkey: ArcBytes::from_bytes(&key_envelope),
        e3_id,
        nodes: OrderedSet::from_iter(["node".to_owned()]),
        committee_addresses: vec![Address::repeat_byte(1)],
        honest_committee_addresses: vec![Address::repeat_byte(1)],
        pk_commitment: [7; 32],
        dkg_aggregator_v2_proof: dummy_proof(CircuitName::DkgAggregatorV2),
        dkg_attestation_bundle: Some(ArcBytes::from_bytes(&[6])),
    }
}

fn generating_c5_state(correlation_id: CorrelationId) -> PublicKeyAggregatorState {
    PublicKeyAggregatorState::GeneratingC5Proof {
        public_key: ArcBytes::from_bytes(&[1, 2, 3]),
        keyshare_bytes: Vec::new(),
        nodes: OrderedSet::new(),
        party_nodes: HashMap::new(),
        dkg_node_proofs: HashMap::new(),
        dkg_fold_attestations: HashMap::new(),
        honest_party_ids: BTreeSet::new(),
        dishonest_parties: BTreeSet::new(),
        circuit_committee_n: 3,
        circuit_committee_h: 3,
        dkg_aggregation_correlation: Some(correlation_id),
        dkg_aggregated_proof: None,
        c5_proof_pending: Some(dummy_proof(CircuitName::PkAggregation)),
        last_ec: None,
        nodes_fold_accumulator: None,
        nodes_fold_completed_slots: 0,
        nodes_fold_step_correlation: None,
    }
}

/// The aggregation state that the l-BFV path enters: it proves no C5.
fn lbfv_generating_state(correlation_id: CorrelationId) -> PublicKeyAggregatorState {
    let mut state = generating_c5_state(correlation_id);
    if let PublicKeyAggregatorState::GeneratingC5Proof {
        c5_proof_pending, ..
    } = &mut state
    {
        *c5_proof_pending = None;
    }
    state
}

fn complete_state() -> PublicKeyAggregatorState {
    PublicKeyAggregatorState::Complete {
        public_key: ArcBytes::from_bytes(&[1, 2, 3]),
        keyshares: OrderedSet::new(),
        nodes: OrderedSet::new(),
        committee_addresses: Vec::new(),
        honest_committee_addresses: Vec::new(),
    }
}

async fn build_public_key_aggregator(
    initial_state: PublicKeyAggregatorState,
) -> Result<(
    PublicKeyAggregator,
    Addr<HistoryCollector<InterfoldEvent>>,
    E3id,
)> {
    build_public_key_aggregator_with_committee(initial_state, CiphernodesCommitteeSize::Minimum)
        .await
}

async fn build_public_key_aggregator_with_committee(
    initial_state: PublicKeyAggregatorState,
    committee_size: CiphernodesCommitteeSize,
) -> Result<(
    PublicKeyAggregator,
    Addr<HistoryCollector<InterfoldEvent>>,
    E3id,
)> {
    let (bus, rng, _seed, params, crp, _errors, history) =
        get_common_setup(Some(BfvPreset::InsecureThreshold64.into()))?;
    let e3_id = E3id::new("42", 1);
    let fhe = Arc::new(Fhe::new(params, crp, rng));
    let aggregator = PublicKeyAggregator::new(
        PublicKeyAggregatorParams {
            fhe,
            bus,
            e3_id: e3_id.clone(),
            params_profile: BfvProfile::SsInsecure64,
            committee_size,
            dkg_fold_attestation_context: None,
            recovery: test_state(PublicKeyAggregatorRecoveryState::default()),
            lbfv_collection: None,
            repositories: e3_data::Repositories::in_mem(),
            local_party_id: 0,
            lbfv_aggregation: None,
            lbfv_publication: None,
            initial_is_aggregator: true,
            initial_stage: E3Stage::None,
            effects_enabled: true,
        },
        test_state(initial_state),
    );

    Ok((aggregator, history, e3_id))
}

fn c1_proof_with_pk_commitment(e3_id: &E3id, pk_commitment: [u8; 32]) -> SignedProofPayload {
    let mut signals = vec![0u8; 96];
    signals[32..64].copy_from_slice(&pk_commitment);
    SignedProofPayload {
        payload: ProofPayload {
            e3_id: e3_id.clone(),
            proof_type: ProofType::C1PkGeneration,
            proof: Proof::new(
                CircuitName::PkGeneration,
                ArcBytes::from_bytes(&[1]),
                ArcBytes::from_bytes(&signals),
            ),
        },
        signature: ArcBytes::from_bytes(&[0u8; 65]),
    }
}

/// A keyshare with a C1 proof that commits to it.
fn keyshare_with_c1_proof(fhe: &Fhe, e3_id: &E3id) -> Result<(ArcBytes, SignedProofPayload)> {
    use fhe::bfv::SecretKey;
    use fhe::mbfv::PublicKeyShare;
    use fhe_traits::Serialize;

    let mut rng = rand::rng();
    let sk = SecretKey::random(&fhe.params, &mut rng);
    let pk_share = PublicKeyShare::new(&sk, fhe.crp.clone(), &mut rng)?;
    let keyshare = ArcBytes::from_bytes(&pk_share.to_bytes());
    let commitment =
        e3_zk_witness::compute_pk_commitment_from_keyshare_bytes(&keyshare, &fhe.params, &fhe.crp)?;
    Ok((keyshare, c1_proof_with_pk_commitment(e3_id, commitment)))
}

fn verifying_c1_non_square_state(
    fhe: &Fhe,
    e3_id: &E3id,
) -> Result<(PublicKeyAggregatorState, usize, usize, usize)> {
    let committee = CiphernodesCommitteeSize::Micro.values();
    let threshold_n = committee.n;
    let threshold_m = committee.threshold;
    let circuit_h = committee.h;
    assert_ne!(
        threshold_n, circuit_h,
        "test requires a non-square committee (N != H)"
    );

    let mut submission_order = Vec::with_capacity(threshold_n);
    let mut c1_proofs = Vec::with_capacity(threshold_n);
    let mut canonical_party_nodes = HashMap::with_capacity(threshold_n);

    for party_id in 0..threshold_n as u64 {
        let node = format!("0x{:040x}", party_id + 1);
        canonical_party_nodes.insert(party_id, node.clone());
        if party_id < circuit_h as u64 {
            let (keyshare, c1_proof) = keyshare_with_c1_proof(fhe, e3_id)?;
            submission_order.push((party_id, node, keyshare));
            c1_proofs.push(Some(c1_proof));
        } else {
            submission_order.push((party_id, node, ArcBytes::from_bytes(&[party_id as u8])));
            c1_proofs.push(None);
        }
    }

    Ok((
        PublicKeyAggregatorState::VerifyingC1 {
            submission_order,
            threshold_m,
            circuit_committee_n: threshold_n,
            circuit_committee_h: circuit_h,
            c1_proofs,
            no_proof_parties: vec![],
            canonical_party_nodes,
        },
        threshold_n,
        threshold_m,
        circuit_h,
    ))
}

async fn next_event(history: &Addr<HistoryCollector<InterfoldEvent>>) -> Result<InterfoldEvent> {
    let mut result = history.send(TakeEvents::<InterfoldEvent>::new(1)).await?;
    assert!(!result.timed_out, "timed out waiting for an event");
    Ok(result.events.pop().expect("expected one event"))
}

#[actix::test]
async fn restart_redrives_c1_verification() -> Result<()> {
    let e3_id = E3id::new("42", 1);
    let keyshare = ArcBytes::from_bytes(&[1, 2, 3]);
    let state = PublicKeyAggregatorState::VerifyingC1 {
        submission_order: vec![(0, Address::ZERO.to_string(), keyshare)],
        threshold_m: 0,
        circuit_committee_n: 1,
        circuit_committee_h: 1,
        c1_proofs: vec![Some(c1_proof_with_pk_commitment(&e3_id, [7; 32]))],
        no_proof_parties: Vec::new(),
        canonical_party_nodes: HashMap::from([(0, Address::ZERO.to_string())]),
    };
    let (mut aggregator, history, _) = build_public_key_aggregator(state).await?;

    aggregator.resume_in_flight_work(test_ctx(EffectsEnabled::new()))?;

    let event = next_event(&history).await?;
    assert!(matches!(
        event.into_data(),
        InterfoldEventData::ShareVerificationDispatched(data)
            if data.e3_id == e3_id && data.kind == VerificationKind::PkGenerationProofs
    ));
    Ok(())
}

fn micro_aggregator(
    bus: BusHandle,
    fhe: Arc<Fhe>,
    e3_id: &E3id,
    initial_is_aggregator: bool,
    state: PublicKeyAggregatorState,
) -> (PublicKeyAggregator, Repository<PublicKeyAggregatorState>) {
    let repository = Repository::new(DataStore::from_in_mem(&InMemStore::new(false).start()));
    let aggregator = PublicKeyAggregator::new(
        PublicKeyAggregatorParams {
            fhe,
            bus,
            e3_id: e3_id.clone(),
            params_profile: BfvProfile::SsInsecure64,
            committee_size: CiphernodesCommitteeSize::Micro,
            dkg_fold_attestation_context: None,
            recovery: test_state(PublicKeyAggregatorRecoveryState::default()),
            lbfv_collection: None,
            repositories: Repositories::in_mem(),
            local_party_id: 0,
            lbfv_aggregation: None,
            lbfv_publication: None,
            initial_is_aggregator,
            initial_stage: E3Stage::None,
            effects_enabled: true,
        },
        repository.send(Some(state)),
    );
    (aggregator, repository)
}

/// The local verifier's answer to `request`, published under the request's event.
fn c1_verdict_for(
    request: ShareVerificationDispatched,
    dishonest_parties: BTreeSet<u64>,
) -> TypedEvent<ShareVerificationComplete> {
    let verified = ShareVerificationComplete {
        e3_id: request.e3_id.clone(),
        kind: VerificationKind::PkGenerationProofs,
        dishonest_parties,
    };
    let ec = InterfoldEvent::<Unsequenced>::new_with_timestamp(
        verified.clone().into(),
        Some(test_ctx(request)),
        0,
        None,
        e3_events::EventSource::Local,
    )
    .into_sequenced(0)
    .get_ctx()
    .clone();
    TypedEvent::new(verified, ec)
}

/// The verdict on the C1 request of the keyshares that `aggregator` verifies.
fn c1_verified(
    aggregator: &PublicKeyAggregator,
    dishonest_parties: BTreeSet<u64>,
) -> TypedEvent<ShareVerificationComplete> {
    let (request, _) = aggregator
        .c1_verification_request()
        .expect("the aggregator verifies C1");
    c1_verdict_for(request, dishonest_parties)
}

/// Wait until the history holds a C5 proof request for `e3_id`.
async fn c5_proof_requested(
    history: &Addr<HistoryCollector<InterfoldEvent>>,
    e3_id: &E3id,
) -> Result<bool> {
    for _ in 0..100 {
        let events = history.send(GetEvents::<InterfoldEvent>::new()).await?;
        if events.iter().any(|event| {
            matches!(
                event.get_data(),
                InterfoldEventData::PkAggregationProofPending(data) if &data.e3_id == e3_id
            )
        }) {
            return Ok(true);
        }
        actix::clock::sleep(std::time::Duration::from_millis(20)).await;
    }
    Ok(false)
}

#[actix::test]
async fn demoted_aggregator_finishes_the_c1_verification_it_dispatched() -> Result<()> {
    let (bus, rng, _seed, params, crp, _errors, history) =
        get_common_setup(Some(BfvPreset::InsecureThreshold64.into()))?;
    let e3_id = E3id::new("42", 1);
    let fhe = Arc::new(Fhe::new(params, crp, rng));
    let (state, threshold_n, _, circuit_h) = verifying_c1_non_square_state(&fhe, &e3_id)?;
    let (mut aggregator, repository) = micro_aggregator(bus, fhe, &e3_id, true, state);
    aggregator.continue_c1_verification(test_ctx(EffectsEnabled::new()))?;
    let verified = c1_verified(
        &aggregator,
        (circuit_h as u64..threshold_n as u64).collect(),
    );

    // A failover moves aggregation to another party while C1 verification runs.
    let aggregator = aggregator.start();
    let demotion = AggregatorChanged {
        e3_id: e3_id.clone(),
        active_party_id: Some(1),
        is_aggregator: false,
    };
    aggregator
        .send(TypedEvent::new(demotion.clone(), test_ctx(demotion)))
        .await?;
    aggregator.send(verified).await?;

    assert!(matches!(
        repository.read().await?,
        Some(PublicKeyAggregatorState::GeneratingC5Proof { .. })
    ));
    assert!(c5_proof_requested(&history, &e3_id).await?);
    Ok(())
}

/// Build the micro-committee aggregator over persisted state, as a node boot does.
fn booted_micro_aggregator(
    bus: &BusHandle,
    fhe: &Arc<Fhe>,
    e3_id: &E3id,
    initial_is_aggregator: bool,
    state: Persistable<PublicKeyAggregatorState>,
    recovery: Persistable<PublicKeyAggregatorRecoveryState>,
) -> PublicKeyAggregator {
    PublicKeyAggregator::new(
        PublicKeyAggregatorParams {
            fhe: fhe.clone(),
            bus: bus.clone(),
            e3_id: e3_id.clone(),
            params_profile: BfvProfile::SsInsecure64,
            committee_size: CiphernodesCommitteeSize::Micro,
            dkg_fold_attestation_context: None,
            recovery,
            lbfv_collection: None,
            repositories: Repositories::in_mem(),
            local_party_id: 0,
            lbfv_aggregation: None,
            lbfv_publication: None,
            initial_is_aggregator,
            initial_stage: E3Stage::None,
            effects_enabled: true,
        },
        state,
    )
}

/// The aggregator dispatched C1 verification, and a failover demoted it while it was down. No
/// verdict arrived before the restart, so the node sends its C1 request again, then finishes the
/// C1 work and requests the key proof.
#[actix::test]
async fn demoted_aggregator_resumes_the_c1_verification_it_dispatched_after_restart() -> Result<()>
{
    let (bus, rng, _seed, params, crp, _errors, _history) =
        get_common_setup(Some(BfvPreset::InsecureThreshold64.into()))?;
    let e3_id = E3id::new("42", 1);
    let fhe = Arc::new(Fhe::new(params, crp, rng));
    let (state, threshold_n, _, circuit_h) = verifying_c1_non_square_state(&fhe, &e3_id)?;
    let states = Repository::new(DataStore::from_in_mem(&InMemStore::new(false).start()));
    let recoveries = Repository::new(DataStore::from_in_mem(&InMemStore::new(false).start()));
    let mut first_boot = booted_micro_aggregator(
        &bus,
        &fhe,
        &e3_id,
        true,
        states.send(Some(state)),
        recoveries.send(Some(PublicKeyAggregatorRecoveryState::default())),
    );
    first_boot.continue_c1_verification(test_ctx(EffectsEnabled::new()))?;
    drop(first_boot);

    // The restarted node has a new event bus, which does not deduplicate the resent request
    // against the first one.
    let restarted = EventFixture::new()?;
    let mut second_boot = booted_micro_aggregator(
        &restarted.bus,
        &fhe,
        &e3_id,
        false,
        states.load().await?,
        recoveries.load().await?,
    );
    second_boot.resume_in_flight_work(test_ctx(EffectsEnabled::new()))?;
    let (request, _) = second_boot
        .c1_verification_request()
        .expect("the aggregator verifies C1");
    assert!(matches!(
        next_event(&restarted.history).await?.into_data(),
        InterfoldEventData::ShareVerificationDispatched(resent) if resent == request
    ));
    let verified = c1_verdict_for(request, (circuit_h as u64..threshold_n as u64).collect());
    second_boot.start().send(verified).await?;

    assert!(matches!(
        states.read().await?,
        Some(PublicKeyAggregatorState::GeneratingC5Proof { .. })
    ));
    assert!(c5_proof_requested(&restarted.history, &e3_id).await?);
    Ok(())
}

#[actix::test]
async fn a_late_c1_failure_after_key_publication_does_not_fail_the_e3() -> Result<()> {
    let (bus, rng, _seed, params, crp, _errors, history) =
        get_common_setup(Some(BfvPreset::InsecureThreshold64.into()))?;
    let e3_id = E3id::new("42", 1);
    let fhe = Arc::new(Fhe::new(params, crp, rng));
    let (state, threshold_n, _, _) = verifying_c1_non_square_state(&fhe, &e3_id)?;
    let (mut aggregator, repository) = micro_aggregator(bus, fhe, &e3_id, true, state);
    aggregator.continue_c1_verification(test_ctx(EffectsEnabled::new()))?;
    // Its own C1 check fails every dealer.
    let all_failed = c1_verified(&aggregator, (0..threshold_n as u64).collect());
    let aggregator = aggregator.start();

    // A failover demotes this node, and its successor publishes the key.
    let demotion = AggregatorChanged {
        e3_id: e3_id.clone(),
        active_party_id: Some(1),
        is_aggregator: false,
    };
    aggregator
        .send(TypedEvent::new(demotion.clone(), test_ctx(demotion)))
        .await?;
    let published = e3_events::E3StageChanged {
        e3_id: e3_id.clone(),
        previous_stage: E3Stage::CommitteeFinalized,
        new_stage: E3Stage::KeyPublished,
    };
    aggregator
        .send(
            InterfoldEvent::<Unsequenced>::new_with_timestamp(
                published.into(),
                None,
                1,
                None,
                e3_events::EventSource::Evm,
            )
            .into_sequenced(1),
        )
        .await?;
    // The failing verdict arrives after the key is on chain.
    aggregator.send(all_failed).await?;

    actix::clock::sleep(std::time::Duration::from_millis(50)).await;
    let events = history.send(GetEvents::<InterfoldEvent>::new()).await?;
    assert!(!events
        .iter()
        .any(|event| matches!(event.get_data(), InterfoldEventData::E3Failed(_))));
    assert!(matches!(
        repository.read().await?,
        Some(PublicKeyAggregatorState::VerifyingC1 { .. })
    ));
    Ok(())
}

#[actix::test]
async fn a_c1_failure_after_another_node_published_the_key_does_not_fail_the_e3() -> Result<()> {
    let (bus, rng, _seed, params, crp, _errors, history) =
        get_common_setup(Some(BfvPreset::InsecureThreshold64.into()))?;
    let e3_id = E3id::new("42", 1);
    let fhe = Arc::new(Fhe::new(params, crp, rng));
    let (state, threshold_n, _, _) = verifying_c1_non_square_state(&fhe, &e3_id)?;
    let (mut aggregator, _repository) = micro_aggregator(bus, fhe, &e3_id, true, state);
    aggregator.continue_c1_verification(test_ctx(EffectsEnabled::new()))?;
    // A demoted predecessor finished first and published the key.
    aggregator.observe_stage(&E3Stage::KeyPublished);

    let all_failed = c1_verified(&aggregator, (0..threshold_n as u64).collect());
    aggregator.handle_c1_verification_complete(all_failed)?;

    actix::clock::sleep(std::time::Duration::from_millis(50)).await;
    let events = history.send(GetEvents::<InterfoldEvent>::new()).await?;
    assert!(!events
        .iter()
        .any(|event| matches!(event.get_data(), InterfoldEventData::E3Failed(_))));
    Ok(())
}

#[actix::test]
async fn a_demoted_aggregator_stops_its_work_once_a_key_is_published() -> Result<()> {
    let (bus, rng, _seed, params, crp, _errors, history) =
        get_common_setup(Some(BfvPreset::InsecureThreshold64.into()))?;
    let e3_id = E3id::new("42", 1);
    let fhe = Arc::new(Fhe::new(params, crp, rng));
    let mut state = generating_c5_state(CorrelationId::new());
    if let PublicKeyAggregatorState::GeneratingC5Proof {
        c5_proof_pending, ..
    } = &mut state
    {
        *c5_proof_pending = None;
    }
    let (mut aggregator, _repository) = micro_aggregator(bus, fhe, &e3_id, false, state);
    aggregator.observe_stage(&E3Stage::KeyPublished);

    aggregator.resume_in_flight_work(test_ctx(EffectsEnabled::new()))?;

    actix::clock::sleep(std::time::Duration::from_millis(50)).await;
    let events = history.send(GetEvents::<InterfoldEvent>::new()).await?;
    assert!(!events.iter().any(|event| matches!(
        event.get_data(),
        InterfoldEventData::PkAggregationProofPending(_)
    )));
    Ok(())
}

#[actix::test]
async fn standby_ignores_c1_verification_that_it_did_not_dispatch() -> Result<()> {
    let (bus, rng, _seed, params, crp, _errors, _history) =
        get_common_setup(Some(BfvPreset::InsecureThreshold64.into()))?;
    let e3_id = E3id::new("42", 1);
    let fhe = Arc::new(Fhe::new(params, crp, rng));
    let (state, threshold_n, _, circuit_h) = verifying_c1_non_square_state(&fhe, &e3_id)?;
    let (aggregator, repository) = micro_aggregator(bus, fhe, &e3_id, false, state);
    // The verdict answers the request for these keyshares, so only the check that this node
    // dispatched it stops the verdict.
    let verified = c1_verified(
        &aggregator,
        (circuit_h as u64..threshold_n as u64).collect(),
    );

    aggregator.start().send(verified).await?;

    assert!(
        matches!(
            repository.read().await?,
            Some(PublicKeyAggregatorState::VerifyingC1 { .. })
        ),
        "a standby applied a C1 verification that it did not dispatch"
    );
    Ok(())
}

/// A C1 verdict judges only the keyshares of the request that it answers. A verdict on other
/// keyshares, such as those of a replaced roster, leaves C1 waiting for its own verdict.
#[actix::test]
async fn a_c1_verdict_on_other_keyshares_does_not_complete_c1() -> Result<()> {
    let (bus, rng, _seed, params, crp, _errors, _history) =
        get_common_setup(Some(BfvPreset::InsecureThreshold64.into()))?;
    let e3_id = E3id::new("42", 1);
    let fhe = Arc::new(Fhe::new(params, crp, rng));
    let (state, threshold_n, _, circuit_h) = verifying_c1_non_square_state(&fhe, &e3_id)?;
    let PublicKeyAggregatorState::VerifyingC1 {
        submission_order,
        c1_proofs,
        ..
    } = &state
    else {
        unreachable!();
    };
    let other_keyshares =
        PublicKeyAggregation::plan_c1_dispatch(&submission_order[1..], &c1_proofs[1..]).request(
            &e3_id,
            BfvProfile::SsInsecure64,
            CiphernodesCommitteeSize::Micro,
        );
    let (mut aggregator, _repository) = micro_aggregator(bus, fhe, &e3_id, true, state);
    aggregator.continue_c1_verification(test_ctx(EffectsEnabled::new()))?;
    let dishonest: BTreeSet<u64> = (circuit_h as u64..threshold_n as u64).collect();

    aggregator
        .handle_c1_verification_complete(c1_verdict_for(other_keyshares, dishonest.clone()))?;
    assert!(
        matches!(
            aggregator.state.get(),
            Some(PublicKeyAggregatorState::VerifyingC1 { .. })
        ),
        "a verdict on other keyshares completed C1"
    );

    let verified = c1_verified(&aggregator, dishonest);
    aggregator.handle_c1_verification_complete(verified)?;
    assert!(matches!(
        aggregator.state.get(),
        Some(PublicKeyAggregatorState::GeneratingC5Proof { .. })
    ));
    Ok(())
}

#[actix::test]
async fn demoted_aggregator_resumes_its_key_proof_after_restart() -> Result<()> {
    let (bus, rng, _seed, params, crp, _errors, history) =
        get_common_setup(Some(BfvPreset::InsecureThreshold64.into()))?;
    let e3_id = E3id::new("42", 1);
    let fhe = Arc::new(Fhe::new(params, crp, rng));
    let mut state = generating_c5_state(CorrelationId::new());
    if let PublicKeyAggregatorState::GeneratingC5Proof {
        c5_proof_pending, ..
    } = &mut state
    {
        *c5_proof_pending = None;
    }
    // The persisted state proves that this node computed the key before a failover demoted it.
    let (mut aggregator, _repository) = micro_aggregator(bus, fhe, &e3_id, false, state);

    aggregator.resume_in_flight_work(test_ctx(EffectsEnabled::new()))?;

    assert!(c5_proof_requested(&history, &e3_id).await?);
    Ok(())
}

#[actix::test]
async fn secure_16384_restart_redrives_publication_intent() -> Result<()> {
    let e3_id = E3id::new("42", 1);
    let publication = lbfv_publication(e3_id.clone());
    let (bus, rng, _seed, params, crp, _errors, history) =
        get_common_setup(Some(BfvPreset::InsecureThreshold64.into()))?;
    let aggregator = PublicKeyAggregator::new(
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
            lbfv_publication: Some(test_state(LbfvPublicKeyPublicationStateV1 {
                schema_version: LBFV_PUBLICATION_SCHEMA_VERSION,
                e3_id: e3_id.clone(),
                pending: Some(publication.clone()),
            })),
            initial_is_aggregator: true,
            initial_stage: E3Stage::None,
            effects_enabled: true,
        },
        test_state(complete_state()),
    );

    let mut aggregator = aggregator;
    aggregator.resume_in_flight_work(test_ctx(EffectsEnabled::new()))?;

    assert!(matches!(
        next_event(&history).await?.into_data(),
        InterfoldEventData::LbfvPublicKeyAggregated(event) if event == publication
    ));
    Ok(())
}

#[actix::test]
async fn secure_16384_waits_for_both_operational_keys() -> Result<()> {
    use crate::domain::lbfv_contribution_collection::tests::fixture;

    let fixture = fixture();
    let e3_id = fixture.state.e3_id.clone();
    let initial_state = lbfv_generating_state(CorrelationId::new());
    let aggregation = LbfvAggregationStateV1::new(
        e3_id.clone(),
        fixture.state.proof_domain,
        vec![0, 1],
        BfvPreset::SecureThreshold16384,
    )?;
    let (bus, rng, _seed, params, crp, _errors, history) =
        get_common_setup(Some(BfvPreset::InsecureThreshold64.into()))?;
    let mut aggregator = PublicKeyAggregator::new(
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
            lbfv_aggregation: Some(test_state(aggregation)),
            lbfv_publication: None,
            initial_is_aggregator: true,
            initial_stage: E3Stage::None,
            effects_enabled: true,
        },
        test_state(initial_state),
    );
    aggregator.try_publish_complete()?;

    assert!(matches!(
        aggregator.state.get(),
        Some(PublicKeyAggregatorState::GeneratingC5Proof { .. })
    ));
    assert!(aggregator.lbfv_aggregation_state()?.is_some_and(|state| {
        state.operational_public_key.is_none() && state.operational_rlk.is_none()
    }));
    assert!(history
        .send(GetEvents::<InterfoldEvent>::new())
        .await?
        .is_empty());
    Ok(())
}

fn local_event(data: impl Into<InterfoldEventData>) -> InterfoldEvent {
    let ec = test_ctx(EffectsEnabled::new());
    e3_events::InterfoldEvent::<Unsequenced>::new_with_timestamp(
        data.into(),
        Some(ec.clone()),
        ec.ts(),
        ec.block(),
        e3_events::EventSource::Local,
    )
    .into_sequenced(ec.seq())
}

fn lbfv_verifying_state(
    collection: &crate::LbfvContributionCollectionStateV1,
    selected: &[u64],
) -> PublicKeyAggregatorState {
    let submission_order = selected
        .iter()
        .map(|party_id| {
            (
                *party_id,
                collection.committee[*party_id as usize].to_string(),
                ArcBytes::from_bytes(&[*party_id as u8]),
            )
        })
        .collect::<Vec<_>>();
    PublicKeyAggregatorState::VerifyingC1 {
        c1_proofs: vec![None; submission_order.len()],
        submission_order,
        threshold_m: 1,
        circuit_committee_n: 3,
        circuit_committee_h: 2,
        no_proof_parties: Vec::new(),
        canonical_party_nodes: collection
            .committee
            .iter()
            .enumerate()
            .map(|(party_id, address)| (party_id as u64, address.to_string()))
            .collect(),
    }
}

/// A collection whose two selected parties are validated, with their documents durable.
async fn lbfv_collection_with_documents(
    repositories: &Repositories,
    dispatched: bool,
) -> Result<crate::LbfvContributionCollectionStateV1> {
    use crate::domain::lbfv_contribution_collection::tests::{bundle, complete_party, fixture};

    let fixture = fixture();
    let mut collection = fixture.state.clone();
    for party_id in [0, 1] {
        complete_party(&mut collection, &fixture, party_id);
        let (public_key, rlk, _) = bundle(&fixture, party_id);
        for received in [public_key, rlk] {
            repositories
                .publickey_lbfv_document(&collection.e3_id, &received.content_hash)
                .write_sync(&received.document)
                .await?;
        }
    }
    if dispatched {
        collection.mark_ready(vec![0, 1])?;
        collection.mark_verification_dispatched()?;
    }
    repositories
        .publickey_lbfv_collection(&collection.e3_id)
        .write_sync(&collection)
        .await?;
    Ok(collection)
}

async fn lbfv_aggregator(
    repositories: &Repositories,
    collection: &crate::LbfvContributionCollectionStateV1,
    state: PublicKeyAggregatorState,
    is_aggregator: bool,
    effects_enabled: bool,
) -> Result<(PublicKeyAggregator, Addr<HistoryCollector<InterfoldEvent>>)> {
    let loaded = repositories
        .publickey_lbfv_collection(&collection.e3_id)
        .load()
        .await?;
    let (bus, rng, _seed, params, crp, _errors, history) =
        get_common_setup(Some(BfvPreset::InsecureThreshold64.into()))?;
    let aggregator = PublicKeyAggregator::new(
        PublicKeyAggregatorParams {
            fhe: Arc::new(Fhe::new(params, crp, rng)),
            bus,
            e3_id: collection.e3_id.clone(),
            params_profile: BfvProfile::SsSecure16384,
            committee_size: CiphernodesCommitteeSize::Minimum,
            dkg_fold_attestation_context: None,
            recovery: test_state(PublicKeyAggregatorRecoveryState::default()),
            lbfv_collection: Some(loaded),
            repositories: repositories.clone(),
            local_party_id: 0,
            lbfv_aggregation: None,
            lbfv_publication: None,
            initial_is_aggregator: is_aggregator,
            initial_stage: E3Stage::None,
            effects_enabled,
        },
        test_state(state),
    );
    Ok((aggregator, history))
}

fn lbfv_verdict(
    collection: &crate::LbfvContributionCollectionStateV1,
) -> Result<LbfvShareVerificationComplete> {
    Ok(LbfvShareVerificationComplete {
        e3_id: collection.e3_id.clone(),
        kind: VerificationKind::LbfvGenerationProofs,
        verification_id: Some(collection.dispatched_verification_id()?),
        dishonest_parties: BTreeSet::new(),
    })
}

async fn lbfv_collection_is_sealed(
    repositories: &Repositories,
    collection: &crate::LbfvContributionCollectionStateV1,
) -> Result<bool> {
    Ok(matches!(
        repositories
            .publickey_lbfv_collection(&collection.e3_id)
            .read()
            .await?
            .expect("l-BFV collection")
            .verification,
        crate::LbfvContributionVerificationStateV1::Sealed { .. }
    ))
}

/// A local prover or worker error is not evidence of peer misbehavior: the pending work stays,
/// and the E3 does not fail.
#[actix::test]
async fn an_l_bfv_compute_error_keeps_the_pending_work_and_does_not_fail_the_e3() -> Result<()> {
    use crate::domain::lbfv_contribution_collection::tests::fixture;

    let fixture = fixture();
    let e3_id = fixture.state.e3_id.clone();
    let correlation = CorrelationId::new();
    let mut aggregation = LbfvAggregationStateV1::new(
        e3_id.clone(),
        fixture.state.proof_domain,
        vec![0, 1],
        BfvPreset::SecureThreshold16384,
    )?;
    aggregation.set_public_key_correlation(0, correlation)?;
    let (bus, rng, _seed, params, crp, _errors, history) =
        get_common_setup(Some(BfvPreset::InsecureThreshold64.into()))?;
    let mut aggregator = PublicKeyAggregator::new(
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
            lbfv_aggregation: Some(test_state(aggregation)),
            lbfv_publication: None,
            initial_is_aggregator: true,
            initial_stage: E3Stage::None,
            effects_enabled: true,
        },
        test_state(lbfv_generating_state(CorrelationId::new())),
    );
    let request = ComputeRequest::zk(
        ZkRequest::DkgAggregation(DkgAggregationRequest {
            node_fold_proofs: vec![dummy_proof(CircuitName::PkAggregation)],
            nodes_fold_proof: None,
            c5_proof: dummy_proof(CircuitName::PkAggregation),
            party_ids: vec![0],
            committee_addresses: vec![Address::repeat_byte(1)],
            params_profile: BfvProfile::SsInsecure64,
            committee_size: CiphernodesCommitteeSize::Minimum,
        }),
        correlation,
        e3_id.clone(),
    );

    aggregator.handle_compute_request_error(TypedEvent::new(
        ComputeRequestError::new(
            ComputeRequestErrorKind::Zk(ZkError::ProofGenerationFailed("out of memory".into())),
            request,
        ),
        test_ctx(EffectsEnabled::new()),
    ))?;

    actix::clock::sleep(Duration::from_millis(20)).await;
    let events = history.send(GetEvents::<InterfoldEvent>::new()).await?;
    assert!(!events
        .iter()
        .any(|event| matches!(event.get_data(), InterfoldEventData::E3Failed(_))));
    let state = aggregator.lbfv_aggregation_state()?.expect("sidecar");
    assert_eq!(
        state.public_key_aggregation_correlations[0],
        Some(correlation)
    );
    Ok(())
}

/// A verdict that arrives while effects are fenced is held, and applied once they resume.
#[actix::test]
async fn an_l_bfv_verdict_that_arrives_before_effects_resume_is_applied_afterwards() -> Result<()> {
    let repositories = Repositories::in_mem();
    let collection = lbfv_collection_with_documents(&repositories, true).await?;
    let (aggregator, _history) = lbfv_aggregator(
        &repositories,
        &collection,
        lbfv_verifying_state(&collection, &[0, 1]),
        true,
        false,
    )
    .await?;
    let actor = aggregator.start();
    let verdict = lbfv_verdict(&collection)?;
    let ec = test_ctx(verdict.clone());
    actor.send(TypedEvent::new(verdict, ec)).await?;
    assert!(!lbfv_collection_is_sealed(&repositories, &collection).await?);

    actor.send(local_event(EffectsEnabled::new())).await?;
    actix::clock::sleep(Duration::from_millis(100)).await;

    assert!(lbfv_collection_is_sealed(&repositories, &collection).await?);
    assert!(matches!(
        repositories.publickey(&collection.e3_id).read().await?,
        Some(PublicKeyAggregatorState::GeneratingC5Proof { honest_party_ids, .. })
            if honest_party_ids == BTreeSet::from([0, 1])
    ));
    Ok(())
}

/// A verdict that arrives before the roster restores `VerifyingC1` is held, not dropped.
#[actix::test]
async fn an_l_bfv_verdict_that_arrives_before_the_roster_is_applied_with_the_roster() -> Result<()>
{
    let repositories = Repositories::in_mem();
    let collection = lbfv_collection_with_documents(&repositories, true).await?;
    let mut collecting = PublicKeyAggregatorState::init(
        3,
        1,
        Seed([0; 32]),
        collection
            .committee
            .iter()
            .enumerate()
            .map(|(party_id, address)| (party_id as u64, address.to_string()))
            .collect(),
    );
    for party_id in [0_u64, 1] {
        collecting = PublicKeyAggregation::add_keyshare(
            collecting,
            ArcBytes::from_bytes(&[party_id as u8]),
            collection.committee[party_id as usize].to_string(),
            party_id,
            None,
            None,
        )?;
    }
    let (aggregator, _history) =
        lbfv_aggregator(&repositories, &collection, collecting, true, true).await?;
    let actor = aggregator.start();
    let verdict = lbfv_verdict(&collection)?;
    let ec = test_ctx(verdict.clone());
    actor.send(TypedEvent::new(verdict, ec)).await?;
    assert!(!lbfv_collection_is_sealed(&repositories, &collection).await?);

    actor
        .send(local_event(CommitmentRosterSelected {
            e3_id: collection.e3_id.clone(),
            party_ids: vec![0, 1],
        }))
        .await?;
    actix::clock::sleep(Duration::from_millis(100)).await;

    assert!(lbfv_collection_is_sealed(&repositories, &collection).await?);
    Ok(())
}

/// A node that dispatched the verification finishes it after a failover demoted it.
#[actix::test]
async fn a_demoted_aggregator_applies_the_l_bfv_verdict_of_the_dispatch_it_made() -> Result<()> {
    let repositories = Repositories::in_mem();
    let collection = lbfv_collection_with_documents(&repositories, true).await?;
    let (mut aggregator, _history) = lbfv_aggregator(
        &repositories,
        &collection,
        lbfv_verifying_state(&collection, &[0, 1]),
        false,
        true,
    )
    .await?;
    aggregator.started_as_aggregator = true;
    let actor = aggregator.start();
    let verdict = lbfv_verdict(&collection)?;
    let ec = test_ctx(verdict.clone());
    actor.send(TypedEvent::new(verdict, ec)).await?;
    actix::clock::sleep(Duration::from_millis(100)).await;

    assert!(lbfv_collection_is_sealed(&repositories, &collection).await?);
    Ok(())
}

/// All selected bundles may be ready before the roster arrives: the roster alone must start the
/// verification, because no later collection event is guaranteed.
#[actix::test]
async fn a_roster_that_arrives_after_the_ready_bundles_publishes_the_inputs() -> Result<()> {
    let repositories = Repositories::in_mem();
    let collection = lbfv_collection_with_documents(&repositories, false).await?;
    let mut collecting = PublicKeyAggregatorState::init(
        3,
        1,
        Seed([0; 32]),
        collection
            .committee
            .iter()
            .enumerate()
            .map(|(party_id, address)| (party_id as u64, address.to_string()))
            .collect(),
    );
    for party_id in [0_u64, 1] {
        collecting = PublicKeyAggregation::add_keyshare(
            collecting,
            ArcBytes::from_bytes(&[party_id as u8]),
            collection.committee[party_id as usize].to_string(),
            party_id,
            None,
            None,
        )?;
    }
    let (aggregator, history) =
        lbfv_aggregator(&repositories, &collection, collecting, false, true).await?;
    let actor = aggregator.start();
    actor
        .send(local_event(CommitmentRosterSelected {
            e3_id: collection.e3_id.clone(),
            party_ids: vec![0, 1],
        }))
        .await?;
    actix::clock::sleep(Duration::from_millis(100)).await;

    let events = history.send(GetEvents::<InterfoldEvent>::new()).await?;
    assert!(events.iter().any(|event| matches!(
        event.get_data(),
        InterfoldEventData::AggregationInputsReady(data)
            if data.e3_id == collection.e3_id && data.phase == AggregationPhase::PublicKey
    )));
    Ok(())
}

/// A published key ends DKG expulsion handling: an expulsion during the decryption phase must not
/// fail an E3 whose key is canonical.
#[actix::test]
async fn an_l_bfv_expulsion_after_key_publication_does_not_fail_the_e3() -> Result<()> {
    let repositories = Repositories::in_mem();
    let collection = lbfv_collection_with_documents(&repositories, true).await?;
    let (mut aggregator, history) = lbfv_aggregator(
        &repositories,
        &collection,
        lbfv_verifying_state(&collection, &[0, 1]),
        true,
        true,
    )
    .await?;
    aggregator.observe_stage(&E3Stage::KeyPublished);
    let actor = aggregator.start();
    actor
        .send(local_event(CommitteeMemberExpelled {
            e3_id: collection.e3_id.clone(),
            node: collection.committee[1],
            reason: [7; 32],
            active_count_after: 2,
            party_id: None,
        }))
        .await?;
    actix::clock::sleep(Duration::from_millis(100)).await;

    let persisted = repositories
        .publickey_lbfv_collection(&collection.e3_id)
        .read()
        .await?
        .expect("l-BFV collection");
    assert_eq!(
        persisted.parties[&1].status,
        crate::LbfvPartyContributionStatusV1::Ready
    );
    let events = history.send(GetEvents::<InterfoldEvent>::new()).await?;
    assert!(!events
        .iter()
        .any(|event| matches!(event.get_data(), InterfoldEventData::E3Failed(_))));
    Ok(())
}

#[actix::test]
async fn standby_persists_and_resumes_public_key_work() -> Result<()> {
    let e3_id = E3id::new("42", 1);
    let committee = CiphernodesCommitteeSize::Minimum.values();
    let nodes = (0..committee.n as u64)
        .map(|party_id| (party_id, format!("0x{:040x}", party_id + 1)))
        .collect::<HashMap<_, _>>();
    let state = PublicKeyAggregatorState::init(
        committee.n,
        committee.threshold,
        Seed([0; 32]),
        nodes.clone(),
    );
    let (mut aggregator, history, _) = build_public_key_aggregator(state).await?;
    aggregator.is_aggregator = false;
    let ec = test_ctx(EffectsEnabled::new());
    for (party_id, node) in nodes {
        aggregator.add_keyshare(
            ArcBytes::from_bytes(&[party_id as u8]),
            node,
            party_id,
            Some(c1_proof_with_pk_commitment(&e3_id, [7; 32])),
            &ec,
        )?;
    }
    aggregator.accept_dkg_roster(
        CommitmentRosterSelected {
            e3_id: e3_id.clone(),
            party_ids: vec![0, 1],
        },
        ec.clone(),
    )?;
    assert!(matches!(
        aggregator.state.get(),
        Some(PublicKeyAggregatorState::VerifyingC1 { .. })
    ));
    let ready = next_event(&history).await?;
    assert!(matches!(
        ready.get_data(),
        InterfoldEventData::AggregationInputsReady(data)
            if data.e3_id == e3_id && data.phase == AggregationPhase::PublicKey
    ));
    let events = history.send(GetEvents::<InterfoldEvent>::new()).await?;
    assert!(!events.iter().any(|event| matches!(
        event.get_data(),
        InterfoldEventData::ShareVerificationDispatched(_)
    )));

    aggregator.is_aggregator = true;
    aggregator.resume_in_flight_work(test_ctx(EffectsEnabled::new()))?;
    let event = next_event(&history).await?;
    assert!(matches!(
        event.into_data(),
        InterfoldEventData::ShareVerificationDispatched(data)
            if data.e3_id == e3_id && data.kind == VerificationKind::PkGenerationProofs
    ));
    Ok(())
}

#[actix::test]
async fn collecting_aggregator_accepts_a_roster_replacement_before_c1() -> Result<()> {
    let committee = CiphernodesCommitteeSize::Minimum.values();
    let state = PublicKeyAggregatorState::init(
        committee.n,
        committee.threshold,
        Seed([0; 32]),
        (0..committee.n as u64)
            .map(|party_id| (party_id, format!("0x{:040x}", party_id + 1)))
            .collect(),
    );
    let (mut aggregator, _history, e3_id) = build_public_key_aggregator(state).await?;
    let ec = test_ctx(EffectsEnabled::new());

    aggregator.accept_dkg_roster(
        CommitmentRosterSelected {
            e3_id: e3_id.clone(),
            party_ids: vec![1, 2],
        },
        ec.clone(),
    )?;
    aggregator.accept_dkg_roster(
        CommitmentRosterSelected {
            e3_id,
            party_ids: vec![0, 1],
        },
        ec,
    )?;

    assert_eq!(
        aggregator.recovery.try_get()?.selected_roster,
        Some(BTreeSet::from([0, 1]))
    );
    assert!(matches!(
        aggregator.state.get(),
        Some(PublicKeyAggregatorState::Collecting { .. })
    ));
    Ok(())
}

#[actix::test]
async fn expelling_a_selected_roster_member_fails_the_dkg_immediately() -> Result<()> {
    let selected_node = Address::repeat_byte(0x11);
    let e3_id = E3id::new("42", 1);
    for removal in [
        InterfoldEventData::from(CommitteeMemberExpelled {
            e3_id: e3_id.clone(),
            node: selected_node,
            reason: [0; 32],
            active_count_after: 2,
            party_id: None,
        }),
        InterfoldEventData::from(CommitteeMemberExcluded {
            e3_id: e3_id.clone(),
            node: selected_node,
            proof_type: ProofType::C1PkGeneration,
            party_id: None,
        }),
    ] {
        let committee_addresses = vec![
            selected_node,
            Address::repeat_byte(0x22),
            Address::repeat_byte(0x33),
        ];
        let state = PublicKeyAggregatorState::init(
            3,
            1,
            Seed([0; 32]),
            committee_addresses
                .iter()
                .enumerate()
                .map(|(party_id, node)| (party_id as u64, node.to_string()))
                .collect(),
        );
        let (mut aggregator, history, _) = build_public_key_aggregator(state).await?;
        aggregator
            .recovery
            .try_mutate_without_context(|mut recovery| {
                recovery.selected_roster = Some(BTreeSet::from([0, 1]));
                Ok(recovery)
            })?;
        let bus = aggregator.bus.clone();
        let actor = aggregator.start();
        // A local candidate and another E3's publication do not end this E3's DKG.
        for event in [
            InterfoldEventData::from(PublicKeyAggregated {
                e3_id: e3_id.clone(),
                pubkey: ArcBytes::from_bytes(&[1]),
                nodes: OrderedSet::new(),
                committee_addresses: committee_addresses.clone(),
                honest_committee_addresses: committee_addresses[..2].to_vec(),
                pk_commitment: [0; 32],
                dkg_aggregator_proof: None,
                dkg_attestation_bundle: None,
            }),
            InterfoldEventData::from(e3_events::CommitteePublished {
                e3_id: E3id::new("43", 1),
                nodes: Vec::new(),
                public_key: ArcBytes::from_bytes(&[1]),
                proof: ArcBytes::from_bytes(&[]),
            }),
            InterfoldEventData::from(e3_events::E3StageChanged {
                e3_id: E3id::new("43", 1),
                previous_stage: E3Stage::CommitteeFinalized,
                new_stage: E3Stage::KeyPublished,
            }),
            removal,
        ] {
            actor
                .send(bus.event_from(event, None)?.into_sequenced(0))
                .await?;
        }
        let event = next_event(&history).await?;
        assert!(matches!(
            event.into_data(),
            InterfoldEventData::E3Failed(E3Failed {
                e3_id: failed_e3,
                failed_at_stage: E3Stage::CommitteeFinalized,
                reason: FailureReason::InsufficientCommitteeMembers,
            }) if failed_e3 == e3_id
        ));
    }

    Ok(())
}

#[actix::test]
async fn standby_retains_dkg_fold_for_failover() -> Result<()> {
    let (bus, rng, _seed, params, crp, _errors, _history) =
        get_common_setup(Some(BfvPreset::InsecureThreshold64.into()))?;
    let e3_id = E3id::new("42", 1);
    let fhe = Arc::new(Fhe::new(params, crp, rng));
    let party_id = 2;
    let mut initial_state = generating_c5_state(CorrelationId::new());
    let PublicKeyAggregatorState::GeneratingC5Proof {
        party_nodes,
        honest_party_ids,
        ..
    } = &mut initial_state
    else {
        unreachable!();
    };
    party_nodes.insert(party_id, Address::repeat_byte(0x22).to_string());
    honest_party_ids.insert(party_id);

    let state_store = InMemStore::new(false).start();
    let state_repository = Repository::new(DataStore::from_in_mem(&state_store));
    let state = state_repository.send(Some(initial_state));
    let aggregator = PublicKeyAggregator::new(
        PublicKeyAggregatorParams {
            fhe,
            bus,
            e3_id: e3_id.clone(),
            params_profile: BfvProfile::SsInsecure64,
            committee_size: CiphernodesCommitteeSize::Minimum,
            dkg_fold_attestation_context: None,
            recovery: test_state(PublicKeyAggregatorRecoveryState::default()),
            lbfv_collection: None,
            repositories: Repositories::in_mem(),
            local_party_id: 0,
            lbfv_aggregation: None,
            lbfv_publication: None,
            initial_is_aggregator: false,
            initial_stage: E3Stage::None,
            effects_enabled: true,
        },
        state,
    )
    .start();

    let fold = DKGRecursiveAggregationComplete {
        e3_id,
        party_id,
        aggregated_proof: None,
        fold_attestation: None,
    };
    aggregator
        .send(TypedEvent::new(fold.clone(), test_ctx(fold)))
        .await?;

    let persisted = state_repository
        .read()
        .await?
        .expect("persisted public-key aggregator state");
    let PublicKeyAggregatorState::GeneratingC5Proof {
        dkg_node_proofs, ..
    } = persisted
    else {
        panic!("expected GeneratingC5Proof state");
    };
    assert_eq!(dkg_node_proofs.get(&party_id), Some(&None));
    Ok(())
}

/// A C5 state whose node proofs are all absent, so the C5 proof alone completes the key.
fn c5_state_without_node_proofs() -> PublicKeyAggregatorState {
    let mut state = generating_c5_state(CorrelationId::new());
    if let PublicKeyAggregatorState::GeneratingC5Proof {
        party_nodes,
        honest_party_ids,
        dkg_node_proofs,
        c5_proof_pending,
        last_ec,
        dkg_aggregation_correlation,
        ..
    } = &mut state
    {
        *party_nodes = (0..3)
            .map(|party| (party, format!("0x{:040x}", party + 1)))
            .collect();
        *honest_party_ids = BTreeSet::from([0, 2]);
        *dkg_node_proofs = HashMap::from([(0, None), (2, None)]);
        *dkg_aggregation_correlation = None;
        *last_ec = Some(test_ctx(EffectsEnabled::new()));
        *c5_proof_pending = None;
    }
    state
}

/// A failover demotes the aggregator while it proves C5. Its C5 proof still arrives, and the node
/// publishes the key: the work that it started is not lost.
#[actix::test]
async fn a_demoted_aggregator_publishes_the_key_from_its_c5_proof() -> Result<()> {
    let (mut aggregator, history, e3_id) =
        build_public_key_aggregator(c5_state_without_node_proofs()).await?;
    aggregator.mark_started_as_aggregator(&test_ctx(EffectsEnabled::new()))?;
    let actor = aggregator.start();
    let demotion = AggregatorChanged {
        e3_id: e3_id.clone(),
        active_party_id: Some(1),
        is_aggregator: false,
    };
    actor
        .send(TypedEvent::new(demotion.clone(), test_ctx(demotion)))
        .await?;

    let mut signals = vec![0; 3 * 32];
    signals[64..].copy_from_slice(&[7; 32]);
    let signed = signed_c5_proof(&e3_id, signals);
    actor
        .send(TypedEvent::new(signed.clone(), test_ctx(signed)))
        .await?;

    assert!(
        public_key_aggregated(&history).await?,
        "the demoted aggregator did not publish the key"
    );
    Ok(())
}

/// C5 public signals that prove the aggregation of `keyshares`: their commitments, then the
/// aggregated commitment.
fn c5_signals_for(fhe: &Fhe, keyshares: &[ArcBytes]) -> Result<Vec<u8>> {
    let mut signals = Vec::new();
    for keyshare in keyshares {
        signals.extend(e3_zk_witness::compute_pk_commitment_from_keyshare_bytes(
            keyshare,
            &fhe.params,
            &fhe.crp,
        )?);
    }
    signals.extend([7; 32]);
    Ok(signals)
}

fn signed_c5_proof(e3_id: &E3id, signals: Vec<u8>) -> PkAggregationProofSigned {
    PkAggregationProofSigned {
        e3_id: e3_id.clone(),
        signed_proof: SignedProofPayload {
            payload: ProofPayload {
                e3_id: e3_id.clone(),
                proof_type: ProofType::C5PkAggregation,
                proof: Proof::new(
                    CircuitName::PkAggregation,
                    ArcBytes::from_bytes(&[1]),
                    ArcBytes::from_bytes(&signals),
                ),
            },
            signature: ArcBytes::from_bytes(&[0u8; 65]),
        },
    }
}

/// Wait until the history holds a key publication.
async fn public_key_aggregated(history: &Addr<HistoryCollector<InterfoldEvent>>) -> Result<bool> {
    for _ in 0..100 {
        let events = history.send(GetEvents::<InterfoldEvent>::new()).await?;
        if events
            .iter()
            .any(|event| matches!(event.get_data(), InterfoldEventData::PublicKeyAggregated(_)))
        {
            return Ok(true);
        }
        actix::clock::sleep(std::time::Duration::from_millis(20)).await;
    }
    Ok(false)
}

/// A demoted aggregator that finished the key restarts while the registry writer still publishes
/// the key, and the key is on chain: the node sends its saved publication again.
#[actix::test]
async fn a_demoted_aggregator_sends_its_saved_key_publication_again_after_a_restart() -> Result<()>
{
    let (mut aggregator, history, e3_id) = build_public_key_aggregator(complete_state()).await?;
    let publication = PublicKeyAggregated {
        e3_id: e3_id.clone(),
        pubkey: ArcBytes::from_bytes(&[1, 2, 3]),
        nodes: OrderedSet::new(),
        committee_addresses: Vec::new(),
        honest_committee_addresses: Vec::new(),
        pk_commitment: [7; 32],
        dkg_aggregator_proof: None,
        dkg_attestation_bundle: None,
    };
    aggregator
        .recovery
        .try_mutate_without_context(|mut recovery| {
            recovery.pending_publication = Some(publication.clone());
            Ok(recovery)
        })?;
    aggregator.is_aggregator = false;
    aggregator.observe_stage(&E3Stage::KeyPublished);

    aggregator.resume_in_flight_work(test_ctx(EffectsEnabled::new()))?;

    let event = next_event(&history).await?;
    assert!(matches!(
        event.get_data(),
        InterfoldEventData::PublicKeyAggregated(sent) if sent.pk_commitment == [7; 32]
    ));
    Ok(())
}

/// Once every node assembled the whole key from the chain's chunks, the saved key publication is
/// cleared, and a restart does not send it again. Without that, the restart sends it.
#[actix::test]
async fn a_key_on_chain_clears_the_saved_key_publication() -> Result<()> {
    for on_chain in [false, true] {
        let (mut aggregator, history, e3_id) =
            build_public_key_aggregator(complete_state()).await?;
        aggregator
            .recovery
            .try_mutate_without_context(|mut recovery| {
                recovery.pending_publication = Some(PublicKeyAggregated {
                    e3_id: e3_id.clone(),
                    pubkey: ArcBytes::from_bytes(&[1, 2, 3]),
                    nodes: OrderedSet::new(),
                    committee_addresses: Vec::new(),
                    honest_committee_addresses: Vec::new(),
                    pk_commitment: [7; 32],
                    dkg_aggregator_proof: None,
                    dkg_attestation_bundle: None,
                });
                Ok(recovery)
            })?;
        let bus = aggregator.bus.clone();
        let actor = aggregator.start();
        let published = InterfoldEventData::from(e3_events::CommitteePublished {
            e3_id: e3_id.clone(),
            nodes: Vec::new(),
            public_key: ArcBytes::from_bytes(&[1, 2, 3]),
            proof: ArcBytes::from_bytes(&[]),
        });
        let events = on_chain
            .then_some(published)
            .into_iter()
            .chain([InterfoldEventData::from(EffectsEnabled::new())]);
        for event in events {
            actor
                .send(bus.event_from(event, None)?.into_sequenced(0))
                .await?;
        }
        actix::clock::sleep(std::time::Duration::from_millis(100)).await;
        let sent_again = history
            .send(GetEvents::<InterfoldEvent>::new())
            .await?
            .iter()
            .any(|event| matches!(event.get_data(), InterfoldEventData::PublicKeyAggregated(_)));
        assert_eq!(sent_again, !on_chain, "key on chain: {on_chain}");
    }
    Ok(())
}

#[actix::test]
async fn mock_publication_carries_registry_roster() -> Result<()> {
    let mut state = generating_c5_state(CorrelationId::new());
    let PublicKeyAggregatorState::GeneratingC5Proof {
        party_nodes,
        honest_party_ids,
        dkg_node_proofs,
        c5_proof_pending,
        last_ec,
        dkg_aggregation_correlation,
        ..
    } = &mut state
    else {
        unreachable!()
    };
    *party_nodes = (0..3)
        .map(|party| (party, format!("0x{:040x}", party + 1)))
        .collect();
    *honest_party_ids = BTreeSet::from([0, 2]);
    *dkg_node_proofs = HashMap::from([(0, None), (2, None)]);
    *dkg_aggregation_correlation = None;
    *last_ec = Some(test_ctx(EffectsEnabled::new()));
    let commitment = [7; 32];
    let mut signals = vec![0; 3 * 32];
    signals[64..].copy_from_slice(&commitment);
    *c5_proof_pending = Some(Proof::new(
        CircuitName::PkAggregation,
        ArcBytes::from_bytes(&[1]),
        ArcBytes::from_bytes(&signals),
    ));
    let (mut aggregator, history, _) = build_public_key_aggregator(state).await?;
    aggregator.try_publish_complete()?;
    let event = next_event(&history).await?;
    let InterfoldEventData::PublicKeyAggregated(result) = event.get_data() else {
        panic!("expected key publication");
    };
    let proof = result.dkg_aggregator_proof.as_ref().unwrap();
    let fields: Vec<_> = proof.public_signals.chunks_exact(32).collect();
    assert_eq!(fields.len(), 12, "registry requires 6 + 3H fields");
    assert_eq!(fields[2], &[0; 32]);
    assert_eq!(
        fields[3],
        &alloy::primitives::U256::from(2).to_be_bytes::<32>()
    );
    assert_eq!(fields[11], &commitment);
    assert_eq!(
        result.honest_committee_addresses,
        vec![result.committee_addresses[0], result.committee_addresses[2]]
    );
    Ok(())
}

/// The fold streams the honest parties' proofs in canonical slot order, three slots a step. A
/// step's result advances the fold by the slots that the step took, and the next step verifies
/// that result.
#[actix::test]
async fn the_nodes_fold_takes_three_slots_a_step_and_chains_its_accumulator() -> Result<()> {
    let honest = [0u64, 2, 3, 5, 6];
    let proof = |circuit, tag: u64| {
        Proof::new(
            circuit,
            ArcBytes::from_bytes(&[tag as u8]),
            ArcBytes::from_bytes(&[2]),
        )
    };
    let mut state = generating_c5_state(CorrelationId::new());
    let PublicKeyAggregatorState::GeneratingC5Proof {
        honest_party_ids,
        dkg_node_proofs,
        dkg_aggregation_correlation,
        c5_proof_pending,
        last_ec,
        ..
    } = &mut state
    else {
        unreachable!()
    };
    *honest_party_ids = BTreeSet::from(honest);
    *dkg_node_proofs = honest
        .iter()
        .map(|&party| (party, Some(proof(CircuitName::NodeFold, party))))
        .collect();
    *dkg_aggregation_correlation = None;
    // Without the C5 proof the final aggregation waits, so only the fold runs.
    *c5_proof_pending = None;
    *last_ec = Some(test_ctx(EffectsEnabled::new()));
    let (mut aggregator, history, e3_id) = build_public_key_aggregator(state).await?;

    aggregator.try_dispatch_nodes_fold_step(&test_ctx(EffectsEnabled::new()))?;
    let mut accumulator = None;
    for (slots, parties) in [(vec![0, 1, 2], &honest[..3]), (vec![3, 4], &honest[3..])] {
        let InterfoldEventData::ComputeRequest(ComputeRequest {
            request: e3_events::ComputeRequestKind::Zk(ZkRequest::NodesFoldStep(step)),
            correlation_id,
            ..
        }) = next_event(&history).await?.into_data()
        else {
            panic!("expected a nodes fold step");
        };
        assert_eq!(step.slot_indices, slots);
        assert_eq!(
            step.inner_proofs,
            parties
                .iter()
                .map(|&party| proof(CircuitName::NodeFold, party))
                .collect::<Vec<_>>()
        );
        assert_eq!(step.prior_accumulator, accumulator);
        assert_eq!(step.total_slots, honest.len());

        let result = proof(CircuitName::NodesFold, slots.len() as u64);
        aggregator.handle_compute_response(TypedEvent::new(
            ComputeResponse::zk(
                ZkResponse::NodesFoldStep(e3_events::NodesFoldStepResponse {
                    accumulator_proof: result.clone(),
                }),
                correlation_id,
                e3_id.clone(),
            ),
            test_ctx(EffectsEnabled::new()),
        ))?;
        accumulator = Some(result);
    }

    let Some(PublicKeyAggregatorState::GeneratingC5Proof {
        nodes_fold_accumulator,
        nodes_fold_completed_slots,
        nodes_fold_step_correlation,
        ..
    }) = aggregator.state.get()
    else {
        panic!("expected GeneratingC5Proof state");
    };
    assert_eq!(nodes_fold_completed_slots as usize, honest.len());
    assert_eq!(nodes_fold_accumulator, accumulator);
    assert!(nodes_fold_step_correlation.is_none());
    Ok(())
}

mod attestations;
mod failures;
mod recovery;
mod redrive;
mod replay;

#[actix::test]
async fn secure_16384_never_dispatches_standalone_c1_verification() -> Result<()> {
    use crate::domain::lbfv_contribution_collection::tests::{bundle, fixture};

    let fixture = fixture();
    let (_, _, manifest) = bundle(&fixture, 0);
    let mut collection = fixture.state.clone();
    collection.admit_manifest(&manifest)?;
    let repositories = Repositories::in_mem();
    repositories
        .publickey_lbfv_collection(&collection.e3_id)
        .write_sync(&collection)
        .await?;
    let collection = repositories
        .publickey_lbfv_collection(&collection.e3_id)
        .load()
        .await?;
    let (bus, rng, _seed, params, crp, _errors, history) =
        get_common_setup(Some(BfvPreset::InsecureThreshold64.into()))?;
    let mut aggregator = PublicKeyAggregator::new(
        PublicKeyAggregatorParams {
            fhe: Arc::new(Fhe::new(params, crp, rng)),
            bus,
            e3_id: fixture.state.e3_id.clone(),
            params_profile: BfvProfile::SsSecure16384,
            committee_size: CiphernodesCommitteeSize::Minimum,
            dkg_fold_attestation_context: None,
            recovery: test_state(PublicKeyAggregatorRecoveryState::default()),
            lbfv_collection: Some(collection),
            repositories,
            local_party_id: 0,
            lbfv_aggregation: None,
            lbfv_publication: None,
            initial_is_aggregator: true,
            initial_stage: E3Stage::None,
            effects_enabled: true,
        },
        test_state(PublicKeyAggregatorState::init(
            3,
            1,
            Seed([0; 32]),
            fixture
                .state
                .committee
                .iter()
                .enumerate()
                .map(|(party_id, address)| (party_id as u64, address.to_string()))
                .collect(),
        )),
    );

    let request = ShareVerificationDispatched {
        e3_id: fixture.state.e3_id.clone(),
        kind: VerificationKind::PkGenerationProofs,
        share_proofs: Vec::new(),
        decryption_proofs: Vec::new(),
        pre_dishonest: BTreeSet::new(),
        params_profile: BfvProfile::SsSecure16384,
        committee_size: CiphernodesCommitteeSize::Minimum,
    };
    aggregator.dispatch_c1_verification(request, Vec::new(), test_ctx(EffectsEnabled::new()))?;

    let events = history.send(GetEvents::<InterfoldEvent>::new()).await?;
    assert!(!events.iter().any(|event| matches!(
        event.get_data(),
        InterfoldEventData::ShareVerificationDispatched(dispatch)
            if dispatch.kind == VerificationKind::PkGenerationProofs
    )));
    Ok(())
}

#[actix::test]
async fn secure_16384_publishes_inputs_ready_after_a_durable_quorum() -> Result<()> {
    use crate::domain::lbfv_contribution_collection::tests::{complete_party, fixture};

    let fixture = fixture();
    let pending_collection = fixture.state.clone();
    let mut quorum_collection = pending_collection.clone();
    complete_party(&mut quorum_collection, &fixture, 0);
    complete_party(&mut quorum_collection, &fixture, 2);
    quorum_collection.mark_ready(vec![0, 2])?;
    let submissions = fixture
        .state
        .committee
        .iter()
        .enumerate()
        .filter(|(party_id, _)| *party_id != 1)
        .map(|(party_id, address)| {
            (
                party_id as u64,
                address.to_string(),
                ArcBytes::from_bytes(&[party_id as u8]),
            )
        })
        .collect::<Vec<_>>();
    let (bus, rng, _seed, params, crp, _errors, history) =
        get_common_setup(Some(BfvPreset::InsecureThreshold64.into()))?;
    let mut aggregator = PublicKeyAggregator::new(
        PublicKeyAggregatorParams {
            fhe: Arc::new(Fhe::new(params, crp, rng)),
            bus,
            e3_id: fixture.state.e3_id.clone(),
            params_profile: BfvProfile::SsSecure16384,
            committee_size: CiphernodesCommitteeSize::Minimum,
            dkg_fold_attestation_context: None,
            recovery: test_state(PublicKeyAggregatorRecoveryState::default()),
            lbfv_collection: Some(test_state(pending_collection)),
            repositories: Repositories::in_mem(),
            local_party_id: 0,
            lbfv_aggregation: None,
            lbfv_publication: None,
            initial_is_aggregator: false,
            initial_stage: E3Stage::None,
            effects_enabled: true,
        },
        test_state(PublicKeyAggregatorState::VerifyingC1 {
            c1_proofs: vec![None; submissions.len()],
            submission_order: submissions,
            threshold_m: 1,
            circuit_committee_n: 3,
            circuit_committee_h: 2,
            no_proof_parties: Vec::new(),
            canonical_party_nodes: fixture
                .state
                .committee
                .iter()
                .enumerate()
                .map(|(party_id, address)| (party_id as u64, address.to_string()))
                .collect(),
        }),
    );
    let ec = test_ctx(EffectsEnabled::new());

    aggregator.publish_inputs_ready(ec.clone())?;
    assert!(history
        .send(GetEvents::<InterfoldEvent>::new())
        .await?
        .is_empty());

    aggregator.replace_lbfv_collection(quorum_collection);
    aggregator.publish_inputs_ready(ec)?;
    assert!(matches!(
        next_event(&history).await?.into_data(),
        InterfoldEventData::AggregationInputsReady(data)
            if data.e3_id == fixture.state.e3_id
                && data.phase == AggregationPhase::PublicKey
    ));
    Ok(())
}

#[actix::test]
async fn secure_16384_waits_for_the_selected_roster_before_sealing_a_quorum() -> Result<()> {
    use crate::domain::lbfv_contribution_collection::tests::{complete_party, fixture};

    let fixture = fixture();
    let mut collection = fixture.state.clone();
    complete_party(&mut collection, &fixture, 1);
    complete_party(&mut collection, &fixture, 2);
    let repositories = Repositories::in_mem();
    repositories
        .publickey_lbfv_collection(&collection.e3_id)
        .write_sync(&collection)
        .await?;
    let loaded = repositories
        .publickey_lbfv_collection(&collection.e3_id)
        .load()
        .await?;
    let selected_roster = BTreeSet::from([0, 2]);
    let mut state = PublicKeyAggregatorState::init(
        3,
        1,
        Seed([0; 32]),
        collection
            .committee
            .iter()
            .enumerate()
            .map(|(party_id, address)| (party_id as u64, address.to_string()))
            .collect(),
    );
    for party_id in [2, 1] {
        state = PublicKeyAggregation::add_keyshare(
            state,
            ArcBytes::from_bytes(&[party_id as u8]),
            collection.committee[party_id].to_string(),
            party_id as u64,
            None,
            Some(&selected_roster),
        )?;
    }
    assert!(matches!(state, PublicKeyAggregatorState::Collecting { .. }));

    let (bus, rng, _seed, params, crp, _errors, history) =
        get_common_setup(Some(BfvPreset::InsecureThreshold64.into()))?;
    let actor = PublicKeyAggregator::new(
        PublicKeyAggregatorParams {
            fhe: Arc::new(Fhe::new(params, crp, rng)),
            bus,
            e3_id: collection.e3_id.clone(),
            params_profile: BfvProfile::SsSecure16384,
            committee_size: CiphernodesCommitteeSize::Minimum,
            dkg_fold_attestation_context: None,
            recovery: test_state(PublicKeyAggregatorRecoveryState {
                selected_roster: Some(selected_roster),
                ..Default::default()
            }),
            lbfv_collection: Some(loaded),
            repositories: repositories.clone(),
            local_party_id: 0,
            lbfv_aggregation: None,
            lbfv_publication: None,
            initial_is_aggregator: false,
            initial_stage: E3Stage::None,
            effects_enabled: true,
        },
        test_state(state),
    )
    .start();
    let ec = test_ctx(EffectsEnabled::new());
    actor
        .send(TypedEvent::new(
            AggregatorChanged {
                e3_id: collection.e3_id.clone(),
                active_party_id: Some(0),
                is_aggregator: true,
            },
            ec,
        ))
        .await?;
    actix::clock::sleep(Duration::from_millis(50)).await;

    let persisted = repositories
        .publickey_lbfv_collection(&collection.e3_id)
        .read()
        .await?
        .expect("l-BFV collection");
    assert!(matches!(
        persisted.verification,
        crate::LbfvContributionVerificationStateV1::Collecting
    ));
    assert!(!history
        .send(GetEvents::<InterfoldEvent>::new())
        .await?
        .iter()
        .any(|event| matches!(event.get_data(), InterfoldEventData::E3Failed(_))));
    Ok(())
}

#[actix::test]
async fn restart_validates_documents_durable_lbfv_bundles() -> Result<()> {
    use crate::domain::lbfv_contribution_collection::tests::{bundle, fixture};

    let fixture = fixture();
    let (public_key, rlk, manifest) = bundle(&fixture, 0);
    let repositories = Repositories::in_mem();
    repositories
        .publickey_lbfv_collection(&fixture.state.e3_id)
        .write_sync(&fixture.state)
        .await?;
    let state = repositories
        .persist_publickey_lbfv_manifest(&fixture.state, &manifest)
        .await?;
    let state = repositories
        .persist_publickey_lbfv_document(&state, &public_key)
        .await?;
    let state = repositories
        .persist_publickey_lbfv_document(&state, &rlk)
        .await?;
    assert_eq!(
        state.parties[&0].status,
        crate::LbfvPartyContributionStatusV1::DocumentsDurable
    );
    let loaded = repositories
        .publickey_lbfv_collection(&state.e3_id)
        .load()
        .await?;
    let (bus, rng, _seed, params, crp, _errors, _history) =
        get_common_setup(Some(BfvPreset::InsecureThreshold64.into()))?;
    let actor = PublicKeyAggregator::new(
        PublicKeyAggregatorParams {
            fhe: Arc::new(Fhe::new(params, crp, rng)),
            bus,
            e3_id: state.e3_id.clone(),
            params_profile: BfvProfile::SsSecure16384,
            committee_size: CiphernodesCommitteeSize::Minimum,
            dkg_fold_attestation_context: None,
            recovery: test_state(PublicKeyAggregatorRecoveryState::default()),
            lbfv_collection: Some(loaded),
            repositories: repositories.clone(),
            local_party_id: 0,
            lbfv_aggregation: None,
            lbfv_publication: None,
            initial_is_aggregator: false,
            initial_stage: E3Stage::None,
            effects_enabled: false,
        },
        test_state(PublicKeyAggregatorState::VerifyingC1 {
            submission_order: vec![(
                0,
                state.committee[0].to_string(),
                ArcBytes::from_bytes(&[0]),
            )],
            threshold_m: 1,
            circuit_committee_n: 3,
            circuit_committee_h: 2,
            c1_proofs: vec![None],
            no_proof_parties: Vec::new(),
            canonical_party_nodes: state
                .committee
                .iter()
                .enumerate()
                .map(|(party_id, address)| (party_id as u64, address.to_string()))
                .collect(),
        }),
    )
    .start();
    let ec = test_ctx(EffectsEnabled::new());
    actor
        .send(
            e3_events::InterfoldEvent::<e3_events::Unsequenced>::new_with_timestamp(
                EffectsEnabled::new().into(),
                Some(ec.clone()),
                ec.ts(),
                ec.block(),
                e3_events::EventSource::Local,
            )
            .into_sequenced(ec.seq()),
        )
        .await?;
    actor
        .send(TypedEvent::new(
            AggregatorChanged {
                e3_id: state.e3_id.clone(),
                active_party_id: None,
                is_aggregator: false,
            },
            ec,
        ))
        .await?;

    assert_eq!(
        repositories
            .publickey_lbfv_collection(&state.e3_id)
            .read()
            .await?
            .expect("l-BFV collection")
            .parties[&0]
            .status,
        crate::LbfvPartyContributionStatusV1::InvalidData
    );
    Ok(())
}

#[actix::test]
async fn restart_redrives_due_lbfv_fetches() -> Result<()> {
    use crate::domain::lbfv_contribution_collection::tests::{bundle, fixture};

    let fixture = fixture();
    let (_, _, manifest) = bundle(&fixture, 0);
    let mut state = fixture.state.clone();
    state.admit_manifest(&manifest)?;
    let repositories = Repositories::in_mem();
    repositories
        .publickey_lbfv_collection(&state.e3_id)
        .write_sync(&state)
        .await?;
    let loaded = repositories
        .publickey_lbfv_collection(&state.e3_id)
        .load()
        .await?;
    let (bus, rng, _seed, params, crp, _errors, history) =
        get_common_setup(Some(BfvPreset::InsecureThreshold64.into()))?;
    let aggregator = PublicKeyAggregator::new(
        PublicKeyAggregatorParams {
            fhe: Arc::new(Fhe::new(params, crp, rng)),
            bus,
            e3_id: state.e3_id.clone(),
            params_profile: BfvProfile::SsSecure16384,
            committee_size: CiphernodesCommitteeSize::Minimum,
            dkg_fold_attestation_context: None,
            recovery: test_state(PublicKeyAggregatorRecoveryState::default()),
            lbfv_collection: Some(loaded),
            repositories,
            local_party_id: 0,
            lbfv_aggregation: None,
            lbfv_publication: None,
            initial_is_aggregator: false,
            initial_stage: E3Stage::None,
            effects_enabled: true,
        },
        test_state(PublicKeyAggregatorState::init(
            3,
            1,
            Seed([0; 32]),
            HashMap::new(),
        )),
    );

    aggregator.publish_due_lbfv_fetches(0, test_ctx(EffectsEnabled::new()))?;

    let first = next_event(&history).await?.into_data();
    let second = next_event(&history).await?.into_data();
    assert!(matches!(
        first,
        InterfoldEventData::LbfvKeyShareDocumentFetchRequested(_)
    ));
    assert!(matches!(
        second,
        InterfoldEventData::LbfvKeyShareDocumentFetchRequested(_)
    ));
    Ok(())
}

#[actix::test]
async fn lbfv_retry_timer_dispatches_without_another_event() -> Result<()> {
    use crate::domain::lbfv_contribution_collection::tests::{bundle, failure, fixture};

    let fixture = fixture();
    let (_, _, manifest) = bundle(&fixture, 0);
    let mut state = fixture.state.clone();
    state.admit_manifest(&manifest)?;
    let retry_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        .saturating_add(1);
    for role in [
        LbfvKeyShareDocumentRole::PublicKey,
        LbfvKeyShareDocumentRole::RelinearizationKey,
    ] {
        let unavailable = failure(
            &state,
            0,
            role,
            1,
            LbfvKeyShareDocumentFetchFailureClass::Unavailable,
            Some(retry_at),
        );
        state.record_fetch_failure(&unavailable)?;
    }
    let repositories = Repositories::in_mem();
    repositories
        .publickey_lbfv_collection(&state.e3_id)
        .write_sync(&state)
        .await?;
    let loaded = repositories
        .publickey_lbfv_collection(&state.e3_id)
        .load()
        .await?;
    let (bus, rng, _seed, params, crp, _errors, history) =
        get_common_setup(Some(BfvPreset::InsecureThreshold64.into()))?;
    let actor = PublicKeyAggregator::new(
        PublicKeyAggregatorParams {
            fhe: Arc::new(Fhe::new(params, crp, rng)),
            bus,
            e3_id: state.e3_id.clone(),
            params_profile: BfvProfile::SsSecure16384,
            committee_size: CiphernodesCommitteeSize::Minimum,
            dkg_fold_attestation_context: None,
            recovery: test_state(PublicKeyAggregatorRecoveryState::default()),
            lbfv_collection: Some(loaded),
            repositories,
            local_party_id: 0,
            lbfv_aggregation: None,
            lbfv_publication: None,
            initial_is_aggregator: false,
            initial_stage: E3Stage::None,
            effects_enabled: false,
        },
        test_state(PublicKeyAggregatorState::init(
            3,
            1,
            Seed([0; 32]),
            HashMap::new(),
        )),
    )
    .start();
    let ec = test_ctx(EffectsEnabled::new());
    actor
        .send(
            e3_events::InterfoldEvent::<e3_events::Unsequenced>::new_with_timestamp(
                EffectsEnabled::new().into(),
                Some(ec.clone()),
                ec.ts(),
                ec.block(),
                e3_events::EventSource::Local,
            )
            .into_sequenced(ec.seq()),
        )
        .await?;

    actix::clock::sleep(Duration::from_millis(1_200)).await;

    for _ in 0..2 {
        assert!(matches!(
            next_event(&history).await?.into_data(),
            InterfoldEventData::LbfvKeyShareDocumentFetchRequested(request)
                if request.request().attempt == 2
        ));
    }
    Ok(())
}

/// The timer that fires for the earliest deadline arms the next one: a later deadline does not
/// wait for another collection event.
#[actix::test]
async fn lbfv_retry_timer_arms_the_next_deadline_after_it_fires() -> Result<()> {
    use crate::domain::lbfv_contribution_collection::tests::{bundle, failure, fixture};

    let fixture = fixture();
    let (_, _, manifest) = bundle(&fixture, 0);
    let mut state = fixture.state.clone();
    state.admit_manifest(&manifest)?;
    const BASE: u64 = 1_000;
    tokio::time::pause();
    for (role, retry_at) in [
        (LbfvKeyShareDocumentRole::PublicKey, BASE + 10),
        (LbfvKeyShareDocumentRole::RelinearizationKey, BASE + 20),
    ] {
        let unavailable = failure(
            &state,
            0,
            role,
            1,
            LbfvKeyShareDocumentFetchFailureClass::Unavailable,
            Some(retry_at),
        );
        state.record_fetch_failure(&unavailable)?;
    }
    let repositories = Repositories::in_mem();
    repositories
        .publickey_lbfv_collection(&state.e3_id)
        .write_sync(&state)
        .await?;
    let loaded = repositories
        .publickey_lbfv_collection(&state.e3_id)
        .load()
        .await?;
    let (bus, rng, _seed, params, crp, _errors, history) =
        get_common_setup(Some(BfvPreset::InsecureThreshold64.into()))?;
    let actor = PublicKeyAggregator::new_with_lbfv_retry_clock(
        PublicKeyAggregatorParams {
            fhe: Arc::new(Fhe::new(params, crp, rng)),
            bus,
            e3_id: state.e3_id.clone(),
            params_profile: BfvProfile::SsSecure16384,
            committee_size: CiphernodesCommitteeSize::Minimum,
            dkg_fold_attestation_context: None,
            recovery: test_state(PublicKeyAggregatorRecoveryState::default()),
            lbfv_collection: Some(loaded),
            repositories,
            local_party_id: 0,
            lbfv_aggregation: None,
            lbfv_publication: None,
            initial_is_aggregator: false,
            initial_stage: E3Stage::None,
            effects_enabled: false,
        },
        test_state(PublicKeyAggregatorState::init(
            3,
            1,
            Seed([0; 32]),
            HashMap::new(),
        )),
        Arc::new(PausedClock {
            start: tokio::time::Instant::now(),
            base: BASE,
        }),
    )
    .start();
    let roles = || async {
        Ok::<_, anyhow::Error>(
            history
                .send(GetEvents::<InterfoldEvent>::new())
                .await?
                .iter()
                .filter_map(|event| match event.get_data() {
                    InterfoldEventData::LbfvKeyShareDocumentFetchRequested(request) => {
                        Some(request.request().role)
                    }
                    _ => None,
                })
                .collect::<Vec<_>>(),
        )
    };

    // Neither deadline is due: the initial scan publishes nothing.
    actor.send(local_event(EffectsEnabled::new())).await?;
    assert!(roles().await?.is_empty());

    // The timer fires for the first deadline only.
    tokio::time::advance(Duration::from_secs(10)).await;
    actix::clock::sleep(Duration::from_millis(50)).await;
    assert_eq!(roles().await?, vec![LbfvKeyShareDocumentRole::PublicKey]);

    // The timer that fired armed the second deadline.
    tokio::time::advance(Duration::from_secs(10)).await;
    actix::clock::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        roles().await?,
        vec![
            LbfvKeyShareDocumentRole::PublicKey,
            LbfvKeyShareDocumentRole::RelinearizationKey
        ]
    );
    Ok(())
}

/// Unix time that moves with the (paused) runtime clock.
struct PausedClock {
    start: tokio::time::Instant,
    base: u64,
}

impl LbfvRetryClock for PausedClock {
    fn now_unix_secs(&self) -> u64 {
        self.base + self.start.elapsed().as_secs()
    }
}

/// Reads one second before the retry on its first call and at the retry afterwards.
struct RetryDueBetweenReads {
    retry_at: u64,
    reads: std::sync::atomic::AtomicU32,
}

impl LbfvRetryClock for RetryDueBetweenReads {
    fn now_unix_secs(&self) -> u64 {
        match self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst) {
            0 => self.retry_at - 1,
            _ => self.retry_at,
        }
    }
}

#[actix::test]
async fn lbfv_retry_that_falls_due_during_scheduling_is_not_lost() -> Result<()> {
    use crate::domain::lbfv_contribution_collection::tests::{bundle, failure, fixture};

    let fixture = fixture();
    let (_, _, manifest) = bundle(&fixture, 0);
    let mut state = fixture.state.clone();
    state.admit_manifest(&manifest)?;
    let retry_at = 1_000;
    for role in [
        LbfvKeyShareDocumentRole::PublicKey,
        LbfvKeyShareDocumentRole::RelinearizationKey,
    ] {
        let unavailable = failure(
            &state,
            0,
            role,
            1,
            LbfvKeyShareDocumentFetchFailureClass::Unavailable,
            Some(retry_at),
        );
        state.record_fetch_failure(&unavailable)?;
    }
    let repositories = Repositories::in_mem();
    repositories
        .publickey_lbfv_collection(&state.e3_id)
        .write_sync(&state)
        .await?;
    let loaded = repositories
        .publickey_lbfv_collection(&state.e3_id)
        .load()
        .await?;
    let (bus, rng, _seed, params, crp, _errors, history) =
        get_common_setup(Some(BfvPreset::InsecureThreshold64.into()))?;
    let actor = PublicKeyAggregator::new_with_lbfv_retry_clock(
        PublicKeyAggregatorParams {
            fhe: Arc::new(Fhe::new(params, crp, rng)),
            bus,
            e3_id: state.e3_id.clone(),
            params_profile: BfvProfile::SsSecure16384,
            committee_size: CiphernodesCommitteeSize::Minimum,
            dkg_fold_attestation_context: None,
            recovery: test_state(PublicKeyAggregatorRecoveryState::default()),
            lbfv_collection: Some(loaded),
            repositories,
            local_party_id: 0,
            lbfv_aggregation: None,
            lbfv_publication: None,
            initial_is_aggregator: false,
            initial_stage: E3Stage::None,
            effects_enabled: false,
        },
        test_state(PublicKeyAggregatorState::init(
            3,
            1,
            Seed([0; 32]),
            HashMap::new(),
        )),
        Arc::new(RetryDueBetweenReads {
            retry_at,
            reads: Default::default(),
        }),
    )
    .start();
    let ec = test_ctx(EffectsEnabled::new());
    actor
        .send(
            e3_events::InterfoldEvent::<e3_events::Unsequenced>::new_with_timestamp(
                EffectsEnabled::new().into(),
                Some(ec.clone()),
                ec.ts(),
                ec.block(),
                e3_events::EventSource::Local,
            )
            .into_sequenced(ec.seq()),
        )
        .await?;

    // The scan saw the retry as not yet due. The timer must still fire for it.
    actix::clock::sleep(Duration::from_millis(1_200)).await;

    for _ in 0..2 {
        assert!(matches!(
            next_event(&history).await?.into_data(),
            InterfoldEventData::LbfvKeyShareDocumentFetchRequested(request)
                if request.request().attempt == 2
        ));
    }
    Ok(())
}

#[actix::test]
async fn lbfv_expulsion_durably_invalidates_an_in_flight_dispatch() -> Result<()> {
    use crate::domain::lbfv_contribution_collection::tests::{complete_party, fixture};

    let fixture = fixture();
    let mut collection = fixture.state.clone();
    for party_id in 0..3 {
        complete_party(&mut collection, &fixture, party_id);
    }
    collection.mark_ready(vec![0, 1])?;
    collection.mark_verification_dispatched()?;
    let repositories = Repositories::in_mem();
    repositories
        .publickey_lbfv_collection(&collection.e3_id)
        .write_sync(&collection)
        .await?;
    let loaded = repositories
        .publickey_lbfv_collection(&collection.e3_id)
        .load()
        .await?;
    let (bus, rng, _seed, params, crp, _errors, _history) =
        get_common_setup(Some(BfvPreset::InsecureThreshold64.into()))?;
    let submissions = fixture
        .state
        .committee
        .iter()
        .enumerate()
        .filter(|(party_id, _)| *party_id != 2)
        .map(|(party_id, address)| {
            (
                party_id as u64,
                address.to_string(),
                ArcBytes::from_bytes(&[party_id as u8]),
            )
        })
        .collect::<Vec<_>>();
    let actor = PublicKeyAggregator::new(
        PublicKeyAggregatorParams {
            fhe: Arc::new(Fhe::new(params, crp, rng)),
            bus,
            e3_id: collection.e3_id.clone(),
            params_profile: BfvProfile::SsSecure16384,
            committee_size: CiphernodesCommitteeSize::Minimum,
            dkg_fold_attestation_context: None,
            recovery: test_state(PublicKeyAggregatorRecoveryState::default()),
            lbfv_collection: Some(loaded),
            repositories: repositories.clone(),
            local_party_id: 0,
            lbfv_aggregation: None,
            lbfv_publication: None,
            initial_is_aggregator: false,
            initial_stage: E3Stage::None,
            effects_enabled: false,
        },
        test_state(PublicKeyAggregatorState::VerifyingC1 {
            c1_proofs: vec![None; submissions.len()],
            submission_order: submissions,
            threshold_m: 1,
            circuit_committee_n: 3,
            circuit_committee_h: 2,
            no_proof_parties: Vec::new(),
            canonical_party_nodes: fixture
                .state
                .committee
                .iter()
                .enumerate()
                .map(|(party_id, address)| (party_id as u64, address.to_string()))
                .collect(),
        }),
    )
    .start();
    let ec = test_ctx(EffectsEnabled::new());
    actor
        .send(
            e3_events::InterfoldEvent::<e3_events::Unsequenced>::new_with_timestamp(
                CommitteeMemberExpelled {
                    e3_id: collection.e3_id.clone(),
                    node: collection.committee[1],
                    reason: [7; 32],
                    active_count_after: 2,
                    party_id: None,
                }
                .into(),
                Some(ec.clone()),
                ec.ts(),
                ec.block(),
                e3_events::EventSource::Local,
            )
            .into_sequenced(ec.seq()),
        )
        .await?;
    actor
        .send(TypedEvent::new(
            AggregatorChanged {
                e3_id: collection.e3_id.clone(),
                active_party_id: None,
                is_aggregator: false,
            },
            ec,
        ))
        .await?;

    let persisted = repositories
        .publickey_lbfv_collection(&collection.e3_id)
        .read()
        .await?
        .expect("l-BFV collection");
    assert_eq!(
        persisted.parties[&1].status,
        crate::LbfvPartyContributionStatusV1::Excluded
    );
    // Only the two selected parties submitted: losing one of them leaves no quorum, and the
    // dispatch is invalidated.
    assert!(matches!(
        persisted.verification,
        crate::LbfvContributionVerificationStateV1::Collecting
    ));
    Ok(())
}

#[actix::test]
async fn lbfv_stale_verification_completion_is_ignored() -> Result<()> {
    use crate::domain::lbfv_contribution_collection::tests::{complete_party, fixture};

    let fixture = fixture();
    let mut collection = fixture.state.clone();
    for party_id in 0..3 {
        complete_party(&mut collection, &fixture, party_id);
    }
    collection.mark_ready(vec![0, 1])?;
    collection.mark_verification_dispatched()?;
    let repositories = Repositories::in_mem();
    repositories
        .publickey_lbfv_collection(&collection.e3_id)
        .write_sync(&collection)
        .await?;
    let loaded = repositories
        .publickey_lbfv_collection(&collection.e3_id)
        .load()
        .await?;
    let submissions = collection
        .committee
        .iter()
        .enumerate()
        .filter(|(party_id, _)| *party_id != 2)
        .map(|(party_id, address)| {
            (
                party_id as u64,
                address.to_string(),
                ArcBytes::from_bytes(&[party_id as u8]),
            )
        })
        .collect::<Vec<_>>();
    let (bus, rng, _seed, params, crp, _errors, _history) =
        get_common_setup(Some(BfvPreset::InsecureThreshold64.into()))?;
    let actor = PublicKeyAggregator::new(
        PublicKeyAggregatorParams {
            fhe: Arc::new(Fhe::new(params, crp, rng)),
            bus,
            e3_id: collection.e3_id.clone(),
            params_profile: BfvProfile::SsSecure16384,
            committee_size: CiphernodesCommitteeSize::Minimum,
            dkg_fold_attestation_context: None,
            recovery: test_state(PublicKeyAggregatorRecoveryState::default()),
            lbfv_collection: Some(loaded),
            repositories: repositories.clone(),
            local_party_id: 0,
            lbfv_aggregation: None,
            lbfv_publication: None,
            initial_is_aggregator: true,
            initial_stage: E3Stage::None,
            effects_enabled: true,
        },
        test_state(PublicKeyAggregatorState::VerifyingC1 {
            c1_proofs: vec![None; submissions.len()],
            submission_order: submissions,
            threshold_m: 1,
            circuit_committee_n: 3,
            circuit_committee_h: 2,
            no_proof_parties: Vec::new(),
            canonical_party_nodes: collection
                .committee
                .iter()
                .enumerate()
                .map(|(party_id, address)| (party_id as u64, address.to_string()))
                .collect(),
        }),
    )
    .start();
    let completion = LbfvShareVerificationComplete {
        e3_id: collection.e3_id.clone(),
        kind: VerificationKind::LbfvGenerationProofs,
        verification_id: Some(B256::repeat_byte(0xff)),
        dishonest_parties: BTreeSet::new(),
    };
    let ec = test_ctx(completion.clone());
    actor.send(TypedEvent::new(completion, ec.clone())).await?;
    actor
        .send(TypedEvent::new(
            AggregatorChanged {
                e3_id: collection.e3_id.clone(),
                active_party_id: Some(0),
                is_aggregator: true,
            },
            ec,
        ))
        .await?;

    assert!(matches!(
        repositories
            .publickey_lbfv_collection(&collection.e3_id)
            .read()
            .await?
            .expect("l-BFV collection")
            .verification,
        crate::LbfvContributionVerificationStateV1::Dispatched { .. }
    ));
    Ok(())
}

#[actix::test]
async fn sealed_sidecar_recovery_applies_the_exact_accepted_set() -> Result<()> {
    use crate::domain::lbfv_contribution_collection::tests::{
        accepted_commitments, bundle, complete_party, fixture,
    };
    use fhe::{bfv::SecretKey, mbfv::PublicKeyShare};
    use fhe_traits::Serialize;

    let fixture = fixture();
    let mut collection = fixture.state.clone();
    for party_id in 0..3 {
        complete_party(&mut collection, &fixture, party_id);
    }
    collection.mark_ready(vec![0, 2])?;
    collection.mark_verification_dispatched()?;
    collection.seal(vec![accepted_commitments(0), accepted_commitments(2)])?;
    let repositories = Repositories::in_mem();
    repositories
        .publickey_lbfv_collection(&collection.e3_id)
        .write_sync(&collection)
        .await?;
    for party_id in [0, 2] {
        let (public_key, rlk, _) = bundle(&fixture, party_id);
        repositories
            .publickey_lbfv_document(&collection.e3_id, &public_key.content_hash)
            .write_sync(&public_key.document)
            .await?;
        repositories
            .publickey_lbfv_document(&collection.e3_id, &rlk.content_hash)
            .write_sync(&rlk.document)
            .await?;
    }
    let loaded = repositories
        .publickey_lbfv_collection(&collection.e3_id)
        .load()
        .await?;
    let (bus, rng, _seed, params, crp, _errors, history) =
        get_common_setup(Some(BfvPreset::InsecureThreshold64.into()))?;
    let fhe = Arc::new(Fhe::new(params, crp, rng));
    let mut random = rand::rng();
    let mut submissions = Vec::new();
    let mut c1_proofs = Vec::new();
    let mut canonical_party_nodes = HashMap::new();
    for (party_id, address) in fixture.state.committee.iter().enumerate() {
        canonical_party_nodes.insert(party_id as u64, address.to_string());
        // Only the H selected parties submitted a keyshare.
        if party_id == 1 {
            continue;
        }
        let secret = SecretKey::random(&fhe.params, &mut random);
        let share = PublicKeyShare::new(&secret, fhe.crp.clone(), &mut random)?;
        let bytes = ArcBytes::from_bytes(&share.to_bytes());
        submissions.push((party_id as u64, address.to_string(), bytes));
        c1_proofs.push(None);
    }
    let aggregator = PublicKeyAggregator::new(
        PublicKeyAggregatorParams {
            fhe,
            bus,
            e3_id: collection.e3_id.clone(),
            params_profile: BfvProfile::SsSecure16384,
            committee_size: CiphernodesCommitteeSize::Minimum,
            dkg_fold_attestation_context: None,
            recovery: test_state(PublicKeyAggregatorRecoveryState::default()),
            lbfv_collection: Some(loaded),
            repositories: repositories.clone(),
            local_party_id: 0,
            lbfv_aggregation: None,
            lbfv_publication: None,
            initial_is_aggregator: true,
            initial_stage: E3Stage::None,
            effects_enabled: false,
        },
        test_state(PublicKeyAggregatorState::VerifyingC1 {
            submission_order: submissions,
            threshold_m: 1,
            circuit_committee_n: 3,
            circuit_committee_h: 2,
            c1_proofs,
            no_proof_parties: Vec::new(),
            canonical_party_nodes,
        }),
    )
    .start();
    let ec = test_ctx(EffectsEnabled::new());
    aggregator
        .send(
            e3_events::InterfoldEvent::<e3_events::Unsequenced>::new_with_timestamp(
                EffectsEnabled::new().into(),
                Some(ec.clone()),
                ec.ts(),
                ec.block(),
                e3_events::EventSource::Local,
            )
            .into_sequenced(ec.seq()),
        )
        .await?;
    aggregator
        .send(TypedEvent::new(
            AggregatorChanged {
                e3_id: collection.e3_id.clone(),
                active_party_id: Some(0),
                is_aggregator: true,
            },
            ec,
        ))
        .await?;

    assert!(matches!(
        repositories.publickey(&collection.e3_id).read().await?,
        Some(PublicKeyAggregatorState::GeneratingC5Proof {
            honest_party_ids,
            dishonest_parties,
            ..
        }) if honest_party_ids == BTreeSet::from([0, 2]) && dishonest_parties.is_empty()
    ));
    // The l-BFV path proves no C5.
    let events = history.send(GetEvents::<InterfoldEvent>::new()).await?;
    assert!(!events.iter().any(|event| matches!(
        event.get_data(),
        InterfoldEventData::PkAggregationProofPending(_)
    )));
    Ok(())
}

/// Fails `failures` flushes in a row, after `after` more succeed.
struct FlushFault {
    after: Option<u32>,
    failures: u32,
}

impl Actor for FlushFault {
    type Context = Context<Self>;
}

impl Handler<e3_events::Flush> for FlushFault {
    type Result = Result<()>;

    fn handle(&mut self, _: e3_events::Flush, _: &mut Self::Context) -> Self::Result {
        match self.after {
            Some(0) => {
                self.failures -= 1;
                if self.failures == 0 {
                    self.after = None;
                }
                anyhow::bail!("injected flush failure")
            }
            Some(remaining) => {
                self.after = Some(remaining - 1);
                Ok(())
            }
            None => Ok(()),
        }
    }
}

#[derive(Message)]
#[rtype(result = "()")]
struct FailFlushAfter(u32);

impl Handler<FailFlushAfter> for FlushFault {
    type Result = ();

    fn handle(&mut self, msg: FailFlushAfter, _: &mut Self::Context) {
        self.after = Some(msg.0);
        self.failures = 1;
    }
}

#[derive(Message)]
#[rtype(result = "()")]
struct FailFlushesAfter {
    after: u32,
    failures: u32,
}

impl Handler<FailFlushesAfter> for FlushFault {
    type Result = ();

    fn handle(&mut self, msg: FailFlushesAfter, _: &mut Self::Context) {
        self.after = Some(msg.after);
        self.failures = msg.failures;
    }
}

fn repositories_with_flush_fault() -> (Repositories, Addr<FlushFault>) {
    let fault = FlushFault {
        after: None,
        failures: 0,
    }
    .start();
    let store = DataStore::from_in_mem(&InMemStore::new(false).start())
        .with_flush_recipient(fault.clone().recipient());
    (Repositories::new(store), fault)
}

/// An insert that reaches the store but fails its flush leaves the store ahead of the actor. The
/// actor reloads the stored collection instead of rejecting every later transition against it.
#[actix::test]
async fn lbfv_collection_recovers_when_a_manifest_write_lands_but_fails_to_flush() -> Result<()> {
    use crate::domain::lbfv_contribution_collection::tests::{bundle, fixture};

    let fixture = fixture();
    let (public_key, rlk, manifest) = bundle(&fixture, 0);
    let (repositories, fault) = repositories_with_flush_fault();
    repositories
        .publickey_lbfv_collection(&fixture.state.e3_id)
        .write_sync(&fixture.state)
        .await?;
    let (aggregator, _history) = lbfv_aggregator(
        &repositories,
        &fixture.state,
        PublicKeyAggregatorState::init(3, 1, Seed([0; 32]), HashMap::new()),
        false,
        false,
    )
    .await?;
    let actor = aggregator.start();
    let ec = test_ctx(EffectsEnabled::new());

    fault.send(FailFlushAfter(0)).await?;
    actor
        .send(TypedEvent::new(
            e3_events::LbfvKeyShareManifestPublished { manifest },
            ec.clone(),
        ))
        .await?;
    let (pk_result, rlk_result) = futures::join!(
        actor.send(TypedEvent::new(public_key, ec.clone())),
        actor.send(TypedEvent::new(rlk, ec))
    );
    pk_result?;
    rlk_result?;
    actix::clock::sleep(Duration::from_millis(100)).await;

    let stored = repositories
        .publickey_lbfv_collection(&fixture.state.e3_id)
        .read()
        .await?
        .expect("collection sidecar");
    assert_eq!(
        stored.parties[&0].status,
        crate::LbfvPartyContributionStatusV1::DocumentsDurable
    );
    Ok(())
}

/// The document write is durable and the validation step after it fails: the actor keeps the
/// stored collection, so a later admission passes the repository's equality check.
#[actix::test]
async fn lbfv_collection_keeps_a_durable_document_write_when_validation_then_fails() -> Result<()> {
    use crate::domain::lbfv_contribution_collection::tests::{bundle, fixture};

    let fixture = fixture();
    let (public_key, rlk, manifest) = bundle(&fixture, 0);
    let (_, _, second_manifest) = bundle(&fixture, 1);
    let (repositories, fault) = repositories_with_flush_fault();
    repositories
        .publickey_lbfv_collection(&fixture.state.e3_id)
        .write_sync(&fixture.state)
        .await?;
    let (aggregator, _history) = lbfv_aggregator(
        &repositories,
        &fixture.state,
        lbfv_verifying_state(&fixture.state, &[0, 1]),
        false,
        false,
    )
    .await?;
    let actor = aggregator.start();
    let ec = test_ctx(EffectsEnabled::new());
    actor
        .send(TypedEvent::new(
            e3_events::LbfvKeyShareManifestPublished { manifest },
            ec.clone(),
        ))
        .await?;
    actor.send(TypedEvent::new(public_key, ec.clone())).await?;
    // The next flushes: the relinearization artifact, its document slot, then the validation of
    // the party whose bundle is now complete, which fails.
    fault.send(FailFlushAfter(2)).await?;
    actor.send(TypedEvent::new(rlk, ec.clone())).await?;
    actor
        .send(TypedEvent::new(
            e3_events::LbfvKeyShareManifestPublished {
                manifest: second_manifest,
            },
            ec,
        ))
        .await?;
    actix::clock::sleep(Duration::from_millis(100)).await;

    let stored = repositories
        .publickey_lbfv_collection(&fixture.state.e3_id)
        .read()
        .await?
        .expect("collection sidecar");
    assert!(stored.parties[&1].manifest.is_some());
    Ok(())
}

/// The seal is durable and a later step fails: the retry finishes from the sealed collection and
/// does not seal a second time.
#[actix::test]
async fn an_l_bfv_verdict_resumes_from_the_durable_seal_after_a_later_step_fails() -> Result<()> {
    let (repositories, fault) = repositories_with_flush_fault();
    let collection = lbfv_collection_with_documents(&repositories, true).await?;
    let (aggregator, history) = lbfv_aggregator(
        &repositories,
        &collection,
        lbfv_verifying_state(&collection, &[0, 1]),
        true,
        false,
    )
    .await?;
    let actor = aggregator.start();
    let verdict = lbfv_verdict(&collection)?;
    let ec = test_ctx(verdict.clone());
    actor.send(TypedEvent::new(verdict, ec)).await?;

    // The seal and the aggregation sidecar flush, then the generation plan fails to flush.
    fault.send(FailFlushAfter(2)).await?;
    actor.send(local_event(EffectsEnabled::new())).await?;
    actix::clock::sleep(Duration::from_millis(200)).await;

    assert!(lbfv_collection_is_sealed(&repositories, &collection).await?);
    assert!(matches!(
        repositories.publickey(&collection.e3_id).read().await?,
        Some(PublicKeyAggregatorState::GeneratingC5Proof { honest_party_ids, .. })
            if honest_party_ids == BTreeSet::from([0, 1])
    ));
    // The stored plan alone does not show that the actor went on: the row requests do.
    let events = history.send(GetEvents::<InterfoldEvent>::new()).await?;
    assert!(events.iter().any(|event| matches!(
        event.get_data(),
        InterfoldEventData::ComputeRequest(request)
            if matches!(request.request, e3_events::ComputeRequestKind::Zk(ZkRequest::LbfvPkAggregation(_)))
    )));
    Ok(())
}

/// Applying a durable sealed collection fails, and no event follows to resume it: the actor stays
/// in `VerifyingC1`. The redrive tick applies the sealed collection again.
#[actix::test]
async fn an_l_bfv_sealed_collection_is_applied_again_after_a_failure() -> Result<()> {
    use crate::domain::lbfv_contribution_collection::tests::accepted_commitments;

    tokio::time::pause();
    let (repositories, fault) = repositories_with_flush_fault();
    let mut collection = lbfv_collection_with_documents(&repositories, true).await?;
    collection.seal(vec![accepted_commitments(0), accepted_commitments(1)])?;
    repositories
        .publickey_lbfv_collection(&collection.e3_id)
        .write_sync(&collection)
        .await?;
    let (aggregator, history) = lbfv_aggregator(
        &repositories,
        &collection,
        lbfv_verifying_state(&collection, &[0, 1]),
        true,
        false,
    )
    .await?;
    let actor = aggregator.start();

    fault.send(FailFlushAfter(0)).await?;
    actor.send(local_event(EffectsEnabled::new())).await?;
    actix::clock::sleep(Duration::from_millis(200)).await;
    assert!(
        pk_aggregation_requests(&history).await? == 0,
        "the actor stalls until the tick"
    );

    tokio::time::advance(Duration::from_secs(
        super::effects::LBFV_AGGREGATION_REDRIVE_INTERVAL_SECS + 1,
    ))
    .await;
    actix::clock::sleep(Duration::from_millis(200)).await;

    assert!(pk_aggregation_requests(&history).await? > 0);
    Ok(())
}

async fn pk_aggregation_requests(
    history: &Addr<HistoryCollector<InterfoldEvent>>,
) -> Result<usize> {
    Ok(history
        .send(GetEvents::<InterfoldEvent>::new())
        .await?
        .iter()
        .filter(|event| {
            matches!(
                event.get_data(),
                InterfoldEventData::ComputeRequest(request)
                    if matches!(request.request, e3_events::ComputeRequestKind::Zk(ZkRequest::LbfvPkAggregation(_)))
            )
        })
        .count())
}

/// The `Dispatched` write lands and its flush fails before the request leaves: the recovered
/// collection has no verdict, so the actor publishes the request itself, once, under the same
/// verification ID.
#[actix::test]
async fn an_l_bfv_dispatch_that_fails_to_flush_still_publishes_its_request_once() -> Result<()> {
    let (repositories, fault) = repositories_with_flush_fault();
    let collection = lbfv_collection_with_documents(&repositories, false).await?;
    let mut dispatched = collection.clone();
    dispatched.mark_ready(vec![0, 1])?;
    dispatched.mark_verification_dispatched()?;
    let expected_id = dispatched.dispatched_verification_id()?;
    let (aggregator, history) = lbfv_aggregator(
        &repositories,
        &collection,
        lbfv_verifying_state(&collection, &[0, 1]),
        true,
        false,
    )
    .await?;
    let actor = aggregator.start();

    // The `Ready` write flushes, then the `Dispatched` write fails to flush.
    fault.send(FailFlushAfter(1)).await?;
    actor.send(local_event(EffectsEnabled::new())).await?;
    actix::clock::sleep(Duration::from_millis(300)).await;

    let stored = repositories
        .publickey_lbfv_collection(&collection.e3_id)
        .read()
        .await?
        .expect("l-BFV collection");
    assert_eq!(stored.dispatched_verification_id()?, expected_id);
    let events = history.send(GetEvents::<InterfoldEvent>::new()).await?;
    let requests = events
        .iter()
        .filter_map(|event| match event.get_data() {
            InterfoldEventData::LbfvShareVerificationDispatched(request) => {
                Some(request.verification_id)
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(requests, vec![Some(expected_id)]);
    Ok(())
}

#[actix::test]
async fn concurrent_document_roles_do_not_overwrite_sidecar_updates() -> Result<()> {
    use crate::domain::lbfv_contribution_collection::tests::{bundle, fixture};

    let fixture = fixture();
    let (public_key, rlk, manifest) = bundle(&fixture, 0);
    let repositories = Repositories::in_mem();
    repositories
        .publickey_lbfv_collection(&fixture.state.e3_id)
        .write_sync(&fixture.state)
        .await?;
    let loaded = repositories
        .publickey_lbfv_collection(&fixture.state.e3_id)
        .load()
        .await?;
    let (bus, rng, _seed, params, crp, _errors, _history) =
        get_common_setup(Some(BfvPreset::InsecureThreshold64.into()))?;
    let actor = PublicKeyAggregator::new(
        PublicKeyAggregatorParams {
            fhe: Arc::new(Fhe::new(params, crp, rng)),
            bus,
            e3_id: fixture.state.e3_id.clone(),
            params_profile: BfvProfile::SsSecure16384,
            committee_size: CiphernodesCommitteeSize::Minimum,
            dkg_fold_attestation_context: None,
            recovery: test_state(PublicKeyAggregatorRecoveryState::default()),
            lbfv_collection: Some(loaded),
            repositories: repositories.clone(),
            local_party_id: 0,
            lbfv_aggregation: None,
            lbfv_publication: None,
            initial_is_aggregator: false,
            initial_stage: E3Stage::None,
            effects_enabled: false,
        },
        test_state(PublicKeyAggregatorState::init(
            3,
            1,
            Seed([0; 32]),
            HashMap::new(),
        )),
    )
    .start();
    let ec = test_ctx(EffectsEnabled::new());
    actor
        .send(TypedEvent::new(
            e3_events::LbfvKeyShareManifestPublished { manifest },
            ec.clone(),
        ))
        .await?;
    let (pk_result, rlk_result) = futures::join!(
        actor.send(TypedEvent::new(public_key.clone(), ec.clone())),
        actor.send(TypedEvent::new(rlk.clone(), ec.clone()))
    );
    pk_result?;
    rlk_result?;
    actor
        .send(TypedEvent::new(
            AggregatorChanged {
                e3_id: fixture.state.e3_id.clone(),
                active_party_id: None,
                is_aggregator: false,
            },
            ec,
        ))
        .await?;

    let state = repositories
        .publickey_lbfv_collection(&fixture.state.e3_id)
        .read()
        .await?
        .expect("collection sidecar");
    assert!(state.parties[&0]
        .public_key_fetch
        .as_ref()
        .is_some_and(|fetch| fetch.artifact_durable));
    assert!(state.parties[&0]
        .relinearization_key_fetch
        .as_ref()
        .is_some_and(|fetch| fetch.artifact_durable));
    assert_eq!(
        state.parties[&0].status,
        crate::LbfvPartyContributionStatusV1::DocumentsDurable
    );
    assert!(
        repositories
            .publickey_lbfv_document(&fixture.state.e3_id, &public_key.content_hash)
            .has()
            .await
    );
    assert!(
        repositories
            .publickey_lbfv_document(&fixture.state.e3_id, &rlk.content_hash)
            .has()
            .await
    );
    Ok(())
}

/// A failed E3's aggregation does not resume after a restart: the stage change that ends it comes
/// before `EffectsEnabled`, and the actor stops.
#[actix::test]
async fn a_failure_before_effects_resume_stops_public_key_aggregation() -> Result<()> {
    let (aggregator, history, e3_id) =
        build_public_key_aggregator(generating_c5_state(CorrelationId::new())).await?;
    let aggregator = aggregator.start();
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
    let failed = e3_events::E3StageChanged {
        e3_id: e3_id.clone(),
        previous_stage: E3Stage::CommitteeFinalized,
        new_stage: E3Stage::Failed,
    };
    aggregator.send(event(failed.into(), 1)).await?;
    let _ = aggregator
        .send(event(EffectsEnabled::new().into(), 2))
        .await;
    actix::clock::sleep(std::time::Duration::from_millis(100)).await;

    assert!(!aggregator.connected());
    let events = history.send(GetEvents::<InterfoldEvent>::new()).await?;
    assert!(events.iter().all(|event| !matches!(
        event.get_data(),
        InterfoldEventData::AggregationInputsReady(_)
            | InterfoldEventData::PkAggregationProofPending(_)
            | InterfoldEventData::ComputeRequest(_)
            | InterfoldEventData::PublicKeyAggregated(_)
    )));
    Ok(())
}
