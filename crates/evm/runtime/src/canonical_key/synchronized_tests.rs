// SPDX-License-Identifier: LGPL-3.0-only

//! Confirmed-observation/read-model tests, not cryptographic proof acceptance.

use super::*;
use crate::contracts::ISynchronizedDkgPublication;
use e3_committee_hash::{hash_committee_addresses, DkgSetupContext};
use e3_events::{
    E3Stage, E3StageChanged, EvmLogObserved, SynchronizedDkgContext,
    SynchronizedDkgContextEstablished, SYNCHRONIZED_DKG_CONTEXT_SCHEMA_VERSION,
};
use e3_request::canonical_key::{AttemptDelivery, FailoverTiming, SynchronizedDecryptionPlan};

struct Fixture {
    request: E3Requested,
    context: SynchronizedDkgContextEstablished,
    authority: ISynchronizedDkgPublication::Authority,
    committee: Vec<Address>,
    fields: Vec<B256>,
    interfold: Address,
    bytes: ArcBytes,
}

#[actix::test]
async fn early_peer_candidate_bounds_survive_request_discovery_without_admitting_a_peer_e3(
) -> Result<()> {
    use e3_event_system::EventSystem;
    use std::time::Duration;
    let f = Fixture::new()?;
    let aggregate = AggregateId::new(1);
    let system =
        EventSystem::new()
            .with_fresh_bus()
            .with_aggregate_config(e3_events::AggregateConfig::new(HashMap::from([(
                aggregate,
                Duration::ZERO,
            )])));
    let bus = system.handle()?.enable("early-share-history");
    let (keys, mut projection) = f.projection();
    let id = |n: u64| E3id::new(n.to_string(), 1);
    let candidate = |n, ts: u64| {
        bus.publish_from_remote(
            e3_events::DecryptionshareCreated {
                e3_id: id(n),
                party_id: 2,
                node: format!("peer-{ts}"),
                decryption_share: vec![],
                signed_decryption_proofs: vec![],
            },
            ts.into(),
            None,
            EventSource::Net,
        )
    };
    let confirm = |n, ts: u64| {
        bus.publish_from_remote(
            E3Requested {
                e3_id: id(n),
                ..f.request.clone()
            },
            ts.into(),
            Some(1),
            EventSource::Evm,
        )
    };
    // Overflow before restart. Neither an early share nor an index entry admits a request.
    for n in 1..=512 {
        candidate(2000 + 2 * n, n)?;
        if n % 64 == 0 {
            bus.flush_event_pipeline().await?;
        }
    }
    candidate(1, 513)?;
    candidate(1025, 514)?;
    bus.flush_event_pipeline().await?;
    projection
        .recover(
            &system.eventstore_reader()?.seq(),
            &[aggregate],
            HashSet::new(),
        )
        .await?;
    let bounds = |n| keys.synchronized_candidates(&id(n));
    assert_eq!(bounds(1), None);
    assert_eq!(bounds(1025), None);
    projection.attach(&bus).await?;

    confirm(2002, 515)?; // free a memory slot before an already-spilled ID arrives again
    for (ts, missing) in (516..).zip([257, 513, 769]) {
        confirm(missing, ts)?;
    }
    candidate(1025, 519)?;
    confirm(1025, 520)?;
    confirm(1, 521)?;
    bus.flush_event_pipeline().await?;
    assert_eq!(bounds(2002), Some((1, 1)));
    assert_eq!(bounds(1025), Some((514, 519)));
    assert_eq!(bounds(1), Some((513, 513)));
    for missing in [257, 513, 769] {
        assert_eq!(bounds(missing), None);
    }
    candidate(257, 522)?;
    bus.flush_event_pipeline().await?;
    assert_eq!(bounds(257), Some((522, 522)));
    assert!(keys.get(&id(257)).is_none());
    Ok(())
}

#[test]
fn synchronized_contribution_requires_confirmed_phase_and_both_ciphertext_bindings() -> Result<()> {
    let f = Fixture::new()?;
    let id = &f.request.e3_id;
    let profile = f.request.params_profile;
    let params = profile.build_pair()?.0;
    let ct = e3_bfv_client::bfv_encrypt(
        vec![7u64],
        f.bytes.to_vec(),
        params.degree(),
        params.plaintext(),
        params.moduli(),
    )?;
    let bytes = [ArcBytes::from_bytes(&ct)];
    let commitment = e3_bfv_client::compute_ct_commitment_with_params(&ct, &params)?;
    let hash = alloy::primitives::keccak256(&ct);
    for direct in [false, true] {
        let (keys, mut projection) = f.projection();
        for fact in f.facts() {
            projection.observe(&event(fact, EventSource::Evm, Some(1)))?;
        }
        let output = e3_events::CiphertextOutputPublished {
            e3_id: id.clone(),
            ciphertext_output: bytes.to_vec(),
            ciphertext_commitment: commitment,
        };
        let fact: InterfoldEventData = if direct {
            output.clone().into()
        } else {
            e3_events::CiphertextOutputReferencePublished {
                e3_id: id.clone(),
                content_hash: hash.0,
                ciphertext_commitment: commitment,
                availability_block: 4,
                availability_leaf_index: 0,
            }
            .into()
        };
        let phase = E3StageChanged {
            e3_id: id.clone(),
            previous_stage: E3Stage::KeyPublished,
            new_stage: E3Stage::CiphertextReady,
        };
        let plan = || keys.synchronized_decryption_definition(id, profile, &bytes);
        if direct {
            projection.observe(&event(fact.clone(), EventSource::Evm, Some(2)))?;
            projection.observe(&event(phase.clone(), EventSource::Local, Some(2)))?;
            assert!(plan()?.is_none());
        }
        projection.observe(&event(output.clone(), EventSource::Local, Some(2)))?;
        projection.observe(&event(fact.clone(), EventSource::Net, Some(2)))?;
        projection.observe(&event(fact.clone(), EventSource::Evm, None))?;
        projection.observe(&event(phase.clone(), EventSource::Evm, Some(2)))?;
        if !direct {
            assert!(plan()?.is_none());
        }
        projection.observe(&event(fact.clone(), EventSource::Evm, Some(2)))?;
        projection.observe(&event(fact, EventSource::Evm, Some(3)))?;
        let fixed = plan()?.unwrap();
        assert_eq!(fixed.designated(), &[0, 2]);
        assert_eq!(fixed.signer(2)?, f.committee[2]);
        assert!(fixed.signer(1).is_err());
        for wrong in [
            vec![],
            vec![bytes[0].clone(); 2],
            vec![ArcBytes::from_bytes(&[1])],
        ] {
            assert!(keys
                .synchronized_decryption_definition(id, profile, &wrong)
                .is_err());
        }
        assert!(keys
            .synchronized_decryption_definition(id, BfvProfile::SsInsecure64, &bytes)
            .is_err());
        let mut changed = output;
        changed.ciphertext_commitment[0] ^= 1;
        assert!(projection
            .observe(&event(changed, EventSource::Evm, Some(3)))
            .is_err());
        assert_eq!(plan()?, Some(fixed));
        projection.hydrating_contexts.insert(id.clone());
        projection.observe(&event(
            E3StageChanged {
                previous_stage: phase.new_stage,
                new_stage: E3Stage::Complete,
                ..phase
            },
            EventSource::Evm,
            Some(4),
        ))?;
        assert!(plan()?.is_none());
    }
    Ok(())
}

#[test]
fn publication_selection_requires_confirmed_finalization_and_is_immutable() -> Result<()> {
    let f = Fixture::new()?;
    let (keys, mut projection) = f.projection();
    let id = &f.request.e3_id;
    projection.observe(&event(f.request.clone(), EventSource::Evm, Some(1)))?;
    let finalized = e3_events::CommitteeFinalized {
        e3_id: id.clone(),
        committee: f.committee.iter().map(ToString::to_string).collect(),
        scores: Vec::new(),
        chain_id: 1,
    };
    for (source, block) in [
        (EventSource::Net, Some(2)),
        (EventSource::Local, Some(2)),
        (EventSource::Evm, None),
    ] {
        projection.observe(&event(finalized.clone(), source, block))?;
        assert!(keys.synchronized_selection(id).is_none());
    }
    projection.observe(&event(finalized.clone(), EventSource::Evm, Some(2)))?;
    let saved = keys.synchronized_selection(id).unwrap();
    assert_eq!(saved.committee, f.committee);
    let mut changed = finalized;
    changed.committee[2] = Address::repeat_byte(4).to_string();
    assert!(projection
        .observe(&event(changed, EventSource::Evm, Some(3)))
        .is_err());
    assert_eq!(keys.synchronized_selection(id), Some(saved));
    projection.observe(&event(
        e3_events::E3RequestComplete { e3_id: id.clone() },
        EventSource::Evm,
        Some(4),
    ))?;
    assert!(keys.synchronized_selection(id).is_none());
    Ok(())
}

fn small_signers() -> Vec<alloy::signers::local::PrivateKeySigner> {
    let mut signers = (1..=CiphernodesCommitteeSize::Small.values().n as u8)
        .map(|i| alloy::signers::local::PrivateKeySigner::from_slice(&[i; 32]).unwrap())
        .collect::<Vec<_>>();
    signers.sort_by_key(|s| s.address());
    signers
}

fn small_output() -> Result<(Fixture, e3_events::CiphertextOutputPublished)> {
    let profile = BfvProfile::SyncDecX3Insecure64;
    let f = Fixture::for_profile(profile, CiphernodesCommitteeSize::Small)?;
    let params = profile.build_pair()?.0;
    let ct = e3_bfv_client::bfv_encrypt(
        vec![7u64],
        f.bytes.to_vec(),
        params.degree(),
        params.plaintext(),
        params.moduli(),
    )?;
    let output = e3_events::CiphertextOutputPublished {
        e3_id: f.request.e3_id.clone(),
        ciphertext_output: vec![ArcBytes::from_bytes(&ct)],
        ciphertext_commitment: e3_bfv_client::compute_ct_commitment_with_params(&ct, &params)?,
    };
    Ok((f, output))
}

fn small_attempt() -> Result<(
    CanonicalKeyProjection,
    SynchronizedDecryptionPlan,
    FailoverTiming,
)> {
    let (f, output) = small_output()?;
    let id = &f.request.e3_id;
    let (keys, mut projection) = f.projection();
    for fact in f.facts() {
        projection.observe(&event(fact, EventSource::Evm, Some(1)))?;
    }
    let bytes = output.ciphertext_output.clone();
    projection.observe(&event(output, EventSource::Evm, Some(2)))?;
    keys.remember_synchronized_ciphertext_ready(id);
    let plan = keys
        .synchronized_decryption_definition(id, f.request.params_profile, &bytes)?
        .context("missing initial plan")?;
    let timing = FailoverTiming {
        opened_at: 10,
        deadline: 1000,
        commitment_window: 20,
        proof_window: 60,
        ready_ttl: 30,
        proposer_stagger: 2,
        completion_reserve: 90,
    };
    Ok((projection, plan, timing))
}

#[actix::test]
async fn redelivered_votes_do_not_suspend_a_caught_up_collector() -> Result<()> {
    use e3_event_system::EventSystem;
    use e3_events::DecryptionStatement;
    let (projection, plan, timing) = small_attempt()?;
    let keys = projection.keys.clone();
    let id = plan.e3_id();
    keys.configure_synchronized_failover(id, timing)?;
    let signers = small_signers();
    let sign = |party: u32, statement| {
        plan.vote(party, statement).sign(
            plan.authority().context.registry,
            plan.scope(),
            &signers[party as usize],
        )
    };
    let mut delivery = AttemptDelivery::default();
    let mut messages = vec![];
    for &party in &plan.designated()[1..] {
        let header = sign(party, DecryptionStatement::Commitment([1; 32]))?;
        delivery.observe(&plan, &header)?;
        messages.push(header);
    }
    let ready = delivery
        .ready(&plan, timing, 91, plan.attempt().eligible)
        .unwrap();
    let vote = sign(plan.designated()[1], DecryptionStatement::Ready(ready))?;
    delivery.observe(&plan, &vote)?;
    messages.push(vote);
    let system =
        EventSystem::new()
            .with_fresh_bus()
            .with_aggregate_config(e3_events::AggregateConfig::new(HashMap::from([(
                AggregateId::new(1),
                std::time::Duration::ZERO,
            )])));
    let bus = system.handle()?.enable("redelivery");
    projection.attach(&bus).await?;
    for message in &messages {
        bus.publish_from_remote(message.clone(), 1, None, EventSource::Net)?;
    }
    bus.flush_event_pipeline().await?;
    delivery.checked_through = keys.synchronized_candidates(id).unwrap().1;
    let mut with_body = messages[0].clone();
    let owner = with_body.vote.party_id;
    with_body.bundle = Some(Box::new(e3_events::DecryptionshareCreated {
        party_id: owner.into(),
        e3_id: id.clone(),
        node: plan.signer(owner)?.to_string(),
        decryption_share: vec![],
        signed_decryption_proofs: vec![],
    }));
    keys.record_synchronized_delivery(&plan, delivery.clone());
    // The header alone cannot suppress a new body, even if an earlier body was rejected.
    let body = with_body.into();
    assert!(keys.is_synchronized_candidate(id, &body));
    delivery.record_verified(&plan, owner, [1; 32])?;
    keys.record_synchronized_delivery(&plan, delivery);
    assert!(!keys.is_synchronized_candidate(id, &body));
    let conflict = sign(owner, DecryptionStatement::Commitment([2; 32]))?;
    assert!(keys.is_synchronized_candidate(id, &conflict.into()));
    // Domain deduplication happens after projection. There may be no new collector wake.
    for message in messages {
        bus.publish_from_remote(message, 2, None, EventSource::Net)?;
    }
    bus.flush_event_pipeline().await?;
    assert!(keys.preflight_synchronized_failover(&plan)?.is_some());
    // An agreeing spare can arrive after all contribution rows have been checked.
    // The collector still needs that vote for certificates and repairs, but the
    // local missing set is current even before the next scan.
    let through = keys.synchronized_candidates(id).unwrap().1;
    let spare = *plan.authority().party_ids.last().unwrap();
    bus.publish_from_remote(
        sign(spare, DecryptionStatement::Ready(ready))?,
        3,
        None,
        EventSource::Net,
    )?;
    bus.flush_event_pipeline().await?;
    assert!(keys.synchronized_candidates(id).unwrap().1 > through);
    let (observed, timing, active) = keys
        .synchronized_failover(&plan)
        .context("a pending READY vote delayed a current missing set")?;
    assert_eq!(observed.ready(&plan, timing, 91, active), Some(ready));
    let last = sign(
        plan.designated()[0],
        DecryptionStatement::Commitment([2; 32]),
    )?;
    bus.publish_from_remote(last, 4, None, EventSource::Net)?;
    bus.flush_event_pipeline().await?;
    assert!(keys.preflight_synchronized_failover(&plan).is_err());
    Ok(())
}

#[actix::test]
async fn advance_retries_a_transient_preflight_without_granting_authority() -> Result<()> {
    use alloy::{
        providers::ProviderBuilder,
        rpc::{client::RpcClient, json_rpc::RequestPacket, types::Block},
        sol_types::SolError,
        transports::{
            mock::{Asserter, MockTransport},
            TransportFut,
        },
    };
    use e3_events::DecryptionStatement;
    use std::time::Duration;
    use tokio::time::Instant;
    use tower::Service;
    tokio::time::pause();
    let (mut projection, parent, timing) = small_attempt()?;
    let keys = projection.keys.clone();
    let id = parent.e3_id();
    let (ct, _) = keys.synchronized_opening(id).unwrap();
    for invalid in [
        FailoverTiming {
            deadline: timing.opened_at + 180,
            ..timing
        },
        FailoverTiming {
            deadline: timing.opened_at + 252,
            ..timing
        },
        FailoverTiming {
            ready_ttl: 1,
            ..timing
        },
        FailoverTiming {
            commitment_window: u64::MAX,
            ..timing
        },
    ] {
        assert!(keys.configure_synchronized_failover(id, invalid).is_err());
    }
    keys.configure_synchronized_failover(id, timing)?;
    let signers = small_signers();
    let sign = |party: u32, statement| {
        parent.vote(party, statement).sign(
            parent.authority().context.registry,
            parent.scope(),
            &signers[party as usize],
        )
    };
    let mut delivery = AttemptDelivery::default();
    for &party in &parent.designated()[1..] {
        delivery.observe(
            &parent,
            &sign(party, DecryptionStatement::Commitment([1; 32]))?,
        )?;
    }
    let now = 271;
    let active = parent.attempt().eligible;
    let ready = delivery.ready(&parent, timing, now, active).unwrap();
    let parties = &parent.authority().party_ids;
    let k = parent.designated().len();
    for &party in &parties[1..=k] {
        delivery.observe(&parent, &sign(party, DecryptionStatement::Ready(ready))?)?;
    }
    let intent = delivery
        .certificate(&parent, timing, now, active, parties[1])
        .unwrap();
    delivery.checked_through = 1;
    keys.note_synchronized_candidate(id, 1);
    keys.record_synchronized_delivery(&parent, delivery.clone());
    let mut invalid = sign(parties[1], DecryptionStatement::Ready(ready))?;
    invalid.signature = ArcBytes::from_bytes(&[]);
    let rejected = InterfoldEvent::<Unsequenced>::new_with_timestamp(
        invalid.into(),
        None,
        2,
        None,
        EventSource::Net,
    )
    .into_sequenced(2);
    projection.observe(&rejected)?;
    assert_eq!(keys.synchronized_candidates(id), Some((1, 1)));
    assert!(keys.synchronized_failover(&parent).is_some());
    assert!(keys.preflight_synchronized_failover(&parent)?.is_some());
    let rpc = Asserter::new();
    rpc.push_success(&"0x1");
    let (estimate, mut estimates) = tokio::sync::mpsc::unbounded_channel();
    let (delay_call, delays) = tokio::sync::mpsc::unbounded_channel();
    let delays = Arc::new(std::sync::Mutex::new(delays));
    let mut mock = MockTransport::new(rpc.clone());
    let transport = tower::service_fn(move |packet: RequestPacket| -> TransportFut<'static> {
        if let RequestPacket::Single(req) = &packet {
            match req.method() {
                "eth_estimateGas" => estimate.send(()).unwrap(),
                "eth_call" => {
                    let delay = delays.lock().unwrap().try_recv().unwrap_or_default();
                    if delay > 0 {
                        let response = mock.call(packet);
                        return Box::pin(async move {
                            let response = response.await;
                            tokio::time::sleep(Duration::from_secs(delay)).await;
                            response
                        });
                    }
                }
                "eth_getTransactionCount" => {
                    let response = mock.call(packet);
                    return Box::pin(async move {
                        tokio::time::sleep(Duration::from_secs(1)).await;
                        response.await
                    });
                }
                "eth_sendRawTransaction" | "eth_sendTransaction" => {
                    panic!("broadcast an expired or superseded READY certificate")
                }
                _ => {}
            }
        }
        mock.call(packet)
    });
    let provider = crate::EthProvider::new(
        ProviderBuilder::new()
            .wallet(signers[parties[1] as usize].clone())
            .connect_client(RpcClient::new(transport, true)),
    )
    .await?;
    let advance = || {
        crate::CiphernodeRegistrySolWriter::advance_decryption_definition(
            provider.clone(),
            &keys,
            &intent,
        )
    };
    // The rebroadcast would be redundant: a competing proposer mined during the outage.
    rpc.push_failure_msg("connection reset");
    rpc.push_success(&Bytes::from(true.abi_encode()));
    assert!(advance().await?.is_none());
    parent.check_current(&keys, &ct)?;
    // A provider that never answers within the vote lifetime must release the
    // writer's slot so the next certificate for this parent can be considered.
    delay_call.send(timing.ready_ttl + 5)?;
    rpc.push_success(&Bytes::from(true.abi_encode()));
    let start = Instant::now();
    assert!(advance().await?.is_none());
    assert_eq!(
        start.elapsed().as_secs(),
        timing.ready_ttl,
        "stalled READY preflight"
    );
    let observe_head = |timestamp| {
        let mut head: Block = Block::default();
        head.header.inner.timestamp = timestamp;
        rpc.push_success(&Bytes::from(false.abi_encode()));
        rpc.push_success(&head);
    };
    let preflight = |timestamp| {
        observe_head(timestamp);
        rpc.push_success(&Bytes::from(
            (U256::ZERO, U256::ZERO, U256::from(1000)).abi_encode(),
        ));
    };
    // Keyshare signed in the new interval while the writer still sees the previous head.
    // Only the second read can authorize this certificate.
    preflight(now - 2);
    preflight(now);
    let stale = hex::encode(ISynchronizedDkgPublication::StaleDecryptionAttempt::SELECTOR);
    rpc.push_failure_msg(format!("execution reverted: 0x{stale}"));
    let start = Instant::now();
    let result = advance().await;
    estimates
        .try_recv()
        .context("lost READY on a lagging head")?;
    assert_eq!(start.elapsed().as_secs(), 2);
    assert!(format!("{:?}", result.unwrap_err()).contains(&stale));
    // Gas estimation may see a different block than the preceding head read.
    // InvalidDecryptionAttempt also covers a block before the signing interval.
    let early = hex::encode(ISynchronizedDkgPublication::InvalidDecryptionAttempt::SELECTOR);
    preflight(now);
    rpc.push_failure_msg(format!("execution reverted: 0x{early}"));
    preflight(now + 2);
    rpc.push_failure_msg(format!("execution reverted: 0x{stale}"));
    let result = advance().await;
    estimates.try_recv().context("missing first estimate")?;
    estimates
        .try_recv()
        .context("lost READY on a timing revert")?;
    assert!(format!("{:?}", result.unwrap_err()).contains(&stale));
    // A far older head must not give this vote more than one frozen lifetime.
    // Five waits (2, 4, 8, 8, 8 plus jitter) exhaust the 30 s budget before catch-up.
    for _ in 0..5 {
        preflight(timing.opened_at);
    }
    preflight(now);
    let start = Instant::now();
    assert!(advance().await?.is_none());
    assert_eq!(start.elapsed().as_secs(), timing.ready_ttl);
    assert!(estimates.try_recv().is_err());
    // The head has one second left. A slow or failed getDeadlines must not renew it.
    for failed in [false, true] {
        if failed {
            observe_head(ready.valid_until - 1);
            rpc.push_failure_msg("connection reset");
        } else {
            delay_call.send(0)?; // isAuthorizedDecryptionSet
            delay_call.send(5)?; // getDeadlines
        }
        preflight(ready.valid_until - 1);
        let result = advance().await;
        assert!(estimates.try_recv().is_err(), "deadline read renewed READY");
        assert!(result?.is_none());
    }
    let prepare_tx = || {
        rpc.push_success(&"0x10000");
        rpc.push_success(&serde_json::json!({
            "oldestBlock":"0x1", "baseFeePerGas":["0x1","0x1"], "gasUsedRatio":[0.5]
        }));
        rpc.push_success(&"0x0");
    };
    // Estimation succeeds with one second left. The nonce read consumes that second.
    let start = Instant::now();
    preflight(ready.valid_until - 1);
    prepare_tx();
    assert!(advance().await?.is_none());
    estimates.try_recv().context("expected gas estimation")?;
    assert_eq!(start.elapsed().as_secs(), 1);
    // A final commitment closes the missing set while the nonce lookup is in flight.
    preflight(now);
    prepare_tx();
    let complete = async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let mut updated = delivery.clone();
        updated.observe(
            &parent,
            &sign(parties[0], DecryptionStatement::Commitment([1; 32]))?,
        )?;
        assert!(updated.commitments_complete(&parent));
        keys.record_synchronized_delivery(&parent, updated);
        Ok::<_, anyhow::Error>(())
    };
    let (completed, result) = tokio::join!(complete, advance());
    completed?;
    estimates.try_recv().context("expected gas estimation")?;
    assert!(result?.is_none());
    keys.record_synchronized_delivery(&parent, delivery.clone());
    // Collect the late spare vote without suspending a live certificate.
    let spare = sign(parties[k + 1], DecryptionStatement::Ready(ready))?;
    let peer = |message: e3_events::SynchronizedDecryptionMessage, seq| {
        InterfoldEvent::<Unsequenced>::new_with_timestamp(
            message.into(),
            None,
            u128::from(seq),
            None,
            EventSource::Net,
        )
        .into_sequenced(seq)
    };
    projection.observe(&peer(spare.clone(), 3))?;
    assert_eq!(keys.synchronized_candidates(id), Some((1, 3)));
    let (observed, timing, active) = keys.preflight_synchronized_failover(&parent)?.unwrap();
    assert_eq!(
        observed.certificate(&parent, timing, now, active, parties[1]),
        Some(intent.clone())
    );
    delivery.observe(&parent, &spare)?;
    // A successor's owner can learn about it before our registry reader. Check
    // the signature immediately, then rescan the row on confirmed authorization.
    let mut next = parent.vote(parties[1], DecryptionStatement::Commitment([2; 32]));
    next.attempt = 1;
    next.designated = intent.designated;
    let future = next.sign(
        parent.authority().context.registry,
        parent.scope(),
        &signers[parties[1] as usize],
    )?;
    let mut rejected = future.clone();
    rejected.signature = ArcBytes::from_bytes(&[]);
    projection.observe(&peer(rejected, 4))?;
    assert_eq!(keys.synchronized_candidates(id), Some((1, 3)));
    projection.observe(&peer(future, 5))?;
    assert_eq!(keys.synchronized_candidates(id), Some((1, 5)));
    assert!(keys.preflight_synchronized_failover(&parent).is_err());
    assert_eq!(
        delivery.certificate(&parent, timing, now, active, parties[1]),
        Some(intent.clone())
    );
    // A head jump leaves one second even if the next poll would normally take four.
    // A transport retry against a stalled head cannot renew that last second.
    for stalled in [false, true] {
        let start = Instant::now();
        preflight(now);
        preflight(ready.valid_until - 1);
        if stalled {
            rpc.push_failure_msg("connection reset");
            preflight(ready.valid_until - 1);
        } else {
            preflight(ready.valid_until);
        }
        let late_scan = async {
            if stalled {
                // Verification finishes during transport backoff, after the last
                // second has elapsed. The stalled chain head still reports one.
                tokio::time::sleep(Duration::from_secs(4)).await;
                let mut late = delivery.clone();
                late.checked_through = 5;
                keys.record_synchronized_delivery(&parent, late);
            }
        };
        let ((), result) = tokio::join!(late_scan, advance());
        assert!(
            estimates.try_recv().is_err(),
            "submitted after the collector budget expired"
        );
        assert!(result?.is_none());
        keys.record_synchronized_delivery(&parent, delivery.clone());
        // A two-second poll, the last second of lifetime, and at most one transport retry.
        assert_eq!(start.elapsed().as_secs(), if stalled { 5 } else { 3 });
    }
    assert!(estimates.try_recv().is_err());
    // Slow verification outlasts the transport retry budget. Five preflights cover
    // the initial check and four waits (2, 4, 8, 8 seconds, allowing for jitter).
    let start = Instant::now();
    for _ in 0..5 {
        preflight(now);
    }
    let catch_up = async {
        tokio::time::sleep(Duration::from_secs(18)).await;
        delivery.checked_through = 5;
        keys.record_synchronized_delivery(&parent, delivery);
    };
    // Once caught up, this same certificate must reach transaction estimation.
    // A competing advance there is final, even if a subsequent read would succeed.
    rpc.push_failure_msg(format!("execution reverted: 0x{stale}"));
    rpc.push_success(&Bytes::from(true.abi_encode()));
    let ((), result) = tokio::join!(catch_up, advance());
    assert!(
        (22..=24).contains(&start.elapsed().as_secs()),
        "{:?}",
        start.elapsed()
    );
    estimates
        .try_recv()
        .context("lost the live certificate during verification")?;
    let error = result.unwrap_err();
    assert!(format!("{error:?}").contains(&stale));
    parent.check_current(&keys, &ct)
}

#[test]
fn confirmed_expulsion_excludes_the_roster_position_without_changing_the_attempt() -> Result<()> {
    let (mut projection, plan, timing) = small_attempt()?;
    let keys = projection.keys.clone();
    let id = plan.e3_id();
    let (ct, _) = keys.synchronized_opening(id).unwrap();
    keys.configure_synchronized_failover(id, timing)?;
    keys.note_synchronized_candidate(id, 1);
    let mut delivery = AttemptDelivery::default();
    delivery.checked_through = 1;
    keys.record_synchronized_delivery(&plan, delivery);
    let active = || keys.synchronized_failover(&plan).unwrap().2;
    // The raw chain event has no enriched party ID. Committee slot 2 is position 1 in H.
    let expelled = e3_events::CommitteeMemberExpelled {
        e3_id: id.clone(),
        node: small_signers()[2].address(),
        reason: [0; 32],
        active_count_after: (plan.committee().values().n - 1) as u64,
        party_id: None,
    };
    for (source, block) in [
        (EventSource::Net, Some(3)),
        (EventSource::Local, Some(3)),
        (EventSource::Evm, None),
    ] {
        projection.observe(&event(expelled.clone(), source, block))?;
        assert_eq!(active(), plan.attempt().eligible);
    }
    projection.observe(&event(expelled, EventSource::Evm, Some(3)))?;
    assert_eq!(active(), plan.attempt().eligible & !(1 << 1));
    plan.check_current(&keys, &ct)
}

#[actix::test]
async fn synchronized_attempts_require_ordered_confirmed_history_and_live_allocation() -> Result<()>
{
    use e3_event_system::EventSystem;
    use e3_request::canonical_key::DecryptionAttempt;
    let (f, output) = small_output()?;
    let id = &f.request.e3_id;
    let bytes = output.ciphertext_output.clone();
    let profile = f.request.params_profile;
    let size = CiphernodesCommitteeSize::Small;
    let first = DecryptionAttempt::initial(size);
    let advance = |k: u32| {
        f.raw(
            "SynchronizedDecryptionAttemptAuthorized",
            &ISynchronizedDkgPublication::SynchronizedDecryptionAttemptAuthorized {
                e3Id: id.clone().try_into().unwrap(),
                attempt: k,
                removedMask: 1 << (k - 1),
                designatedMask: first.designated << k,
                eligibleMask: first.eligible & (u64::MAX << k),
                activatedAt: 100 * u64::from(k),
            },
        )
    };
    let confirmed = event(advance(1), EventSource::Evm, Some(3));
    // The EVM reader skips requests with unsupported IDs, but retains registry observations.
    let (skipped, mut history) = f.projection();
    for fact in f.facts().into_iter().skip(1) {
        history.observe(&event(fact, EventSource::Evm, Some(1)))?;
    }
    history.observe(&confirmed)?;
    assert!(skipped.get(id).is_none());
    assert!(skipped.live_synchronized_attempt(id).is_none());
    // If the request actually arrives late, starting at attempt zero would
    // silently discard an already confirmed successor.
    let late = event(f.request.clone(), EventSource::Evm, Some(1));
    assert!(history.observe(&late).is_err(), "lost the early advance");
    assert!(skipped.get(id).is_none());

    let (keys, mut projection) = f.projection();
    for fact in f.facts() {
        projection.observe(&event(fact, EventSource::Evm, Some(1)))?;
    }
    // Peer traffic may already have caused a journal range to exist.
    keys.note_synchronized_candidate(id, 1);
    assert!(projection.observe(&confirmed).is_err());
    projection.observe(&event(output, EventSource::Evm, Some(2)))?;
    projection.observe(&event(
        E3StageChanged {
            e3_id: id.clone(),
            previous_stage: E3Stage::KeyPublished,
            new_stage: E3Stage::CiphertextReady,
        },
        EventSource::Evm,
        Some(2),
    ))?;
    let current = || {
        keys.synchronized_decryption_definition(id, profile, &bytes)?
            .context("missing plan")
    };
    let initial = current()?;
    assert_eq!(initial.attempt(), first);
    for (source, block) in [
        (EventSource::Net, Some(3)),
        (EventSource::Local, Some(3)),
        (EventSource::Evm, None),
    ] {
        projection.observe(&event(advance(1), source, block))?;
    }
    assert!(projection
        .observe(&event(advance(2), EventSource::Evm, Some(4)))
        .is_err());
    let mut forged = advance(1);
    forged.topics[0] = B256::ZERO.to_string();
    assert!(projection
        .observe(&event(forged, EventSource::Evm, Some(3)))
        .is_err());
    assert_eq!(current()?, initial);
    projection.observe(&confirmed)?;
    let replayed = current()?;
    assert_eq!(replayed.attempt().number, 1);
    assert!(!keys.take_first_reservation(&replayed, replayed.designated()[0]));
    let directory = tempfile::tempdir()?;
    let system = EventSystem::persisted(directory.path().join("log"), directory.path().join("db"))
        .with_fresh_bus()
        .with_aggregate_config(e3_events::AggregateConfig::new(HashMap::from([(
            AggregateId::new(1),
            std::time::Duration::ZERO,
        )])));
    let store = system.store()?;
    let bus = system.handle()?.enable("attempts");
    projection.bus = Some(bus.clone());
    projection.observe(&confirmed)?;
    assert!(keys.live_synchronized_attempt(id).is_none());
    projection.observe(&event(advance(2), EventSource::Evm, Some(4)))?;
    let live = current()?;
    assert_eq!(live.attempt().number, 2);
    assert!(initial.check_current(&keys, &bytes[0]).is_err());
    initial.check_authorized(&keys, &bytes[0])?;
    replayed.check_authorized(&keys, &bytes[0])?;
    let owner = live.designated()[0];
    assert!(!keys.take_first_reservation(&replayed, owner));
    assert!(!keys.take_first_reservation(&live, initial.designated()[0]));
    assert!(keys.take_first_reservation(&live, owner));
    projection.observe(&confirmed)?;
    assert_eq!(current()?, live);
    assert!(!keys.take_first_reservation(&live, owner));
    // A confirmed gap cannot leave a previous live attempt open for fresh draws.
    // Recovery already refuses the same history.
    let mut failure = system.failure_receiver();
    projection.attach(&bus).await?;
    let subscribers = bus.history();
    bus.publish_from_remote(advance(4), 6, Some(6), EventSource::Evm)?;
    actix::clock::timeout(std::time::Duration::from_secs(2), failure.changed()).await??;
    assert!(failure
        .borrow()
        .as_ref()
        .unwrap()
        .contains("missing attempt predecessor"));
    assert!(live.check_authorized(&keys, &bytes[0]).is_err());
    assert!(!keys.take_first_reservation(&live, live.designated()[1]));
    bus.publish_shutdown_and_wait().await?;
    system
        .buffer()?
        .send(e3_events::FlushPendingSnapshots)
        .await??;
    let cursor = store
        .scope(e3_events::StoreKeys::aggregate_seq(AggregateId::new(1)))
        .read::<u64>()
        .await?;
    assert_eq!(cursor, None);
    let delivered = subscribers.send(e3_events::GetEvents::new()).await?;
    assert!(!delivered.iter().any(
        |e| matches!(e.get_data(), InterfoldEventData::EvmLogObserved(log)
        if log.event_name == "SynchronizedDecryptionAttemptAuthorized")
    ));
    Ok(())
}

impl Fixture {
    fn new() -> Result<Self> {
        Self::for_profile(
            BfvProfile::SyncDecInsecure64,
            CiphernodesCommitteeSize::Minimum,
        )
    }

    fn for_profile(profile: BfvProfile, size: CiphernodesCommitteeSize) -> Result<Self> {
        let shape = size.values();
        let (params, _) = profile.build_pair()?;
        let bytes = e3_bfv_client::client::generate_public_key(
            params.degree(),
            params.plaintext(),
            params.moduli().to_vec(),
        )?;
        let commitment = e3_bfv_client::compute_pk_commitment(
            bytes.clone(),
            params.degree(),
            params.plaintext(),
            params.moduli().to_vec(),
        )?;
        let request = E3Requested {
            e3_id: E3id::new("90", 1),
            threshold_m: shape.threshold,
            threshold_n: shape.n,
            params_profile: profile,
            crypto_config_id: profile.crypto_config_id(size)?.0,
            params: ArcBytes::from_bytes(&e3_fhe_params::encode_bfv_params(&params)),
            ..Default::default()
        };
        let committee: Vec<_> = if size == CiphernodesCommitteeSize::Small {
            small_signers().iter().map(|s| s.address()).collect()
        } else {
            (1..=shape.n as u8).map(Address::repeat_byte).collect()
        };
        let interfold = Address::repeat_byte(9);
        let binding = DkgSetupContext {
            interfold_address: interfold,
            committee_hash: hash_committee_addresses(&committee),
            crypto_config_id: request.crypto_config_id.into(),
        }
        .hash(1, request.e3_id.clone().try_into()?);
        let context = SynchronizedDkgContextEstablished {
            schema_version: SYNCHRONIZED_DKG_CONTEXT_SCHEMA_VERSION,
            e3_id: request.e3_id.clone(),
            context: SynchronizedDkgContext {
                registry: Address::repeat_byte(7),
                verifying_contract: Address::repeat_byte(8),
                crypto_config_id: request.crypto_config_id,
            },
        };
        let authority = ISynchronizedDkgPublication::Authority {
            version: 1,
            verifier: context.context.verifying_contract,
            cryptoConfigId: request.crypto_config_id.into(),
            setupBinding: binding,
            dealerBatch: B256::repeat_byte(2),
            pkCommitment: commitment.into(),
            partyIds: (0..=shape.h).filter(|&i| i != 1).map(U256::from).collect(),
            thresholdPkCommits: (0..shape.h)
                .map(|i| B256::repeat_byte(3 + i as u8))
                .collect(),
            skAggCommits: (0..shape.h)
                .map(|i| B256::repeat_byte(5 + i as u8))
                .collect(),
            keyBundleCommits: (0..shape.h)
                .map(|i| B256::repeat_byte(7 + i as u8))
                .collect(),
        };
        let mut fields = vec![B256::repeat_byte(1); 4];
        fields[2] = B256::from(U256::from_be_slice(&binding[..16]).to_be_bytes::<32>());
        fields[3] = B256::from(U256::from_be_slice(&binding[16..]).to_be_bytes::<32>());
        fields.extend(
            authority
                .partyIds
                .iter()
                .map(|id| B256::from(id.to_be_bytes::<32>())),
        );
        fields.push(authority.dealerBatch);
        fields.extend_from_slice(&authority.thresholdPkCommits);
        fields.extend_from_slice(&authority.skAggCommits);
        fields.extend_from_slice(&authority.keyBundleCommits);
        fields.push(commitment.into());
        Ok(Self {
            request,
            context,
            authority,
            committee,
            fields,
            interfold,
            bytes: ArcBytes::from_bytes(&bytes),
        })
    }

    fn raw<E: SolEvent>(&self, name: &str, data: &E) -> EvmLogObserved {
        let log = data.encode_log_data();
        EvmLogObserved {
            contract: "CiphernodeRegistry".into(),
            chain_id: 1,
            e3_id: Some(self.request.e3_id.clone()),
            event_name: name.into(),
            signature: Some(E::SIGNATURE.into()),
            known: true,
            topics: log.topics().iter().map(ToString::to_string).collect(),
            data: ArcBytes::from_bytes(&log.data),
        }
    }

    fn proof(&self) -> EvmLogObserved {
        self.raw(
            "CommitteeProofPublished",
            &ICiphernodeRegistry::CommitteeProofPublished {
                e3Id: self.request.e3_id.clone().try_into().unwrap(),
                nodes: self.committee.clone(),
                pkCommitment: self.authority.pkCommitment,
                proof: Bytes::from((Bytes::from(vec![1]), self.fields.clone()).abi_encode_params()),
            },
        )
    }

    fn authority(&self) -> EvmLogObserved {
        self.raw(
            "SynchronizedDkgAuthorityPublished",
            &ISynchronizedDkgPublication::SynchronizedDkgAuthorityPublished {
                e3Id: self.request.e3_id.clone().try_into().unwrap(),
                authority: self.authority.clone(),
            },
        )
    }

    fn facts(&self) -> [InterfoldEventData; 4] {
        [
            self.request.clone().into(),
            self.context.clone().into(),
            self.proof().into(),
            self.authority().into(),
        ]
    }

    fn projection(&self) -> (CanonicalPublicKeys, CanonicalKeyProjection) {
        let keys = CanonicalPublicKeys::default();
        let projection =
            CanonicalKeyProjection::new(keys.clone(), HashMap::from([(1, self.interfold)]));
        (keys, projection)
    }
}

pub(crate) fn synchronized_writer_fixture() -> Result<(E3id, Address, CanonicalPublicKeys)> {
    let fixture = Fixture::new()?;
    let (keys, mut projection) = fixture.projection();
    for fact in fixture.facts() {
        projection.observe(&event(fact, EventSource::Evm, Some(1)))?;
    }
    assert!(keys.get(&fixture.request.e3_id).is_some());
    Ok((fixture.request.e3_id, fixture.interfold, keys))
}

#[test]
fn synchronized_authority_waits_for_all_confirmed_prerequisites() -> Result<()> {
    let f = Fixture::new()?;
    let id = &f.request.e3_id;
    // The request precedes its publication in the chain journal. Context and authority joins must
    // also work when the independently delivered proof/byte observations arrive first.
    for order in [[1, 0, 2, 3], [0, 1, 3, 2], [0, 2, 3, 1], [0, 3, 2, 1]] {
        let (keys, mut projection) = f.projection();
        for (step, index) in order.into_iter().enumerate() {
            projection.observe(&event(
                f.facts()[index].clone(),
                EventSource::Evm,
                Some(index as u64 + 1),
            ))?;
            assert_eq!(keys.get(id).is_some(), step == 3);
        }
        let key = keys.get(id).unwrap();
        assert_eq!(key.committee, f.committee);
        assert_eq!(key.honest_committee, vec![f.committee[0], f.committee[2]]);
        let CanonicalDkgAnchors::Synchronized(authority) = &key.dkg_anchors else {
            panic!()
        };
        assert_eq!(authority.key_bundle_commits, vec![[7; 32], [8; 32]]);
        for data in f.facts() {
            projection.observe(&event(data, EventSource::Evm, Some(5)))?;
        }
        assert_eq!(keys.get(id), Some(key));
        assert!(!BfvProfile::SyncDecInsecure64.admission_enabled());
    }
    Ok(())
}

#[actix::test]
async fn unsupported_synchronized_versions_fail_live_pipeline_as_well_as_recovery() -> Result<()> {
    use e3_event_system::EventSystem;
    use std::time::Duration;
    for context_version in [true, false] {
        let mut f = Fixture::new()?;
        f.context.schema_version += 1;
        f.authority.version += 1;
        let data: InterfoldEventData = if context_version {
            f.context.clone().into()
        } else {
            f.authority().into()
        };
        let (_, mut replay) = f.projection();
        assert!(replay
            .observe(&event(data.clone(), EventSource::Evm, Some(1)))
            .is_err());

        let system = EventSystem::new().with_fresh_bus().with_aggregate_config(
            e3_events::AggregateConfig::new(HashMap::from([(AggregateId::new(1), Duration::ZERO)])),
        );
        let mut failure = system.failure_receiver();
        let bus = system.handle()?.enable("unsupported-authority");
        let (keys, projection) = f.projection();
        projection.attach(&bus).await?;
        bus.publish_from_remote(data.clone(), 1, Some(1), EventSource::Evm)?;
        actix::clock::timeout(Duration::from_secs(2), failure.changed()).await??;
        assert!(failure
            .borrow()
            .as_ref()
            .unwrap()
            .contains("unsupported synchronized"));
        assert!(keys.get(&f.request.e3_id).is_none());
        assert!(bus
            .publish_from_remote(data, 2, Some(2), EventSource::Evm)
            .is_err());
        bus.publish_shutdown_and_wait().await?;
    }
    Ok(())
}

#[test]
fn local_peer_unconfirmed_and_wrong_contract_facts_cannot_supply_sync_authority() -> Result<()> {
    let f = Fixture::new()?;
    for missing in 0..4 {
        for (source, block) in [
            (EventSource::Local, Some(1)),
            (EventSource::Net, Some(1)),
            (EventSource::Evm, None),
        ] {
            let (keys, mut projection) = f.projection();
            let facts = f.facts();
            projection.observe(&event(facts[missing].clone(), source, block))?;
            for (index, data) in facts
                .into_iter()
                .enumerate()
                .filter(|(index, _)| *index != missing)
            {
                projection.observe(&event(data, EventSource::Evm, Some(index as u64 + 1)))?;
            }
            assert!(keys.get(&f.request.e3_id).is_none());
        }
    }
    for is_proof in [true, false] {
        let (keys, mut projection) = f.projection();
        projection.observe(&event(f.request.clone(), EventSource::Evm, Some(1)))?;
        projection.observe(&event(f.context.clone(), EventSource::Evm, Some(1)))?;
        let mut wrong = if is_proof { f.proof() } else { f.authority() };
        wrong.contract = "Interfold".into();
        projection.observe(&event(wrong, EventSource::Evm, Some(2)))?;
        projection.observe(&event(
            if is_proof { f.authority() } else { f.proof() },
            EventSource::Evm,
            Some(2),
        ))?;
        assert!(keys.get(&f.request.e3_id).is_none());
    }
    let keys = CanonicalPublicKeys::default();
    let mut projection = CanonicalKeyProjection::new(keys.clone(), HashMap::new());
    for data in f.facts() {
        projection.observe(&event(data, EventSource::Evm, Some(1)))?;
    }
    assert!(keys.synchronized_context(&f.request.e3_id).is_none());
    Ok(())
}

#[test]
fn confirmed_sync_facts_are_immutable_and_proof_rows_must_match_authority() -> Result<()> {
    let f = Fixture::new()?;
    let (keys, mut projection) = f.projection();
    for data in f.facts() {
        projection.observe(&event(data, EventSource::Evm, Some(1)))?;
    }
    let original = keys.get(&f.request.e3_id);
    let mut changed = f.context.clone();
    changed.context.verifying_contract = Address::repeat_byte(6);
    assert!(projection
        .observe(&event(changed, EventSource::Evm, Some(2)))
        .is_err());
    let mut changed = f.request.clone();
    changed.request_block += 1;
    assert!(projection
        .observe(&event(changed, EventSource::Evm, Some(2)))
        .is_err());
    for change_authority in [true, false] {
        let mut changed = Fixture::new()?;
        // Use the same native PK; only change one joined fact, not random setup generation.
        changed.authority = f.authority.clone();
        changed.fields = f.fields.clone();
        if change_authority {
            changed.authority.keyBundleCommits[0] = B256::repeat_byte(9);
        } else {
            changed.fields[7] = B256::repeat_byte(9);
        }
        let data = if change_authority {
            changed.authority()
        } else {
            changed.proof()
        };
        assert!(projection
            .observe(&event(data.clone(), EventSource::Evm, Some(2)))
            .is_err());
        let (fresh_keys, mut fresh) = f.projection();
        fresh.observe(&event(f.request.clone(), EventSource::Evm, Some(1)))?;
        fresh.observe(&event(f.context.clone(), EventSource::Evm, Some(1)))?;
        fresh.observe(&event(data, EventSource::Evm, Some(2)))?;
        assert!(fresh
            .observe(&event(
                if change_authority {
                    f.proof()
                } else {
                    f.authority()
                },
                EventSource::Evm,
                Some(2)
            ))
            .is_err());
        assert!(fresh_keys.get(&f.request.e3_id).is_none());
    }
    assert_eq!(keys.get(&f.request.e3_id), original);
    Ok(())
}

#[actix::test]
async fn full_confirmed_journal_restores_dormant_setup_and_terminal_cleanup() -> Result<()> {
    use e3_event_system::EventSystem;
    use e3_events::{AggregateConfig, EventBusFanout};
    use std::time::Duration;
    let f = Fixture::new()?;
    let aggregate = AggregateId::new(1);
    let system = EventSystem::new()
        .with_fresh_bus()
        .with_aggregate_config(AggregateConfig::new(HashMap::from([(
            aggregate,
            Duration::ZERO,
        )])));
    let bus = system.handle()?.enable("synchronized-authority-history");
    for data in f.facts() {
        bus.publish_from_remote(data, 0, Some(1), EventSource::Evm)?;
    }
    bus.publish_from_remote(
        CommitteePublished {
            e3_id: f.request.e3_id.clone(),
            public_key: f.bytes.clone(),
            nodes: f.committee.iter().map(ToString::to_string).collect(),
            proof: ArcBytes::from_bytes(&[]),
        },
        0,
        Some(2),
        EventSource::Evm,
    )?;
    bus.flush_event_pipeline().await?;
    let (keys, mut projection) = f.projection();
    projection
        .recover(
            &system.eventstore_reader()?.seq(),
            &[aggregate],
            HashSet::new(),
        )
        .await?;
    assert_eq!(keys.public_key(&f.request.e3_id), Some(f.bytes.clone()));
    assert_eq!(
        keys.synchronized_context(&f.request.e3_id),
        Some(f.context.context)
    );
    projection.attach(&bus).await?;
    bus.event_bus()
        .send(EventBusFanout(event(
            E3StageChanged {
                e3_id: f.request.e3_id.clone(),
                previous_stage: E3Stage::CiphertextReady,
                new_stage: E3Stage::Complete,
            },
            EventSource::Evm,
            Some(3),
        )))
        .await??;
    for data in f.facts() {
        bus.event_bus()
            .send(EventBusFanout(event(data, EventSource::Evm, Some(1))))
            .await??;
    }
    assert!(keys.get(&f.request.e3_id).is_none());
    assert!(keys.synchronized_context(&f.request.e3_id).is_none());
    assert!(keys.public_key(&f.request.e3_id).is_none());
    Ok(())
}
