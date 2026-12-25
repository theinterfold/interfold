// SPDX-License-Identifier: LGPL-3.0-only

//! Confirmed-observation/read-model tests, not cryptographic proof acceptance.

use super::*;
use crate::contracts::ISynchronizedDkgPublication;
use e3_committee_hash::{hash_committee_addresses, DkgSetupContext};
use e3_events::{
    E3Stage, E3StageChanged, EvmLogObserved, SynchronizedDkgContext,
    SynchronizedDkgContextEstablished, SYNCHRONIZED_DKG_CONTEXT_SCHEMA_VERSION,
};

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

impl Fixture {
    fn new() -> Result<Self> {
        Self::for_profile(BfvProfile::SyncDecInsecure64)
    }

    fn for_profile(profile: BfvProfile) -> Result<Self> {
        let size = CiphernodesCommitteeSize::Minimum;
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
            threshold_m: 1,
            threshold_n: 3,
            params_profile: profile,
            crypto_config_id: profile.crypto_config_id(size)?.0,
            params: ArcBytes::from_bytes(&e3_fhe_params::encode_bfv_params(&params)),
            ..Default::default()
        };
        let committee: Vec<_> = (1..=3).map(Address::repeat_byte).collect();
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
            partyIds: vec![U256::ZERO, U256::from(2)],
            thresholdPkCommits: vec![B256::repeat_byte(3), B256::repeat_byte(4)],
            skAggCommits: vec![B256::repeat_byte(5), B256::repeat_byte(6)],
            keyBundleCommits: vec![B256::repeat_byte(7), B256::repeat_byte(8)],
        };
        let mut fields = vec![B256::repeat_byte(1); 14];
        fields[2] = B256::from(U256::from_be_slice(&binding[..16]).to_be_bytes::<32>());
        fields[3] = B256::from(U256::from_be_slice(&binding[16..]).to_be_bytes::<32>());
        fields[4] = B256::ZERO;
        fields[5] = U256::from(2).to_be_bytes::<32>().into();
        fields[6] = authority.dealerBatch;
        fields[7..9].copy_from_slice(&authority.thresholdPkCommits);
        fields[9..11].copy_from_slice(&authority.skAggCommits);
        fields[11..13].copy_from_slice(&authority.keyBundleCommits);
        fields[13] = commitment.into();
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

#[actix::test]
async fn c4_history_requires_the_frozen_emitter_and_an_unbroken_parent_chain() -> Result<()> {
    use e3_event_system::EventSystem;
    use e3_evm_contracts::synchronized_dkg::ISynchronizedC4::C4RosterAccepted;
    use e3_request::canonical_key::C4Proposal;
    use std::time::Duration;

    let f = Fixture::for_profile(BfvProfile::SyncDecX3Insecure64)?;
    let id = &f.request.e3_id;
    let wrapper = f.context.context.verifying_contract;
    let other = Address::repeat_byte(10);
    let open = || -> Result<_> {
        let (keys, mut projection) = f.projection();
        keys.watch_c4_wrapper(1, wrapper)?;
        keys.watch_c4_wrapper(1, other)?;
        projection.observe(&event(f.request.clone(), EventSource::Evm, Some(1)))?;
        projection.observe(&event(f.context.clone(), EventSource::Evm, Some(1)))?;
        let finalized = e3_events::CommitteeFinalized {
            e3_id: id.clone(),
            committee: f.committee.iter().map(ToString::to_string).collect(),
            scores: Vec::new(),
            chain_id: 1,
        };
        projection.observe(&event(finalized, EventSource::Evm, Some(2)))?;
        Ok((keys, projection))
    };
    let (keys, mut projection) = open()?;
    let accepted = |last: u64| -> Result<_> {
        let proposal = C4Proposal {
            parent: keys.c4_round(id).map(|p| p.digest).unwrap_or_default(),
            deadline: 100,
            dealers: [0, last]
                .map(|party_id| e3_events::DkgDealer {
                    party_id,
                    contribution_hash: [1 + party_id as u8; 32],
                })
                .to_vec(),
        };
        Ok(C4RosterAccepted {
            e3Id: id.clone().try_into()?,
            parent: proposal.parent,
            digest: keys.c4_approval_digest(id, &proposal)?,
            deadline: U256::from(proposal.deadline),
            replaceAfter: U256::from(30 * last),
            dealers: proposal
                .dealers
                .iter()
                .map(|d| U256::from(d.party_id))
                .collect(),
            versions: proposal
                .dealers
                .iter()
                .map(|d| d.contribution_hash.into())
                .collect(),
        })
    };
    let observed = |row: &C4RosterAccepted, emitter: Address| {
        let mut log = f.raw("C4RosterAccepted", row);
        log.contract = emitter.to_string();
        event(log, EventSource::Evm, Some(3))
    };
    assert!(
        accepted(0).is_err(),
        "issued a digest for duplicate dealer 0"
    );
    let mut parent = accepted(1)?;
    assert!(projection.observe(&observed(&parent, other)).is_err());
    assert!(keys.c4_round(id).is_none());
    let initial = observed(&parent, wrapper);
    // The reader can skip the request while still delivering the watched wrapper's logs.
    let (skipped, mut untracked) = f.projection();
    skipped.watch_c4_wrapper(1, wrapper)?;
    untracked.observe(&event(f.context.clone(), EventSource::Evm, Some(1)))?;
    untracked.observe(&initial)?;
    assert!(skipped.c4_round(id).is_none());
    projection.observe(&initial)?;
    parent.replaceAfter += U256::from(1);
    assert!(projection.observe(&observed(&parent, wrapper)).is_err());
    let child = accepted(2)?;
    let successor = observed(&child, wrapper);
    let (cold, mut incomplete) = open()?;
    assert!(incomplete.observe(&successor).is_err());
    assert!(cold.c4_round(id).is_none());
    // The publication fixture names [0, 2]. The same facts cannot install it under [0, 1].
    incomplete.observe(&initial)?;
    incomplete.observe(&event(f.proof(), EventSource::Evm, Some(4)))?;
    assert!(incomplete
        .observe(&event(f.authority(), EventSource::Evm, Some(4)))
        .is_err());
    assert!(cold.get(id).is_none());

    projection.observe(&successor)?;
    projection.observe(&initial)?;
    assert_eq!(keys.c4_round(id).unwrap().digest, child.digest);
    assert!(keys.get(id).is_none());
    projection.observe(&event(f.proof(), EventSource::Evm, Some(4)))?;
    projection.observe(&event(f.authority(), EventSource::Evm, Some(4)))?;
    assert!(keys.get(id).is_some());

    // Neither peer delivery nor an unconfirmed notification can advance or halt the chain.
    for (source, block) in [
        (EventSource::Net, Some(3)),
        (EventSource::Local, Some(3)),
        (EventSource::Evm, None),
    ] {
        let (keys, mut projection) = open()?;
        projection.observe(&event(successor.get_data().clone(), source, block))?;
        assert!(keys.c4_round(id).is_none());
    }

    // Live ingestion must also stop if either publication row reveals a missing advance.
    for (first, fact, reason) in [
        (None, successor.get_data().clone(), "missing C4 history"),
        (
            None,
            observed(&parent, other).get_data().clone(),
            "C4 acceptance differs from frozen context",
        ),
        (
            Some(f.proof()),
            f.authority().into(),
            "publication differs from confirmed C4 roster",
        ),
        (
            Some(f.authority()),
            f.proof().into(),
            "publication differs from confirmed C4 roster",
        ),
    ] {
        let directory = tempfile::tempdir()?;
        let aggregate = AggregateId::new(1);
        let system =
            EventSystem::persisted(directory.path().join("log"), directory.path().join("db"))
                .with_fresh_bus()
                .with_aggregate_config(e3_events::AggregateConfig::new(HashMap::from([(
                    aggregate,
                    Duration::ZERO,
                )])));
        let store = system.store()?;
        let mut failure = system.failure_receiver();
        let bus = system.handle()?.enable("incomplete-c4");
        let (keys, mut live) = open()?;
        let (_, mut cold) = open()?;
        if let Some(first) = first {
            let first = event(first, EventSource::Evm, Some(4));
            for projection in [&mut live, &mut cold] {
                projection.observe(&initial)?;
                projection.observe(&first)?;
            }
        }
        let before = keys.c4_round(id);
        live.attach(&bus).await?;
        let subscribers = bus.history();
        bus.publish_from_remote(fact, 1, Some(4), EventSource::Evm)?;
        // Already admitted before the fault is processed. Its receipt releases capacity;
        // only a subscriber delivery can justify advancing the snapshot cursor.
        bus.publish_from_remote(
            E3Requested {
                e3_id: E3id::new("91", 1),
                ..f.request.clone()
            },
            2,
            Some(5),
            EventSource::Evm,
        )?;
        actix::clock::timeout(Duration::from_secs(2), failure.changed()).await??;
        assert!(failure.borrow().as_ref().unwrap().contains(reason));
        assert_eq!(keys.c4_round(id), before);
        assert!(keys.get(id).is_none());
        assert!(bus
            .publish_from_remote(initial.get_data().clone(), 2, Some(5), EventSource::Evm)
            .is_err());
        // A queued replay bypasses live admission. It must see the same failure and cannot
        // fill the gap after the fact, even with an otherwise valid next row.
        let next = if before.is_none() {
            &initial
        } else {
            &successor
        };
        let error = bus
            .event_bus()
            .send(e3_events::EventBusFanout(next.clone()))
            .await?
            .unwrap_err();
        assert!(error.to_string().contains(reason));
        assert_eq!(keys.c4_round(id), before);
        bus.publish_shutdown_and_wait().await?;
        system
            .buffer()?
            .send(e3_events::FlushPendingSnapshots)
            .await??;
        assert_eq!(
            store
                .scope(e3_events::StoreKeys::aggregate_seq(aggregate))
                .read::<u64>()
                .await?,
            None,
            "advanced the snapshot past undelivered work"
        );
        let error = cold
            .recover(
                &system.eventstore_reader()?.seq(),
                &[aggregate],
                HashSet::new(),
            )
            .await
            .unwrap_err();
        assert!(error.to_string().contains(reason), "{error:#}");
        let delivered = subscribers.send(e3_events::GetEvents::new()).await?;
        assert!(
            matches!(delivered.as_slice(), [event] if matches!(event.get_data(), InterfoldEventData::Shutdown(_))),
            "rejected authority reached domain subscribers"
        );
    }
    Ok(())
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
