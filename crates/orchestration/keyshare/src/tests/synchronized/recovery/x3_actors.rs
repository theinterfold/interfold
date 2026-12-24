// SPDX-License-Identifier: LGPL-3.0-only

//! One in-process request. The fixture supplies the registry confirmation and clock; actors
//! keep their private DKG state and sign their own consents and decryption contributions.

#[path = "x3_actors/benchmark.rs"]
mod benchmark;

use super::super::publication::DriveSetup;
use super::*;
use benchmark::{CheckedPlaintext, Timings};
use e3_aggregator::synchronized_plaintext::FixedSetPlaintext;
use e3_event_system::EventSystem;
use e3_events::{AggregateConfig, AggregateId, CiphertextOutputPublished, SynchronizedDkgContext};
use e3_request::canonical_key::{AttemptDelivery, SynchronizedDkgSelection};
use e3_zk_prover::synchronized::fixed_set::verify_saved_result;
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

/// The joins, C5 and publication proofs run outside the actors, after their DKG window opens. They
/// took about 2h15m for secure Medium and 3h35m for degree-64 Medium on a loaded host. With the
/// fixture's default two hours, the designated Medium actors then emitted no C6.
const X3_ACTOR_DKG_WINDOW_SECS: u64 = 24 * 60 * 60;

/// An owner that skips its contribution emits nothing. Fail with its ID before the whole flow
/// timeout; a secure Medium C6 takes a few minutes.
const C6_WAIT: Duration = Duration::from_secs(60 * 60);

pub(in super::super::super) async fn x3_actor_request(
    committee: CiphernodesCommitteeSize,
) -> Result<()> {
    let shape = committee.values();
    let profile = x3_test_profile(BfvProfile::SyncDecX3Secure8192)?;
    let plaintext_timeout = benchmark::plaintext_flow_timeout()?;
    let mut timings = Timings::default();
    let build = Instant::now();
    // Small and Medium DKG trees add the C3 group that the generic definition list omits.
    let circuits: Vec<_> = CircuitName::synchronized_dkg(committee)
        .into_iter()
        .chain(CircuitName::SYNCHRONIZED_DECRYPTION)
        .collect();
    let (_work, prover) = request_prover(profile, committee, &circuits)?;
    let actor_start = Instant::now();
    timings.record(
        "Private circuit compilation and VK generation",
        actor_start - build,
    );
    let controller = Address::repeat_byte(0x11);
    let id = E3id::new("2597", 31337);
    let mut signers: Vec<_> = (0..shape.n).map(|_| PrivateKeySigner::random()).collect();
    signers.sort_by_key(|s| s.address());
    let mut ciphers = Vec::new();
    for owner in 0..shape.n {
        ciphers.push(cipher(owner).await?);
    }
    let selection = SynchronizedDkgSelection {
        params_profile: profile,
        committee_size: committee,
        interfold_address: controller,
        committee: signers.iter().map(|s| s.address()).collect(),
    };
    let context = SynchronizedDkgContext {
        registry: Address::repeat_byte(0x22),
        verifying_contract: Address::repeat_byte(0x33),
        crypto_config_id: profile.crypto_config_id(committee)?.0,
    };
    let keys = CanonicalPublicKeys::default();
    keys.remember_synchronized_selection(id.clone(), selection.clone())?;
    keys.remember_synchronized_context(id.clone(), context)?;
    let rt = DecryptionRuntime {
        prover,
        pool: e3_task_pool::TaskPool::new(1, 1),
        task_scope: format!("{committee}-x3"),
        timing: Arc::new(|_| Box::pin(async { Ok((7200, 1)) })),
    };
    let mut setup = Setup::for_request(
        ciphers,
        controller,
        Configs::for_profile(profile, committee)?,
        id.clone(),
        signers,
    )?;
    setup.dkg_window_secs = X3_ACTOR_DKG_WINDOW_SECS;
    timings.record(
        "Prepare committee and native DKG material",
        actor_start.elapsed(),
    );
    let (nodes, publication) = signed_dkg(setup, &keys, &rt, &mut timings).await?;
    let consents_start = Instant::now();
    let mut intent = publication.planned.intent;
    for (owner, result) in publication.recipients {
        let node = &nodes[owner as usize];
        let consent = node
            .bus
            .wait_for(EventType::SynchronizedDkgConsentPublished);
        node.actor
            .send(DriveSetup {
                result: Some(TypedEvent::new(result, test_ec(700))),
                effects: true,
            })
            .await??;
        let event = actix::clock::timeout(Duration::from_secs(30), consent)
            .await
            .with_context(|| format!("timed out waiting for DKG consent from owner {owner}"))??;
        let InterfoldEventData::SynchronizedDkgConsentPublished(message) = event.into_data() else {
            anyhow::bail!("missing DKG consent for owner {owner}");
        };
        intent.consents.push(message.attestation);
    }
    // Model registry confirmation only after cryptographic publication verification and all H
    // ordered signatures. This checks the emitted public-key bytes against the proof's commitment.
    ensure!(keys.get(&id).is_none() && intent.e3_id == id);
    let authority = selection.validate_publication(context, &intent)?;
    keys.insert_synchronized_dkg_authority(id.clone(), authority)?;
    keys.remember_dkg_key(&id, intent.expected.public_key.clone())?;
    let pk = PublicKey::from_bytes(
        &keys.public_key(&id).context("missing confirmed DKG key")?,
        &publication.public_key.params,
    )?;
    ensure!(pk.to_bytes() == publication.public_key.to_bytes());
    timings.record(
        "DKG consents and key confirmation",
        consents_start.elapsed(),
    );
    let checked = actix::clock::timeout(
        plaintext_timeout,
        decrypt_sum(
            profile,
            committee,
            &nodes,
            &id,
            keys,
            &rt,
            &pk,
            &mut timings,
        ),
    )
    .await
    .with_context(|| {
        format!("{committee} plaintext flow timed out after {plaintext_timeout:?}")
    })??;
    let actor_count = nodes.len();
    for node in nodes {
        node.stop().await?;
    }
    timings.record(
        "Entire actor run (including checks and shutdown)",
        actor_start.elapsed(),
    );
    timings.export(&intent, &checked, actor_count, &rt.prover)
}

async fn signed_dkg(
    mut setup: Setup,
    keys: &CanonicalPublicKeys,
    rt: &DecryptionRuntime,
    timings: &mut Timings,
) -> Result<(Vec<Node>, publication::ProvenPublication)> {
    let leaves_start = Instant::now();
    let id = setup.selected[0].e3_id.clone();
    // Non-prefix availability is an input to DKG. Decryption learns its owners only from the
    // confirmed publication, not this availability schedule. Even IDs come first; Small and
    // Medium need some odd IDs to reach H, so their T+1 owners are a strict prefix of H.
    let n = setup.selected.len() as u64;
    let available = (0..n)
        .step_by(2)
        .chain((1..n).step_by(2))
        .take(setup.config.committee.values().h)
        .collect::<BTreeSet<_>>();
    ensure!(available.len() == setup.config.committee.values().h);
    let inputs = dealer_artifacts(&mut setup, Some(&rt.prover), &available)?;
    let roster = signed_roster(&setup, &available)?;
    let calculations = calculations(&setup, &available)?;
    // Completing a calculation starts a wall-clock C4 collector. Finish all C4 proofs before
    // starting even the first collector; the actors still check the jobs against their own state.
    let mut local_c4 = Vec::new();
    for (owner, job) in calculations.iter().enumerate() {
        local_c4
            .push(signed_c4(&setup, owner, &job.request, &job.material, Some(&rt.prover)).await?);
    }
    let mut nodes = Vec::new();
    for (owner, calculation) in calculations.into_iter().enumerate() {
        let (bus, history) = test_bus();
        let db = DataStore::from_in_mem(&InMemStore::new(false).start());
        let node = Node::from_store(
            db,
            bus,
            history,
            owner,
            &setup,
            Some(&inputs),
            Some((keys, rt)),
        )
        .await?;
        complete_c4_job(
            &node,
            &setup.config,
            CompleteQualifiedCalculation {
                calculation,
                roster: roster.clone(),
                shares: roster
                    .dealers
                    .iter()
                    .filter(|d| d.party_id != owner as u64)
                    .map(|d| inputs.messages[&(d.party_id as usize, owner)].clone())
                    .collect(),
            },
            &local_c4[owner],
        )
        .await?;
        nodes.push(node);
    }
    let mut recovered = Vec::new();
    for (owner, node) in nodes.iter().enumerate() {
        for dealer in &roster.dealers {
            if dealer.party_id != owner as u64 {
                node.actor
                    .send(keyshare_event(
                        local_c4[dealer.party_id as usize].clone(),
                        600 + dealer.party_id,
                        EventSource::Net,
                    ))
                    .await?;
            }
        }
        let root = node.root(&id).await?;
        let state = node
            .repositories
            .threshold_keyshare(&id)
            .read()
            .await?
            .context("missing keyshare")?;
        ensure!(state.dkg_roster_fixed && state.honest_parties.as_ref() == Some(&available));
        recovered.push((root, state.try_into()?));
    }
    let joins_start = Instant::now();
    timings.record(
        "Signed C0–C4 proofs and roster fixation",
        joins_start - leaves_start,
    );
    let publication = publication::prove(
        &recovered,
        &setup.pending,
        &local_c4,
        &rt.prover,
        setup.interfold,
        &setup.signers,
    )
    .await?;
    timings.record(
        "Dealer and recipient joins, C5 and DKG publication proof",
        joins_start.elapsed(),
    );
    Ok((nodes, publication))
}

async fn complete_c4_job(
    node: &Node,
    config: &Configs,
    job: CompleteQualifiedCalculation,
    prepared: &DecryptionKeyShared,
) -> Result<()> {
    let id = job.roster.e3_id.clone();
    let request = job.calculation.request.clone();
    node.actor.send(job).await??;
    let root = node.root(&id).await?;
    let pending = root
        .decryption_share_proofs_pending
        .as_ref()
        .context("actor lost C4 request")?;
    ensure!(
        pending.sk_request == request
            && pending.e3_id == id
            && prepared.e3_id == id
            && prepared.party_id == pending.party_id,
        "prepared C4 does not match the stored request for owner {}",
        pending.party_id
    );
    root.synchronized
        .as_ref()
        .context("actor lost DKG material")?
        .validate_c4(
            config,
            &id,
            pending.party_id.try_into()?,
            &prepared.signed_sk_decryption_proof,
        )
}

#[actix::test]
async fn prepared_c4_must_match_the_actor_anchored_dealer_messages() -> Result<()> {
    let ciphers = vec![cipher(0).await?, cipher(1).await?, cipher(2).await?];
    let mut setup = Setup::with_ciphers(ciphers).await?;
    let dealers = DEALERS.into();
    let inputs = dealer_artifacts(&mut setup, None, &dealers)?;
    let roster = signed_roster(&setup, &dealers)?;
    let owner = 1; // Recipient outside the non-prefix dealer roster.
    let calculation = calculations(&setup, &dealers)?.remove(owner);
    let valid = signed_c4(
        &setup,
        owner,
        &calculation.request,
        &calculation.material,
        None,
    )
    .await?;
    let substituted = provisional_c4(&setup, owner, &calculation)?;
    for (proof, expected_match) in [(valid, true), (substituted, false)] {
        let (bus, history) = test_bus();
        let db = DataStore::from_in_mem(&InMemStore::new(false).start());
        let node = Node::from_store(db, bus, history, owner, &setup, Some(&inputs), None).await?;
        let job = CompleteQualifiedCalculation {
            calculation: calculation.clone(),
            shares: roster
                .dealers
                .iter()
                .map(|d| inputs.messages[&(d.party_id as usize, owner)].clone())
                .collect(),
            roster: roster.clone(),
        };
        let result = complete_c4_job(&node, &setup.config, job, &proof).await;
        node.stop().await?;
        if expected_match {
            result?;
        } else {
            assert!(result
                .unwrap_err()
                .to_string()
                .contains("exact recipient/CRT dealer messages"));
        }
    }
    Ok(())
}

async fn decrypt_sum(
    profile: BfvProfile,
    committee: CiphernodesCommitteeSize,
    nodes: &[Node],
    id: &E3id,
    keys: CanonicalPublicKeys,
    rt: &DecryptionRuntime,
    pk: &PublicKey,
    timings: &mut Timings,
) -> Result<CheckedPlaintext> {
    let encrypt = Instant::now();
    let ciphertext = encrypted_sum(pk)?;
    timings.record("Encrypt operands and add ciphertexts", encrypt.elapsed());
    let commitment = e3_bfv_client::compute_ct_commitment_with_params(&ciphertext, &pk.params)?;
    keys.remember_synchronized_output(id, keccak256(&ciphertext), commitment)?;
    keys.remember_synchronized_ciphertext_ready(id);
    let bytes = vec![ArcBytes::from_bytes(&ciphertext)];
    let opening = keyshare_event(
        CiphertextOutputPublished {
            e3_id: id.clone(),
            ciphertext_output: bytes.clone(),
            ciphertext_commitment: commitment,
        },
        800,
        EventSource::Local,
    );
    keys.remember_synchronized_opening(id, &bytes, opening.get_ctx(), true)?;
    let plan = keys
        .synchronized_decryption_definition(id, profile, &bytes)?
        .context("missing confirmed decryption plan")?;
    ensure!(
        plan.committee() == committee
            && plan.designated().len() == committee.values().threshold + 1
    );
    let journal = EventSystem::new()
        .with_fresh_bus()
        .with_aggregate_config(AggregateConfig::new(HashMap::from([(
            AggregateId::from_chain_id(Some(id.chain_id())),
            Duration::ZERO,
        )])));
    let bus = journal.handle()?.enable("x3-plaintext");
    let mut bundles = Vec::new();
    let opening_start = Instant::now();
    let masked = plan.designated_mask().is_some();
    let delivery = if masked {
        // This fixture shares a projection. Deliver each signed header to it and independently
        // journal the same messages for the plaintext collector's own verification.
        let mut delivery = AttemptDelivery::default();
        for &owner in plan.designated() {
            let node = &nodes[owner as usize];
            let header = node.bus.wait_for(EventType::SynchronizedDecryptionMessage);
            node.actor.send(opening.clone()).await?;
            node.actor.send(DriveDefinition).await??;
            let event = actix::clock::timeout(C6_WAIT, header).await??;
            let InterfoldEventData::SynchronizedDecryptionMessage(message) = event.into_data()
            else {
                anyhow::bail!("missing commitment for owner {owner}");
            };
            ensure!(message.bundle.is_none() && message.vote.party_id == owner);
            delivery.observe(&plan, &message)?;
            let received = bus.wait_for(EventType::SynchronizedDecryptionMessage);
            bus.publish_from_remote(message, 850 + u128::from(owner), None, EventSource::Net)?;
            keys.note_synchronized_candidate(id, received.await?.seq());
        }
        ensure!(delivery.commitments_complete(&plan));
        timings.record("Collect signed share commitments", opening_start.elapsed());
        Some(delivery)
    } else {
        None
    };
    let ty = if masked {
        EventType::SynchronizedDecryptionMessage
    } else {
        EventType::DecryptionshareCreated
    };
    // The last header can wake every owner immediately. Subscribe before releasing it.
    let releases: Vec<_> = plan
        .designated()
        .iter()
        .map(|&owner| nodes[owner as usize].bus.wait_for(ty))
        .collect();
    if let Some(delivery) = delivery {
        keys.record_synchronized_delivery(&plan, delivery);
    }
    for (&owner, signed) in plan.designated().iter().zip(releases) {
        let node = &nodes[owner as usize];
        if !masked {
            node.actor.send(opening.clone()).await?;
            node.actor.send(DriveDefinition).await??;
        }
        let event = actix::clock::timeout(C6_WAIT, signed)
            .await
            .with_context(|| format!("owner {owner} emitted no C6 within {C6_WAIT:?}"))?
            .with_context(|| format!("waiting for owner {owner} C6"))?;
        let bundle = match event.get_data() {
            InterfoldEventData::DecryptionshareCreated(bundle) if !masked => bundle,
            InterfoldEventData::SynchronizedDecryptionMessage(message) if masked => {
                plan.authenticate_vote(message)?;
                message.bundle.as_deref().context("missing committed C6")?
            }
            _ => anyhow::bail!("missing C6 for owner {owner}"),
        };
        ensure!(bundle.e3_id == *id && bundle.party_id == u64::from(owner));
        bundles.push(bundle.clone());
        let received = bus.wait_for(ty);
        bus.publish_from_remote(
            event.into_data(),
            900 + u128::from(owner),
            None,
            EventSource::Net,
        )?;
        let received = actix::clock::timeout(Duration::from_secs(30), received).await??;
        keys.note_synchronized_candidate(id, received.seq());
    }
    let aggregation_start = Instant::now();
    timings.record(
        "Ciphertext opening through signed C6 collection",
        aggregation_start - opening_start,
    );
    let output = bus.wait_for(EventType::PlaintextAggregated);
    let collector = FixedSetPlaintext::new(
        bus,
        id.clone(),
        keys,
        rt.clone(),
        journal.eventstore_reader()?.seq(),
        journal.store()?.scope("x3-plaintext"),
        true,
        true,
    )
    .start();
    let event = output
        .await
        .with_context(|| format!("waiting for {committee} plaintext"))?;
    let observed = Instant::now();
    timings.record(
        "Fixed-set aggregation -> PlaintextAggregated",
        observed - aggregation_start,
    );
    timings.record(
        "Ciphertext opening -> PlaintextAggregated",
        observed - opening_start,
    );
    ensure!(event.source() == EventSource::Local);
    let InterfoldEventData::PlaintextAggregated(result) = event.into_data() else {
        anyhow::bail!("missing plaintext result");
    };
    ensure!(result.e3_id == *id);
    ensure!(
        verify_saved_result(&rt.prover, &plan, &bundles, &result, "x3-result")?,
        "final proof does not bind this request's signed C6 rows"
    );
    let [output] = result.decrypted_output.as_slice() else {
        anyhow::bail!("expected exactly one plaintext")
    };
    let value = u64::from_le_bytes(output[..8].try_into()?);
    ensure!(value == 37 && output[8..].iter().all(|&b| b == 0));
    timings.record("Verify request-bound plaintext", observed.elapsed());
    eprintln!(
        "{committee} x3 E3 {id}: signed DKG, verified owners {:?}, PlaintextAggregated = 37",
        plan.designated()
    );
    collector
        .send(keyshare_event(e3_events::Shutdown, 999, EventSource::Local))
        .await?;
    Ok(CheckedPlaintext {
        value,
        owners: plan.designated().to_vec(),
        ciphertext_commitment: commitment,
        proof: result.decryption_aggregator_proofs[0].clone(),
    })
}
