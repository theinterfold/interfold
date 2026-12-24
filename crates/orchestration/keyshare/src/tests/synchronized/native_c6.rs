// SPDX-License-Identifier: LGPL-3.0-only

use super::*;
use crate::synchronized::{ContributionWorker, LocalContribution};
use e3_task_pool::TaskPool;
use e3_zk_prover::{BBPath, ZkBackend, ZkProver};

fn local_setup(setup: &Setup, owner: usize) -> Result<(SynchronizedSetupIntent, SensitiveBytes)> {
    local_setup_for(setup, &DEALERS.into(), owner)
}

fn local_setup_for(
    setup: &Setup,
    dealers: &BTreeSet<u64>,
    owner: usize,
) -> Result<(SynchronizedSetupIntent, SensitiveBytes)> {
    let DecryptionKeyPlan::Proceed {
        calc_request,
        synchronized: Some(material),
        ..
    } = setup.plan_for(owner, dealers)?
    else {
        anyhow::bail!("missing native DKG plan");
    };
    let verdict = super::super::publication::result(setup, &material, owner)?;
    let intent = SynchronizedSetupIntent::new(
        setup.selected[owner].clone(),
        material,
        TypedEvent::new(verdict, test_ec(30)),
        setup.interfold,
        &setup.cipher,
    )?;
    Ok((
        intent,
        calculate_decryption_key(&setup.cipher, calc_request)?.sk_poly_sum,
    ))
}

#[derive(Message)]
#[rtype(result = "bool")]
struct ContributionIdle;

impl Handler<ContributionIdle> for ThresholdKeyshare {
    type Result = bool;

    fn handle(&mut self, _: ContributionIdle, _: &mut Self::Context) -> bool {
        self.contribution_running.is_none()
    }
}

#[actix::test]
async fn synchronized_small_only_designated_members_dispatch_a_contribution() -> Result<()> {
    use super::super::recovery::DriveDefinition;
    use e3_zk_prover::synchronized::fixed_set::DecryptionRuntime;
    use std::time::Duration;

    let size = CiphernodesCommitteeSize::Small;
    let shape = size.values();
    let id = E3id::new("42", 31337);
    let cipher = Arc::new(Cipher::from_password("test-password").await?);
    let mut signers: Vec<_> = (0..shape.n).map(|_| PrivateKeySigner::random()).collect();
    signers.sort_by_key(|s| s.address());
    let setup = Setup::for_request(
        vec![cipher.clone(); shape.n],
        Address::repeat_byte(0x11),
        Configs::for_profile(PROFILE, size)?,
        id.clone(),
        signers,
    )?
    .with_test_statements()?;
    // Omit slot zero so a roster position cannot be mistaken for a party ID.
    let dealers = (1..=shape.h as u64).collect();
    let last_designated = shape.threshold + 1;
    let next_dealer = last_designated + 1;
    let inputs = inputs_for(&setup, &dealers, last_designated)?;
    let dir = tempfile::tempdir()?;
    let worker = unavailable(dir.path());
    let runtime = DecryptionRuntime {
        pool: worker.pool,
        task_scope: worker.task_scope,
        prover: worker.prover,
        timing: Arc::new(|_| Box::pin(async { Ok((100, 12)) })),
    };
    let opening = keyshare_event(
        e3_events::CiphertextOutputPublished {
            e3_id: id.clone(),
            ciphertext_output: inputs.ciphertext.to_vec(),
            ciphertext_commitment: e3_bfv_client::compute_ct_commitment_with_params(
                &inputs.ciphertext[0],
                &setup.config.threshold,
            )?,
        },
        42,
        EventSource::Evm,
    );
    inputs
        .keys
        .remember_synchronized_opening(&id, &inputs.ciphertext, opening.get_ctx(), true)?;
    for owner in [last_designated, next_dealer] {
        let (intent, sk) = local_setup_for(&setup, &dealers, owner)?;
        intent.confirmed_setup(setup.interfold, &inputs.keys, &cipher)?;
        let selected = &setup.selected[owner];
        let (bus, history) = test_bus();
        let repos = DataStore::from_in_mem(&InMemStore::new(false).start()).repositories();
        let ready = ReadyForDecryption {
            pk_share: setup.pending[owner].full_share.pk_share.clone(),
            sk_poly_sum: sk,
            es_poly_sum: vec![],
            ..ready_for_c4_test()
        };
        let state = ThresholdKeyshareState::new(
            id.clone(),
            owner as u64,
            KeyshareState::ReadyForDecryption(ready),
            shape.threshold as u64,
            shape.n as u64,
            selected.params.clone(),
            selected.committee[owner].clone(),
        );
        let payloads = repos.threshold_keyshare_recovery_payloads(&id);
        let mut actor = ThresholdKeyshare::new(ThresholdKeyshareParams {
            state: repos.threshold_keyshare(&id).send(Some(state)),
            recovery: repos
                .threshold_keyshare_recovery(&id)
                .send(Some(Default::default())),
            recovery_payloads: ThresholdKeyshareRecoveryPayloads::new(payloads.clone()),
            bus: bus.clone(),
            cipher: cipher.clone(),
            params_profile: PROFILE,
            bfv_key: repos.threshold_keyshare_bfv_key(&id),
            interfold_address: setup.interfold,
            signer: setup.signers[owner].clone(),
            effects_enabled: true,
            dkg_timing_reader: Arc::new(|_| {
                Box::pin(async { anyhow::bail!("unexpected DKG timing") })
            }),
            lbfv_generation: test_lbfv_generation(),
        })
        .with_canonical_keys(inputs.keys.clone())
        .with_decryption_runtime(Some(runtime.clone()));
        actor.synchronized_setup = Some(intent);
        let node = actor.start();
        let notice = bus.wait_for(EventType::SynchronizedDecryptionMessage);
        // The pre-fanout projection has already seen the opening. A timer can run
        // before this actor receives its live copy, even on a healthy node.
        node.send(DriveDefinition).await??;
        actix::clock::timeout(Duration::from_secs(10), async {
            while !node.send(ContributionIdle).await? {
                actix::clock::sleep(Duration::from_millis(5)).await;
            }
            Ok::<_, anyhow::Error>(())
        })
        .await??;
        let contribution = payloads.scope("synchronized-contribution-v2").scope("0");
        assert!(contribution
            .scope("allocation")
            .read_checked::<SensitiveBytes>()
            .await?
            .is_none());
        node.send(opening.clone()).await?;
        node.send(DriveDefinition).await??;
        // The same live opening drives the last designated owner's native share even with
        // no proving artifacts. The next confirmed H member must not reserve or publish.
        if owner == last_designated {
            let event = actix::clock::timeout(Duration::from_secs(30), notice).await??;
            let InterfoldEventData::SynchronizedDecryptionMessage(message) = event.into_data()
            else {
                anyhow::bail!("missing signed commitment");
            };
            let plan = inputs
                .keys
                .synchronized_decryption_definition(&id, PROFILE, &inputs.ciphertext)?
                .unwrap();
            assert_eq!(plan.authenticate_vote(&message)?, shape.threshold);
            assert!(message.bundle.is_none());
            for part in ["allocation", "share", "commitment"] {
                assert!(contribution
                    .scope(part)
                    .read_checked::<SensitiveBytes>()
                    .await?
                    .is_some());
            }
            assert!(contribution
                .scope("signed")
                .read_checked::<SensitiveBytes>()
                .await?
                .is_none());
            let confirmed = inputs
                .saved
                .confirmed_setup(setup.interfold, &inputs.keys, &cipher)?;
            let store = ContributionStore::for_definition(
                &repos,
                plan,
                &confirmed,
                setup.signers[owner].address(),
                &cipher,
            )?;
            assert_eq!(
                store.signed_commitment(&setup.signers[owner]).await?,
                message
            );
        } else {
            bus.flush_event_pipeline().await?;
            assert!(history
                .send(GetEvents::<InterfoldEvent>::new())
                .await?
                .iter()
                .all(|event| !matches!(
                    event.get_data(),
                    InterfoldEventData::DecryptionshareCreated(_)
                        | InterfoldEventData::SynchronizedDecryptionMessage(_)
                )));
            assert!(contribution
                .scope("allocation")
                .read_checked::<SensitiveBytes>()
                .await?
                .is_none());
            use e3_events::DecryptionStatement;
            use e3_request::canonical_key::{AttemptDelivery, FailoverTiming};
            let plan = inputs
                .keys
                .synchronized_decryption_definition(&id, PROFILE, &inputs.ciphertext)?
                .unwrap();
            let timing = FailoverTiming {
                opened_at: 1,
                deadline: 100,
                commitment_window: 10,
                proof_window: 10,
                ready_ttl: 30,
                proposer_stagger: 1,
                completion_reserve: 10,
            };
            inputs.keys.configure_synchronized_failover(&id, timing)?;
            let mut delivery = AttemptDelivery::default();
            for &party in &plan.designated()[..shape.threshold] {
                let signed = plan
                    .vote(party, DecryptionStatement::Commitment([1; 32]))
                    .sign(
                        plan.authority().context.registry,
                        plan.scope(),
                        &setup.signers[party as usize],
                    )?;
                delivery.observe(&plan, &signed)?;
            }
            // No subsequent peer event or timer drives this standby after the scan.
            inputs.keys.note_synchronized_candidate(&id, 43);
            node.send(DriveDefinition).await??;
            assert!(inputs.keys.synchronized_failover(&plan).is_none());
            delivery.checked_through = 43;
            let expected = delivery
                .ready(&plan, timing, 12, plan.attempt().eligible)
                .unwrap();
            inputs.keys.record_synchronized_delivery(&plan, delivery);
            let msg = actix::clock::timeout(Duration::from_secs(10), notice).await??;
            let InterfoldEventData::SynchronizedDecryptionMessage(message) = msg.into_data() else {
                anyhow::bail!("missing READY")
            };
            plan.authenticate_vote(&message)?;
            assert_eq!(message.vote.statement, DecryptionStatement::Ready(expected));
        }
        node.send(Die).await?;
    }
    Ok(())
}

fn store(
    setup: &Setup,
    data: &DataStore,
    inputs: &Inputs,
    saved: &SynchronizedSetupIntent,
) -> Result<ContributionStore> {
    let selected = saved.selected();
    let plan = inputs
        .keys
        .synchronized_decryption_definition(
            &selected.e3_id,
            selected.params_profile,
            &inputs.ciphertext,
        )?
        .context("missing plan")?;
    ContributionStore::for_definition(
        &data.repositories(),
        plan,
        &saved.confirmed_setup(setup.interfold, &inputs.keys, &setup.cipher)?,
        setup.signers[selected.party_id as usize].address(),
        &setup.cipher,
    )
}

fn unavailable(dir: &std::path::Path) -> ContributionWorker {
    ContributionWorker {
        pool: TaskPool::new(1, 1),
        task_scope: "owner".into(),
        prover: ZkProver::new(&ZkBackend::new(
            BBPath::Custom(dir.join("absent-bb")),
            dir.join("absent-circuits"),
            dir.join("work"),
        )),
    }
}

#[actix::test]
async fn masked_owner_reuses_a_flushed_commitment_and_draws_only_for_a_live_successor() -> Result<()>
{
    use crate::synchronized::LiveReservation;
    use e3_request::canonical_key::DecryptionAttempt;

    let size = CiphernodesCommitteeSize::Small;
    let shape = size.values();
    let cipher = Arc::new(Cipher::from_password("test-password").await?);
    let setup = Setup::for_committee(
        vec![cipher; shape.n],
        Address::repeat_byte(11),
        PROFILE,
        size,
    )?;
    let dealers = (1..=shape.h as u64).collect();
    let owner = 2;
    let inputs = inputs_for(&setup, &dealers, owner)?;
    let (saved, sk) = local_setup_for(&setup, &dealers, owner)?;
    let id = &inputs.bundle.e3_id;
    let keys = &inputs.keys;
    let signer = &setup.signers[owner];
    let dir = tempfile::tempdir()?;
    let worker = unavailable(dir.path());
    let data = DataStore::from_in_mem(&InMemStore::new(false).start());
    let live = LiveReservation::default();
    keys.remember_synchronized_opening(id, &inputs.ciphertext, &test_ec(1), true)?;
    let parent = store(&setup, &data, &inputs, &saved)?;
    live.reserve_if_authorized(&parent, keys, true).await?;
    // A mismatched restored secret must not lock an unprovable share before C6 runs.
    let (_, wrong_sk) = local_setup_for(&setup, &dealers, owner + 1)?;
    let error = worker
        .run_definition(&parent, keys, &inputs.ciphertext[0], &wrong_sk)
        .await
        .err()
        .context("committed to a share under another owner's secret")?;
    assert!(
        error.to_string().contains("C6 opening does not match"),
        "{error:#}"
    );
    assert!(matches!(
        parent.resume().await?,
        ContributionProgress::Reserved(_)
    ));
    assert!(parent.signed_commitment(signer).await.is_err());
    ensure!(matches!(
        worker
            .run_definition(&parent, keys, &inputs.ciphertext[0], &sk)
            .await?,
        LocalContribution::Commitment
    ));
    let checkpoint = data
        .repositories()
        .threshold_keyshare_recovery_payloads(id)
        .scope("synchronized-contribution-v2")
        .scope("0")
        .scope("commitment");
    let broken = data.clone().with_flush_recipient(
        RefuseCheckpointFlush(checkpoint.clone())
            .start()
            .recipient(),
    );
    let blocked = store(&setup, &broken, &inputs, &saved)?;
    assert!(blocked.signed_commitment(signer).await.is_err());
    let sealed = checkpoint.read_checked::<SensitiveBytes>().await?.unwrap();
    let header = parent.signed_commitment(signer).await?;
    assert!(checkpoint.read_checked::<SensitiveBytes>().await? == Some(sealed));
    let ContributionProgress::Generated { noise, .. } = parent.resume().await? else {
        anyhow::bail!("commitment lost its share");
    };

    let first = DecryptionAttempt::initial(size);
    let next = DecryptionAttempt {
        number: 1,
        designated: first.designated << 1,
        eligible: first.eligible & !1,
        activated_at: 20,
    };
    keys.remember_synchronized_attempt(id, 1, next, Some(&test_ec(2)))?;
    let successor = store(&setup, &data, &inputs, &saved)?;
    live.reserve_if_authorized(&successor, keys, false).await?;
    assert!(!successor.has_allocation().await?);
    live.reserve_if_authorized(&successor, keys, true).await?;
    let ContributionProgress::Reserved(fresh) = successor.resume().await? else {
        anyhow::bail!("successor inherited the parent's share");
    };
    assert!(fresh.coefficients()? != noise.coefficients()?);
    assert_eq!(parent.signed_commitment(signer).await?, header);

    // A different confirmed branch at the same attempt number hits the original lock.
    keys.retire_synchronized_output(id);
    keys.remember_synchronized_output(
        id,
        keccak256(&inputs.ciphertext[0][..]),
        e3_bfv_client::compute_ct_commitment_with_params(
            &inputs.ciphertext[0],
            &setup.config.threshold,
        )?,
    )?;
    keys.remember_synchronized_ciphertext_ready(id);
    keys.remember_synchronized_attempt(
        id,
        1,
        DecryptionAttempt {
            designated: next.designated ^ (3 << (shape.threshold + 1)),
            ..next
        },
        Some(&test_ec(3)),
    )?;
    let fork = store(&setup, &data, &inputs, &saved)?;
    assert!(fork.resume().await.is_err());
    assert!(fork.reserve().await.is_err());
    let ContributionProgress::Reserved(original) = successor.resume().await? else {
        anyhow::bail!("fork overwrote the successor allocation");
    };
    assert!(fresh.coefficients()? == original.coefficients()?);
    Ok(())
}

#[actix::test]
async fn masked_signed_bundle_requires_its_flushed_commitment_after_reopen() -> Result<()> {
    let _exclusive = super::super::recovery::DISK_RECOVERY.lock().await;
    let size = CiphernodesCommitteeSize::Small;
    let shape = size.values();
    let cipher = Arc::new(Cipher::from_password("test-password").await?);
    let setup = Setup::for_committee(
        vec![cipher; shape.n],
        Address::repeat_byte(11),
        PROFILE,
        size,
    )?;
    let inputs = inputs_for(&setup, &(1..=shape.h as u64).collect(), 1)?;
    let signer = &setup.signers[1];
    let dir = tempfile::tempdir()?;
    let (bus, _) = test_bus();
    let open = || -> Result<_> {
        let data = DataStore::from_sled_store(&SledStore::new(&bus, &dir.path().to_path_buf())?);
        let local = store(&setup, &data, &inputs, &inputs.saved)?;
        Ok((data, local))
    };
    let (data, local) = open()?;
    local.reserve().await?;
    local
        .record_generated(&inputs.bundle.decryption_share[0])
        .await?;
    // The fixture uses a signed public row and a synthetic proof body. Only the
    // encrypted checkpoint ordering is under test here.
    assert!(matches!(
        local.resume().await?,
        ContributionProgress::AwaitingCommitment
    ));
    assert!(
        local.record_signed(&inputs.bundle).await.is_err(),
        "bundle skipped commitment"
    );
    let header = local.signed_commitment(signer).await?;
    local.record_signed(&inputs.bundle).await?;
    drop(local);
    data.shutdown().await?;
    drop(data);
    SledDb::close_all_connections();

    let (data, local) = open()?;
    assert_eq!(local.signed_commitment(signer).await?, header);
    assert!(matches!(local.resume().await?, ContributionProgress::Signed(b) if b == inputs.bundle));
    let checkpoint = data
        .repositories()
        .threshold_keyshare_recovery_payloads(&inputs.bundle.e3_id)
        .scope("synchronized-contribution-v2")
        .scope("0")
        .scope("commitment");
    // Even a new encryption of the same valid header is a different predecessor.
    let sealed = checkpoint.read_checked::<SensitiveBytes>().await?.unwrap();
    let bytes = sealed.access(&setup.cipher)?;
    checkpoint
        .write_sync(SensitiveBytes::new(bytes.to_vec(), &setup.cipher)?)
        .await?;
    assert!(local.resume().await.is_err());
    checkpoint.remove_sync().await?;
    assert!(local.resume().await.is_err());
    assert!(local.signed_commitment(signer).await.is_err());
    assert!(checkpoint.read_checked::<SensitiveBytes>().await?.is_none());
    drop(local);
    data.shutdown().await?;
    drop(data);
    SledDb::close_all_connections();
    Ok(())
}

#[actix::test]
async fn malformed_signed_c6_is_rejected_without_waiting_for_local_artifacts() -> Result<()> {
    use e3_zk_prover::synchronized::fixed_set::{authenticate, verify_contribution};

    let size = CiphernodesCommitteeSize::Small;
    let shape = size.values();
    let cipher = Arc::new(Cipher::from_password("test-password").await?);
    let setup = Setup::for_committee(
        vec![cipher; shape.n],
        Address::repeat_byte(11),
        PROFILE,
        size,
    )?;
    let inputs = inputs_for(&setup, &(1..=shape.h as u64).collect(), 1)?;
    let mut bundle = inputs.bundle;
    let plan = inputs
        .keys
        .synchronized_decryption_definition(&bundle.e3_id, PROFILE, &inputs.ciphertext)?
        .context("missing plan")?;
    let dir = tempfile::tempdir()?;
    let prover = unavailable(dir.path()).prover;
    let verify =
        |bundle: &DecryptionshareCreated| verify_contribution(&prover, &plan, bundle, "malformed");
    // The fixture signs an exact public row with a one-byte proof. Its owner could
    // otherwise stall the journal cursor, preventing a proof-timeout vote.
    authenticate(&plan, &bundle)?;
    assert!(!verify(&bundle)?);
    // The same bytes cannot be blamed on the sender under an unreviewed backend pin.
    let unknown = ZkProver::new(&ZkBackend::with_config(
        BBPath::Custom(dir.path().join("absent-bb")),
        dir.path().join("absent-circuits"),
        dir.path().join("work"),
        e3_zk_prover::ZkConfig {
            required_bb_version: "unreviewed".into(),
            ..Default::default()
        },
    ));
    let error = verify_contribution(&unknown, &plan, &bundle, "unknown-pin").unwrap_err();
    assert!(error.to_string().contains("bb unreviewed"), "{error:#}");

    for (byte, malformed) in [(0xff, true), (0, false)] {
        let mut payload = bundle.signed_decryption_proofs[0].payload.clone();
        payload.proof.data = ArcBytes::from_bytes(&[byte; 14_656]);
        bundle.signed_decryption_proofs[0] = SignedProofPayload::sign(payload, &setup.signers[1])?;
        if malformed {
            assert!(!verify(&bundle)?);
        } else {
            // A well-formed body needs a verifier. Its absence is still retryable.
            let error = verify(&bundle).unwrap_err();
            assert!(
                matches!(
                    error.downcast_ref::<e3_zk_prover::ZkError>(),
                    Some(e3_zk_prover::ZkError::CircuitNotFound(_))
                ),
                "{error:#}"
            );
        }
    }
    Ok(())
}

#[actix::test]
#[ignore = "independent Small collector journals and real C6 proofs; requires pinned nargo/bb"]
async fn masked_collectors_repair_selective_delivery_and_finish_a_prior_attempt() -> Result<()> {
    repair_and_finish_prior_attempt(CiphernodesCommitteeSize::Small).await
}

#[actix::test]
#[ignore = "independent Medium collector journals and real C6 proofs; requires pinned nargo/bb"]
async fn medium_masked_collectors_repair_selective_delivery_and_finish_a_prior_attempt(
) -> Result<()> {
    repair_and_finish_prior_attempt(CiphernodesCommitteeSize::Medium).await
}

async fn repair_and_finish_prior_attempt(size: CiphernodesCommitteeSize) -> Result<()> {
    use e3_aggregator::synchronized_plaintext::FixedSetPlaintext;
    use e3_event_system::EventSystem;
    use e3_events::{
        AggregateConfig, AggregateId, DecryptionStatement, DeliveryPhase,
        SynchronizedDecryptionMessage,
    };
    use e3_request::canonical_key::{
        DecryptionAttempt, FailoverTiming, SynchronizedDecryptionPlan,
    };
    use e3_zk_prover::synchronized::fixed_set::DecryptionRuntime;
    use std::{collections::HashMap, time::Duration};

    struct Peer {
        journal: EventSystem,
        bus: BusHandle,
        keys: CanonicalPublicKeys,
        collector: actix::Addr<FixedSetPlaintext>,
    }

    impl Peer {
        async fn receive(
            &self,
            plan: &SynchronizedDecryptionPlan,
            message: SynchronizedDecryptionMessage,
        ) -> Result<()> {
            let incoming = self.bus.wait_for(EventType::SynchronizedDecryptionMessage);
            self.bus
                .publish_from_remote(message, 50, None, EventSource::Net)?;
            let event = incoming.await?;
            let seq = event.seq();
            self.keys.note_synchronized_candidate(plan.e3_id(), seq);
            self.collector.send(event).await?;
            self.checked(plan, seq).await
        }

        async fn checked(&self, plan: &SynchronizedDecryptionPlan, seq: u64) -> Result<()> {
            actix::clock::timeout(Duration::from_secs(30), async {
                while self
                    .keys
                    .synchronized_delivery(plan)
                    .is_none_or(|d| d.checked_through < seq)
                {
                    actix::clock::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .with_context(|| {
                format!(
                    "collector stopped before sequence {seq}, winner: {}",
                    self.keys
                        .synchronized_delivery(plan)
                        .is_some_and(|d| d.complete(plan))
                )
            })
        }
    }

    let shape = size.values();
    let cipher = Arc::new(Cipher::from_password("test-password").await?);
    let setup = Setup::for_committee(
        vec![cipher; shape.n],
        Address::repeat_byte(11),
        PROFILE,
        size,
    )?;
    let dealers = (1..=shape.h as u64).collect();
    let inputs = inputs_for(&setup, &dealers, 1)?;
    let id = &inputs.bundle.e3_id;
    let plan = inputs
        .keys
        .synchronized_decryption_definition(id, PROFILE, &inputs.ciphertext)?
        .unwrap();
    let (dir, prover) = request_prover(PROFILE, size, &[CircuitName::ThresholdShareDecryption])?;
    let timing = FailoverTiming {
        opened_at: 10,
        deadline: 1000,
        commitment_window: 20,
        proof_window: 60,
        ready_ttl: 30,
        proposer_stagger: 2,
        completion_reserve: 90,
    };
    let peer = |name: &'static str| -> Result<Peer> {
        let keys = CanonicalPublicKeys::default();
        keys.remember_synchronized_context(id.clone(), plan.authority().context)?;
        keys.insert_synchronized_dkg_authority(id.clone(), inputs.keys.get(id).unwrap())?;
        keys.remember_synchronized_output(
            id,
            plan.ciphertext_hash(),
            plan.ciphertext_commitment(),
        )?;
        keys.remember_synchronized_ciphertext_ready(id);
        let opening = keyshare_event(
            CiphertextOutputPublished {
                e3_id: id.clone(),
                ciphertext_output: inputs.ciphertext.to_vec(),
                ciphertext_commitment: plan.ciphertext_commitment(),
            },
            1,
            EventSource::Evm,
        );
        keys.remember_synchronized_opening(id, &inputs.ciphertext, opening.get_ctx(), false)?;
        keys.configure_synchronized_failover(id, timing)?;
        let journal =
            EventSystem::new()
                .with_fresh_bus()
                .with_aggregate_config(AggregateConfig::new(HashMap::from([(
                    AggregateId::from_chain_id(Some(id.chain_id())),
                    Duration::ZERO,
                )])));
        let bus = journal.handle()?.enable(name);
        let runtime = DecryptionRuntime {
            pool: TaskPool::new(1, 1),
            prover: prover.clone(),
            task_scope: name.into(),
            timing: Arc::new(|_| Box::pin(async { Ok((1000, 91)) })),
        };
        let collector = FixedSetPlaintext::new(
            bus.clone(),
            id.clone(),
            keys.clone(),
            runtime,
            journal.eventstore_reader()?.seq(),
            journal.store()?.scope("standby"),
            false,
            true,
        )
        .start();
        Ok(Peer {
            journal,
            bus,
            keys,
            collector,
        })
    };
    let mut a = peer("incomplete-headers")?;
    let b = peer("complete-headers")?;
    let mut worker = unavailable(dir.path());
    let mut contributions = Vec::new();
    let ct = &inputs.ciphertext[0];
    for (i, &party) in plan.designated().iter().enumerate() {
        let owner = party as usize;
        let (saved, sk) = local_setup_for(&setup, &dealers, owner)?;
        let data = DataStore::from_in_mem(&InMemStore::new(false).start());
        let store = store(&setup, &data, &inputs, &saved)?;
        store.reserve().await?;
        ensure!(matches!(
            worker.run_definition(&store, &b.keys, ct, &sk).await?,
            LocalContribution::Commitment
        ));
        let header = store.signed_commitment(&setup.signers[owner]).await?;
        b.receive(&plan, header.clone()).await?;
        if i != shape.threshold {
            a.receive(&plan, header.clone()).await?;
        }
        contributions.push((store, sk, header));
    }
    worker.prover = prover.clone();
    let release = async |keys: &CanonicalPublicKeys,
                         (store, sk, mut message): (
        ContributionStore,
        SensitiveBytes,
        SynchronizedDecryptionMessage,
    )|
           -> Result<SynchronizedDecryptionMessage> {
        let LocalContribution::ReadyToSign { share, proof } =
            worker.run_definition(&store, keys, ct, &sk).await?
        else {
            anyhow::bail!("complete commitments did not enable C6");
        };
        let signer = &setup.signers[message.vote.party_id as usize];
        let bundle = DecryptionshareCreated {
            e3_id: id.clone(),
            party_id: message.vote.party_id.into(),
            node: signer.address().to_string(),
            decryption_share: vec![share],
            signed_decryption_proofs: vec![SignedProofPayload::sign(
                ProofPayload {
                    e3_id: id.clone(),
                    proof_type: ProofType::C6ThresholdShareDecryption,
                    proof,
                },
                signer,
            )?],
        };
        store.record_signed(&bundle).await?;
        message.bundle = Some(Box::new(bundle));
        Ok(message)
    };
    // The first owner goes offline after committing. Only B sees the last owner's bundle.
    let mut contributions = contributions.into_iter();
    let offline = contributions.next().unwrap();
    let last = contributions.next_back().unwrap();
    for contribution in contributions {
        let message = release(&b.keys, contribution).await?;
        b.receive(&plan, message.clone()).await?;
        a.receive(&plan, message).await?;
    }
    let last = release(&b.keys, last).await?;
    let ready = |peer: &Peer| {
        let (delivery, timing, active) = peer.keys.synchronized_failover(&plan).unwrap();
        delivery.ready(&plan, timing, 91, active).unwrap()
    };
    // A signed, full-width placeholder reaches the pinned verifier. The scan must
    // finish without counting that row, then accept the owner's corrected proof.
    let mut placeholder = last.clone();
    let bundle = placeholder.bundle.as_mut().unwrap();
    let signed = &mut bundle.signed_decryption_proofs[0];
    let mut payload = signed.payload.clone();
    payload.proof.data = ArcBytes::from_bytes(&scalar(1)?.repeat(payload.proof.data.len() / 32));
    *signed = SignedProofPayload::sign(payload, &setup.signers[bundle.party_id as usize])?;
    e3_zk_prover::synchronized::fixed_set::authenticate(&plan, bundle)?;
    let missing = ready(&b);
    b.receive(&plan, placeholder).await?;
    assert_eq!(ready(&b), missing);
    b.receive(&plan, last.clone()).await?;
    assert_eq!(ready(&b).phase, DeliveryPhase::Proof);
    assert_eq!(ready(&b).removed, 1);
    for phase in [DeliveryPhase::Commitment, DeliveryPhase::Proof] {
        let missing = ready(&a);
        assert_eq!(missing.phase, phase);
        let request = plan.vote(2, DecryptionStatement::Ready(missing)).sign(
            plan.authority().context.registry,
            plan.scope(),
            &setup.signers[2],
        )?;
        let repair = b.bus.wait_for(EventType::SynchronizedDecryptionRelay);
        b.receive(&plan, request).await?;
        let InterfoldEventData::SynchronizedDecryptionRelay(message) =
            actix::clock::timeout(Duration::from_secs(10), repair)
                .await??
                .into_data()
        else {
            anyhow::bail!("missing repair");
        };
        assert_eq!(message.0.vote, last.vote);
        assert_eq!(message.0.bundle.is_some(), phase == DeliveryPhase::Proof);
        a.receive(&plan, message.0).await?;
    }
    assert_eq!(ready(&a), ready(&b));
    let first = plan.attempt();
    let next = DecryptionAttempt {
        number: 1,
        designated: first.designated << 1,
        eligible: first.eligible & !1,
        activated_at: 92,
    };
    a.keys.remember_synchronized_attempt(id, 1, next, None)?;
    inputs
        .keys
        .remember_synchronized_attempt(id, 1, next, None)?;
    let successor = a
        .keys
        .synchronized_decryption_definition(id, PROFILE, &inputs.ciphertext)?
        .unwrap();
    // A checkpoints one real successor proof before the parent wins.
    let mut successor_rows = Vec::new();
    for &party in successor.designated() {
        let owner = party as usize;
        let (saved, sk) = local_setup_for(&setup, &dealers, owner)?;
        let data = DataStore::from_in_mem(&InMemStore::new(false).start());
        let store = store(&setup, &data, &inputs, &saved)?;
        store.reserve().await?;
        ensure!(matches!(
            worker.run_definition(&store, &a.keys, ct, &sk).await?,
            LocalContribution::Commitment
        ));
        let header = store.signed_commitment(&setup.signers[owner]).await?;
        a.receive(&successor, header.clone()).await?;
        successor_rows.push((store, sk, header));
    }
    let spare = release(&a.keys, successor_rows.pop().unwrap()).await?;
    a.receive(&successor, spare.clone()).await?;
    // The removed owner returns after the advance. It must finish C6 with the
    // already flushed parent allocation even though that set is no longer current.
    assert!(plan.check_current(&a.keys, ct).is_err());
    let late = release(&a.keys, offline).await?;
    let done = a.bus.wait_for(EventType::AggregationInputsReady);
    a.receive(&plan, late.clone()).await?;
    actix::clock::timeout(Duration::from_secs(10), done).await??;
    ensure!(a.keys.synchronized_delivery(&plan).unwrap().complete(&plan));
    // Even a standby with a pinned winner must be able to repair another collector's missing row.
    let request = plan.vote(2, DecryptionStatement::Ready(ready(&b))).sign(
        plan.authority().context.registry,
        plan.scope(),
        &setup.signers[2],
    )?;
    let repair = a.bus.wait_for(EventType::SynchronizedDecryptionRelay);
    a.receive(&plan, request).await?;
    let InterfoldEventData::SynchronizedDecryptionRelay(message) =
        actix::clock::timeout(Duration::from_secs(10), repair)
            .await??
            .into_data()
    else {
        anyhow::bail!("missing late repair");
    };
    assert_eq!(message.0, late);
    b.receive(&plan, message.0).await?;
    ensure!(b.keys.synchronized_delivery(&plan).unwrap().complete(&plan));

    // A cold collector must still answer a proof repair for the other attempt.
    a.collector
        .send(keyshare_event(e3_events::Shutdown, 500, EventSource::Local))
        .await?;
    let through = a.keys.synchronized_candidates(id).unwrap().1;
    for p in [&plan, &successor] {
        a.keys.record_synchronized_delivery(p, Default::default());
    }
    a.collector = FixedSetPlaintext::new(
        a.bus.clone(),
        id.clone(),
        a.keys.clone(),
        DecryptionRuntime {
            pool: TaskPool::new(1, 1),
            prover: prover.clone(),
            task_scope: "reopened-repair".into(),
            timing: Arc::new(|_| Box::pin(async { Ok((1000, 200)) })),
        },
        a.journal.eventstore_reader()?.seq(),
        a.journal.store()?.scope("standby"),
        false,
        true,
    )
    .start();
    a.checked(&plan, through).await?;
    ensure!(a.keys.synchronized_delivery(&plan).unwrap().complete(&plan));
    let request = successor
        .vote(
            2,
            DecryptionStatement::Ready(e3_events::DecryptionReady {
                phase: DeliveryPhase::Proof,
                removed: 1 << successor.designated_position(spare.vote.party_id)?,
                valid_until: 202,
            }),
        )
        .sign(
            successor.authority().context.registry,
            successor.scope(),
            &setup.signers[2],
        )?;
    let repair = a.bus.wait_for(EventType::SynchronizedDecryptionRelay);
    a.receive(&successor, request).await?;
    let InterfoldEventData::SynchronizedDecryptionRelay(repaired) =
        actix::clock::timeout(Duration::from_secs(5), repair)
            .await
            .context("lost the non-winning proof after restart")??
            .into_data()
    else {
        anyhow::bail!("missing successor repair");
    };
    assert_eq!(repaired.0, spare);

    // Equivocation learned after pinning must stay late even if the first verification
    // fails locally during recovery. The collector must still reverify the pinned body.
    let conflict = plan
        .vote(2, DecryptionStatement::Commitment([0; 32]))
        .sign(
            plan.authority().context.registry,
            plan.scope(),
            &setup.signers[2],
        )?;
    b.receive(&plan, conflict).await?;
    let pinned = b.keys.synchronized_delivery(&plan).unwrap();
    ensure!(pinned.complete(&plan));
    b.collector
        .send(keyshare_event(e3_events::Shutdown, 500, EventSource::Local))
        .await?;
    b.keys
        .record_synchronized_delivery(&plan, Default::default());
    let c6 = prover
        .circuits_dir(
            e3_zk_config::CircuitVariant::Recursive,
            &PROFILE.artifacts_dir_for_committee(size)?,
        )
        .join(CircuitName::ThresholdShareDecryption.dir_path());
    let hidden = c6.with_extension("offline");
    std::fs::rename(&c6, &hidden)?;
    let reads = std::sync::atomic::AtomicUsize::new(0);
    let runtime = DecryptionRuntime {
        pool: TaskPool::new(1, 1),
        prover,
        task_scope: "reopened-standby".into(),
        timing: Arc::new(move |_| {
            // Read the initial deadline and check the first row with the VK offline.
            if reads.fetch_add(1, std::sync::atomic::Ordering::Relaxed) == 2 {
                std::fs::rename(&hidden, &c6).unwrap();
            }
            Box::pin(async { Ok((1000, 91)) })
        }),
    };
    let _resumed = FixedSetPlaintext::new(
        b.bus.clone(),
        id.clone(),
        b.keys.clone(),
        runtime,
        b.journal.eventstore_reader()?.seq(),
        b.journal.store()?.scope("standby"),
        false,
        true,
    )
    .start();
    // The same bus deduplicates a second readiness event. Check the replayed delivery
    // after the collector has processed the conflicting signature again.
    b.checked(&plan, pinned.checked_through).await?;
    ensure!(
        b.keys.synchronized_delivery(&plan).unwrap().complete(&plan),
        "late conflict blocked recovery of the pinned winner"
    );
    Ok(())
}

#[actix::test]
async fn synchronized_worker_rejects_other_context_and_retains_native_share_on_local_failure(
) -> Result<()> {
    let cipher = Arc::new(Cipher::from_password("test-password").await?);
    let setup = Setup::with_ciphers_at(
        vec![cipher; 3],
        Address::repeat_byte(0x11),
        BfvProfile::SyncDecX3Secure8192,
    )
    .await?;
    let inputs = inputs(&setup)?;
    let (outside, wrong_sk) = local_setup(&setup, 1)?;
    let data = DataStore::from_in_mem(&InMemStore::new(false).start());
    assert!(store(&setup, &data, &inputs, &outside).is_err());
    let (saved, sk) = local_setup(&setup, 2)?;
    let store = store(&setup, &data, &inputs, &saved)?;
    let dir = tempfile::tempdir()?;
    let worker = unavailable(dir.path());
    let ct = &inputs.ciphertext[0];
    assert!(worker
        .run_definition(&store, &inputs.keys, ct, &sk)
        .await
        .is_err());
    assert!(
        store.resume().await.is_err(),
        "worker created an allocation"
    );
    store.reserve().await?;
    for (bytes, secret, reason) in [
        (
            &inputs.alternate,
            &sk,
            "ciphertext differs from confirmed publication",
        ),
        (
            ct,
            &wrong_sk,
            "C6 opening does not match published SK and key bundle",
        ),
    ] {
        let error = worker
            .run_definition(&store, &inputs.keys, bytes, secret)
            .await
            .err()
            .context("worker accepted a mismatched opening")?;
        assert!(error.to_string().contains(reason), "{error:#}");
        assert!(matches!(
            store.resume().await?,
            ContributionProgress::Reserved(_)
        ));
    }
    worker.pool.cancel_group(&e3_task_pool::scoped_task_group(
        &worker.task_scope,
        &saved.selected().e3_id,
    ));
    let error = worker
        .run_definition(&store, &inputs.keys, ct, &sk)
        .await
        .err()
        .context("cancelled E3 ran native work")?;
    assert!(matches!(
        error.downcast_ref::<e3_task_pool::TaskPoolError>(),
        Some(e3_task_pool::TaskPoolError::Cancelled(_))
    ));
    assert!(matches!(
        store.resume().await?,
        ContributionProgress::Reserved(_)
    ));
    let worker = unavailable(dir.path());
    let mut first = None;
    for _ in 0..2 {
        let error = worker
            .run_definition(&store, &inputs.keys, ct, &sk)
            .await
            .err()
            .context("missing local artifacts accepted")?;
        assert!(matches!(
            error.downcast_ref::<e3_zk_prover::ZkError>(),
            Some(e3_zk_prover::ZkError::CircuitNotFound(_))
        ));
        let ContributionProgress::Generated { share, noise } = store.resume().await? else {
            anyhow::bail!("missing native share after local prover failure");
        };
        let pair = (share, noise.coefficients()?);
        if let Some(ref expected) = first {
            assert!(&pair == expected);
        }
        first = Some(pair);
    }
    Ok(())
}

#[actix::test]
async fn x3_reopens_the_designated_owners_native_share_after_local_artifact_failure() -> Result<()>
{
    let _exclusive = super::super::recovery::DISK_RECOVERY.lock().await;
    let cipher = Arc::new(Cipher::from_password("test-password").await?);
    let setup = Setup::with_ciphers_at(
        vec![cipher; 3],
        Address::repeat_byte(0x11),
        BfvProfile::SyncDecX3Secure8192,
    )
    .await?;
    let inputs = inputs(&setup)?;
    let (saved, sk) = local_setup(&setup, 2)?;
    let ct = &inputs.ciphertext[0];
    let dir = tempfile::tempdir()?;
    let disk = dir.path().join("owner-2");
    let (bus, _) = test_bus();
    let mut previous = None;
    for pass in 0..2 {
        let data = DataStore::from_sled_store(&SledStore::new(&bus, &disk)?);
        let store = store(&setup, &data, &inputs, &saved)?;
        let worker = unavailable(dir.path());
        let before = if pass == 0 {
            store.reserve().await?
        } else {
            store.resume().await?
        };
        let error = worker
            .run_definition(&store, &inputs.keys, &inputs.alternate, &sk)
            .await
            .err()
            .context("worker accepted an alternate ciphertext")?;
        assert_eq!(
            error.to_string(),
            "ciphertext differs from confirmed publication"
        );
        match (pass, before, store.resume().await?) {
            (0, ContributionProgress::Reserved(a), ContributionProgress::Reserved(b)) => {
                assert!(a.coefficients()? == b.coefficients()?);
            }
            (
                1,
                ContributionProgress::Generated { share: a, noise: n },
                ContributionProgress::Generated { share: b, noise: m },
            ) => {
                assert!(a == b && n.coefficients()? == m.coefficients()?);
            }
            _ => anyhow::bail!("alternate ciphertext changed contribution progress"),
        }
        let error = worker
            .run_definition(&store, &inputs.keys, ct, &sk)
            .await
            .err()
            .context("missing x3 artifacts accepted")?;
        assert!(
            matches!(
                error.downcast_ref::<e3_zk_prover::ZkError>(),
                Some(e3_zk_prover::ZkError::CircuitNotFound(_))
            ),
            "{error:#}"
        );
        let ContributionProgress::Generated { share, noise } = store.resume().await? else {
            anyhow::bail!("missing designated owner's native share");
        };
        let contribution = (share, noise.coefficients()?);
        if let Some(first) = previous.as_ref() {
            assert!(
                first == &contribution,
                "reopen changed the share or the saved noise"
            );
        }
        previous = Some(contribution);
        drop(store);
        data.shutdown().await?;
        drop(data);
        SledDb::close_all_connections();
    }
    Ok(())
}

#[actix::test]
#[ignore = "requires pinned nargo and bb; proves reopened shares under the exact x3 Minimum request ID"]
async fn x3_request_worker_real_c6_and_signed_reuse() -> Result<()> {
    let profile = x3_test_profile(PROFILE)?;
    let prf = e3_trbfv::synchronized::request_prf(profile)?;
    use fhe::trbfv::{DecryptionShare, SynchronizedDecryptor};
    use fhe_traits::FheDecoder;
    let _exclusive = super::super::recovery::DISK_RECOVERY.lock().await;
    let (dir, prover) = real_prover(profile, &[CircuitName::ThresholdShareDecryption])?;
    let cipher = Arc::new(Cipher::from_password("test-password").await?);
    let setup =
        Setup::with_ciphers_at(vec![cipher; 3], Address::repeat_byte(0x11), profile).await?;
    let inputs = inputs(&setup)?;
    let ct_bytes = &inputs.ciphertext[0];
    let params = &setup.config.threshold;
    let ct = Ciphertext::from_bytes(ct_bytes, params)?;
    let mut parts = Vec::new();
    let (bus, _) = test_bus();
    for owner in [0, 2] {
        let disk = dir.path().join(format!("checkpoint-{owner}"));
        let reopen =
            || -> Result<_> { Ok(DataStore::from_sled_store(&SledStore::new(&bus, &disk)?)) };
        let data = reopen()?;
        let (saved, sk) = local_setup(&setup, owner)?;
        let open = |data: &DataStore| store(&setup, data, &inputs, &saved);
        let initial = open(&data)?;
        initial.reserve().await?;
        let mut worker = unavailable(dir.path());
        assert!(worker
            .run_definition(&initial, &inputs.keys, ct_bytes, &sk)
            .await
            .is_err());
        let ContributionProgress::Generated {
            share: checkpoint, ..
        } = initial.resume().await?
        else {
            anyhow::bail!("share was not flushed before prover I/O")
        };
        drop(initial);
        data.shutdown().await?;
        drop(data);
        SledDb::close_all_connections();
        let data = reopen()?;
        let store = open(&data)?;
        worker.prover = prover.clone();
        if owner == 0 {
            let role = CircuitName::ThresholdShareDecryption;
            let pin = prover
                .circuits_dir(
                    e3_zk_config::CircuitVariant::Recursive,
                    &profile.artifacts_dir_for_committee(COMMITTEE)?,
                )
                .join(role.dir_path())
                .join(format!("{}.vk_hash", role.as_str()));
            let installed = std::fs::read(&pin)?;
            std::fs::write(&pin, [0x02; 32])?;
            let error = worker
                .run_definition(&store, &inputs.keys, ct_bytes, &sk)
                .await
                .err()
                .context("proved with mismatched child VK")?;
            assert!(
                matches!(
                    error.downcast_ref::<e3_zk_witness::WitnessError>(),
                    Some(e3_zk_witness::WitnessError::VerificationKey(_))
                ),
                "{error:#}"
            );
            assert!(
                error.to_string().contains("qualified request pin"),
                "{error:#}"
            );
            std::fs::write(pin, installed)?;
        }
        let LocalContribution::ReadyToSign { share, mut proof } = worker
            .run_definition(&store, &inputs.keys, ct_bytes, &sk)
            .await?
        else {
            anyhow::bail!("unexpected signed result")
        };
        assert_eq!(share, checkpoint);
        let row = PublicSignals::decode(
            &setup.config,
            CircuitName::ThresholdShareDecryption,
            &proof.public_signals,
        )?;
        let plan = inputs
            .keys
            .synchronized_decryption_definition(
                &saved.selected().e3_id,
                profile,
                &inputs.ciphertext,
            )?
            .unwrap();
        assert!(plan.matches_c6(owner as u32, &row));
        let poly = e3_trbfv::helpers::try_poly_pb_from_bytes(&share, params)?;
        assert_eq!(
            row.decryption_share_commitment(),
            Some(commitment_field(
                &e3_zk_witness::compute_threshold_decryption_share_commitment(
                    &CrtPolynomial::from_fhe_polynomial(&poly),
                    setup.config.share_bit,
                    params.degree()
                )
            )?)
        );
        parts.push(DecryptionShare::from_parts_with_prf(
            poly,
            owner + 1,
            vec![1, 3],
            &ct,
            prf,
        )?);

        if owner == 0 {
            // A valid owner signature and exact statement do not make an invalid proof reusable.
            let mut bad = proof.data.to_vec();
            bad[31] ^= 1;
            proof.data = ArcBytes::from_bytes(&bad);
        }
        let bundle = DecryptionshareCreated {
            e3_id: saved.selected().e3_id.clone(),
            party_id: owner as u64,
            node: saved.selected().committee[owner].clone(),
            decryption_share: vec![share],
            signed_decryption_proofs: vec![SignedProofPayload::sign(
                ProofPayload {
                    e3_id: saved.selected().e3_id.clone(),
                    proof_type: ProofType::C6ThresholdShareDecryption,
                    proof,
                },
                &setup.signers[owner],
            )?],
        };
        store.record_signed(&bundle).await?;
        // Both signed checkpoints must reach verification using only the VK, without re-proving.
        let circuit = CircuitName::ThresholdShareDecryption;
        let bytecode = prover
            .circuits_dir(
                e3_zk_config::CircuitVariant::Recursive,
                &profile.artifacts_dir_for_committee(COMMITTEE)?,
            )
            .join(circuit.dir_path())
            .join(format!("{}.json", circuit.as_str()));
        let hidden = bytecode.with_extension("disabled");
        std::fs::rename(&bytecode, &hidden)?;
        let cached = worker
            .run_definition(&store, &inputs.keys, ct_bytes, &sk)
            .await;
        std::fs::rename(hidden, bytecode)?;
        if owner == 0 {
            let error = cached.err().context("tampered signed C6 proof accepted")?;
            assert_eq!(
                error.to_string(),
                "local C6 proof failed verification",
                "{error:#}"
            );
        } else {
            assert!(matches!(cached?, LocalContribution::Signed(saved) if saved == bundle));
            inputs.keys.retire_synchronized_output(&bundle.e3_id);
            assert!(worker
                .run_definition(&store, &inputs.keys, ct_bytes, &sk)
                .await
                .is_err());
        }
        drop(store);
        data.shutdown().await?;
        drop(data);
        SledDb::close_all_connections();
    }
    let plaintext = SynchronizedDecryptor::new(3, 1, params.clone())?
        .with_prf(prf)
        .decrypt_from_shares(&parts, &ct)?;
    let decoded = Vec::<u64>::try_decode(&plaintext, Encoding::poly())?;
    assert_eq!(decoded[0], 1);
    assert!(decoded[1..].iter().all(|&x| x == 0));
    Ok(())
}
