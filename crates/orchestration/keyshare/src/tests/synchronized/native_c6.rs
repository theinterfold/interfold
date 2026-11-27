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
        timing: Arc::new(|_| Box::pin(async { Ok((100, 1)) })),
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
    for owner in [next_dealer, last_designated] {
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
        node.send(opening.clone()).await?;
        node.send(DriveDefinition).await??;
        let contribution = payloads.scope("synchronized-contribution-v1");
        // The same live opening drives the last designated owner's native share even with
        // no proving artifacts. The next confirmed H member must not reserve or publish.
        if owner == last_designated {
            let share = contribution.scope("share");
            actix::clock::timeout(Duration::from_secs(30), async {
                while share.read_checked::<SensitiveBytes>().await?.is_none() {
                    actix::clock::sleep(Duration::from_millis(10)).await;
                }
                Ok::<_, anyhow::Error>(())
            })
            .await
            .context("designated owner did not generate its native share")??;
        } else {
            bus.flush_event_pipeline().await?;
            assert!(history
                .send(GetEvents::<InterfoldEvent>::new())
                .await?
                .iter()
                .all(|event| !matches!(
                    event.get_data(),
                    InterfoldEventData::DecryptionshareCreated(_)
                )));
            assert!(contribution
                .scope("allocation")
                .read_checked::<SensitiveBytes>()
                .await?
                .is_none());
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
