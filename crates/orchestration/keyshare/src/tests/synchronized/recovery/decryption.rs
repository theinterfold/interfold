// SPDX-License-Identifier: LGPL-3.0-only

//! Continue the same signed registry publication and reopened private actor inputs through C6,
//! standby promotion, the durable local plaintext intent and real request-bound EVM verification.
use super::*;
use crate::synchronized::SynchronizedSetupIntent;
use alloy::providers::ext::AnvilApi;
use e3_aggregator::synchronized_plaintext::FixedSetPlaintext;
use e3_events::{DecryptionshareCreated, PlaintextAggregated, SynchronizedDecryptionMessage};
use e3_evm_contracts::{decryption_errors::DecryptionHonk::ProofLengthWrongWithLogN, IInterfold};
use e3_zk_prover::synchronized::fixed_set::DecryptionRuntime;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender};

sol! {
    #[sol(rpc)]
    interface Checkpoint {
        function seedCiphertext(uint256 id, bytes32 contentHash, bytes32 commitment, address verifier) external;
        function failureCondition(uint256 id) external view returns (bool expired, uint8 reason, uint256 deadline);
    }
    #[sol(rpc)]
    interface RequestVerifier {
        function verify(uint256 e3Id, bytes32 domain, bytes32 plaintextHash, bytes32 committeeHash, bytes32 ciphertextCommitment, bytes proof) external view returns (bool);
    }
}

struct Observe(UnboundedSender<InterfoldEvent>);
impl Actor for Observe {
    type Context = actix::Context<Self>;
}
impl Handler<InterfoldEvent> for Observe {
    type Result = ();
    fn handle(&mut self, event: InterfoldEvent, _: &mut Self::Context) {
        let _ = self.0.send(event);
    }
}
fn listen(bus: &BusHandle, ty: EventType) -> UnboundedReceiver<InterfoldEvent> {
    let (tx, rx) = mpsc::unbounded_channel();
    bus.subscribe(ty, Observe(tx).start().recipient());
    rx
}
async fn received(rx: &mut UnboundedReceiver<InterfoldEvent>) -> Result<InterfoldEvent> {
    actix::clock::timeout(Duration::from_secs(240), rx.recv())
        .await?
        .context("observation channel closed")
}

struct Contributor {
    actor: actix::Addr<ThresholdKeyshare>,
    bus: BusHandle,
    output: UnboundedReceiver<InterfoldEvent>,
    db: DataStore,
    owner: u64,
}

async fn contributor(
    owner: usize,
    keys: CanonicalPublicKeys,
    rt: &DecryptionRuntime,
    root: &Recovered,
    setup: &SynchronizedSetupIntent,
    signer: &PrivateKeySigner,
    directory: &Path,
) -> Result<Contributor> {
    let bus = test_bus_with_deduplication(false).0;
    let db = DataStore::from_sled_store(&SledStore::new(
        &bus,
        &directory.join(format!("consent-{owner}")),
    )?);
    let repos = db.repositories();
    let selected = setup.selected();
    let id = &selected.e3_id;
    let state = ThresholdKeyshareState::new(
        id.clone(),
        owner as u64,
        KeyshareState::ReadyForDecryption(root.1.clone()),
        selected.threshold_m as u64,
        selected.threshold_n as u64,
        selected.params.clone(),
        signer.address().to_string(),
    );
    let payloads =
        ThresholdKeyshareRecoveryPayloads::new(repos.threshold_keyshare_recovery_payloads(id));
    let restored = payloads
        .synchronized_setup()
        .restore()
        .await?
        .context("lost setup intent")?;
    ensure!(&restored == setup);
    let mut node = ThresholdKeyshare::new(ThresholdKeyshareParams {
        state: repos.threshold_keyshare(id).send(Some(state)),
        recovery: repos
            .threshold_keyshare_recovery(id)
            .send(Some(root.0.clone())),
        recovery_payloads: payloads,
        bus: bus.clone(),
        cipher: cipher(owner).await?,
        params_profile: selected.params_profile,
        interfold_address: restored.result().context.setup.interfold_address,
        signer: signer.clone(),
        bfv_key: repos.threshold_keyshare_bfv_key(id),
        effects_enabled: false,
        lbfv_generation: test_lbfv_generation(),
        dkg_timing_reader: Arc::new(|_| Box::pin(async { anyhow::bail!("unexpected DKG timing") })),
    })
    .with_canonical_keys(keys)
    .with_decryption_runtime(Some(rt.clone()));
    node.synchronized_setup = Some(restored);
    let committee =
        CiphernodesCommitteeSize::from_threshold(selected.threshold_m, selected.threshold_n)?;
    let ty = if selected.params_profile.supports_replacement(committee) {
        EventType::SynchronizedDecryptionMessage
    } else {
        EventType::DecryptionshareCreated
    };
    Ok(Contributor {
        actor: node.start(),
        output: listen(&bus, ty),
        bus,
        db,
        owner: owner as u64,
    })
}

impl Contributor {
    async fn message(&mut self) -> Result<SynchronizedDecryptionMessage> {
        self.actor.send(DriveDefinition).await??;
        let InterfoldEventData::SynchronizedDecryptionMessage(message) =
            received(&mut self.output).await?.into_data()
        else {
            unreachable!()
        };
        ensure!(message.bundle.is_none() && u64::from(message.vote.party_id) == self.owner);
        Ok(message)
    }

    async fn release(
        &mut self,
        headers: &BTreeMap<u64, SynchronizedDecryptionMessage>,
    ) -> Result<DecryptionshareCreated> {
        self.actor.send(DriveDefinition).await??;
        let bundle = match received(&mut self.output).await?.into_data() {
            InterfoldEventData::DecryptionshareCreated(bundle) if headers.is_empty() => bundle,
            InterfoldEventData::SynchronizedDecryptionMessage(mut message) => {
                let bundle = message.bundle.take().context("missing C6 release")?;
                ensure!(
                    headers.get(&self.owner) == Some(&message),
                    "changed signed commitment"
                );
                *bundle
            }
            _ => anyhow::bail!("wrong C6 delivery route"),
        };
        ensure!(bundle.party_id == self.owner);
        Ok(bundle)
    }

    async fn stop(self) -> Result<()> {
        self.actor.send(Die).await?;
        self.db.shutdown().await?;
        SledDb::close_all_connections();
        Ok(())
    }

    async fn signed(
        mut self,
        headers: &BTreeMap<u64, SynchronizedDecryptionMessage>,
    ) -> Result<DecryptionshareCreated> {
        let bundle = self.release(headers).await?;
        self.stop().await?;
        Ok(bundle)
    }
}

#[path = "ciphertext_delivery.rs"]
mod ciphertext_delivery;

#[allow(clippy::too_many_arguments)]
pub(super) async fn qualify(
    chain: &Chain,
    registry: Address,
    recovered: &[Recovered],
    setups: &[SynchronizedSetupIntent],
    signers: &[PrivateKeySigner],
    prover: &ZkProver,
    history: Vec<InterfoldEvent<Unsequenced>>,
    pk: &PublicKey,
    dir: &Path,
) -> Result<()> {
    let selected = setups[0].selected();
    let id = &selected.e3_id;
    let profile = selected.params_profile;
    let committee =
        CiphernodesCommitteeSize::from_threshold(selected.threshold_m, selected.threshold_n)?;
    let numeric: U256 = id.clone().try_into()?;
    let controller = chain.controller;
    let masked = profile.supports_replacement(committee);
    let wrapper = {
        let honk: Value = serde_json::from_slice(&fs::read(dir.join("DecryptionHonk.json"))?)?;
        let mut libs = HashMap::new();
        for (name, compiled) in honk.as_object().unwrap() {
            if name != "DecryptionAggregatorVerifier" {
                libs.insert(
                    name.clone(),
                    deploy(&chain.provider, compiled, vec![], &libs).await?,
                );
            }
        }
        let verifier = deploy(
            &chain.provider,
            &honk["DecryptionAggregatorVerifier"],
            vec![],
            &libs,
        )
        .await?;
        let (name, args) = if masked {
            (
                "SynchronizedFailoverVerifier",
                (
                    verifier,
                    registry,
                    B256::from(selected.crypto_config_id),
                    60u64,
                    120u64,
                    300u64,
                    1u64,
                    120u64,
                )
                    .abi_encode_params(),
            )
        } else {
            (
                "SynchronizedDecryptionVerifier",
                (verifier, registry, B256::from(selected.crypto_config_id)).abi_encode_params(),
            )
        };
        let wrapper_artifact = artifact(&format!(
            "contracts/verifiers/bfv/SynchronizedDecryptionVerifier.sol/{name}.json"
        ))?;
        deploy(&chain.provider, &wrapper_artifact, args, &HashMap::new()).await?
    };
    let p = &pk.params;
    // Compute one level-zero output under the published key.
    let ct = encrypted_sum(pk)?;
    let commitment = e3_bfv_client::compute_ct_commitment_with_params(&ct, p)?;
    let checkpoint = Checkpoint::new(controller, &chain.provider);
    let receipt = checkpoint
        .seedCiphertext(numeric, keccak256(&ct), commitment.into(), wrapper)
        .send()
        .await?
        .get_receipt()
        .await?;
    ensure!(receipt.status());
    let node = DiskJournal::open(dir, "plaintext").await?;
    let bus = &node.bus;
    for event in history {
        bus.publish_from_remote(
            event.get_data().clone(),
            event.ts(),
            event.block(),
            event.source(),
        )?;
    }
    bus.flush_event_pipeline().await?;
    let keys = CanonicalPublicKeys::default();
    let mut projection =
        CanonicalKeyProjection::new(keys.clone(), HashMap::from([(31337, controller)]));
    projection
        .recover(&node.reader, &[AggregateId::new(31337)], HashSet::new())
        .await?;
    projection.attach(bus).await?;
    let provider = e3_evm::EthProvider::new(chain.provider.clone()).await?;
    let reader = provider.clone();
    let timing_keys = keys.clone();
    let rt = DecryptionRuntime {
        prover: prover.clone(),
        pool: e3_task_pool::TaskPool::new(2, 1),
        task_scope: "qualification-node".into(),
        timing: Arc::new(move |id| {
            let p = reader.clone();
            let keys = timing_keys.clone();
            Box::pin(async move { p.read_synchronized_window(controller, &id, &keys).await })
        }),
    };
    let deadline = rt.open_deadline(id, None).await?;
    let owner =
        |i: usize, keys| contributor(i, keys, &rt, &recovered[i], &setups[i], &signers[i], dir);
    // Subscribe before DA delivery. Only the mined DKG authority is available at this point.
    let key = keys.get(id).context("missing confirmed DKG key")?;
    let CanonicalDkgAnchors::Synchronized(authority) = &key.dkg_anchors else {
        anyhow::bail!("missing synchronized authority");
    };
    let mut designated = authority.party_ids[..=selected.threshold_m].to_vec();
    if masked {
        // The proof-timeout scenario also needs the last spare on standby from the start.
        let missing = if chain.proof_timeout { 3 } else { 1 };
        designated.truncate(designated.len() - missing);
        let first = selected.threshold_m + 1;
        designated.extend_from_slice(
            &authority.party_ids[first..first + missing + usize::from(chain.proof_timeout)],
        );
    } else {
        ensure!(designated
            .iter()
            .copied()
            .eq((0..selected.threshold_n as u32).step_by(2)));
    }
    let mut contributors = Vec::new();
    for &party in &designated {
        let local = owner(party as usize, keys.clone()).await?;
        bus.subscribe_all(
            &[
                EventType::EffectsEnabled,
                EventType::CiphertextOutputPublished,
                EventType::EvmLogObserved,
            ],
            local.actor.clone().recipient(),
        );
        contributors.push(local);
    }
    let start = std::time::Instant::now();
    let opening = ciphertext_delivery::retrieve(chain, &receipt, &ct, &node, id, &keys).await?;
    let mut ready = listen(bus, EventType::AggregationInputsReady);
    let collector = |node: &DiskJournal, projection: &CanonicalPublicKeys, effects| {
        FixedSetPlaintext::new(
            node.bus.clone(),
            id.clone(),
            projection.clone(),
            rt.clone(),
            node.reader.clone(),
            node.db.scope("review-standby"),
            false,
            effects,
        )
        .start()
    };
    let standby = collector(&node, &keys, true);
    let ty = if masked {
        EventType::SynchronizedDecryptionMessage
    } else {
        EventType::DecryptionshareCreated
    };
    bus.subscribe(ty, standby.clone().recipient());
    let headers = if masked {
        failover::advance(
            chain,
            registry,
            &keys,
            bus,
            id,
            &signers[0],
            &mut contributors,
        )
        .await?
    } else {
        BTreeMap::new()
    };
    let mut candidates = listen(bus, ty);
    let plan = keys
        .synchronized_decryption_definition(id, profile, &[ArcBytes::from_bytes(&ct)])?
        .context("missing confirmed decryption plan")?;
    if chain.proof_timeout {
        designated.remove(selected.threshold_m);
    }
    ensure!(plan.committee() == committee && plan.designated() == designated);
    let restarted = CanonicalPublicKeys::default();
    CanonicalKeyProjection::new(restarted.clone(), HashMap::from([(31337, controller)]))
        .recover(&node.reader, &[AggregateId::new(31337)], HashSet::new())
        .await?;
    ensure!(
        restarted.first_live_opening(id).is_none()
            && restarted.live_synchronized_attempt(id).is_none()
            && restarted.synchronized_opening(id) == keys.synchronized_opening(id)
    );
    if masked {
        plan.check_current(&restarted, &ArcBytes::from_bytes(&ct))?;
        let mut delivery = e3_request::canonical_key::AttemptDelivery::default();
        for header in headers.values() {
            delivery.observe(&plan, header)?;
        }
        restarted.record_synchronized_delivery(&plan, delivery);
    }
    let last_owner = contributors.pop().context("missing last owner")?;
    let last = last_owner.owner;
    let mut contributors = contributors.into_iter();
    let a = contributors
        .next()
        .context("missing first owner")?
        .signed(&headers)
        .await?;
    let replacement = owner(0, restarted.clone()).await?;
    replacement.actor.send(opening).await?;
    replacement
        .actor
        .send(keyshare_event(EffectsEnabled::new(), 1, EventSource::Local))
        .await?;
    ensure!(
        replacement.signed(&headers).await? == a,
        "restart emitted another signed contribution"
    );
    let send = |b: DecryptionshareCreated, ts| {
        let data: InterfoldEventData = if masked {
            let mut message = headers.get(&b.party_id).unwrap_or(&headers[&0]).clone();
            message.bundle = Some(Box::new(b));
            message.into()
        } else {
            b.into()
        };
        bus.publish_from_remote(data, ts, None, EventSource::Net)
    };
    let mut outsider = a.clone();
    outsider.party_id = selected.threshold_n as u64;
    send(outsider, 100)?;
    send(a.clone(), 101)?;
    send(a, 102)?;
    bus.flush_event_pipeline().await?;
    let outsider = received(&mut candidates).await?;
    let first = received(&mut candidates).await?;
    let duplicate = received(&mut candidates).await?;
    ensure!(first.get_data() == duplicate.get_data() && first.seq() < duplicate.seq());
    let mut expected = vec![first.seq()];
    for local in contributors {
        let party = local.owner;
        send(local.signed(&headers).await?, 103 + u128::from(party))?;
        let row = received(&mut candidates).await?;
        ensure!(
            matches!(row.get_data(), InterfoldEventData::DecryptionshareCreated(b) if b.party_id == party)
                || matches!(row.get_data(), InterfoldEventData::SynchronizedDecryptionMessage(m) if u64::from(m.vote.party_id) == party)
        );
        expected.push(row.seq());
    }
    // One designated share short: even a new coordinator cannot start.
    {
        let snapshot = chain.provider.anvil_snapshot().await?;
        for (at, expired) in [(deadline, false), (deadline + 1, true)] {
            chain.provider.anvil_set_next_block_timestamp(at).await?;
            chain.provider.evm_mine(None).await?;
            let outcome = checkpoint.failureCondition(numeric).call().await?;
            let open = rt.open_deadline(id, Some(deadline)).await;
            if expired {
                ensure!(open.unwrap_err().to_string().contains("deadline expired"));
            } else {
                ensure!(open? == deadline);
            }
            ensure!(outcome.expired == expired && outcome.deadline == U256::from(deadline));
            if expired {
                ensure!(
                    FailureReason::try_from(outcome.reason)? == FailureReason::DecryptionTimeout
                );
            }
        }
        ensure!(chain.provider.anvil_revert(snapshot).await?);
    }
    let b = last_owner.signed(&headers).await?;
    ensure!(designated
        .iter()
        .all(|&party| !keys.take_first_reservation(&plan, party)));
    ensure!(!restarted.take_first_reservation(&plan, 0));
    let mut mixed = b.clone();
    let mut payload = mixed.signed_decryption_proofs[0].payload.clone();
    let mut row = payload.proof.public_signals.to_vec();
    row[31] ^= 1;
    payload.proof.public_signals = ArcBytes::from_bytes(&row);
    mixed.signed_decryption_proofs[0] = SignedProofPayload::sign(payload, &signers[last as usize])?;
    send(mixed, 120)?;
    let mut bad = b.clone();
    let mut payload = bad.signed_decryption_proofs[0].payload.clone();
    let mut wrong = payload.proof.data.to_vec();
    wrong[31] ^= 1;
    payload.proof.data = ArcBytes::from_bytes(&wrong);
    bad.signed_decryption_proofs[0] = SignedProofPayload::sign(payload, &signers[last as usize])?;
    send(bad, 121)?;
    send(b, 122)?;
    let _mixed = received(&mut candidates).await?;
    let _bad = received(&mut candidates).await?;
    let final_row = received(&mut candidates).await?;
    expected.push(final_row.seq());
    ensure!(
        received(&mut ready).await?.seq() > final_row.seq(),
        "readiness preceded the final designated row"
    );
    let saved = node.db.scope("review-standby");
    eprintln!(
        "DA opening through standby readiness: {:.2?}",
        start.elapsed()
    );
    let takeover = std::time::Instant::now();
    ensure!(
        saved
            .scope("started")
            .read_checked::<Vec<u64>>()
            .await?
            .is_none(),
        "standby started before promotion"
    );
    // Take the proving artifact offline: the former standby can commit to the batch,
    // but cannot possibly have checkpointed a final proof before it loses its role.
    let c7 = CircuitName::DecryptedSharesAggregation;
    let circuit = prover
        .circuits_dir(
            e3_zk_config::CircuitVariant::Recursive,
            &profile.artifacts_dir_for_committee(committee)?,
        )
        .join(c7.dir_path())
        .join(format!("{}.json", c7.as_str()));
    let offline = circuit.with_extension("offline");
    fs::rename(&circuit, &offline)?;
    let role = |active| AggregatorChanged {
        e3_id: id.clone(),
        active_party_id: Some(if active { last } else { 0 }),
        is_aggregator: active,
    };
    standby
        .send(keyshare_event(role(true), 199, EventSource::Local))
        .await?;
    let started = actix::clock::timeout(Duration::from_secs(20), async {
        loop {
            if let Some(batch) = saved.scope("started").read_checked::<Vec<u64>>().await? {
                return Ok::<_, anyhow::Error>(batch);
            }
            actix::clock::sleep(Duration::from_millis(20)).await;
        }
    })
    .await??;
    ensure!(started == expected);
    standby
        .send(keyshare_event(role(false), 200, EventSource::Local))
        .await?;
    standby
        .send(keyshare_event(e3_events::Shutdown, 201, EventSource::Local))
        .await?;
    node.close().await?;
    let node = DiskJournal::open(dir, "plaintext").await?;
    let saved = node.db.scope("review-standby");
    ensure!(saved.scope("started").read_checked::<Vec<u64>>().await? == Some(started));
    let slots = if masked {
        let winner = if chain.proof_timeout { 2 } else { 1 };
        ensure!(saved.scope("winner-v2").read_checked::<u32>().await? == Some(winner));
        saved.scope(format!("attempt-v2-{winner}"))
    } else {
        saved.clone()
    };
    for (owner, seq) in designated.iter().zip(expected) {
        ensure!(
            slots
                .scope(format!("verified-{owner}"))
                .read_checked::<u64>()
                .await?
                == Some(seq),
            "reopen lost the pinned sequence for owner {owner}"
        );
    }
    ensure!(saved
        .scope("result")
        .read_checked::<PlaintextAggregated>()
        .await?
        .is_none());
    fs::rename(&offline, &circuit)?;
    let recovered_keys = CanonicalPublicKeys::default();
    CanonicalKeyProjection::new(recovered_keys.clone(), HashMap::from([(31337, controller)]))
        .recover(
            &node.reader,
            &[AggregateId::new(31337)],
            HashSet::from([id.clone()]),
        )
        .await?;
    ensure!(recovered_keys.synchronized_candidates(id) == keys.synchronized_candidates(id));
    if !masked {
        ensure!(
            recovered_keys.synchronized_candidates(id) == Some((outsider.seq(), final_row.seq()))
        );
    }
    ensure!(recovered_keys.first_live_opening(id).is_none());
    let mut results = listen(&node.bus, EventType::PlaintextAggregated);
    let resumed = collector(&node, &recovered_keys, false);
    resumed
        .send(keyshare_event(
            EffectsEnabled::new(),
            202,
            EventSource::Local,
        ))
        .await?;
    let InterfoldEventData::PlaintextAggregated(intent) = received(&mut results).await?.into_data()
    else {
        unreachable!()
    };
    ensure!(
        intent.decrypted_output[0][..8] == 37_u64.to_le_bytes()
            && intent.decrypted_output[0][8..].iter().all(|&b| b == 0)
    );
    resumed
        .send(keyshare_event(e3_events::Shutdown, 203, EventSource::Local))
        .await?;
    node.close().await?;
    fs::rename(&circuit, &offline)?;
    let node = DiskJournal::open(dir, "plaintext").await?;
    let keys = CanonicalPublicKeys::default();
    let mut projection =
        CanonicalKeyProjection::new(keys.clone(), HashMap::from([(31337, controller)]));
    projection
        .recover(
            &node.reader,
            &[AggregateId::new(31337)],
            HashSet::from([id.clone()]),
        )
        .await?;
    projection.attach(&node.bus).await?;
    let mut replayed = listen(&node.bus, EventType::PlaintextAggregated);
    let cached = collector(&node, &keys, true);
    ensure!(
        received(&mut replayed).await?.into_data()
            == InterfoldEventData::PlaintextAggregated(intent.clone()),
        "demoted restart must release the verified checkpoint without reproving C7"
    );
    fs::rename(&offline, &circuit)?;
    eprintln!(
        "Takeover, disk recovery and result replay: {:.2?}",
        takeover.elapsed()
    );
    let writer = e3_evm::EthProvider::new(
        ProviderBuilder::new()
            .wallet(signers[0].clone())
            .connect_http(chain.anvil.endpoint_url()),
    )
    .await?;
    let final_proof = &intent.decryption_aggregator_proofs[0];
    let pins = e3_request::canonical_key::SynchronizedChildPins::for_profile(profile, committee)?;
    let legacy = match profile {
        BfvProfile::SyncDecX3Insecure64 => BfvProfile::SyncDecInsecure64,
        BfvProfile::SyncDecX3Secure8192 => BfvProfile::SyncDecSecure8192,
        _ => anyhow::bail!("expected an x3 request, got {profile}"),
    };
    // The pre-x3 Micro record is an offline comparison, not a runtime verifier route.
    let other_c6 = if masked || committee == COMMITTEE {
        e3_request::canonical_key::SynchronizedChildPins::for_profile(legacy, COMMITTEE)?.c6
    } else {
        let file = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../circuits/qualification")
            .join(legacy.name())
            .join(committee.as_str())
            .join("manifest.json");
        let manifest: Value = serde_json::from_slice(&fs::read(file)?)?;
        ensure!(
            manifest["cryptoConfigId"]
                == legacy.definition_crypto_config_id(committee)?.to_string()
        );
        let c6 = manifest["circuits"]
            .as_array()
            .context("missing legacy circuits")?
            .iter()
            .find(|c| c["role"] == CircuitName::ThresholdShareDecryption.as_str())
            .context("missing pre-x3 C6")?;
        c6["vkHash"]
            .as_str()
            .context("missing C6 key hash")?
            .parse::<B256>()?
    };
    // C7 can survive a PRF change, so substitute a different committee's key.
    let other_c7 = e3_request::canonical_key::SynchronizedChildPins::for_profile(
        profile,
        if committee == COMMITTEE {
            CiphernodesCommitteeSize::Micro
        } else {
            COMMITTEE
        },
    )?
    .c7;
    ensure!(pins.c6 != other_c6 && pins.c7 != other_c7);
    let lifecycle = IInterfold::new(controller, &chain.provider);
    let output = Bytes::copy_from_slice(&intent.decrypted_output[0]);
    use e3_evm_contracts::decryption_errors::SynchronizedDecryptionVerifier::{
        DomainBindingMismatch, VkHashMismatch,
    };
    for (c6, c7) in [
        (other_c6, pins.c7),
        (pins.c6, other_c7),
        (other_c6, other_c7),
    ] {
        let mut swapped = final_proof.clone();
        let mut fields = swapped.public_signals.to_vec();
        fields[..32].copy_from_slice(c6.as_slice());
        fields[32..64].copy_from_slice(c7.as_slice());
        swapped.public_signals = ArcBytes::from_bytes(&fields);
        let error = lifecycle
            .publishPlaintextOutput(numeric, output.clone(), e3_evm::encode_zk_proof(&swapped)?)
            .call()
            .await
            .expect_err("request verifier accepted a foreign child VK");
        ensure!(
            error.as_decoded_error::<VkHashMismatch>().is_some(),
            "{error:#}"
        );
    }
    if let Some(export) = std::env::var_os("E3_SYNC_OTHER_PROFILE_EXPORT") {
        let export = Path::new(&export);
        let (_, archived) = archived_publication(export)?;
        let archived_pins =
            e3_request::canonical_key::SynchronizedChildPins::for_profile(archived, COMMITTEE)?;
        let fields = fs::read(export.join("public_inputs"))?;
        ensure!(
            fields.get(..32) == Some(archived_pins.c6.as_slice())
                && fields.get(32..64) == Some(archived_pins.c7.as_slice())
        );
        let foreign = Proof::new(
            final_proof.circuit,
            ArcBytes::from_bytes(&fs::read(export.join("proof"))?),
            ArcBytes::from_bytes(&fields),
        );
        let error = lifecycle
            .publishPlaintextOutput(numeric, output.clone(), e3_evm::encode_zk_proof(&foreign)?)
            .call()
            .await
            .expect_err("request verifier accepted the other profile's proof");
        ensure!(
            error.as_decoded_error::<VkHashMismatch>().is_some(),
            "{error:#}"
        );
    }
    // Leave the genuine proof and the lookup of the signed authority untouched. Change only
    // the E3 ID in the domain, so missing authority cannot explain the rejection.
    let context = keys
        .get(id)
        .context("missing published key")?
        .domain(controller);
    let verifier = RequestVerifier::new(wrapper, &chain.provider);
    let proof = e3_evm::encode_zk_proof(final_proof)?;
    let check_domain = |e3| {
        verifier.verify(
            numeric,
            e3_committee_hash::hash_decryption_domain(id.chain_id(), e3, context, keccak256(&ct)),
            keccak256(&output),
            context.committee_hash,
            commitment.into(),
            proof.clone(),
        )
    };
    ensure!(check_domain(numeric).call().await?);
    let error = check_domain(numeric + U256::from(1))
        .call()
        .await
        .expect_err("accepted the other E3's decryption domain");
    ensure!(
        error.as_decoded_error::<DomainBindingMismatch>().is_some(),
        "{error:#}"
    );
    for i in [0, 32, 64, 128, 320] {
        let mut wrong = intent.clone();
        let proof = &mut wrong.decryption_aggregator_proofs[0];
        let mut public = proof.public_signals.to_vec();
        public[i + 31] ^= 1;
        proof.public_signals = ArcBytes::from_bytes(&public);
        ensure!(e3_evm::publish_synchronized_plaintext_definition(
            writer.clone(),
            &keys,
            controller,
            &wrong
        )
        .await
        .unwrap_err()
        .to_string()
        .contains("confirmed request"));
    }
    let wrong = PlaintextAggregated {
        decrypted_output: vec![ArcBytes::from_bytes(&[0; 8])],
        ..intent.clone()
    };
    ensure!(e3_evm::publish_synchronized_plaintext_definition(
        writer.clone(),
        &keys,
        controller,
        &wrong
    )
    .await
    .is_err());
    // A valid public statement with a truncated proof passes Rust admission. The real Honk
    // verifier rejects it; this specific input can be replaced, unlike an ambiguous RPC error.
    let mut truncated = intent.clone();
    let proof = &mut truncated.decryption_aggregator_proofs[0];
    proof.data = ArcBytes::from_bytes(&proof.data[..32]);
    let rejection = e3_evm::publish_synchronized_plaintext_definition(
        writer.clone(),
        &keys,
        controller,
        &truncated,
    )
    .await
    .unwrap_err();
    ensure!(
        rejection.chain().any(|cause| cause
            .downcast_ref::<alloy::contract::Error>()
            .and_then(|error| error.as_decoded_error::<ProofLengthWrongWithLogN>())
            .is_some_and(|error| error.actualLength == U256::from(32))),
        "expected the Honk verifier to reject the truncated proof: {rejection:#}"
    );
    let snapshot = chain.provider.anvil_snapshot().await?;
    chain
        .provider
        .anvil_set_next_block_timestamp(deadline + 1)
        .await?;
    chain.provider.evm_mine(None).await?;
    ensure!(e3_evm::publish_synchronized_plaintext_definition(
        writer.clone(),
        &keys,
        controller,
        &intent
    )
    .await?
    .is_none());
    ensure!(chain.provider.anvil_revert(snapshot).await?);
    chain
        .provider
        .anvil_set_next_block_timestamp(deadline)
        .await?;
    // The live writer is polled by its own actor. Signing inline here would nest its debug
    // crypto stack under the entire DKG, disk-recovery and decryption rehearsal.
    let mined = {
        let (writer, keys, intent) = (writer.clone(), keys.clone(), intent.clone());
        actix::spawn(async move {
            e3_evm::publish_synchronized_plaintext_definition(writer, &keys, controller, &intent)
                .await
        })
        .await??
        .context("expected first write")?
    };
    ensure!(
        mined.status()
            && chain
                .provider
                .get_block_by_number(mined.block_number.unwrap().into())
                .await?
                .unwrap()
                .header
                .timestamp
                == deadline
            && IInterfold::new(controller, &chain.provider)
                .getE3Stage(numeric)
                .call()
                .await?
                == 5
    );
    let owners = designated
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(",");
    eprintln!(
        "{profile} plaintext 37, designated [{owners}]: {} gas",
        mined.gas_used
    );
    ensure!(
        e3_evm::publish_synchronized_plaintext_definition(writer, &keys, controller, &intent)
            .await?
            .is_none()
    );
    let db = &node.db;
    let scope = db.scope("review-standby");
    let prefix = scope.scope("").scope_bytes().to_vec();
    let older_rows = if chain.proof_timeout {
        selected.threshold_m
    } else {
        0
    };
    ensure!(
        db.keys_with_prefix(prefix.clone()).await?.len()
            == designated.len() + 2 + usize::from(masked) + older_rows
    );
    let sibling = db.scope("review-standby-other").scope("result");
    sibling.write_sync(37u64).await?;
    node.bus
        .subscribe(EventType::E3StageChanged, cached.clone().recipient());
    for event in chain.decode(&mined, controller).await? {
        node.bus.naked_dispatch(event)?;
    }
    node.bus.flush_event_pipeline().await?;
    ensure!(
        keys.get(id).is_none(),
        "mined completion did not retire canonical authority"
    );
    ensure!(cached
        .send(keyshare_event(e3_events::Shutdown, 205, EventSource::Local))
        .await
        .is_err());
    ensure!(
        db.keys_with_prefix(prefix).await?.is_empty()
            && sibling.read_checked::<u64>().await? == Some(37)
    );
    node.close().await?;
    if let Some(export) = std::env::var_os("E3_SYNC_DECRYPTION_EXPORT") {
        let export = Path::new(&export);
        fs::create_dir(export)?;
        fs::write(export.join("proof"), &final_proof.data[..])?;
        fs::write(
            export.join("public_inputs"),
            &final_proof.public_signals[..],
        )?;
        let mut publication: Value =
            serde_json::from_slice(&fs::read(dir.join("publication.json"))?)?;
        let object = publication.as_object_mut().context("missing publication")?;
        for (field, filename) in [
            ("vk", "dkg_aggregator.vk"),
            ("decryption_vk", "decryption_aggregator.vk"),
        ] {
            let key = object.remove(field).context("missing outer VK path")?;
            fs::copy(
                key.as_str().context("invalid outer VK path")?,
                export.join(filename),
            )?;
        }
        fs::write(
            export.join("publication.json"),
            serde_json::to_vec(&publication)?,
        )?;
        fs::copy(dir.join("SynchronizedHonk.sol"), export.join("DkgHonk.sol"))?;
    }
    Ok(())
}

mod failover {
    //! The spare can vote, but cannot allocate until the production decoder and projection
    //! have processed the mined successor.
    use super::*;
    use e3_events::{DecryptionStatement, DeliveryPhase};
    use e3_evm::CiphernodeRegistrySolWriter;
    use e3_request::canonical_key::SynchronizedDecryptionPlan;

    async fn caught_up(
        keys: &CanonicalPublicKeys,
        plan: &SynchronizedDecryptionPlan,
    ) -> Result<()> {
        actix::clock::timeout(Duration::from_secs(30), async {
            while keys.synchronized_failover(plan).is_none() {
                actix::clock::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .context("standby did not finish checking the journal")
    }

    async fn commitments(
        local: &mut [Contributor],
        plan: &SynchronizedDecryptionPlan,
        bus: &BusHandle,
    ) -> Result<BTreeMap<u64, SynchronizedDecryptionMessage>> {
        let mut headers = BTreeMap::new();
        for member in local {
            let header = member.message().await?;
            plan.authenticate_vote(&header)?;
            ensure!(matches!(
                header.vote.statement,
                DecryptionStatement::Commitment(_)
            ));
            let received = bus.wait_for(EventType::SynchronizedDecryptionMessage);
            bus.publish_from_remote(
                header.clone(),
                10 + u128::from(member.owner),
                None,
                EventSource::Net,
            )?;
            received.await?;
            headers.insert(member.owner, header);
        }
        Ok(headers)
    }

    pub(super) async fn advance(
        chain: &Chain,
        registry: Address,
        keys: &CanonicalPublicKeys,
        bus: &BusHandle,
        id: &E3id,
        proposer: &PrivateKeySigner,
        members: &mut Vec<Contributor>,
    ) -> Result<BTreeMap<u64, SynchronizedDecryptionMessage>> {
        let profile = keys.get(id).context("missing key")?.params_profile;
        let (ct, _) = keys.synchronized_opening(id).context("missing opening")?;
        let current = || {
            keys.synchronized_decryption_definition(id, profile, std::slice::from_ref(&ct))?
                .context("missing plan")
        };
        let parent = current()?;
        let count = parent.designated().len();
        let present = count - if chain.proof_timeout { 3 } else { 1 };
        ensure!(
            parent.attempt().number == 0
                && parent
                    .designated_position(members[present].owner as u32)
                    .is_err()
        );
        // Five missing owners leave only nine possible signers. Inspect timeout on a
        // snapshot before letting the delayed commitments through on the original chain.
        let mut previous = commitments(&mut members[..count - 5], &parent, bus).await?;
        caught_up(keys, &parent).await?;
        let (delivery, timing, active) = keys.synchronized_failover(&parent).unwrap();
        let cutoff = timing.opened_at + timing.commitment_window + 1;
        ensure!(delivery.ready(&parent, timing, cutoff, active).is_none());
        let snapshot = chain.provider.anvil_snapshot().await?;
        chain
            .provider
            .anvil_set_next_block_timestamp(timing.deadline + 1)
            .await?;
        chain.provider.evm_mine(None).await?;
        let timeout = Checkpoint::new(chain.controller, &chain.provider)
            .failureCondition(id.clone().try_into()?)
            .call()
            .await?;
        ensure!(
            timeout.expired
                && FailureReason::try_from(timeout.reason)? == FailureReason::DecryptionTimeout
        );
        ensure!(chain.provider.anvil_revert(snapshot).await?);
        previous.extend(commitments(&mut members[count - 5..present], &parent, bus).await?);

        let writer = e3_evm::EthProvider::new(
            ProviderBuilder::new()
                .wallet(proposer.clone())
                .connect_http(chain.anvil.endpoint_url()),
        )
        .await?;
        let mut removed = parent.attempt().designated & !((1 << present) - 1);
        let mut at = cutoff;
        for phase in [DeliveryPhase::Commitment, DeliveryPhase::Proof] {
            let parent = current()?;
            caught_up(keys, &parent).await?;
            chain.provider.anvil_set_next_block_timestamp(at).await?;
            chain.provider.evm_mine(None).await?;
            let mut votes = Vec::new();
            for member in &mut members[..count] {
                let message = member.message().await?;
                parent.authenticate_vote(&message)?;
                ensure!(
                    matches!(message.vote.statement, DecryptionStatement::Ready(r)
                    if r.removed == removed && r.phase == phase)
                );
                votes.push(message);
            }
            let intent = members[0].bus.wait_for(EventType::SynchronizedAdvanceReady);
            for vote in votes {
                bus.publish_from_remote(vote, 40, None, EventSource::Net)?;
            }
            bus.flush_event_pipeline().await?;
            caught_up(keys, &parent).await?;
            let InterfoldEventData::SynchronizedAdvanceReady(intent) =
                actix::clock::timeout(Duration::from_secs(10), intent)
                    .await??
                    .into_data()
            else {
                unreachable!()
            };
            let receipt = CiphernodeRegistrySolWriter::advance_decryption_definition(
                writer.clone(),
                keys,
                &intent,
            )
            .await?
            .context("expected a mined replacement")?;
            ensure!(
                receipt.status() && current()? == parent,
                "receipt granted authority"
            );
            ensure!(CiphernodeRegistrySolWriter::advance_decryption_definition(
                writer.clone(),
                keys,
                &intent
            )
            .await?
            .is_none());
            let events = chain.decode(&receipt, registry).await?;
            ensure!(events.len() == 1);
            for event in events {
                bus.naked_dispatch(event)?;
            }
            bus.flush_event_pipeline().await?;
            let next = current()?;
            ensure!(
                next.attempt().number == parent.attempt().number + 1
                    && next.attempt().designated == intent.designated
            );
            ensure!(parent.check_current(keys, &ct).is_err());
            parent.check_authorized(keys, &ct)?;
            ensure!(!keys.take_first_reservation(&parent, parent.designated()[count - 1]));
            ensure!(next
                .designated()
                .iter()
                .copied()
                .eq(members[..count].iter().map(|m| m.owner as u32)));
            let headers = commitments(&mut members[..count], &next, bus).await?;
            for (party, old) in previous {
                if let Some(header) = headers.get(&party) {
                    ensure!(
                        old.vote.statement != header.vote.statement,
                        "reused parent contribution"
                    );
                }
            }
            caught_up(keys, &next).await?;
            ensure!(keys
                .synchronized_delivery(&next)
                .unwrap()
                .commitments_complete(&next));
            eprintln!(
                "Mined replacement after {phase:?} timeout: {} gas",
                receipt.gas_used
            );
            if !chain.proof_timeout || phase == DeliveryPhase::Proof {
                return Ok(headers);
            }

            // The last signer committed but goes offline before releasing C6. The nine
            // real rows below cannot be mixed with any of the successor's contributions.
            let lost = members.remove(count - 1);
            removed = 1 << next.designated_position(lost.owner as u32)?;
            lost.stop().await?;
            for member in &mut members[..count - 1] {
                let mut message = headers[&member.owner].clone();
                message.bundle = Some(Box::new(member.release(&headers).await?));
                bus.publish_from_remote(
                    message,
                    60 + u128::from(member.owner),
                    None,
                    EventSource::Net,
                )?;
            }
            bus.flush_event_pipeline().await?;
            at = next.attempt().activated_at + timing.commitment_window + timing.proof_window + 1;
            previous = headers;
        }
        unreachable!()
    }
}
