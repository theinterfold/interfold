// SPDX-License-Identifier: LGPL-3.0-only

//! Minimum C4 replacement: private actor stores, signed messages and an offline original owner.
//! The fast test injects confirmed rounds. The ignored test uses a mined wrapper and real proofs.

use super::super::super::publication::{result as setup_result, DriveSetup, SetupCheckpoint};
use super::super::x3_actors::{benchmark::Timings, decrypt_sum};
use super::*;
use crate::domain::timeout_policy::now_unix_secs;
use crate::synchronized::{ApproveC4, C4Relay, C4RelayIo, ProposeC4, StartC4};
use alloy::primitives::Signature;
use e3_aggregator::PublicKeyRepositoryFactory;
use e3_evm_contracts::synchronized_dkg::ISynchronizedC4;
use e3_request::canonical_key::{C4Progress, C4Proposal, C4Window, SynchronizedDkgSelection};
use std::{collections::BTreeMap, process::Command, time::Instant};

type Online = BTreeMap<usize, Node>;

#[derive(Message)]
#[rtype(result = "()")]
struct AttachJournal(actix::Recipient<e3_events::EventStoreQueryBy<e3_events::SeqAgg>>);

impl Handler<AttachJournal> for ThresholdKeyshare {
    type Result = ();
    fn handle(&mut self, journal: AttachJournal, _: &mut Self::Context) {
        self.pending.c4_history = Some(journal.0);
    }
}

#[derive(Clone, Message)]
#[rtype(result = "()")]
enum SnapshotMailbox {
    State(StoreConnector),
    Recovery(StoreConnector),
}

impl Handler<SnapshotMailbox> for ThresholdKeyshare {
    type Result = ();
    fn handle(&mut self, mailbox: SnapshotMailbox, _: &mut Self::Context) {
        match mailbox {
            SnapshotMailbox::State(store) => self.state = Persistable::new(self.state.get(), store),
            SnapshotMailbox::Recovery(store) => {
                self.recovery = Persistable::new(self.recovery.get(), store)
            }
        }
    }
}

async fn reject_writes(node: &Node, mailbox: SnapshotMailbox) -> Result<SnapshotMailbox> {
    let closed = DataStore::from_in_mem(&e3_data::InMemStore::new(false).start());
    closed.shutdown().await?;
    let mut offline = mailbox.clone();
    let (SnapshotMailbox::State(store) | SnapshotMailbox::Recovery(store)) = &mut offline;
    store.insert = closed.insert_recipient().clone();
    node.actor.send(offline).await?;
    Ok(mailbox)
}

async fn reject_snapshot_writes(node: &Node, id: &E3id) -> Result<SnapshotMailbox> {
    let store = node
        .repositories
        .threshold_keyshare_recovery(id)
        .to_connector();
    reject_writes(node, SnapshotMailbox::Recovery(store)).await
}

async fn attach_journal(node: &Node, id: &E3id, rows: &[DecryptionKeyShared]) -> Result<BusHandle> {
    let system = EventSystem::new()
        .with_fresh_bus()
        .with_aggregate_config(AggregateConfig::new(HashMap::from([(
            AggregateId::new(id.chain_id() as usize),
            Duration::ZERO,
        )])));
    let bus = system.handle()?.enable("early");
    for (i, row) in rows.iter().enumerate() {
        bus.publish_from_remote(row.clone(), 64 + i as u128, None, EventSource::Net)?;
    }
    bus.flush_event_pipeline().await?;
    node.actor
        .send(AttachJournal(system.eventstore_reader()?.seq()))
        .await?;
    Ok(bus)
}

enum RelayEvent {
    Missing(u64),
    Submitted(
        C4Proposal,
        ISynchronizedC4::Proposal,
        Option<Box<TransactionReceipt>>,
    ),
    PendingConfirmation,
}

struct Loopback {
    id: E3id,
    keys: CanonicalPublicKeys,
    window: C4Window,
    repositories: Repositories,
    owners: BTreeMap<u64, actix::WeakRecipient<ApproveC4>>,
    rpc: Option<(DynProvider, String, PrivateKeySigner)>,
    observed: mpsc::UnboundedSender<RelayEvent>,
}

#[async_trait::async_trait(?Send)]
impl C4RelayIo for Loopback {
    async fn observe(&self) -> Result<(C4Window, Option<C4Progress>)> {
        let window = if let Some((provider, _, _)) = &self.rpc {
            let provider = e3_evm::EthProvider::new(provider.clone()).await?;
            match e3_evm::canonical_key::read_c4_window(&provider, &self.keys, &self.id).await {
                Ok(window) => window,
                Err(error) => {
                    self.observed.send(RelayEvent::PendingConfirmation)?;
                    return Err(error);
                }
            }
        } else {
            self.window
        };
        let progress = self
            .repositories
            .synchronized_publication(&self.id)
            .read()
            .await?
            .and_then(|record| record.c4_progress(&self.keys));
        Ok((window, progress))
    }

    async fn approve(&self, party: u64, proposal: C4Proposal) -> Result<Signature> {
        let owner = self
            .owners
            .get(&party)
            .and_then(|owner| owner.upgrade())
            .context("offline owner")?;
        let signature = owner.send(ApproveC4(proposal)).await?;
        if signature.is_err() {
            self.observed.send(RelayEvent::Missing(party))?;
        }
        signature
    }

    async fn submit(&self, chosen: C4Proposal, mut approvals: Vec<Signature>) -> Result<()> {
        let payload =
            e3_evm::canonical_key::prepare_c4_advance(&self.keys, &self.id, &chosen, &approvals)?;
        approvals.reverse();
        ensure!(e3_evm::canonical_key::prepare_c4_advance(
            &self.keys, &self.id, &chosen, &approvals
        )
        .is_err());
        approvals.reverse();
        let receipt = if let Some((_, endpoint, signer)) = &self.rpc {
            let provider = ProviderBuilder::new()
                .wallet(signer.clone())
                .connect_http(endpoint.parse()?);
            Some(
                e3_evm::canonical_key::relay_c4_advance(
                    &e3_evm::EthProvider::new(provider).await?,
                    &self.keys,
                    &self.id,
                    &chosen,
                    &approvals,
                )
                .await?,
            )
        } else {
            None
        };
        self.observed.send(RelayEvent::Submitted(
            chosen,
            payload,
            receipt.map(Box::new),
        ))?;
        // The harness can inspect the receipt but the submitting actor loses it.
        anyhow::bail!("receipt lost")
    }
}

struct Authority {
    keys: CanonicalPublicKeys,
    chain: Option<Chain>,
    history: Vec<InterfoldEvent<Unsequenced>>,
    deadline: u64,
    receipts: Vec<TransactionReceipt>,
}

impl Authority {
    async fn new(setup: &Setup, chain: Option<Chain>, dir: &Path) -> Result<Self> {
        let keys = CanonicalPublicKeys::default();
        let selected = &setup.selected[0];
        let id = &selected.e3_id;
        let committee = setup
            .signers
            .iter()
            .map(|s| s.address())
            .collect::<Vec<_>>();
        let deadline = now_unix_secs() + setup.dkg_window_secs;
        let mut history = Vec::new();
        if let Some(chain) = &chain {
            let (_, wrapper, events) = chain
                .seeded_history(selected, &committee, dir, Some(deadline))
                .await?;
            keys.watch_c4_wrapper(id.chain_id(), wrapper)?;
            history = events;
        } else {
            keys.watch_c4_wrapper(id.chain_id(), Address::repeat_byte(4))?;
            keys.remember_synchronized_selection(
                id.clone(),
                SynchronizedDkgSelection {
                    params_profile: setup.config.profile,
                    committee_size: setup.config.committee,
                    interfold_address: setup.interfold,
                    committee,
                },
            )?;
            keys.remember_synchronized_context(
                id.clone(),
                e3_events::SynchronizedDkgContext {
                    registry: Address::repeat_byte(3),
                    verifying_contract: Address::repeat_byte(4),
                    crypto_config_id: selected.crypto_config_id,
                },
            )?;
        }
        let authority = Self {
            keys,
            chain,
            history,
            deadline,
            receipts: Vec::new(),
        };
        authority.project().await?;
        Ok(authority)
    }

    async fn project(&self) -> Result<()> {
        let Some(chain) = &self.chain else {
            return Ok(());
        };
        let journal =
            EventSystem::new()
                .with_fresh_bus()
                .with_aggregate_config(AggregateConfig::new(HashMap::from([(
                    AggregateId::new(31337),
                    Duration::ZERO,
                )])));
        let bus = journal.handle()?.enable("c4-authority");
        for event in &self.history {
            bus.publish_from_remote(
                event.get_data().clone(),
                event.ts(),
                event.block(),
                event.source(),
            )?;
        }
        bus.flush_event_pipeline().await?;
        CanonicalKeyProjection::new(
            self.keys.clone(),
            HashMap::from([(31337, chain.controller)]),
        )
        .recover(
            &journal.eventstore_reader()?.seq(),
            &[AggregateId::new(31337)],
            HashSet::new(),
        )
        .await?;
        Ok(())
    }

    async fn window(&self, id: &E3id) -> Result<C4Window> {
        if let Some(chain) = &self.chain {
            let provider = e3_evm::EthProvider::new(chain.provider.clone()).await?;
            return e3_evm::canonical_key::read_c4_window(&provider, &self.keys, id).await;
        }
        let prior = self.keys.c4_round(id);
        Ok(C4Window {
            parent: prior.as_ref().map(|p| p.digest).unwrap_or_default(),
            deadline: self.deadline,
            timestamp: prior.map_or_else(now_unix_secs, |p| p.replace_after),
        })
    }

    async fn advance(
        &mut self,
        id: &E3id,
        nodes: &Online,
        relayer: usize,
        proposal: C4Proposal,
        late: Option<&DkgCoordination>,
    ) -> Result<()> {
        let digest = self.keys.c4_approval_digest(id, &proposal)?;
        let wrapper = self
            .keys
            .synchronized_context(id)
            .context("no signing context")?
            .verifying_contract;
        let (observed, mut events) = mpsc::unbounded_channel();
        let node = &nodes[&relayer];
        let owners = nodes
            .iter()
            .map(|(&index, node)| (index as u64, node.actor.clone().recipient().downgrade()))
            .collect();
        let rpc = if let Some(chain) = &self.chain {
            Some((
                chain.provider.clone(),
                chain.anvil.endpoint_url().to_string(),
                PrivateKeySigner::from_slice(&chain.anvil.keys()[relayer + 1].to_bytes())?,
            ))
        } else {
            None
        };
        node.actor
            .send(C4Relay {
                io: Arc::new(Loopback {
                    keys: self.keys.clone(),
                    id: id.clone(),
                    window: self.window(id).await?,
                    repositories: node.repositories.clone(),
                    owners,
                    rpc,
                    observed,
                }),
                retry: Duration::from_millis(100),
            })
            .await??;
        let role = |active| AggregatorChanged {
            e3_id: id.clone(),
            active_party_id: active,
            is_aggregator: active.is_some(),
        };
        let seq = if relayer == 0 { 43 } else { 57 };
        node.actor
            .send(keyshare_event(
                role(Some(relayer as u64)),
                seq,
                EventSource::Local,
            ))
            .await?;
        let attempt = async {
            if let Some(report) = late {
                ensure!(
                    matches!(events.recv().await, Some(RelayEvent::Missing(0))),
                    "one-way Ready authorized advancement"
                );
                nodes[&0]
                    .actor
                    .send(keyshare_event(report.clone(), seq, EventSource::Net))
                    .await?;
            }
            let Some(RelayEvent::Submitted(chosen, payload, receipt)) = events.recv().await else {
                anyhow::bail!("failed to relay C4 approval");
            };
            ensure!(chosen == proposal);
            if receipt.is_some() {
                ensure!(
                    matches!(events.recv().await, Some(RelayEvent::PendingConfirmation)),
                    "resubmitted before confirmation"
                );
            }
            Ok::<_, anyhow::Error>((payload, receipt))
        };
        let (payload, receipt) = actix::clock::timeout(Duration::from_secs(90), attempt).await??;
        node.actor
            .send(keyshare_event(role(None), seq + 1, EventSource::Local))
            .await?;
        if let Some(chain) = &self.chain {
            let contract = ISynchronizedC4::new(wrapper, &chain.provider);
            let numeric: U256 = id.clone().try_into()?;
            let call = contract.advanceRoster(numeric, proposal.parent, payload);
            let receipt = *receipt.context("missing C4 receipt")?;
            ensure!(receipt.status() && contract.currentRoster(numeric).call().await? == digest);
            ensure!(
                self.keys.c4_round(id).map(|p| p.digest).unwrap_or_default() == proposal.parent
            );
            let logs = chain
                .provider
                .get_logs(
                    &alloy::rpc::types::Filter::new()
                        .address(wrapper)
                        .at_block_hash(receipt.block_hash.context("missing C4 block")?),
                )
                .await?;
            ensure!(logs.len() == 1 && logs[0].transaction_hash == Some(receipt.transaction_hash));
            self.history
                .extend(chain.decode_watched(&logs, wrapper, true).await?);
            // Until the confirmed reader catches up a relayer that lost its receipt may
            // neither repeat the transaction nor start a child using the head alone.
            ensure!(self.window(id).await.is_err());
            self.project().await?;
            ensure!(call.call().await.is_err(), "old parent still eligible");
            eprintln!(
                "Mined roster {:?} gas={} tx={}",
                proposal
                    .dealers
                    .iter()
                    .map(|d| d.party_id)
                    .collect::<Vec<_>>(),
                receipt.gas_used,
                receipt.transaction_hash
            );
            self.receipts.push(receipt);
        } else {
            self.keys.remember_c4_round(
                id.clone(),
                wrapper,
                proposal.clone(),
                digest,
                now_unix_secs() + 1,
            )?;
        }
        ensure!(
            self.keys
                .c4_round(id)
                .context("lost C4 acceptance")?
                .proposal
                == proposal
        );
        Ok(())
    }
}

// Archive only public Anvil transactions, receipts and their block timestamps. Never export
// the node stores, private inputs or prover work directories.
async fn export_receipts(
    chain: &Chain,
    mut receipts: Vec<TransactionReceipt>,
    registry_logs: &[alloy::rpc::types::Log],
    deadline: u64,
) -> Result<()> {
    let Some(path) = std::env::var_os("E3_SYNC_C4_EXPORT") else {
        return Ok(());
    };
    // The writer returns only the final chunk receipt. Archive every chunk so the exported
    // candidate can be reassembled and checked independently after Anvil exits.
    let last = receipts.pop().context("missing key receipt")?;
    let prefix = receipts.len();
    for log in registry_logs {
        if let Ok(chunk) = log.log_decode::<ICiphernodeRegistry::CommitteePublicKeyChunkPublished>()
        {
            let hash = log.transaction_hash.context("unmined key chunk")?;
            let receipt = chain
                .provider
                .get_transaction_receipt(hash)
                .await?
                .context("missing key chunk receipt")?;
            ensure!(receipt.status() && receipt.block_hash == log.block_hash);
            ensure!(usize::from(chunk.inner.data.chunkIndex) == receipts.len() - prefix);
            receipts.push(receipt);
            if hash == last.transaction_hash {
                ensure!(usize::from(chunk.inner.data.chunkCount) == receipts.len() - prefix);
            }
        }
    }
    ensure!(receipts.last().map(|r| r.transaction_hash) == Some(last.transaction_hash));
    let mut mined = Vec::new();
    for receipt in receipts {
        let tx = chain
            .provider
            .get_transaction_by_hash(receipt.transaction_hash)
            .await?
            .context("missing mined C4 transaction")?;
        let block = chain
            .provider
            .get_block_by_number(
                receipt
                    .block_number
                    .context("unmined C4 transaction")?
                    .into(),
            )
            .await?
            .context("missing mined C4 block")?;
        ensure!(
            Some(block.header.hash) == receipt.block_hash && block.header.timestamp <= deadline
        );
        mined.push(serde_json::json!({"transaction": tx, "receipt": receipt, "timestamp": block.header.timestamp}));
    }
    serde_json::to_writer_pretty(
        fs::File::create_new(path)?,
        &serde_json::json!({
            "deadline": deadline, "controller": chain.controller, "mined": mined,
        }),
    )?;
    Ok(())
}

fn propose(window: C4Window) -> ProposeC4 {
    ProposeC4 {
        window,
        progress: None,
        unavailable: BTreeSet::new(),
    }
}

#[actix::test]
async fn c4_reserve_small_keeps_incumbents_through_late_ready_and_a_missed_approval() -> Result<()>
{
    let size = CiphernodesCommitteeSize::Small;
    let setup = Setup::for_committee(
        vec![cipher(0).await?; size.values().n],
        Address::repeat_byte(1),
        PROFILE,
        size,
    )?;
    let id = &setup.selected[0].e3_id;
    let dir = tempfile::tempdir()?;
    let authority = Authority::new(&setup, None, dir.path()).await?;
    let keys = &authority.keys;
    // 0 and 1 report after 2..16 have started. Only 2 is missing a recipient setup.
    let first = C4Proposal {
        parent: B256::ZERO,
        deadline: authority.deadline,
        dealers: signed_roster(&setup, &(2..16).collect())?.dealers,
    };
    let parent = keys.c4_approval_digest(id, &first)?;
    keys.remember_c4_round(
        id.clone(),
        Address::repeat_byte(4),
        first,
        parent,
        now_unix_secs(),
    )?;
    let (mut actor, _, _, _) = build_actor(
        id,
        KeyshareState::ReadyForDecryption(ready_for_c4_test()),
        7200,
        7200,
        &[],
    )
    .await?;
    actor.params_profile = PROFILE;
    actor.interfold_address = setup.interfold;
    actor.signer = setup.signers[0].clone();
    actor.effects_enabled = true;
    actor.state.try_mutate_without_context(|mut s| {
        s.threshold_m = size.values().threshold as u64;
        s.threshold_n = size.values().n as u64;
        Ok(s)
    })?;
    let all = signed_roster(&setup, &(0..19).collect())?.dealers;
    actor.recovery.try_mutate_without_context(|mut r| {
        r.ciphernode_selected = Some(TypedEvent::new(setup.selected[0].clone(), test_ec(0)));
        for party in 0..19 {
            r.ready_by_party.insert(
                party,
                DkgCoordination::sign(
                    id.clone(),
                    setup.interfold,
                    party,
                    DkgCoordinationKind::Ready,
                    all.clone(),
                    &setup.signers[party as usize],
                )?,
            );
        }
        Ok(r)
    })?;
    let actor = actor.with_canonical_keys(keys.clone()).start();
    let mut request = propose(authority.window(id).await?);
    request.progress = Some(C4Progress {
        parent,
        recipients: (3..16).collect(),
        consents: BTreeSet::new(),
    });
    let expected = signed_roster(&setup, &std::iter::once(0).chain(3..16).collect())?.dealers;
    let chosen = actor
        .send(request.clone())
        .await??
        .context("no successor")?;

    struct Relay {
        request: ProposeC4,
        signers: Vec<PrivateKeySigner>,
        asked: std::sync::Mutex<Vec<u64>>,
        submitted: std::sync::Mutex<Option<C4Proposal>>,
        silent: BTreeSet<u64>,
    }
    #[async_trait::async_trait(?Send)]
    impl C4RelayIo for Relay {
        async fn observe(&self) -> Result<(C4Window, Option<C4Progress>)> {
            Ok((self.request.window, self.request.progress.clone()))
        }
        async fn approve(&self, party: u64, _: C4Proposal) -> Result<Signature> {
            use alloy::signers::SignerSync;
            let first = {
                let mut asked = self.asked.lock().unwrap();
                let first = !asked.contains(&party);
                asked.push(party);
                first
            };
            if self.silent.contains(&party) {
                std::future::pending::<()>().await;
            }
            ensure!(party != 3 || !first, "transient approval failure");
            Ok(self.signers[party as usize].sign_hash_sync(&B256::ZERO)?)
        }
        async fn submit(&self, proposal: C4Proposal, _: Vec<Signature>) -> Result<()> {
            *self.submitted.lock().unwrap() = Some(proposal);
            Ok(())
        }
    }
    let io = Arc::new(Relay {
        request,
        signers: setup.signers,
        asked: Default::default(),
        submitted: Default::default(),
        silent: BTreeSet::new(),
    });
    C4Relay {
        io: io.clone(),
        retry: Duration::from_millis(1),
    }
    .attempt(actor.clone().recipient(), &mut Default::default())
    .await?;
    let submitted = io
        .submitted
        .lock()
        .unwrap()
        .take()
        .context("lost proposal")?;
    let ids = |dealers: &[DkgDealer]| dealers.iter().map(|d| d.party_id).collect::<Vec<_>>();
    let wanted = ids(&expected);
    assert_eq!(
        (ids(&chosen.dealers), ids(&submitted.dealers)),
        (wanted.clone(), wanted)
    );
    assert_eq!(submitted, chosen);

    // Two nonresponsive reserves used to consume the full cap on every attempt.
    let silent = Arc::new(Relay {
        request: io.request.clone(),
        signers: io.signers.clone(),
        asked: Default::default(),
        submitted: Default::default(),
        silent: [0, 1].into(),
    });
    tokio::time::pause();
    let relay = C4Relay {
        io: silent.clone(),
        retry: Duration::from_secs(1),
    };
    let mut retries = crate::synchronized::C4Retries::default();
    assert!(actix::clock::timeout(
        Duration::from_secs(120),
        relay.attempt(actor.clone().recipient(), &mut retries),
    )
    .await
    .is_err());
    actix::clock::timeout(
        Duration::from_secs(120),
        relay.attempt(actor.clone().recipient(), &mut retries),
    )
    .await??;
    let submitted = silent
        .submitted
        .lock()
        .unwrap()
        .take()
        .context("lost replacement")?;
    assert_eq!(ids(&submitted.dealers), (3..17).collect::<Vec<_>>());
    tokio::time::resume();

    // Before grace, a second unavailable member cannot ride along with an expulsion.
    let mut expelled = expulsion_of(id, 2);
    expelled.node = io.signers[2].address();
    actor
        .send(keyshare_event(expelled, 1, EventSource::Local))
        .await?;
    let mut early = io.request.clone();
    early.window.timestamp -= 1;
    ensure!(actor.send(early.clone()).await?? == Some(chosen));
    early.unavailable.insert(3);
    ensure!(actor.send(early).await??.is_none());
    Ok(())
}

async fn confirmed_c4(
    dir: &Path,
    size: CiphernodesCommitteeSize,
) -> Result<(Setup, Authority, Node, DecryptionRuntime)> {
    let mut setup = Setup::for_committee(
        vec![cipher(0).await?; size.values().n],
        Address::repeat_byte(1),
        PROFILE,
        size,
    )?;
    let authority = Authority::new(&setup, None, dir).await?;
    setup.frozen_dkg_deadline = Some(authority.deadline);
    let inputs = artifacts(&mut setup, None).await?;
    let id = &setup.selected[0].e3_id;
    let keys = &authority.keys;
    let (bus, history) = test_bus();
    let store = DataStore::from_in_mem(&e3_data::InMemStore::new(false).start());
    let rt = reserve_runtime(unused_prover(dir));
    let node = Node::from_store(
        store,
        bus,
        history,
        0,
        &setup,
        Some(&inputs),
        Some((keys, &rt)),
    )
    .await?;
    let report = ready(&node, 0, &inputs, id).await?;
    let actor = &node.actor;
    actor
        .send(DriveSetup {
            result: None,
            effects: true,
        })
        .await??;
    for party in 1..size.values().n {
        let report = DkgCoordination::sign(
            id.clone(),
            setup.interfold,
            party as u64,
            DkgCoordinationKind::Ready,
            report.dealers.clone(),
            &setup.signers[party],
        )?;
        actor
            .send(keyshare_event(report, 40 + party as u64, EventSource::Net))
            .await?;
    }
    let first = C4Proposal {
        parent: B256::ZERO,
        deadline: authority.deadline,
        dealers: signed_roster(&setup, &(0..size.values().h as u64).collect())?.dealers,
    };
    let parent = keys.c4_approval_digest(id, &first)?;
    keys.remember_c4_round(
        id.clone(),
        Address::repeat_byte(4),
        first,
        parent,
        now_unix_secs(),
    )?;
    attach_journal(&node, id, &[]).await?;
    Ok((setup, authority, node, rt))
}

async fn expelled_micro(
    dir: &Path,
    install: bool,
) -> Result<(Setup, Authority, Node, DecryptionRuntime)> {
    let (setup, authority, node, rt) = confirmed_c4(dir, CiphernodesCommitteeSize::Micro).await?;
    let id = &setup.selected[0].e3_id;
    if install {
        compute(&node, 49, None).await?;
    }
    let mut expelled = expulsion_of(id, 1);
    expelled.node = setup.signers[1].address();
    node.actor
        .send(keyshare_event(expelled, 50, EventSource::Local))
        .await?;
    Ok((setup, authority, node, rt))
}

#[actix::test]
async fn c4_reserve_combines_expulsion_with_a_local_stall_after_grace() -> Result<()> {
    // The expulsion precedes local installation. No C4 scan can be started for this roster.
    let dir = tempfile::tempdir()?;
    let (setup, authority, node, _) = expelled_micro(dir.path(), false).await?;
    let id = &setup.selected[0].e3_id;
    let keys = &authority.keys;
    let parent = authority.window(id).await?.parent;
    let actor = &node.actor;
    let expected = C4Proposal {
        parent,
        deadline: authority.deadline,
        dealers: signed_roster(&setup, &[0, 3, 4, 5, 6].into())?.dealers,
    };
    // A relayer's report alone cannot authorize removing party 2.
    let error = actor.send(ApproveC4(expected.clone())).await?.unwrap_err();
    assert!(
        error.to_string().contains("lacks local evidence"),
        "{error}"
    );
    for (recipients, consents) in [
        ([0, 1, 3, 4].into(), BTreeSet::new()),
        ((0..5).collect(), [0, 1, 3, 4].into()),
    ] {
        let progress = C4Progress {
            parent,
            recipients,
            consents,
        };
        let mut request = propose(authority.window(id).await?);
        request.progress = Some(progress.clone());
        keys.record_c4_progress(id, progress);
        assert_eq!(actor.send(request).await??, Some(expected.clone()));
        actor.send(ApproveC4(expected.clone())).await??;
    }
    node.stop().await
}

#[actix::test]
async fn c4_reserve_keeps_interrupted_incumbents_after_expulsion() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (setup, authority, node, _) = expelled_micro(dir.path(), true).await?;
    let window = authority.window(&setup.selected[0].e3_id).await?;
    let mut request = propose(window);
    // Expulsion interrupted everyone's calculation. Try the other incumbents first.
    let first = node
        .actor
        .send(request.clone())
        .await??
        .context("interrupted incumbents exhausted the reserves")?;
    ensure!(first.dealers == signed_roster(&setup, &[0, 2, 3, 4, 5].into())?.dealers);
    node.actor.send(ApproveC4(first)).await??;
    // Party 2 also missed the successor approval and its retry.
    request.unavailable.insert(2);
    let next = node
        .actor
        .send(request)
        .await??
        .context("no mixed replacement")?;
    ensure!(next.dealers == signed_roster(&setup, &[0, 3, 4, 5, 6].into())?.dealers);
    node.actor.send(ApproveC4(next)).await??;
    node.stop().await
}

fn delivery(setup: &Setup, owner: usize, dealers: &BTreeSet<u64>) -> Result<DecryptionKeyShared> {
    let id = &setup.selected[0].e3_id;
    let DecryptionKeyPlan::Proceed {
        sk_request,
        synchronized: Some(material),
        ..
    } = setup.plan_for(owner, dealers)?
    else {
        anyhow::bail!("missing dealer {owner} plan");
    };
    c4_message(
        setup,
        owner,
        signed(
            setup,
            owner,
            ProofType::C4aSkShareDecryption,
            c4_fields(&sk_request, &material, id)?,
        )?,
    )
}

#[actix::test]
async fn c4_reserve_rechecks_deliveries_after_expulsion_and_restart() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (setup, authority, node, rt) = expelled_micro(dir.path(), true).await?;
    let id = &setup.selected[0].e3_id;
    let old = delivery(&setup, 2, &(0..5).collect())?;
    node.actor
        .send(keyshare_event(old, 51, EventSource::Net))
        .await?;
    let previous = node.root(id).await?.decryption_key_shares;
    ensure!(previous.contains_key(&2));
    let dealers = [0, 2, 3, 4, 5].into();
    let current = C4Proposal {
        parent: authority.window(id).await?.parent,
        deadline: authority.deadline,
        dealers: signed_roster(&setup, &dealers)?.dealers,
    };
    node.actor.send(ApproveC4(current.clone())).await??;
    let digest = authority.keys.c4_approval_digest(id, &current)?;
    authority.keys.remember_c4_round(
        id.clone(),
        Address::repeat_byte(4),
        current,
        digest,
        now_unix_secs(),
    )?;
    compute(&node, 52, None).await?;
    let mut expelled = expulsion_of(id, 5);
    expelled.node = setup.signers[5].address();
    node.actor
        .send(keyshare_event(expelled, 53, EventSource::Local))
        .await?;
    let window = authority.window(id).await?;
    let row = delivery(&setup, 3, &dealers)?;
    let mut saved = node.root(id).await?;
    node.actor.send(StopForReopen).await??;
    // Reopen the checkpoint after the successor roster write, before cleanup was accepted.
    saved.decryption_key_shares = previous;
    node.repositories
        .threshold_keyshare_recovery(id)
        .write_sync(&saved)
        .await?;
    let (bus, history) = test_bus();
    let node = Node::restore(
        node.store,
        bus,
        history,
        0,
        &setup,
        Some((&authority.keys, &rt)),
    )
    .await?;
    // Party 3 delivered only to the journal. Party 2 delivered only for the parent.
    attach_journal(&node, id, &[row]).await?;
    node.enable(54).await?;
    let next = C4Proposal {
        parent: window.parent,
        deadline: window.deadline,
        dealers: signed_roster(&setup, &[0, 3, 4, 6, 7].into())?.dealers,
    };
    node.actor
        .send(ApproveC4(next.clone()))
        .await?
        .context("a parent C4 row masked a missing successor delivery after expulsion")?;
    let mut request = propose(window);
    request.unavailable.insert(2);
    assert_eq!(node.actor.send(request).await??, Some(next));
    // A missed approval alone cannot displace 3 once the journal has been checked.
    let mut request = propose(window);
    request.unavailable.insert(3);
    ensure!(node.actor.send(request).await??.is_none());
    let unjustified = C4Proposal {
        parent: window.parent,
        deadline: window.deadline,
        dealers: signed_roster(&setup, &[0, 2, 4, 6, 7].into())?.dealers,
    };
    let error = node.actor.send(ApproveC4(unjustified)).await?.unwrap_err();
    ensure!(
        error.to_string().contains("lacks local evidence"),
        "{error}"
    );
    node.stop().await
}

#[derive(Message)]
#[rtype(result = "Result<()>")]
struct SaturateC4(InterfoldEvent);

impl Handler<SaturateC4> for ThresholdKeyshare {
    type Result = Result<()>;
    fn handle(&mut self, msg: SaturateC4, ctx: &mut Self::Context) -> Self::Result {
        for _ in 0..e3_utils::MAILBOX_LIMIT_LARGE {
            self.bus.publish_without_context(EffectsEnabled::new())?;
        }
        self.notify_sync(ctx, msg.0);
        Ok(())
    }
}

#[actix::test]
async fn c4_reserve_retries_rejected_calculation_writes() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (setup, _, node, _) = confirmed_c4(dir.path(), COMMITTEE).await?;
    let id = &setup.selected[0].e3_id;
    let mut job = compute(&node, 49, None).await?;
    let state = node.repositories.threshold_keyshare(id);
    tokio::time::pause();
    for (phase, mailbox) in [
        (
            "proof intent",
            SnapshotMailbox::Recovery(
                node.repositories
                    .threshold_keyshare_recovery(id)
                    .to_connector(),
            ),
        ),
        (
            "phase transition",
            SnapshotMailbox::State(state.to_connector()),
        ),
    ] {
        let reconnect = reject_writes(&node, mailbox).await?;
        let retry = node.bus.wait_for(EventType::ComputeRequest);
        let output = response(&setup, 0, job)?;
        node.actor
            .send(TypedEvent::new(output.clone(), test_ec(50)))
            .await?;
        node.actor.send(reconnect).await?;
        ensure!(matches!(
            state.read().await?.unwrap().state,
            KeyshareState::AggregatingDecryptionKey(_)
        ));
        let event = actix::clock::timeout(Duration::from_secs(10), retry)
            .await
            .with_context(|| format!("C4 stopped after a rejected {phase} write"))??;
        let InterfoldEventData::ComputeRequest(next) = event.into_data() else {
            anyhow::bail!("wrong retry");
        };
        assert_ne!(next.correlation_id, output.correlation_id);
        node.actor
            .send(TypedEvent::new(output, test_ec(51)))
            .await?;
        ensure!(node
            .root(id)
            .await?
            .decryption_share_proofs_pending
            .is_none());
        job = next;
    }
    // Both writes now succeed, but the proof request cannot enter the bus. A peer has
    // already delivered its share; it will not retransmit it to the new collector.
    let row = delivery(&setup, 1, &[0, 1].into())?;
    node.actor
        .send(keyshare_event(row.clone(), 52, EventSource::Net))
        .await?;
    node.bus.flush_event_pipeline().await?;
    let proof = node.bus.wait_for(EventType::DecryptionShareProofsPending);
    let dispatch = node.bus.wait_for(EventType::ShareVerificationDispatched);
    node.actor
        .send(SaturateC4(keyshare_event(
            response(&setup, 0, job)?,
            53,
            EventSource::Local,
        )))
        .await??;
    let saved = node
        .root(id)
        .await?
        .decryption_share_proofs_pending
        .unwrap();
    let sent = actix::clock::timeout(Duration::from_secs(10), proof)
        .await
        .context("C4 lost its refused proof job")??;
    ensure!(sent.into_data() == saved.into_inner().into());
    check_dispatch(
        actix::clock::timeout(Duration::from_secs(10), dispatch).await??,
        &row,
    )?;
    node.stop().await
}

fn check_dispatch(event: InterfoldEvent, row: &DecryptionKeyShared) -> Result<()> {
    ensure!(
        matches!(event.into_data(), InterfoldEventData::ShareVerificationDispatched(d)
        if d.kind == VerificationKind::DecryptionProofs && d.decryption_proofs.len() == 1
            && d.decryption_proofs[0].signed_sk_decryption_proof == row.signed_sk_decryption_proof)
    );
    Ok(())
}

#[derive(Message)]
#[rtype(result = "Result<()>")]
struct SaturateDispatch(DecryptionKeyShared);

impl Handler<SaturateDispatch> for ThresholdKeyshare {
    type Result = Result<()>;
    fn handle(&mut self, msg: SaturateDispatch, ctx: &mut Self::Context) -> Self::Result {
        // Record the authenticated row, then deliver the collector's result synchronously
        // while the window is still full. Recovery must rebuild the real collector.
        self.effects_enabled = false;
        self.notify_sync(
            ctx,
            SaturateC4(keyshare_event(msg.0.clone(), 51, EventSource::Net)),
        )?;
        self.effects_enabled = true;
        self.notify_sync(
            ctx,
            TypedEvent::new(
                AllDecryptionKeySharesCollected {
                    shares: [(msg.0.party_id, msg.0)].into(),
                },
                test_ec(51),
            ),
        );
        Ok(())
    }
}

#[actix::test]
async fn c4_reserve_retries_refused_dispatch() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (setup, _, node, _) = confirmed_c4(dir.path(), COMMITTEE).await?;
    let id = &setup.selected[0].e3_id;
    let job = compute(&node, 49, None).await?;
    node.actor
        .send(TypedEvent::new(response(&setup, 0, job)?, test_ec(50)))
        .await?;
    let row = delivery(&setup, 1, &[0, 1].into())?;
    node.bus.flush_event_pipeline().await?;
    tokio::time::pause();
    let dispatch = node.bus.wait_for(EventType::ShareVerificationDispatched);
    node.actor.send(SaturateDispatch(row.clone())).await??;
    ensure!(node.root(id).await?.decryption_key_shares.contains_key(&1));
    let event = actix::clock::timeout(Duration::from_secs(10), dispatch)
        .await
        .context("C4 lost its refused dispatch")??;
    check_dispatch(event, &row)?;
    node.stop().await
}

// Both writes run in one synchronous handler. Accept the verdict, refuse its authorization.
struct OneWrite(actix::Recipient<Insert>);
impl Actor for OneWrite {
    type Context = actix::Context<Self>;
    fn started(&mut self, ctx: &mut Self::Context) {
        ctx.set_mailbox_capacity(1);
    }
}
impl Handler<Insert> for OneWrite {
    type Result = ();
    fn handle(&mut self, msg: Insert, _: &mut Self::Context) {
        self.0.try_send(msg).unwrap();
    }
}

#[actix::test]
async fn c4_reserve_retries_rejected_verdict_writes() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (setup, _, node, _) = confirmed_c4(dir.path(), COMMITTEE).await?;
    let id = &setup.selected[0].e3_id;
    let job = compute(&node, 49, None).await?;
    node.actor
        .send(TypedEvent::new(response(&setup, 0, job)?, test_ec(50)))
        .await?;
    let dispatch = node.bus.wait_for(EventType::ShareVerificationDispatched);
    let row = delivery(&setup, 1, &[0, 1].into())?;
    node.actor
        .send(keyshare_event(row, 51, EventSource::Net))
        .await?;
    let dispatch = actix::clock::timeout(Duration::from_secs(10), dispatch).await??;
    let verdict = node.bus.wait_for(EventType::ShareVerificationComplete);
    node.bus.publish(
        ShareVerificationComplete {
            e3_id: id.clone(),
            kind: VerificationKind::DecryptionProofs,
            dishonest_parties: BTreeSet::new(),
        },
        dispatch.get_ctx().clone(),
    )?;
    let mut event = actix::clock::timeout(Duration::from_secs(10), verdict).await??;
    let emitted = node.bus.wait_for(EventType::KeyshareCreated);
    // Refuse the live result, then the held result, then just the second write.
    // The verifier sends the result only once. Advance the cursor past each failed attempt.
    tokio::time::pause();
    for phase in ["live verdict", "held verdict", "authorization"] {
        let reconnect = if phase == "authorization" {
            let store = node
                .repositories
                .threshold_keyshare_recovery(id)
                .to_connector();
            let mut limited = store.clone();
            limited.insert = OneWrite(store.insert.clone()).start().recipient();
            node.actor.send(SnapshotMailbox::Recovery(limited)).await?;
            SnapshotMailbox::Recovery(store)
        } else {
            reject_snapshot_writes(&node, id).await?
        };
        let retry = node.bus.wait_for(EventType::AggregationResumed);
        let seq = event.seq();
        let cursor = node
            .store
            .scope(e3_events::StoreKeys::aggregate_seq(event.aggregate_id()));
        node.actor.send(event).await?;
        node.actor.send(reconnect).await?;
        let saved = node.root(id).await?;
        ensure!(!saved.keyshare_publish_authorized);
        ensure!(saved.decryption_verification_complete.is_some() == (phase == "authorization"));
        cursor.write_sync(seq + 1).await?;
        event = actix::clock::timeout(Duration::from_secs(10), retry)
            .await
            .with_context(|| format!("C4 lost its {phase} after a rejected write"))??;
        ensure!(event.seq() > seq);
    }
    node.bus.flush_event_pipeline().await?;
    let retry = node.bus.wait_for(EventType::AggregationResumed);
    node.actor.send(SaturateC4(event)).await??;
    ensure!(node.root(id).await?.keyshare_publish_authorized);
    let state = node.repositories.threshold_keyshare(id);
    ensure!(!state.read().await?.unwrap().keyshare_published);
    let retry = actix::clock::timeout(Duration::from_secs(10), retry)
        .await
        .context("C4 lost its refused KeyshareCreated")??;
    // The bus accepts the event this time, but the state write that follows it fails.
    let reconnect = reject_writes(&node, SnapshotMailbox::State(state.to_connector())).await?;
    let marker = node.bus.wait_for(EventType::AggregationResumed);
    node.actor.send(retry.clone()).await?;
    node.actor.send(reconnect).await?;
    actix::clock::timeout(Duration::from_secs(10), emitted).await??;
    let marker = actix::clock::timeout(Duration::from_secs(40), marker)
        .await
        .context("C4 lost the publication marker after a refused state write")??;
    node.actor.send(retry).await?;
    ensure!(!state.read().await?.unwrap().keyshare_published);
    node.actor.send(marker).await?;
    let saved = node.root(id).await?;
    ensure!(state.read().await?.unwrap().keyshare_published);
    ensure!(saved.keyshare_publish_authorized);
    ensure!(
        saved
            .decryption_verification_complete
            .unwrap()
            .causation_id()
            == dispatch.id()
    );
    node.bus.flush_event_pipeline().await?;
    let events = node
        .history
        .send(GetEvents::<InterfoldEvent>::new())
        .await?;
    assert_eq!(
        events
            .iter()
            .filter(|e| matches!(e.get_data(), InterfoldEventData::KeyshareCreated(_)))
            .count(),
        1
    );
    node.stop().await
}

#[actix::test]
async fn c4_reserve_reopens_during_local_dealer_proving() -> Result<()> {
    let _exclusive = DISK_RECOVERY.lock().await;
    let dir = tempfile::tempdir()?;
    let mut setup =
        Setup::with_ciphers(vec![cipher(0).await?, cipher(1).await?, cipher(2).await?]).await?;
    let authority = Authority::new(&setup, None, dir.path()).await?;
    setup.frozen_dkg_deadline = Some(authority.deadline);
    let inputs = artifacts(&mut setup, None).await?;
    let owner = 2;
    let id = &setup.selected[owner].e3_id;
    let node = Node::open(dir.path(), owner, &setup, Some(&inputs)).await?;
    let expected = ready(&node, owner, &inputs, id).await?;

    // Keep the verified incoming batch, but checkpoint before our prover emits any signed rows.
    let repo = node.repositories.threshold_keyshare(id);
    let mut state = repo.read().await?.context("missing dealer state")?;
    let KeyshareState::AggregatingDecryptionKey(current) = &mut state.state else {
        anyhow::bail!("already started C4");
    };
    current.signed_pk_generation_proof = None;
    current.signed_sk_share_computation_proof = None;
    current.signed_sk_share_encryption_proofs.clear();
    repo.write_sync(&state).await?;
    let mut root = node.root(id).await?;
    ensure!(root.share_verification_complete.is_some());
    root.dkg_ready = None;
    root.ready_by_party.remove(&(owner as u64));
    node.repositories
        .threshold_keyshare_recovery(id)
        .write_sync(&root)
        .await?;
    stop(vec![node]).await?;

    let first = C4Proposal {
        parent: B256::ZERO,
        deadline: authority.deadline,
        dealers: signed_roster(&setup, &[0, 1].into())?.dealers,
    };
    let keys = &authority.keys;
    let digest = keys.c4_approval_digest(id, &first)?;
    keys.remember_c4_round(
        id.clone(),
        Address::repeat_byte(4),
        first,
        digest,
        now_unix_secs(),
    )?;
    let rt = reserve_runtime(unused_prover(dir.path()));
    let reopen = || async {
        let (bus, history) = test_bus();
        let store = DataStore::from_sled_store(&SledStore::new(&bus, &dir.path().to_owned())?);
        Node::restore(store, bus, history, owner, &setup, Some((keys, &rt))).await
    };
    let node = reopen().await?;
    let plan = node.bus.wait_for(EventType::ThresholdSharePending);
    node.enable(70).await?;
    let event = actix::clock::timeout(Duration::from_secs(5), plan)
        .await
        .context("confirmed C4 stranded the reserve's dealer plan")??;
    let InterfoldEventData::ThresholdSharePending(pending) = event.into_data() else {
        anyhow::bail!("missing dealer work");
    };
    ensure!(bincode::serialize(&pending)? == bincode::serialize(&setup.pending[owner])?);
    ensure!(node.root(id).await?.dkg_ready.is_none());
    node.actor
        .send(keyshare_event(
            DkgProofSigned {
                e3_id: id.clone(),
                party_id: owner as u64,
                signed_proof: setup.c2[&(owner as u64)].clone(),
            },
            71,
            EventSource::Local,
        ))
        .await?;
    ensure!(node.root(id).await?.dkg_ready.as_ref() == Some(&expected));
    stop(vec![node]).await?;

    // Signed C2 means the batch finished. Reannounce Ready without starting another batch.
    let node = reopen().await?;
    node.enable(72).await?;
    ensure!(matches!(next_event(&node.history).await?.into_data(),
        InterfoldEventData::DkgCoordination(ready) if ready == expected));
    stop(vec![node]).await
}

// The same actor dispatch and causation as the live C2/C3 path. In the proof campaign every
// input was independently proved and verified by dealer_artifacts before this verdict.
async fn ready(
    node: &Node,
    owner: usize,
    inputs: &Artifacts,
    id: &E3id,
) -> Result<DkgCoordination> {
    let mut shares = HashMap::new();
    let mut proofs = HashMap::new();
    for (&(dealer, recipient), share) in &inputs.messages {
        if recipient != owner {
            continue;
        }
        node.actor
            .send(keyshare_event(
                share.clone(),
                20 + dealer as u64,
                EventSource::Net,
            ))
            .await?;
        shares.insert(dealer as u64, share.share.clone());
        proofs.insert(
            dealer as u64,
            ReceivedShareProofs {
                signed_c2a_proof: share.signed_c2a_proof.clone(),
                signed_c2b_proof: None,
                signed_c3a_proofs: share.signed_c3a_proofs.clone(),
                signed_c3b_proofs: vec![],
            },
        );
    }
    let dispatch = node.bus.wait_for(EventType::ShareVerificationDispatched);
    node.actor
        .send(TypedEvent::new(
            AllThresholdSharesCollected::new(shares, proofs),
            test_ec(30),
        ))
        .await?;
    let dispatch = actix::clock::timeout(Duration::from_secs(10), dispatch).await??;
    ensure!(
        matches!(dispatch.get_data(), InterfoldEventData::ShareVerificationDispatched(d)
        if d.pre_dishonest.is_empty() && d.share_proofs.len() == inputs.keys.len() - 1),
        "C2/C3 prechecks failed"
    );
    let verdict = node.bus.wait_for(EventType::ShareVerificationComplete);
    node.bus.publish(
        (*share_proofs_verified(id)).clone(),
        dispatch.get_ctx().clone(),
    )?;
    node.actor
        .send(actix::clock::timeout(Duration::from_secs(10), verdict).await??)
        .await?;
    let root = node.root(id).await?;
    ensure!(root.threshold_share_refs.len() == inputs.keys.len() - 1);
    root.dkg_ready.context("actor missing Ready")
}

async fn compute(
    node: &Node,
    seq: u64,
    observation: Option<&InterfoldEvent<Unsequenced>>,
) -> Result<ComputeRequest> {
    let job = node.bus.wait_for(EventType::ComputeRequest);
    if seq == 70 {
        node.actor
            .send(keyshare_event(
                EffectsEnabled::new(),
                seq,
                EventSource::Local,
            ))
            .await?;
    } else if let Some(event) = observation {
        node.actor.send(event.clone().into_sequenced(seq)).await?;
    } else {
        node.actor.send(StartC4(test_ec(seq))).await??;
    }
    let event = actix::clock::timeout(Duration::from_secs(10), job).await??;
    let InterfoldEventData::ComputeRequest(request) = event.into_data() else {
        anyhow::bail!("wrong work")
    };
    Ok(request)
}

fn response(setup: &Setup, owner: usize, request: ComputeRequest) -> Result<ComputeResponse> {
    let ComputeRequestKind::TrBFV(TrBFVRequest::CalculateDecryptionKey(job)) = request.request
    else {
        anyhow::bail!("wrong calculation");
    };
    Ok(ComputeResponse::trbfv(
        TrBFVResponse::CalculateDecryptionKey(calculate_decryption_key(
            &setup.ciphers[owner],
            job,
        )?),
        request.correlation_id,
        request.e3_id,
    ))
}

struct FailFirstFlush {
    store: DataStore,
    attempts: usize,
    observed: mpsc::UnboundedSender<usize>,
}

impl Actor for FailFirstFlush {
    type Context = actix::Context<Self>;
}

impl Handler<e3_events::Flush> for FailFirstFlush {
    type Result = actix::ResponseFuture<Result<()>>;

    fn handle(&mut self, _: e3_events::Flush, _: &mut Self::Context) -> Self::Result {
        self.attempts += 1;
        let attempt = self.attempts;
        let observed = self.observed.clone();
        let store = self.store.clone();
        Box::pin(async move {
            let _ = observed.send(attempt);
            ensure!(attempt != 1, "injected C4 authority flush failure");
            store.flush_sync().await
        })
    }
}

async fn open_nodes(
    setup: &Setup,
    directory: &Path,
    keys: &CanonicalPublicKeys,
    rt: &DecryptionRuntime,
    seed: Option<&Artifacts>,
    mut fail_flush: Option<mpsc::UnboundedSender<usize>>,
) -> Result<Online> {
    let mut nodes = Online::new();
    for owner in 0..3 {
        if owner == 1 && seed.is_none() {
            continue;
        }
        let (bus, history) = test_bus();
        let mut store =
            DataStore::from_sled_store(&SledStore::new(&bus, &directory.join(owner.to_string()))?);
        if let Some(observed) = fail_flush.take() {
            let flush = FailFirstFlush {
                store: store.clone(),
                attempts: 0,
                observed,
            }
            .start();
            store = store.with_flush_recipient(flush.recipient());
        }
        nodes.insert(
            owner,
            Node::from_store(store, bus, history, owner, setup, seed, Some((keys, rt))).await?,
        );
    }
    Ok(nodes)
}

// Simulate the reserve's local proof notifications lagging behind the initial
// roster. Its signed outgoing shares have already reached the other recipients.
#[derive(Message)]
#[rtype(result = "Result<(SignedProofPayload, SignedProofPayload)>")]
struct DelayReserveProofs;

impl Handler<DelayReserveProofs> for ThresholdKeyshare {
    type Result = Result<(SignedProofPayload, SignedProofPayload)>;

    fn handle(&mut self, _: DelayReserveProofs, _: &mut Self::Context) -> Self::Result {
        let mut delayed = None;
        self.state.try_mutate_without_context(|mut s| {
            let KeyshareState::AggregatingDecryptionKey(current) = &mut s.state else {
                anyhow::bail!("already started C4");
            };
            delayed = Some((
                current
                    .signed_pk_generation_proof
                    .take()
                    .context("missing C1")?,
                current
                    .signed_sk_share_encryption_proofs
                    .pop()
                    .context("missing C3")?,
            ));
            Ok(s)
        })?;
        delayed.context("no delayed proofs")
    }
}

async fn replace(
    mut setup: Setup,
    mut authority: Authority,
    rt: DecryptionRuntime,
    real: bool,
    directory: &Path,
) -> Result<()> {
    let id = setup.selected[0].e3_id.clone();
    let prover = real.then_some(&rt.prover);
    let mut timings = Timings::default();
    let start = Instant::now();
    setup.frozen_dkg_deadline = Some(authority.deadline);
    let inputs = artifacts(&mut setup, prover).await?;
    let mut nodes =
        open_nodes(&setup, directory, &authority.keys, &rt, Some(&inputs), None).await?;
    let mut reports = vec![];
    for (&owner, node) in &nodes {
        reports.push(ready(node, owner, &inputs, &id).await?);
    }
    let deadline = authority.deadline;
    let initial = authority.window(&id).await?;
    ensure!(initial.deadline == deadline);
    for node in nodes.values() {
        node.actor
            .send(DriveSetup {
                result: None,
                effects: true,
            })
            .await??;
        for report in &reports[..2] {
            node.actor
                .send(keyshare_event(
                    report.clone(),
                    40 + report.party_id,
                    EventSource::Net,
                ))
                .await?;
        }
    }
    // No Ready from 2 is required for 0 and 1 to begin. 2 has all incoming shares, but
    // cannot replace 1 without a reciprocal version-matched Ready at both selected actors.
    let first = nodes[&0]
        .actor
        .send(propose(initial))
        .await??
        .context("no first H")?;
    ensure!(first.dealers == signed_roster(&setup, &[0, 1].into())?.dealers);
    let mut missing = propose(initial);
    missing.unavailable.insert(1);
    ensure!(nodes[&0].actor.send(missing.clone()).await??.is_none());
    let one_way = DkgCoordination::sign(
        id.clone(),
        setup.interfold,
        2,
        DkgCoordinationKind::Ready,
        reports[2]
            .dealers
            .iter()
            .filter(|d| d.party_id != 0)
            .cloned()
            .collect(),
        &setup.signers[2],
    )?;
    nodes[&0]
        .actor
        .send(keyshare_event(one_way, 42, EventSource::Net))
        .await?;
    ensure!(nodes[&0].actor.send(missing).await??.is_none());
    authority
        .advance(&id, &nodes, 0, first.clone(), None)
        .await?;
    let (c1, c3) = nodes[&2].actor.send(DelayReserveProofs).await??;
    let mut parent = vec![];
    for (&owner, node) in &nodes {
        let mut request = compute(node, 50, authority.history.last()).await?;
        if owner == 0 && authority.chain.is_none() {
            let retry = node.bus.wait_for(EventType::ComputeRequest);
            let failure = ComputeRequestError::new(
                ComputeRequestErrorKind::TrBFV(e3_trbfv::TrBFVError::CalculateDecryptionKey(
                    "transient worker failure".into(),
                )),
                request.clone(),
            );
            node.actor
                .send(TypedEvent::new(failure.clone(), test_ec(50)))
                .await?;
            let event = actix::clock::timeout(Duration::from_secs(5), retry).await??;
            let InterfoldEventData::ComputeRequest(replacement) = event.into_data() else {
                anyhow::bail!("wrong retry");
            };
            assert_ne!(replacement.correlation_id, request.correlation_id);
            let ComputeRequestKind::TrBFV(TrBFVRequest::CalculateDecryptionKey(previous)) =
                &request.request
            else {
                anyhow::bail!("wrong original calculation");
            };
            let ComputeRequestKind::TrBFV(TrBFVRequest::CalculateDecryptionKey(retried)) =
                &replacement.request
            else {
                anyhow::bail!("wrong calculation retry");
            };
            // Replanning seals the same ordered inputs with fresh AEAD randomness.
            ensure!(retried.trbfv_config == previous.trbfv_config);
            ensure!(retried.esi_sss_collected.is_empty());
            ensure!(
                retried
                    .sk_sss_collected
                    .clone()
                    .decrypt(&setup.ciphers[owner])?
                    == previous
                        .sk_sss_collected
                        .clone()
                        .decrypt(&setup.ciphers[owner])?
            );
            request = replacement;
            node.actor
                .send(TypedEvent::new(failure, test_ec(50)))
                .await?;
        }
        if owner == 2 {
            node.actor
                .send(keyshare_event(
                    PkGenerationProofSigned {
                        e3_id: id.clone(),
                        party_id: 2,
                        signed_proof: c1.clone(),
                    },
                    50,
                    EventSource::Local,
                ))
                .await?;
        }
        let result = response(&setup, owner, request)?;
        node.actor
            .send(TypedEvent::new(result.clone(), test_ec(51)))
            .await?;
        let root = node.root(&id).await?;
        ensure!(
            root.threshold_share_refs.len() == 2 && root.decryption_share_proofs_pending.is_some()
        );
        parent.push((result, root));
    }
    // 1 withholds its C4. 0 completes its own proof. 2 has a native outside-H setup.
    let old = signed_c4(
        &setup,
        0,
        &parent[0]
            .1
            .decryption_share_proofs_pending
            .as_ref()
            .unwrap()
            .sk_request,
        parent[0].1.synchronized.as_ref().unwrap(),
        prover,
    )
    .await?;
    nodes[&2]
        .actor
        .send(keyshare_event(old.clone(), 52, EventSource::Net))
        .await?;
    ensure!(nodes[&2]
        .root(&id)
        .await?
        .decryption_key_shares
        .contains_key(&0));
    let parent_setup = if !real {
        let result = setup_result(&setup, parent[0].1.synchronized.as_ref().unwrap(), 0)?;
        nodes[&0]
            .actor
            .send(DriveSetup {
                result: Some(TypedEvent::new(result.clone(), test_ec(53))),
                effects: true,
            })
            .await??;
        ensure!(nodes[&0].actor.send(SetupCheckpoint).await?.is_some());
        Some(result)
    } else {
        None
    };
    let delayed = if authority.chain.is_none() {
        Some(
            signed_c4(
                &setup,
                1,
                &parent[1]
                    .1
                    .decryption_share_proofs_pending
                    .as_ref()
                    .unwrap()
                    .sk_request,
                parent[1].1.synchronized.as_ref().unwrap(),
                None,
            )
            .await?,
        )
    } else {
        None
    };
    // Drop party 1 and never open its store again, even when constructing proof requests.
    nodes.remove(&1).unwrap().stop().await?;
    if let Some(chain) = &authority.chain {
        // Mine another block after the one-second test grace. Anvil otherwise has no head
        // change while party 0 proves. This also funds the independent publication sender.
        chain
            .provider
            .send_transaction(
                TransactionRequest::default()
                    .with_to(setup.signers[2].address())
                    .with_value(U256::from(10u64).pow(U256::from(18))),
            )
            .await?
            .get_receipt()
            .await?;
    }
    timings.record("All C0-C3, initial roster and stalled C4", start.elapsed());
    let replace = Instant::now();
    let window = authority.window(&id).await?;
    let mut early = window;
    early.timestamp = authority.keys.c4_round(&id).unwrap().replace_after - 1;
    ensure!(nodes[&2].actor.send(propose(early)).await??.is_none());
    let next = nodes[&2]
        .actor
        .send(propose(window))
        .await??
        .context("no replacement")?;
    ensure!(next.dealers == signed_roster(&setup, &DEALERS.into())?.dealers);
    {
        let reserve = &nodes[&2].actor;
        ensure!(reserve.send(ApproveC4(next.clone())).await?.is_err());
        let row = DkgProofSigned {
            e3_id: id.clone(),
            party_id: 2,
            signed_proof: c3,
        };
        reserve
            .send(keyshare_event(row.clone(), 53, EventSource::Net))
            .await?;
        ensure!(reserve.send(ApproveC4(next.clone())).await?.is_err());
        let mut wrong = row.clone();
        wrong.signed_proof =
            SignedProofPayload::sign(row.signed_proof.payload.clone(), &setup.signers[0])?;
        reserve
            .send(keyshare_event(wrong, 54, EventSource::Local))
            .await?;
        ensure!(reserve.send(ApproveC4(next.clone())).await?.is_err());
        reserve
            .send(keyshare_event(row, 55, EventSource::Local))
            .await?;
        reserve
            .send(ApproveC4(next.clone()))
            .await?
            .context("reserve lost its late local C1/C3")?;
    }
    let mut mixed = next.clone();
    mixed.dealers[1].contribution_hash[0] ^= 1;
    ensure!(nodes[&2].actor.send(ApproveC4(mixed)).await?.is_err());
    let late = authority.chain.is_some().then_some(&reports[2]);
    if let Some(delayed) = delayed {
        // A separate local observation sees 1's delayed C4. It needs a missing recipient
        // or consent to propose a change, until 1 is explicitly removed.
        let held = DkgCoordination::sign(
            id.clone(),
            setup.interfold,
            2,
            DkgCoordinationKind::Ready,
            next.dealers.clone(),
            &setup.signers[2],
        )?;
        nodes[&0]
            .actor
            .send(keyshare_event(held.clone(), 54, EventSource::Net))
            .await?;
        ensure!(nodes[&0].root(&id).await?.held_ready_updates[&2] == std::slice::from_ref(&held));
        ensure!(nodes[&0]
            .actor
            .send(ApproveC4(next.clone()))
            .await?
            .is_err());
        let node = &nodes[&2];
        // The journal is the only delivery of 1's C4. Reject its first snapshot write,
        // then reconnect the store without another StartC4 or peer retransmission.
        attach_journal(node, &id, std::slice::from_ref(&delayed)).await?;
        let reconnect = reject_snapshot_writes(node, &id).await?;
        let dispatch = node.bus.wait_for(EventType::ShareVerificationDispatched);
        node.actor.send(StartC4(test_ec(55))).await??;
        ensure!(
            node.actor.send(ApproveC4(next.clone())).await?.is_err(),
            "approved removing a dealer while its journaled C4 awaited local storage"
        );
        ensure!(node.actor.send(propose(window)).await??.is_none());
        ensure!(!node.root(&id).await?.decryption_key_shares.contains_key(&1));
        node.actor.send(reconnect).await?;
        actix::clock::timeout(Duration::from_secs(10), dispatch)
            .await
            .context("lost journaled C4 after a rejected snapshot write")??;
        ensure!(node
            .root(&id)
            .await?
            .decryption_key_shares
            .get(&1)
            .is_some_and(|row| **row == delayed));
        for (recipients, consents, stalled) in [
            (BTreeSet::from([0]), BTreeSet::new(), true),
            ([0, 1].into(), [0].into(), true),
            ([0, 1].into(), [0, 1].into(), false),
        ] {
            let mut request = propose(window);
            request.progress = Some(C4Progress {
                parent: window.parent,
                recipients,
                consents,
            });
            ensure!(node.actor.send(request).await??.is_some() == stalled);
        }
        ensure!(node.actor.send(propose(early)).await??.is_none());
        ensure!(
            node.actor.send(ApproveC4(next.clone())).await?.is_err(),
            "signed a replacement without a local stall"
        );
        let mut expelled = expulsion_of(&id, 1);
        expelled.node = setup.signers[1].address();
        for node in nodes.values() {
            node.actor
                .send(keyshare_event(expelled.clone(), 56, EventSource::Local))
                .await?;
        }
        let updated = nodes[&0].root(&id).await?;
        ensure!(updated.held_ready_updates.is_empty() && updated.ready_by_party[&2] == held);
        ensure!(node.actor.send(propose(early)).await?? == Some(next.clone()));
        ensure!(node.root(&id).await?.dkg_roster.unwrap().dealers == first.dealers);
    }
    authority
        .advance(&id, &nodes, 2, next.clone(), late)
        .await?;
    ensure!(authority.keys.c4_approval_digest(&id, &first).is_err());
    ensure!(nodes[&0].actor.send(propose(window)).await?.is_err());
    let interrupted = response(
        &setup,
        0,
        compute(&nodes[&0], 60, authority.history.last()).await?,
    )?;
    let current = authority.keys.c4_round(&id).unwrap();
    ensure!(current.index == 1 && current.retired == BTreeSet::from([1]));
    let exhausted = C4Window {
        parent: current.digest,
        timestamp: current.replace_after,
        deadline,
    };
    ensure!(nodes[&0].actor.send(propose(exhausted)).await??.is_none());
    ensure!(nodes[&0].actor.send(SetupCheckpoint).await?.is_none());
    nodes[&0].store.flush_sync().await?;
    stop(nodes.into_values().collect()).await?;
    if let Some(chain) = &authority.chain {
        let cold = CanonicalPublicKeys::default();
        cold.watch_c4_wrapper(
            id.chain_id(),
            authority
                .keys
                .synchronized_context(&id)
                .unwrap()
                .verifying_contract,
        )?;
        ensure!(reopen_history(
            &authority.history,
            &directory.join("replacement"),
            chain.controller,
            &cold
        )
        .await?
        .is_empty());
        ensure!(cold.c4_round(&id) == authority.keys.c4_round(&id));
        authority.keys = cold;
    }
    // On the first reopen of the local scenario, lose the authority flush on 0.
    // No new input follows EffectsEnabled to wake the interrupted calculation.
    let (tx, mut flushes) = mpsc::unbounded_channel();
    let inject = authority.chain.is_none();
    let nodes = open_nodes(
        &setup,
        directory,
        &authority.keys,
        &rt,
        None,
        inject.then_some(tx),
    )
    .await?;
    // Only 0 dispatched successor work before the restart. Check the exclusive record
    // before either actor can redrive the transition from the confirmed history.
    for (&owner, node) in &nodes {
        let payloads = ThresholdKeyshareRecoveryPayloads::new(
            node.repositories.threshold_keyshare_recovery_payloads(&id),
        );
        let saved = e3_data::DurableIntent::<[u8; 32]>::new(
            payloads.c4_store(current.index).scope("authority"),
        );
        ensure!(saved.restore().await? == (owner == 0).then_some(current.digest.0));
    }
    let live = if inject {
        Some(attach_journal(&nodes[&0], &id, &[]).await?)
    } else {
        None
    };
    let checks = [0, 2].map(|owner| {
        nodes[&owner]
            .bus
            .wait_for(EventType::ShareVerificationDispatched)
    });
    let mut fresh = vec![];
    for owner in [0, 2] {
        let node = &nodes[&owner];
        let request = compute(node, 70, None)
            .await
            .context("C4 did not resume after restart")?;
        if inject && owner == 0 {
            ensure!(
                flushes.try_recv()? == 1 && flushes.try_recv()? == 2,
                "dispatched before retrying the flush"
            );
        }
        node.actor
            .send(TypedEvent::new(parent[owner].0.clone(), test_ec(71)))
            .await?;
        if owner == 0 {
            node.actor
                .send(TypedEvent::new(interrupted.clone(), test_ec(72)))
                .await?;
            if let Some(result) = &parent_setup {
                ensure!(node
                    .actor
                    .send(DriveSetup {
                        result: Some(TypedEvent::new(result.clone(), test_ec(72))),
                        effects: true
                    })
                    .await?
                    .is_err());
                ensure!(node.actor.send(SetupCheckpoint).await?.is_none());
            }
        }
        ensure!(
            node.root(&id)
                .await?
                .decryption_share_proofs_pending
                .is_none(),
            "accepted stale worker"
        );
        node.actor
            .send(TypedEvent::new(
                response(&setup, owner, request)?,
                test_ec(73),
            ))
            .await?;
        let root = node.root(&id).await?;
        let saved = root.synchronized.as_ref().context("missing C4")?;
        let before = parent[owner].1.synchronized.as_ref().unwrap();
        ensure!(
            saved.dealer_ids == [0, 2]
                && before.dealer_ids == [0, 1]
                && saved.outgoing_keys == before.outgoing_keys
                && saved.generation_response_hash == before.generation_response_hash
                && saved.sk_commitment != before.sk_commitment
                && saved.key_bundle != before.key_bundle
        );
        let job = root
            .decryption_share_proofs_pending
            .context("missing replacement C4")?;
        fresh.push(signed_c4(&setup, owner, &job.sk_request, saved, prover).await?);
        if owner == 0 {
            // Chain replay is complete on 2 but the keyshare snapshot still names the parent.
            // The new C4 must survive that gap and a later old row from the same signer.
            if inject {
                // The only successor delivery preceded local confirmation. It is in the
                // journal, along with a superseded row from the very same owner.
                attach_journal(&nodes[&2], &id, &[old.clone(), fresh[0].clone()]).await?;
            } else {
                nodes[&2]
                    .actor
                    .send(keyshare_event(fresh[0].clone(), 65, EventSource::Net))
                    .await?;
            }
            nodes[&2]
                .actor
                .send(keyshare_event(old.clone(), 66, EventSource::Net))
                .await?;
            if !real {
                let DecryptionKeyPlan::Proceed {
                    synchronized: Some(material),
                    ..
                } = setup.plan(2)?
                else {
                    anyhow::bail!("missing successor plan")
                };
                let result = setup_result(&setup, &material, 2)?;
                nodes[&2]
                    .actor
                    .send(DriveSetup {
                        result: Some(TypedEvent::new(result, test_ec(67))),
                        effects: false,
                    })
                    .await??;
                ensure!(nodes[&2].actor.send(SetupCheckpoint).await?.is_none());
            }
        }
    }
    nodes[&2]
        .actor
        .send(keyshare_event(old, 80, EventSource::Net))
        .await?;
    ensure!(
        nodes[&2]
            .root(&id)
            .await?
            .decryption_key_shares
            .get(&0)
            .is_some_and(|row| **row == fresh[0]),
        "lost early successor C4 at replay"
    );
    let node = &nodes[&0];
    let delivery = keyshare_event(fresh[1].clone(), 81, EventSource::Net);
    if let Some(bus) = live {
        // The first scan was empty. Reject the live delivery after journal admission.
        bus.publish_from_remote(fresh[1].clone(), 81, None, EventSource::Net)?;
        bus.flush_event_pipeline().await?;
        let reconnect = reject_snapshot_writes(node, &id).await?;
        node.actor.send(delivery).await?;
        ensure!(node.root(&id).await?.decryption_key_shares.is_empty());
        node.actor.send(reconnect).await?;
    } else {
        node.actor.send(delivery).await?;
    }
    // Both C4 proofs were checked by signed_c4 in the secure run. Supply the verdict below
    // admission, first for the other node's batch. Only the exact local cause can release C1.
    let [a, b] = checks;
    let a = actix::clock::timeout(Duration::from_secs(10), a).await??;
    let b = actix::clock::timeout(Duration::from_secs(10), b).await??;
    ensure!(node.root(&id).await?.decryption_key_shares.len() == 1);
    // Crash after dispatch. On node 0 the verdict is in the replay suffix; on node 2 it
    // arrives live. Replaying a verdict consumes its delivery ID even before effects start.
    stop(nodes.into_values().collect()).await?;
    let nodes = open_nodes(&setup, directory, &authority.keys, &rt, None, None).await?;
    for (owner, peer, local, other) in [(0, &fresh[1], &a, &b), (2, &fresh[0], &b, &a)] {
        let node = &nodes[&owner];
        ensure!(
            matches!(local.get_data(), InterfoldEventData::ShareVerificationDispatched(d)
            if d.kind == VerificationKind::DecryptionProofs && d.pre_dishonest.is_empty()
                && d.decryption_proofs.len() == 1
                && d.decryption_proofs[0].signed_sk_decryption_proof == peer.signed_sk_decryption_proof)
        );
        let emitted = node.bus.wait_for(EventType::KeyshareCreated);
        if owner == 2 {
            let rebuilt = node.bus.wait_for(EventType::ShareVerificationDispatched);
            node.enable(82).await?;
            let event = actix::clock::timeout(Duration::from_secs(10), rebuilt).await??;
            ensure!(event.get_data() == local.get_data());
        }
        for dispatch in [other, local] {
            let verdict = node.bus.wait_for(EventType::ShareVerificationComplete);
            node.bus.publish(
                ShareVerificationComplete {
                    e3_id: id.clone(),
                    kind: VerificationKind::DecryptionProofs,
                    dishonest_parties: BTreeSet::new(),
                },
                dispatch.get_ctx().clone(),
            )?;
            let event = actix::clock::timeout(Duration::from_secs(10), verdict).await??;
            if owner == 0 && dispatch == local {
                // Replay may commit a snapshot beyond this verdict before effects resume.
                node.store
                    .scope(e3_events::StoreKeys::aggregate_seq(event.aggregate_id()))
                    .write_sync(event.seq() + 1)
                    .await?;
            }
            node.actor.send(event).await?;
            ensure!(
                node.root(&id).await?.keyshare_publish_authorized
                    == (owner == 2 && dispatch == local)
            );
        }
        if owner == 0 {
            node.actor.send(AssertReplayQuiescent).await??;
            node.bus.subscribe(
                EventType::AggregationResumed,
                node.actor.clone().recipient(),
            );
            node.enable(82).await?;
        }
        let event = actix::clock::timeout(Duration::from_secs(10), emitted)
            .await
            .with_context(|| {
                format!("node {owner} lost the matching C4 verdict after restart")
            })??;
        let saved = node.root(&id).await?;
        ensure!(
            saved.keyshare_publish_authorized,
            "node {owner} emitted C1 but lost its authorization behind the replay cursor"
        );
        ensure!(
            saved
                .decryption_verification_complete
                .context("missing C4 verdict")?
                .causation_id()
                == local.id()
        );
        ensure!(
            matches!(event.get_data(), InterfoldEventData::KeyshareCreated(share)
            if share.party_id == owner as u64 && share.e3_id == id
                && share.pubkey == setup.pending[owner].full_share.pk_share
                && share.signed_pk_generation_proof.as_ref() == Some(&inputs.c1[owner]))
        );
    }
    if !real {
        ensure!(
            nodes[&2]
                .actor
                .send(SetupCheckpoint)
                .await?
                .context("lost early successor setup")?
                .result()
                .setup
                .dealers
                == [0, 2]
        );
    }
    timings.record(
        "Replacement approval, disk restart and fresh C4",
        replace.elapsed(),
    );
    if real {
        let chain = authority.chain.context("real DKG requires a chain")?;
        let joins = Instant::now();
        let mut recovered = vec![];
        for (&owner, node) in &nodes {
            let root = node.root(&id).await?;
            let state = node
                .repositories
                .threshold_keyshare(&id)
                .read()
                .await?
                .context("missing saved state")?;
            ensure!(state.dkg_deadline_unix_secs == Some(deadline));
            let restored = ThresholdKeyshareRecoveryPayloads::load(
                node.repositories.threshold_keyshare_recovery_payloads(&id),
                &root,
            )
            .await?;
            ensure!(
                **restored.pending().context("missing reopened dealer plan")?
                    == setup.pending[owner]
            );
            recovered.push((root, state.try_into()?));
        }
        let publication = publication::prove(
            &recovered,
            &setup.pending,
            &[],
            &rt.prover,
            chain.controller,
            &setup.signers,
        )
        .await?;
        timings.record(
            "Replacement joins, C5 and publication proof",
            joins.elapsed(),
        );
        let mut intent = publication.planned.intent;
        for (owner, result) in publication.recipients {
            let node = &nodes[&(owner as usize)];
            let consent = node
                .bus
                .wait_for(EventType::SynchronizedDkgConsentPublished);
            node.actor
                .send(DriveSetup {
                    result: Some(TypedEvent::new(result, test_ec(90))),
                    effects: true,
                })
                .await??;
            let event = actix::clock::timeout(Duration::from_secs(30), consent).await??;
            let InterfoldEventData::SynchronizedDkgConsentPublished(msg) = event.into_data() else {
                anyhow::bail!("no consent")
            };
            intent.consents.push(msg.attestation);
        }
        let keys = authority.keys;
        let registry = keys.synchronized_context(&id).unwrap().registry;
        ensure!(keys.get(&id).is_none());
        let publisher = ProviderBuilder::new()
            .wallet(setup.signers[2].clone())
            .connect_http(chain.anvil.endpoint_url());
        let receipts = e3_evm::publish_synchronized_committee_definition(
            e3_evm::EthProvider::new(publisher).await?,
            &keys,
            &intent,
        )
        .await?;
        ensure!(receipts.len() == 2 && receipts.iter().all(|r| r.status()));
        authority
            .history
            .extend(chain.decode(&receipts[0], chain.controller).await?);
        let logs = chain
            .provider
            .get_logs(
                &alloy::rpc::types::Filter::new()
                    .address(registry)
                    .from_block(receipts[0].block_number.unwrap())
                    .to_block(receipts[1].block_number.unwrap()),
            )
            .await?;
        authority
            .history
            .extend(chain.decode_logs(&logs, registry).await?);
        let elapsed = replace.elapsed();
        eprintln!("C4 replacement through publication {:?}, DKG {:?}, deadline {}, wall time {}, gas {}, tx {}", elapsed, start.elapsed(), deadline, now_unix_secs(), receipts[0].gas_used, receipts[0].transaction_hash);
        ensure!(now_unix_secs() < deadline);
        timings.record("Replacement through mined key bytes", elapsed);
        timings.record("DKG through mined key bytes", start.elapsed());
        authority.receipts.extend(receipts);
        export_receipts(&chain, authority.receipts, &logs, deadline).await?;
        stop(nodes.into_values().collect()).await?;
        let confirmed = CanonicalPublicKeys::default();
        confirmed.watch_c4_wrapper(
            id.chain_id(),
            keys.synchronized_context(&id).unwrap().verifying_contract,
        )?;
        reopen_history(
            &authority.history,
            &directory.join("published"),
            chain.controller,
            &confirmed,
        )
        .await?;
        ensure!(
            confirmed.public_key(&id).as_deref()
                == Some(publication.public_key.to_bytes().as_slice())
        );
        ensure!(confirmed.c4_approval_digest(&id, &next).is_err());
        let nodes = open_nodes(&setup, directory, &confirmed, &rt, None, None).await?;
        for owner in [0, 2] {
            nodes[&owner]
                .actor
                .send(DriveSetup {
                    result: None,
                    effects: true,
                })
                .await??;
            ensure!(
                nodes[&owner]
                    .actor
                    .send(SetupCheckpoint)
                    .await?
                    .context("lost replacement setup")?
                    .result()
                    .setup
                    .dealers
                    == [0, 2]
            );
        }
        let plaintext = actix::clock::timeout(
            Duration::from_secs(3600),
            decrypt_sum(
                |id| &nodes[&id],
                &id,
                confirmed,
                &rt,
                &publication.public_key,
                &mut timings,
            ),
        )
        .await??;
        ensure!(plaintext.owners == [0, 2]);
        timings.export(&intent, &plaintext, setup.selected.len(), &rt.prover)?;
        stop(nodes.into_values().collect()).await
    } else {
        stop(nodes.into_values().collect()).await
    }
}

async fn exercise_reserves(real: bool, mined: bool) -> Result<()> {
    let _exclusive = DISK_RECOVERY.lock().await;
    let profile = x3_test_profile(if real {
        BfvProfile::SyncDecX3Secure8192
    } else {
        PROFILE
    })?;
    ensure!(
        !real || profile == BfvProfile::SyncDecX3Secure8192,
        "qualification requires secure Minimum"
    );
    let temp = tempfile::tempdir()?;
    let dir = temp.path();
    let circuits = CircuitName::synchronized_dkg(COMMITTEE)
        .into_iter()
        .chain(CircuitName::SYNCHRONIZED_DECRYPTION)
        .collect::<Vec<_>>();
    let mut work = None;
    let prover = if real {
        let (private, prover) = request_prover(profile, COMMITTEE, &circuits)?;
        work = Some(private);
        let namespace = profile.artifacts_dir_for_committee(COMMITTEE)?;
        let vk = prover
            .circuits_dir(e3_zk_config::CircuitVariant::Evm, &namespace)
            .join(CircuitName::DkgAggregator.dir_path())
            .join("dkg_aggregator.vk");
        fs::copy(vk, dir.join("dkg_aggregator.vk"))?;
        let root = package().join("../..").canonicalize()?;
        run(Command::new("pnpm")
            .current_dir(&root)
            .args(["exec", "tsx", "scripts/circuits/render-sync-honk.ts"])
            .arg(dir)
            .arg("dkg_aggregator"))?;
        run(Command::new("pnpm")
            .current_dir(root)
            .args([
                "exec",
                "tsx",
                "packages/interfold-contracts/scripts/prepareC4Verifier.ts",
            ])
            .arg(dir))?;
        for role in &circuits {
            let variant = role.synchronized_variant().context("missing x3 target")?;
            let artifact = prover
                .circuits_dir(variant, &namespace)
                .join(role.dir_path())
                .join(format!("{}.json", role.as_str()));
            eprintln!(
                "{role} compiled_sha256={} vk_sha256={}",
                e3_zk_build::checksum(&artifact)?,
                e3_zk_build::checksum(&artifact.with_extension("vk"))?
            );
        }
        for name in ["SynchronizedHonk.sol", "SynchronizedHonk.json"] {
            eprintln!("{name} sha256={}", e3_zk_build::checksum(&dir.join(name))?);
        }
        prover
    } else {
        if mined {
            let mock =
                artifact("contracts/test/MockSlashingVerifier.sol/MockCircuitVerifier.json")?;
            fs::write(
                dir.join("SynchronizedHonk.json"),
                serde_json::to_vec(&serde_json::json!({"DkgAggregatorVerifier":mock}))?,
            )?;
        }
        unused_prover(dir)
    };
    let chain = if mined {
        Some(Chain::start().await?)
    } else {
        None
    };
    let controller = chain
        .as_ref()
        .map_or(Address::repeat_byte(1), |c| c.controller);
    let setup = Setup::for_committee(
        vec![cipher(0).await?, cipher(1).await?, cipher(2).await?],
        controller,
        profile,
        COMMITTEE,
    )?;
    let authority = Authority::new(&setup, chain, dir).await?;
    let rt = reserve_runtime(prover);
    let result = Box::pin(replace(setup, authority, rt, real, dir)).await;
    drop(work);
    result
}

fn unused_prover(dir: &Path) -> ZkProver {
    ZkProver::new(&e3_zk_prover::ZkBackend::new(
        e3_zk_prover::BBPath::Custom(dir.join("unused")),
        dir.join("empty"),
        dir.join("work"),
    ))
}

fn reserve_runtime(prover: ZkProver) -> DecryptionRuntime {
    DecryptionRuntime {
        prover,
        pool: e3_task_pool::TaskPool::new(1, 1),
        task_scope: "c4-replacement".into(),
        timing: Arc::new(|_| Box::pin(async { Ok((7200, 1)) })),
    }
}

#[actix::test]
async fn c4_reserve_restarts_after_dispatch_and_rejects_stale_results() -> Result<()> {
    exercise_reserves(false, false).await
}

#[actix::test]
#[ignore = "mined Minimum approvals and confirmed history with mock proof bodies; requires Anvil and pnpm evm:build"]
async fn c4_reserve_mined_history_and_takeover() -> Result<()> {
    exercise_reserves(false, true).await
}

pub(crate) async fn real_c4_reserve() -> Result<()> {
    exercise_reserves(true, true).await
}
