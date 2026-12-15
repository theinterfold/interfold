// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! The runtime over stand-ins for the chain, the network and the availability layer.

use super::*;
use alloy_primitives::{B256, U256};
use e3_blobs::{BlobError, MemoryBlobs};
use e3_chain::{
    Call, Deadlines, Estimate, KeyChunk, LogsError, OnChain, RawLog, RpcError, Sortition,
};
use e3_crypto::Cipher;
use e3_data_availability::DataReference;
use e3_engine::{Step, Store};
use e3_jobs::{JobLimits, Proofs};
use e3_p2p::{InboxWriter, NetworkError};
use e3_protocol::{
    node::{Admission, CryptoConfigs, Effect, Note, Noted, PeerMessage},
    proof::ProofType,
    wire::Envelope,
    BlobRef, E3Id, SealedRef,
};
use futures::stream::BoxStream;
use std::{
    future::pending,
    path::Path,
    sync::atomic::{AtomicUsize, Ordering},
};

const STARTUP: Duration = Duration::from_secs(120);

#[derive(Clone, Default)]
struct Chain {
    panics: bool,
    head: u64,
    logs_fail: bool,
    /// How long each log request takes.
    slow_logs: Duration,
    /// Heads asked so far; after `heads_ok` of them, the chain node fails every request.
    heads: Arc<AtomicUsize>,
    heads_ok: Option<usize>,
    /// How many operators the registry lists.
    listed: u64,
    /// The first this many requests for the count fail.
    listed_failures: usize,
    /// How many blocks the head moves at each request for it.
    advancing: u64,
    listed_asked: Arc<AtomicUsize>,
}

impl Rpc for Chain {
    async fn head(&self) -> Result<u64, RpcError> {
        assert!(!self.panics, "the reader panics");
        let asked = self.heads.fetch_add(1, Ordering::SeqCst);
        if self.heads_ok.is_some_and(|ok| asked >= ok) {
            return Err(RpcError("the chain node is down".into()));
        }
        Ok(self.head + asked as u64 * self.advancing)
    }

    async fn announce(&self, _: &[Address]) -> Result<Option<BoxStream<'static, u64>>, RpcError> {
        Ok(None)
    }

    async fn logs(&self, _: &[Address], _: u64, _: u64) -> Result<Vec<RawLog>, LogsError> {
        tokio::time::sleep(self.slow_logs).await;
        if self.logs_fail {
            return Err(RpcError("logs are not served".into()).into());
        }
        Ok(Vec::new())
    }

    async fn sortition(&self, _: U256, _: u64) -> Result<Sortition, RpcError> {
        unreachable!("no log asks for it")
    }

    async fn deadlines(&self, _: U256, _: u64) -> Result<Deadlines, RpcError> {
        unreachable!("no log asks for it")
    }

    async fn dkg_window(&self, _: U256, _: u64) -> Result<UnixSecs, RpcError> {
        unreachable!("no log asks for it")
    }

    async fn lifecycle_deadline(&self, _: U256, _: u64) -> Result<UnixSecs, RpcError> {
        unreachable!("no log asks for it")
    }

    async fn listed(&self, _: u64) -> Result<u64, RpcError> {
        if self.listed_asked.fetch_add(1, Ordering::SeqCst) < self.listed_failures {
            return Err(RpcError("the count is not served".into()));
        }
        Ok(self.listed)
    }

    async fn eligible(&self, _: &[Address], _: UnixSecs) -> Result<BTreeSet<Address>, RpcError> {
        unreachable!("no log asks for it")
    }
}

struct NoAccount;

impl Account for NoAccount {
    async fn estimate(&self, _: &Call) -> Result<Estimate, RpcError> {
        pending().await
    }

    async fn send(&self, _: &Call, _: u64) -> Result<bool, RpcError> {
        pending().await
    }

    async fn key_chunk(&self, _: &KeyChunk) -> Result<OnChain, RpcError> {
        pending().await
    }

    fn drive(&self, _: &Call) -> impl Send + '_ {}

    async fn free_abandoned(&self) -> Result<(), RpcError> {
        Ok(())
    }
}

/// A network that counts what it publishes.
#[derive(Clone, Default)]
struct Counting(Arc<AtomicUsize>);

impl Network for Counting {
    async fn publish(&self, _: Envelope, _: Option<SystemTime>) -> Result<(), NetworkError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn fetch(&self, _: PeerMessage) -> Result<(), NetworkError> {
        Ok(())
    }

    fn admit(&self, _: Admission) {}

    fn connected(&self) -> usize {
        0
    }

    async fn close(&self) {}
}

struct NoData;

#[async_trait::async_trait]
impl DataAvailabilityReader for NoData {
    async fn retrieve(&self, _: &DataReference) -> anyhow::Result<Vec<u8>> {
        pending().await
    }
}

async fn parts(
    dir: &Path,
    chain: Chain,
) -> (
    Settings,
    Parts<Chain, NoAccount, Counting, MemoryBlobs>,
    InboxWriter,
) {
    parts_with(
        dir,
        chain,
        MemoryBlobs::default(),
        e3_jobs::crypto_configs(),
    )
    .await
}

/// The parts over `blobs`, for a node and a job runner that take part in `crypto_configs`.
async fn parts_with<B: BlobStore>(
    dir: &Path,
    chain: Chain,
    blobs: B,
    crypto_configs: CryptoConfigs,
) -> (Settings, Parts<Chain, NoAccount, Counting, B>, InboxWriter) {
    let contracts = Contracts {
        chain_id: 1,
        interfold: Address::repeat_byte(1),
        registry: Address::repeat_byte(2),
        bonding: Address::repeat_byte(3),
        slashing: BTreeSet::new(),
        randomness: BTreeSet::new(),
        crypto_configs: crypto_configs.clone(),
    };
    let settings = Settings {
        contracts,
        start_block: 0,
        confirmations: 0,
        max_log_range: 10,
        poll_interval: Duration::from_millis(10),
        startup_timeout: STARTUP,
        snapshot_every: 100,
        drain: false,
        status_port: None,
        job_slots: 1,
        proof_slots: 1,
    };
    let (peers, inbox) = e3_p2p::inbox();
    let limits = JobLimits {
        threads: 1,
        scope: Default::default(),
    };
    let cipher = Cipher::from_password("node").await.unwrap();
    let parts = Parts {
        operator: PrivateKeySigner::random(),
        journal: Journal::open(dir.join("journal.redb")).unwrap(),
        blobs: blobs.clone(),
        jobs: JobRunner::new(blobs, cipher, Proofs::Placeholder, limits, crypto_configs).unwrap(),
        rpc: chain,
        account: NoAccount,
        network: Counting::default(),
        inbox,
        availability: Arc::new(NoData),
        heartbeat: Heartbeat::start(&dir.join("ingestion"), 1, 0).unwrap(),
        notes: NoteFeed::open(&dir.join("notes")).unwrap(),
        notes_dir: dir.join("notes"),
    };
    (settings, parts, peers)
}

/// One step that left one effect, for an E3 the machine does not hold, in the outbox.
fn left_in_the_outbox() -> Step {
    let effect = Effect::Note(Note {
        e3: E3Id {
            chain_id: 1,
            number: U256::from(1),
        },
        event: Noted::ProofFailed {
            member: Address::ZERO,
            proof_type: ProofType::C0PkBfv,
        },
    });
    Step {
        seq: 1,
        entry: bincode::serialize(&(0u64, Input::Tick)).unwrap(),
        effects: vec![(
            EffectKey { seq: 1, index: 0 },
            bincode::serialize(&effect).unwrap(),
        )],
        snapshot: None,
        answers: None,
    }
}

/// What the last stop left waits for the chain: until the reader has caught up, nothing says
/// whether it is still owed.
#[tokio::test]
async fn recovered_work_waits_for_the_first_catch_up() {
    let behind = Chain {
        head: 5,
        logs_fail: true,
        ..Chain::default()
    };
    for (chain, left) in [(behind, 1), (Chain::default(), 0)] {
        let dir = tempfile::tempdir().unwrap();
        let (settings, mut parts, _peers) = parts(dir.path(), chain).await;
        parts.journal.commit(left_in_the_outbox()).unwrap();
        run(
            settings,
            parts,
            tokio::time::sleep(Duration::from_millis(300)),
        )
        .await
        .unwrap();
        let stored = Journal::read_existing(dir.path().join("journal.redb")).unwrap();
        assert_eq!(stored.outbox.len(), left);
    }
}

/// A release that no longer runs an E3's BFV profile refuses to start while that E3 runs: saved
/// before its seed, with a ticket, or with a seat on its committee. A failed E3 that waits only
/// for its settlement on chain needs no profile, so the node starts.
#[tokio::test]
async fn a_held_e3_under_a_profile_this_release_does_not_run_stops_the_start() {
    use e3_protocol::{
        node::{ChainEvent, ChainFact, CommitteeSeed, FailureReason, LogPosition},
        testing::{chain, e3, finalized, requested},
    };
    for stage in 0..4 {
        let dir = tempfile::tempdir().unwrap();
        let (settings, first, _peers) = parts(dir.path(), Chain::default()).await;
        let signer = first.operator.clone();
        let operator = signer.address();
        drop(first);
        // The operator's registry entry, so it can hold a ticket.
        let registered = [
            ChainFact::OperatorActive {
                operator,
                active: true,
            },
            ChainFact::TicketBalance {
                operator,
                balance: U256::from(10),
            },
            ChainFact::BondOwner {
                operator,
                owner: operator,
            },
            ChainFact::OperatorEnabled {
                operator,
                enabled: true,
            },
        ];
        // At time 0, so the request's registry read at its time minus one sees it.
        let mut inputs: Vec<Input> = (0..)
            .zip(registered)
            .map(|(log_index, fact)| {
                let at = LogPosition {
                    chain_id: 1,
                    block: 0,
                    log_index,
                };
                Input::Chain(ChainEvent { at, time: 0, fact })
            })
            .collect();
        // The test request names a crypto configuration that no release runs.
        inputs.push(requested(10, e3(1)));
        let seed = CommitteeSeed {
            seed: U256::from(42),
            deadline: 100,
        };
        if stage >= 1 {
            inputs.push(chain(11, ChainFact::SeedReady { e3: e3(1), seed }));
        }
        if stage == 2 {
            let members = vec![operator, Address::repeat_byte(1)];
            inputs.push(finalized(12, e3(1), members));
        }
        let settles = stage == 3;
        if settles {
            let reason = FailureReason::CommitteeFormationTimeout;
            inputs.push(chain(12, ChainFact::Failed { e3: e3(1), reason }));
        }
        {
            let journal = Journal::open(dir.path().join("journal.redb")).unwrap();
            let (mut engine, _) = Engine::open(journal, Node::new(operator), 100).unwrap();
            for input in inputs {
                engine = engine.apply(5, input).unwrap().0;
            }
            let machine = engine.machine();
            let state = machine.e3(&e3(1)).unwrap();
            assert_eq!(machine.owes(&Owing::new(e3(1), Scope::Live)), !settles);
            assert_eq!(state.owes() == ["settling the failed E3 on chain"], settles);
        }
        let (_, mut second, _peers) = parts(dir.path(), Chain::default()).await;
        second.operator = signer;
        let stop = tokio::time::sleep(Duration::from_millis(50));
        let started = run(settings, second, stop);
        let ended = tokio::time::timeout(Duration::from_secs(60), started).await;
        let ended = ended.expect("the start ends at once, or at its stop");
        if settles {
            ended.unwrap();
        } else {
            let refused = ended.unwrap_err();
            assert!(
                matches!(refused, NodeError::RetiredProfile { .. }),
                "{refused}"
            );
        }
    }
}

/// The drain setting reaches the machine as a journaled input. A later start without it takes E3s
/// again only once the reader has caught up, so ranking reads the chain as it is now.
#[tokio::test]
async fn the_drain_setting_reaches_the_machine() {
    let dir = tempfile::tempdir().unwrap();
    let behind = || Chain {
        head: 5,
        logs_fail: true,
        ..Chain::default()
    };
    let starts = [
        (true, Chain::default(), true),
        (false, behind(), true),
        (false, Chain::default(), false),
    ];
    for (drain, chain, draining) in starts {
        let (mut settings, parts, _peers) = parts(dir.path(), chain).await;
        let operator = parts.operator.address();
        settings.drain = drain;
        let stop = tokio::time::sleep(Duration::from_millis(50));
        run(settings, parts, stop).await.unwrap();
        let stored = Journal::read_existing(dir.path().join("journal.redb")).unwrap();
        let machine = e3_engine::restore(stored, Node::new(operator)).unwrap();
        assert_eq!(machine.draining(), draining);
    }
}

/// A clean stop leaves the state in a snapshot and no journal past it; work still owed stays.
#[tokio::test]
async fn a_clean_stop_leaves_a_snapshot_and_the_outbox() {
    let dir = tempfile::tempdir().unwrap();
    let behind = Chain {
        head: 5,
        logs_fail: true,
        ..Chain::default()
    };
    let (settings, mut parts, _peers) = parts(dir.path(), behind).await;
    parts.journal.commit(left_in_the_outbox()).unwrap();
    let stop = tokio::time::sleep(Duration::from_millis(100));
    run(settings, parts, stop).await.unwrap();
    let stored = Journal::read_existing(dir.path().join("journal.redb")).unwrap();
    assert_eq!(stored.snapshot.map(|(seq, _)| seq), Some(1));
    assert!(stored.journal.is_empty());
    assert_eq!(stored.outbox.len(), 1);
}

/// A node that lost its reader must end, so its supervisor can restart it.
#[tokio::test]
async fn a_reader_that_panics_ends_the_node() {
    let dir = tempfile::tempdir().unwrap();
    let chain = Chain {
        panics: true,
        ..Default::default()
    };
    let (settings, parts, _peers) = parts(dir.path(), chain).await;
    let ended = run(settings, parts, pending()).await.unwrap_err();
    assert!(matches!(ended, NodeError::TaskPanicked(..)), "{ended}");
}

#[tokio::test]
async fn a_network_that_stops_ends_the_node() {
    let dir = tempfile::tempdir().unwrap();
    let (settings, parts, peers) = parts(dir.path(), Chain::default()).await;
    drop(peers);
    let ended = run(settings, parts, pending()).await.unwrap_err();
    assert!(
        matches!(ended, NodeError::TaskEnded("the network")),
        "{ended}"
    );
}

#[tokio::test]
async fn a_stop_ends_the_node_without_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let (settings, parts, _peers) = parts(dir.path(), Chain::default()).await;
    let stop = tokio::time::sleep(Duration::from_millis(50));
    run(settings, parts, stop).await.unwrap();
}

/// A node whose logs start after some operators registered would rank committees from part of
/// them, and submit no ticket if its own operator is among the missing.
#[tokio::test]
async fn a_node_that_read_fewer_operators_than_the_registry_lists_ends() {
    let dir = tempfile::tempdir().unwrap();
    let chain = Chain {
        head: 5,
        listed: 3,
        ..Default::default()
    };
    let (settings, parts, _peers) = parts(dir.path(), chain).await;
    let ended = run(settings, parts, pending()).await.unwrap_err();
    assert!(
        matches!(
            ended,
            NodeError::MissedRegistrations {
                listed: 3,
                read: 0,
                ..
            }
        ),
        "{ended}"
    );
}

/// Polls that succeed at the head do not finish the catch-up: the work a restart recovered waits
/// for it, so a count that never comes must not leave a node up that looks healthy.
#[tokio::test(start_paused = true)]
async fn a_registry_count_that_never_comes_ends_the_node_at_the_startup_deadline() {
    let dir = tempfile::tempdir().unwrap();
    let chain = Chain {
        head: 5,
        listed_failures: usize::MAX,
        ..Default::default()
    };
    let (settings, parts, _peers) = parts(dir.path(), chain).await;
    let ended = run(settings, parts, pending()).await.unwrap_err();
    assert!(matches!(ended, NodeError::ChainSilent { .. }), "{ended}");
}

/// New blocks keep the reader busy, and do not give a count that fails more time.
#[tokio::test(start_paused = true)]
async fn an_advancing_head_does_not_put_off_the_count_s_deadline() {
    let dir = tempfile::tempdir().unwrap();
    let chain = Chain {
        advancing: 3,
        listed_failures: usize::MAX,
        slow_logs: Duration::from_secs(1),
        ..Default::default()
    };
    let (mut settings, parts, _peers) = parts(dir.path(), chain).await;
    settings.max_log_range = 1;
    let ended = tokio::time::timeout(STARTUP * 2, run(settings, parts, pending()))
        .await
        .expect("the deadline ends the start")
        .unwrap_err();
    assert!(matches!(ended, NodeError::ChainSilent { .. }), "{ended}");
}

/// The start is not complete while the count is due, so an outage then still ends the node.
#[tokio::test(start_paused = true)]
async fn an_outage_while_the_count_is_due_ends_the_node() {
    let dir = tempfile::tempdir().unwrap();
    let chain = Chain {
        heads_ok: Some(1),
        listed_failures: 1,
        ..Default::default()
    };
    let (settings, parts, _peers) = parts(dir.path(), chain).await;
    let ended = run(settings, parts, pending()).await.unwrap_err();
    assert!(matches!(ended, NodeError::ChainSilent { .. }), "{ended}");
}

/// The time the history took is not the count's: its deadline starts when it is first due.
#[tokio::test(start_paused = true)]
async fn a_slow_last_read_leaves_the_count_its_whole_deadline() {
    let dir = tempfile::tempdir().unwrap();
    let chain = Chain {
        head: 5,
        listed_failures: 1,
        slow_logs: Duration::from_secs(20),
        ..Default::default()
    };
    let asked = chain.listed_asked.clone();
    let (mut settings, parts, _peers) = parts(dir.path(), chain).await;
    settings.startup_timeout = Duration::from_secs(10);
    run(settings, parts, tokio::time::sleep(STARTUP))
        .await
        .unwrap();
    assert_eq!(asked.load(Ordering::SeqCst), 2);
}

#[tokio::test(start_paused = true)]
async fn a_registry_count_that_fails_for_a_while_is_read_again() {
    let dir = tempfile::tempdir().unwrap();
    let chain = Chain {
        head: 5,
        listed_failures: 2,
        ..Default::default()
    };
    let asked = chain.listed_asked.clone();
    let (settings, parts, _peers) = parts(dir.path(), chain).await;
    run(settings, parts, tokio::time::sleep(STARTUP))
        .await
        .unwrap();
    assert_eq!(asked.load(Ordering::SeqCst), 3);
}

/// A chain node that never serves the node's logs ends the process for its supervisor, instead
/// of leaving a node up that reads nothing.
#[tokio::test(start_paused = true)]
async fn a_chain_node_that_refuses_the_logs_ends_the_node_at_the_startup_deadline() {
    let dir = tempfile::tempdir().unwrap();
    let chain = Chain {
        head: 5,
        logs_fail: true,
        ..Default::default()
    };
    let (settings, parts, _peers) = parts(dir.path(), chain).await;
    let ended = run(settings, parts, pending()).await.unwrap_err();
    assert!(matches!(ended, NodeError::ChainSilent { .. }), "{ended}");
}

/// Reading a long history takes longer than the startup limit, and keeps making progress.
#[tokio::test(start_paused = true)]
async fn a_long_catch_up_that_keeps_reading_is_fine() {
    let dir = tempfile::tempdir().unwrap();
    let chain = Chain {
        head: 1_000,
        slow_logs: Duration::from_secs(20),
        ..Default::default()
    };
    let (settings, parts, _peers) = parts(dir.path(), chain).await;
    run(settings, parts, tokio::time::sleep(STARTUP * 20))
        .await
        .unwrap();
}

/// Once the node has caught up, an outage is the node's to wait out.
#[tokio::test(start_paused = true)]
async fn an_outage_after_the_first_catch_up_does_not_end_the_node() {
    let dir = tempfile::tempdir().unwrap();
    let chain = Chain {
        heads_ok: Some(1),
        ..Default::default()
    };
    let (settings, parts, _peers) = parts(dir.path(), chain).await;
    run(settings, parts, tokio::time::sleep(STARTUP * 20))
        .await
        .unwrap();
}

/// The node's effects over `network` and `account`, and the channel where effects that finish
/// later report.
fn effects<N: Network, A: Account + Send + Sync + 'static>(
    settings: Settings,
    parts: Parts<Chain, NoAccount, Counting, MemoryBlobs>,
    network: Arc<N>,
    account: A,
) -> (Effects<Chain, A, N, MemoryBlobs>, mpsc::Receiver<Event>) {
    let (events, done) = mpsc::channel(8);
    let effects = Effects::new(EffectParts {
        rpc: Arc::new(parts.rpc),
        operator: parts.operator,
        blobs: parts.blobs.clone(),
        jobs: Arc::new(parts.jobs),
        writer: Arc::new(Writer::new(account, parts.blobs, settings.contracts)),
        network,
        availability: parts.availability,
        events,
        notes: parts.notes,
        job_slots: 1,
        proof_slots: 1,
    });
    (effects, done)
}

/// The gossip of a peer's message, as the fixture makes it.
fn gossip(input: Input) -> Effect {
    match input {
        Input::Peer(message) => Effect::Gossip(message),
        _ => unreachable!("the fixture makes a peer's message"),
    }
}

/// A node at the decryption of E3 1 with a ciphertext due at `deadline`, which the machine has not
/// reached.
fn decrypting(deadline: UnixSecs) -> Node {
    use e3_protocol::{node::ChainFact, testing::*, Machine};
    let mut node = Node::new(address(ME));
    let members = vec![address(1), address(2), address(ME)];
    node.step(0, requested(10, e3(1)));
    node.step(0, finalized(11, e3(1), members.clone()));
    node.step(0, key_published(12, e3(1), members.clone(), members));
    let ready = ChainFact::CiphertextReady {
        e3: e3(1),
        ciphertext: CIPHERTEXT_DATA,
        commitment: CIPHERTEXT_COMMITMENT,
        deadline,
    };
    node.step(0, chain(13, ready));
    assert!(node.owes(&Owing::new(e3(1), Scope::Decryption)));
    node
}

/// A step can commit a decryption share just before the window ends, or a DKG message just
/// before the DKG deadline, and the machine sees the end only at its next tick: neither leaves the
/// node after its deadline, while a vote in a window still open does.
#[tokio::test]
async fn a_message_past_its_window_does_not_go_out() {
    use alloy_primitives::{Bytes, B256};
    use e3_protocol::{
        accusation::{AccusationMessage, SignedVote, Vote},
        node::Body,
        testing::*,
        Machine,
    };
    let dir = tempfile::tempdir().unwrap();
    let (settings, parts, _peers) = parts(dir.path(), Chain::default()).await;
    // The wall clock is long past the fixture's deadlines, which the machine has not seen.
    let mut node = decrypting(DECRYPTION_DEADLINE);
    let members = vec![address(1), address(2), address(ME)];
    node.step(0, requested(14, e3(2)));
    node.step(0, finalized(15, e3(2), members));
    assert!(node.owes(&Owing::new(e3(2), Scope::Dkg)));
    let network = Arc::new(Counting::default());
    let (mut effects, mut done) = effects(settings, parts, network.clone(), NoAccount);
    let share = EffectKey { seq: 1, index: 0 };
    let voted = EffectKey { seq: 1, index: 1 };
    let key = EffectKey { seq: 1, index: 2 };
    let vote = Vote {
        e3: e3(1),
        accusation_id: B256::repeat_byte(1),
        voter: address(ME),
        data_hash: B256::repeat_byte(2),
        issued_at: now(),
        deadline: now() + 600,
    };
    let pending = vec![
        Pending {
            key: share,
            effect: gossip(decryption_shares(e3(1), ME, ME)),
        },
        Pending {
            key,
            effect: gossip(key_from(e3(2), ME)),
        },
        Pending {
            key: voted,
            effect: Effect::Gossip(PeerMessage {
                e3: e3(1),
                sender: address(ME),
                body: Body::Accusation(AccusationMessage::Vote(SignedVote {
                    vote,
                    signature: Bytes::new(),
                })),
            }),
        },
    ];
    let ended = effects.dispatch(&node, pending);
    assert!(
        matches!(ended.as_slice(), [Event::Done(a), Event::Done(b)] if *a == share && *b == key)
    );
    assert!(matches!(done.recv().await, Some(Event::Done(done)) if done == voted));
    assert_eq!(network.0.load(Ordering::SeqCst), 1);
}

/// A task under way when its time ends stops then, before the step that ends its work: the
/// machine wakes for that step, and nothing it no longer owes runs meanwhile.
#[tokio::test]
async fn a_task_past_its_time_stops_before_the_step_that_ends_its_work() {
    use e3_protocol::{testing::*, Machine};
    let dir = tempfile::tempdir().unwrap();
    let (settings, parts, _peers) = parts(dir.path(), Chain::default()).await;
    let deadline = now() + 2;
    let mut node = decrypting(deadline);
    let (mut effects, _done) = effects(settings, parts, Arc::new(Stalled::default()), NoAccount);
    let fetch = EffectKey { seq: 1, index: 0 };
    let Input::Peer(message) = decryption_shares(e3(1), 1, 1) else {
        unreachable!("the fixture makes a peer's message")
    };
    let effect = node
        .step(0, Input::Announced(message))
        .into_iter()
        .find(|effect| matches!(effect, Effect::FetchBlobs(_)))
        .expect("the share's blobs are fetched");
    let pending = vec![Pending { key: fetch, effect }];
    assert!(effects.dispatch(&node, pending).is_empty());
    assert!(
        effects.stop_ended(&node).is_empty(),
        "owed until the window ends"
    );
    while now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(node.owes(&Owing::new(e3(1), Scope::Decryption)));
    assert_eq!(effects.stop_ended(&node), [fetch]);
}

/// A network that never finishes a send, and keeps the window each send was given.
#[derive(Default)]
struct Stalled(std::sync::Mutex<Vec<Option<SystemTime>>>);

impl Network for Stalled {
    async fn publish(&self, _: Envelope, until: Option<SystemTime>) -> Result<(), NetworkError> {
        self.0.lock().unwrap().push(until);
        pending().await
    }

    async fn fetch(&self, _: PeerMessage) -> Result<(), NetworkError> {
        pending().await
    }

    fn admit(&self, _: Admission) {}

    fn connected(&self) -> usize {
        0
    }

    async fn close(&self) {}
}

/// A decryption send still under way at the deadline ends there, so the effect is done and no
/// later attempt can carry the share past the window.
#[tokio::test]
async fn a_decryption_send_that_never_finishes_ends_at_its_window() {
    use e3_protocol::testing::*;
    let dir = tempfile::tempdir().unwrap();
    let (settings, parts, _peers) = parts(dir.path(), Chain::default()).await;
    let deadline = now() + 2;
    let node = decrypting(deadline);
    let network = Arc::new(Stalled::default());
    let (mut effects, mut done) = effects(settings, parts, network.clone(), NoAccount);
    let share = EffectKey { seq: 1, index: 0 };
    let pending = vec![Pending {
        key: share,
        effect: gossip(decryption_shares(e3(1), ME, ME)),
    }];
    assert!(effects.dispatch(&node, pending).is_empty());
    let ended = tokio::time::timeout(Duration::from_secs(10), done.recv())
        .await
        .expect("the send ends at the window");
    assert!(matches!(ended, Some(Event::Done(done)) if done == share));
    let window = UNIX_EPOCH + Duration::from_secs(deadline);
    assert_eq!(*network.0.lock().unwrap(), [Some(window)]);
}

/// An account that keeps the window of each call it is asked to estimate, and never answers.
#[derive(Clone, Default)]
struct Recording(Arc<std::sync::Mutex<Vec<Option<u64>>>>);

impl Account for Recording {
    async fn estimate(&self, call: &Call) -> Result<Estimate, RpcError> {
        self.0.lock().unwrap().push(call.until);
        pending().await
    }

    async fn send(&self, _: &Call, _: u64) -> Result<bool, RpcError> {
        pending().await
    }

    async fn key_chunk(&self, _: &KeyChunk) -> Result<OnChain, RpcError> {
        pending().await
    }

    fn drive(&self, _: &Call) -> impl Send + '_ {}

    async fn free_abandoned(&self) -> Result<(), RpcError> {
        Ok(())
    }
}

/// Dispatch starts only what the machine owes: a call for an E3 it does not hold never goes out,
/// and a note about that E3 is still recorded.
#[tokio::test]
async fn dispatch_starts_only_owed_work_and_records_every_note() {
    use e3_protocol::{
        node::{Submission, Transaction},
        testing::e3,
    };
    let dir = tempfile::tempdir().unwrap();
    let (settings, parts, _peers) = parts(dir.path(), Chain::default()).await;
    let (mut effects, _done) = effects(settings, parts, Arc::new(Counting::default()), NoAccount);
    let call = Effect::Submit(Submission {
        e3: e3(1),
        transaction: Transaction::MarkFailed,
    });
    let note = Effect::Note(Note {
        e3: e3(1),
        event: Noted::ProofFailed {
            member: Address::ZERO,
            proof_type: ProofType::C0PkBfv,
        },
    });
    let pending = vec![
        Pending {
            key: EffectKey { seq: 1, index: 0 },
            effect: call,
        },
        Pending {
            key: EffectKey { seq: 1, index: 1 },
            effect: note,
        },
    ];
    let done = effects.dispatch(&Node::new(Address::repeat_byte(1)), pending);
    assert!(
        matches!(done[..], [Event::Done(_), Event::Done(_)]),
        "neither left a task"
    );
    let notes = crate::notes::read(&dir.path().join("notes"), 0, 10).unwrap();
    assert_eq!(notes.len(), 1);
}

/// The plaintext's call carries the decryption window to the account, which checks it before
/// every read that hands over the calldata and before the broadcast.
#[tokio::test]
async fn a_plaintext_call_carries_the_decryption_window() {
    use e3_protocol::{
        decryption::PlaintextPublication,
        node::{Submission, Transaction},
        proof::ZkProof,
        testing::e3,
    };
    let dir = tempfile::tempdir().unwrap();
    let (settings, parts, _peers) = parts(dir.path(), Chain::default()).await;
    let deadline = now() + 600;
    let node = decrypting(deadline);
    let publication = PlaintextPublication {
        plaintext: parts.blobs.put(e3(1), b"plaintext").unwrap(),
        proof: ZkProof {
            data: parts.blobs.put(e3(1), b"proof").unwrap(),
            public_inputs: Vec::new(),
        },
    };
    let account = Recording::default();
    let (mut effects, _done) = effects(
        settings,
        parts,
        Arc::new(Counting::default()),
        account.clone(),
    );
    let submission = Submission {
        e3: e3(1),
        transaction: Transaction::PublishPlaintext(publication),
    };
    let pending = vec![Pending {
        key: EffectKey { seq: 1, index: 0 },
        effect: Effect::Submit(submission),
    }];
    assert!(effects.dispatch(&node, pending).is_empty());
    let asked = async {
        while account.0.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), asked)
        .await
        .expect("the writer asks the account");
    assert_eq!(*account.0.lock().unwrap(), [Some(deadline)]);
}

/// Resolves once the node in `dir` recorded its first note. A start past the DKG deadline notes the
/// DKG's failure in the same pass that ends or starts its recovered work.
async fn first_note(dir: &Path) {
    let noted = async {
        while crate::notes::read(&dir.join("notes"), 0, 1).map_or(true, |notes| notes.is_empty()) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(60), noted)
        .await
        .expect("the start notes the DKG's failure within a minute");
}

/// A store that counts the reads of an E3's data: a job that starts reads what it works on.
#[derive(Clone, Default)]
struct CountingBlobs {
    blobs: MemoryBlobs,
    reads: Arc<AtomicUsize>,
}

impl CountingBlobs {
    fn read(&self) {
        self.reads.fetch_add(1, Ordering::SeqCst);
    }
}

impl BlobStore for CountingBlobs {
    fn put(&self, e3: E3Id, bytes: &[u8]) -> Result<BlobRef, BlobError> {
        self.blobs.put(e3, bytes)
    }

    fn get(&self, e3: E3Id, blob: &BlobRef) -> Result<Vec<u8>, BlobError> {
        self.read();
        self.blobs.get(e3, blob)
    }

    fn has(&self, e3: E3Id, blob: &BlobRef) -> bool {
        self.read();
        self.blobs.has(e3, blob)
    }

    fn serve(&self, e3: E3Id, hash: &B256) -> Option<Vec<u8>> {
        self.blobs.serve(e3, hash)
    }

    fn put_sealed(&self, e3: E3Id, bytes: &[u8]) -> Result<SealedRef, BlobError> {
        self.blobs.put_sealed(e3, bytes)
    }

    fn get_sealed(&self, e3: E3Id, secret: &SealedRef) -> Result<Vec<u8>, BlobError> {
        self.read();
        self.blobs.get_sealed(e3, secret)
    }

    fn keep(&self, e3: E3Id, key: &B256, value: &[u8]) -> Result<(), BlobError> {
        self.blobs.keep(e3, key, value)
    }

    fn kept(&self, e3: E3Id, key: &B256) -> Result<Option<Vec<u8>>, BlobError> {
        self.read();
        self.blobs.kept(e3, key)
    }

    fn record(&self, e3: E3Id, key: &B256, value: &[u8]) -> Result<Vec<u8>, BlobError> {
        self.blobs.record(e3, key, value)
    }

    fn recorded(&self, e3: E3Id, key: &B256) -> Result<Option<Vec<u8>>, BlobError> {
        self.read();
        self.blobs.recorded(e3, key)
    }

    fn close(&self, e3: E3Id) -> Result<(), BlobError> {
        self.blobs.close(e3)
    }

    fn retain(&self, keep: impl Fn(&E3Id) -> bool) -> Result<(), BlobError> {
        self.blobs.retain(keep)
    }
}

/// DKG work a stopped node left past the DKG deadline does not go out after a start. A DKG message
/// has no window that dispatch checks, so only the time the start applies first ends it.
#[tokio::test]
async fn recovered_dkg_work_past_its_deadline_does_not_go_out() {
    use e3_protocol::{
        node::{CryptoConfigs, Protocol},
        testing::{address, e3, finalized, key_made, operator, own_key, requested, sign, ME},
    };
    let dir = tempfile::tempdir().unwrap();
    let (mut settings, _, _peers) = parts(dir.path(), Chain::default()).await;
    let members = vec![address(1), address(2), address(ME)];
    {
        let journal = Journal::open(dir.path().join("journal.redb")).unwrap();
        let (mut engine, _) = Engine::open(journal, Node::new(address(ME)), 100).unwrap();
        let mut inputs = VecDeque::from([
            (requested(10, e3(1)), None),
            (finalized(11, e3(1), members), None),
            (key_made(e3(1), own_key(1)), None),
        ]);
        let mut left = 0;
        while let Some((input, answers)) = inputs.pop_front() {
            let (next, pending) = match answers {
                Some(key) => engine.answer(5, input, key).unwrap(),
                None => engine.apply(5, input).unwrap(),
            };
            engine = next;
            for Pending { key, effect } in pending {
                match effect {
                    Effect::Gossip(_) => left += 1,
                    Effect::Sign(signing) => inputs.push_back((sign(ME, &signing), Some(key))),
                    _ => engine.acknowledge(key).unwrap(),
                }
            }
        }
        assert_eq!(left, 1, "the fixture leaves the node's key to send");
        assert!(engine.machine().owes(&Owing::new(e3(1), Scope::Dkg)));
        let request = engine.machine().e3(&e3(1)).unwrap().params;
        settings.contracts.crypto_configs = CryptoConfigs::new([(
            request.param_set,
            request.committee_size,
            request.config,
            Protocol::SecretShared,
        )]);
    }
    let (_, mut second, _peers) = parts(dir.path(), Chain::default()).await;
    second.operator = operator(ME);
    let published = second.network.0.clone();
    let stop = first_note(dir.path());
    run(settings, second, stop).await.unwrap();
    assert_eq!(published.load(Ordering::SeqCst), 0);
    let stored = Journal::read_existing(dir.path().join("journal.redb")).unwrap();
    assert!(stored.outbox.is_empty(), "the recovered send is ended");
}

/// A check of a member's proof that no accusation needs ends when its verdict stops counting: a
/// restart past that time does not start it again, whether the stopped node committed the end or
/// the start's first tick does. The runner takes part in the E3's configuration, so a check that
/// started would read the key it checks.
#[tokio::test]
async fn a_recovered_check_past_its_deadline_does_not_run() {
    use e3_protocol::{
        node::Protocol,
        testing::{address, e3, finalized, key_from, operator, requested, ME, TIMING},
    };
    for ended_before_the_stop in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let members = vec![address(1), address(2), address(ME)];
        let configs = {
            let journal = Journal::open(dir.path().join("journal.redb")).unwrap();
            let (mut engine, _) = Engine::open(journal, Node::new(address(ME)), 100).unwrap();
            let mut checks = Vec::new();
            for input in [
                requested(10, e3(1)),
                finalized(11, e3(1), members),
                key_from(e3(1), 1),
            ] {
                let (next, pending) = engine.apply(5, input).unwrap();
                engine = next;
                for Pending { key, effect } in pending {
                    match effect {
                        Effect::Run(job) if job.work.check().is_some() => {
                            checks.push(Effect::Run(job).owing())
                        }
                        _ => engine.acknowledge(key).unwrap(),
                    }
                }
            }
            assert_eq!(checks.len(), 1, "the fixture leaves the key's check to run");
            if ended_before_the_stop {
                let (next, _) = engine.apply(TIMING.key_cutoff(), Input::Tick).unwrap();
                engine = next;
                assert!(!engine.machine().owes(&checks[0]));
            }
            let request = engine.machine().e3(&e3(1)).unwrap().params;
            CryptoConfigs::new([(
                request.param_set,
                request.committee_size,
                request.config,
                Protocol::SecretShared,
            )])
        };
        let blobs = CountingBlobs::default();
        let (settings, mut second, _peers) =
            parts_with(dir.path(), Chain::default(), blobs.clone(), configs).await;
        second.operator = operator(ME);
        let stop = first_note(dir.path());
        run(settings, second, stop).await.unwrap();
        assert_eq!(
            blobs.reads.load(Ordering::SeqCst),
            0,
            "no attempt of the check starts (ended before the stop: {ended_before_the_stop})"
        );
        let stored = Journal::read_existing(dir.path().join("journal.redb")).unwrap();
        assert!(
            stored.outbox.is_empty(),
            "the recovered check is ended (ended before the stop: {ended_before_the_stop})"
        );
    }
}

/// A step that ends an E3's work deletes its files, whatever its input: the recovery tick takes
/// the same path as every step.
#[tokio::test]
async fn a_step_that_ends_an_e3_s_work_closes_its_files() {
    use e3_protocol::{
        node::{ChainFact, Stage},
        testing::*,
    };
    let dir = tempfile::tempdir().unwrap();
    let (settings, parts, _peers) = parts(dir.path(), Chain::default()).await;
    let blobs = parts.blobs.clone();
    let held = blobs.put(e3(1), b"the E3's working blob").unwrap();
    let journal = Journal::open(dir.path().join("steps.redb")).unwrap();
    let (mut engine, _) = Engine::open(journal, Node::new(address(ME)), 100).unwrap();
    let members = vec![address(1), address(2), address(ME)];
    let inputs = [
        requested(10, e3(1)),
        finalized(11, e3(1), members.clone()),
        key_published(12, e3(1), members.clone(), members),
        ciphertext_ready(13, e3(1)),
    ];
    for input in inputs {
        let (next, pending) = engine.apply(5, input).unwrap();
        engine = next;
        for Pending { key, .. } in pending {
            engine.acknowledge(key).unwrap();
        }
    }
    let (mut effects, _done) = effects(settings, parts, Arc::new(Counting::default()), NoAccount);
    let mut admitted = engine.machine().admission();
    let complete = ChainFact::StageChanged {
        e3: e3(1),
        stage: Stage::Complete,
    };
    for (input, ends) in [(Input::Tick, false), (chain(14, complete), true)] {
        let working = working_e3s(engine.machine());
        let (next, pending) = engine.apply(6, input).unwrap();
        engine = next;
        after_step(&mut engine, &mut effects, &mut admitted, working, pending).unwrap();
        assert_eq!(!blobs.has(e3(1), &held), ends);
    }
}

/// Decryption work a stopped node left past its window does not go out after a start: the first
/// catch-up applies the time before the outbox runs again.
#[tokio::test]
async fn recovered_decryption_work_past_its_window_does_not_go_out() {
    use e3_protocol::{
        node::{CryptoConfigs, Protocol},
        testing::{ciphertext_ready, e3, finalized, key_published, requested},
    };
    let dir = tempfile::tempdir().unwrap();
    let (mut settings, first, _peers) = parts(dir.path(), Chain::default()).await;
    let signer = first.operator.clone();
    drop(first);
    let mut members = vec![
        Address::repeat_byte(1),
        Address::repeat_byte(2),
        signer.address(),
    ];
    members.sort();
    {
        let journal = Journal::open(dir.path().join("journal.redb")).unwrap();
        let (mut engine, _) = Engine::open(journal, Node::new(signer.address()), 100).unwrap();
        let inputs = [
            requested(10, e3(1)),
            finalized(11, e3(1), members.clone()),
            key_published(12, e3(1), members.clone(), members),
            ciphertext_ready(13, e3(1)),
        ];
        for input in inputs {
            let (next, pending) = engine.apply(5, input).unwrap();
            engine = next;
            for Pending { key, effect } in pending {
                if !matches!(effect, Effect::Fetch(_)) {
                    engine.acknowledge(key).unwrap();
                }
            }
        }
        let state = engine.machine().e3(&e3(1)).unwrap();
        assert!(engine.machine().owes(&Owing::new(e3(1), Scope::Decryption)));
        // The test request's configuration, which no release runs.
        let request = state.params;
        settings.contracts.crypto_configs = CryptoConfigs::new([(
            request.param_set,
            request.committee_size,
            request.config,
            Protocol::SecretShared,
        )]);
    }
    let (_, mut second, _peers) = parts(dir.path(), Chain::default()).await;
    second.operator = signer;
    let stop = tokio::time::sleep(Duration::from_millis(300));
    run(settings, second, stop).await.unwrap();
    let stored = Journal::read_existing(dir.path().join("journal.redb")).unwrap();
    let left: Vec<Effect> = stored
        .outbox
        .iter()
        .map(|(_, effect)| bincode::deserialize(effect).unwrap())
        .collect();
    assert!(
        !left.iter().any(|effect| matches!(effect, Effect::Fetch(_))),
        "{left:?}"
    );
}

/// A deadline wakes the node at the start of the second it names, not up to a second after.
#[test]
fn a_deadline_wakes_the_node_at_the_start_of_its_second() {
    let now = UNIX_EPOCH + Duration::from_millis(99_700);
    assert_eq!(until(100, now), Duration::from_millis(300));
    assert_eq!(until(99, now), Duration::ZERO);
}
