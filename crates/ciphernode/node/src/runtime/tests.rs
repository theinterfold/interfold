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
use e3_p2p::{InboxWriter, NetworkError, Until};
use e3_protocol::{
    accusation::{AccusationMessage, SignedVote},
    node::{Admission, Body, CryptoConfigs, CryptoParams, Effect, Note, Noted, PeerMessage},
    proof::{ProofType, SignedProof},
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
    /// From this request for the head on, the head is at this block.
    jump: Option<(usize, u64)>,
    listed_asked: Arc<AtomicUsize>,
    /// The blocks the count was asked at.
    listed_at: Arc<std::sync::Mutex<Vec<u64>>>,
    /// The logs the chain node serves.
    logs: Vec<RawLog>,
}

impl Rpc for Chain {
    async fn head(&self) -> Result<u64, RpcError> {
        assert!(!self.panics, "the reader panics");
        let asked = self.heads.fetch_add(1, Ordering::SeqCst);
        if self.heads_ok.is_some_and(|ok| asked >= ok) {
            return Err(RpcError("the chain node is down".into()));
        }
        if let Some((_, head)) = self.jump.filter(|(from, _)| asked >= *from) {
            return Ok(head);
        }
        Ok(self.head + asked as u64 * self.advancing)
    }

    async fn announce(&self, _: &[Address]) -> Result<Option<BoxStream<'static, u64>>, RpcError> {
        Ok(None)
    }

    async fn logs(&self, _: &[Address], from: u64, to: u64) -> Result<Vec<RawLog>, LogsError> {
        tokio::time::sleep(self.slow_logs).await;
        if self.logs_fail {
            return Err(RpcError("logs are not served".into()).into());
        }
        let served = self
            .logs
            .iter()
            .filter(|log| (from..=to).contains(&log.at.block));
        Ok(served.cloned().collect())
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

    async fn listed(&self, block: u64) -> Result<u64, RpcError> {
        self.listed_at.lock().unwrap().push(block);
        if self.listed_asked.fetch_add(1, Ordering::SeqCst) < self.listed_failures {
            return Err(RpcError("the count is not served".into()));
        }
        Ok(self.listed)
    }

    async fn eligible(&self, _: &[Address], _: UnixSecs) -> Result<BTreeSet<Address>, RpcError> {
        Ok(BTreeSet::new())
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
    async fn publish(&self, _: Envelope, _: Until) -> Result<(), NetworkError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn fetch(&self, _: PeerMessage, _: Until) -> Result<(), NetworkError> {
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

/// The E3 of the note [`leave_a_marker`] leaves, which no step names.
const MARKER: E3Id = E3Id {
    chain_id: 1,
    number: U256::from_limbs([999, 0, 0, 0]),
};

/// Leaves a note in the outbox after the journal's last step, as a stopped node leaves the effects
/// it had not acknowledged. A note is always owed, so the start's recovery records it in the one
/// dispatch that ends or restarts every effect left, and the loop acknowledges what that dispatch
/// ended before it looks at its stop again.
fn leave_a_marker(dir: &Path) {
    let path = dir.join("journal.redb");
    let seq = last_step(dir) + 1;
    let note = Effect::Note(Note {
        e3: MARKER,
        event: Noted::ProofFailed {
            member: Address::ZERO,
            proof_type: ProofType::C0PkBfv,
        },
    });
    let step = Step {
        seq,
        entry: bincode::serialize(&(0u64, Input::Tick)).unwrap(),
        effects: vec![(
            EffectKey { seq, index: 0 },
            bincode::serialize(&note).unwrap(),
        )],
        snapshot: None,
        answers: None,
    };
    Journal::open(&path).unwrap().commit(step).unwrap();
}

/// The sequence number of the last step the journal in `dir` holds; 0 for none.
fn last_step(dir: &Path) -> u64 {
    let stored = Journal::read_existing(dir.join("journal.redb")).unwrap_or_default();
    stored
        .journal
        .last()
        .map(|(seq, _)| *seq)
        .or(stored.snapshot.as_ref().map(|(seq, _)| *seq))
        .unwrap_or(0)
}

/// Waits until the start has recovered what the last stop left: the marker is in the notes.
async fn recovered(dir: &Path) {
    let notes = dir.join("notes");
    let marked = async {
        while !crate::notes::read(&notes, 0, usize::MAX)
            .unwrap_or_default()
            .iter()
            .any(|entry| entry.note.e3 == MARKER)
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(60), marked)
        .await
        .expect("the start recovers what the last stop left within a minute");
}

/// What the last stop left that stays in the node goes at once, also before the reader catches
/// up: a slow start must not eat the time the node has for it.
#[tokio::test]
async fn recovered_local_work_goes_before_the_first_catch_up() {
    let behind = Chain {
        head: 5,
        logs_fail: true,
        ..Chain::default()
    };
    let dir = tempfile::tempdir().unwrap();
    leave_a_marker(dir.path());
    let (settings, waiting, _peers) = parts(dir.path(), behind).await;
    run(settings, waiting, recovered(dir.path())).await.unwrap();
    let stored = Journal::read_existing(dir.path().join("journal.redb")).unwrap();
    assert!(stored.outbox.is_empty(), "behind the chain");
}

/// A journal whose node made its key a minute ago and stopped before the key went out, and before
/// it signed the key's proof unless `signed`. Returns the crypto configs of its E3.
fn stopped_with_its_key(dir: &Path, signed: bool) -> CryptoConfigs {
    use e3_protocol::{
        dkg::DkgTiming,
        node::{ChainFact, Protocol},
        testing::{address, chain, e3, key_made, own_key, requested, sign, ME},
    };
    let live = DkgTiming {
        deadline: now() + 3600,
        window: 1000,
        finalized_block: 11,
    };
    // The key was made a minute ago, so its first re-send is due at the start.
    let sent = now() - 60;
    let journal = Journal::open(dir.join("journal.redb")).unwrap();
    let (mut engine, _) = Engine::open(journal, Node::new(address(ME)), 100).unwrap();
    let finalized = ChainFact::CommitteeFinalized {
        e3: e3(1),
        members: vec![address(1), address(2), address(ME)],
        dkg: live,
    };
    let mut inputs = VecDeque::from([
        (requested(10, e3(1)), None),
        (chain(11, finalized), None),
        (key_made(e3(1), own_key(1)), None),
    ]);
    while let Some((input, answers)) = inputs.pop_front() {
        let (next, pending) = match answers {
            Some(key) => engine.answer(sent, input, key).unwrap(),
            None => engine.apply(sent, input).unwrap(),
        };
        engine = next;
        for Pending { key, effect } in pending {
            match effect {
                Effect::Sign(signing) if signed => {
                    inputs.push_back((sign(ME, &signing), Some(key)))
                }
                // Not done yet when the node stopped.
                Effect::Sign(_) | Effect::Gossip(_) => {}
                _ => engine.acknowledge(key).unwrap(),
            }
        }
    }
    let request = engine.machine().e3(&e3(1)).unwrap().params;
    CryptoConfigs::new([(
        request.param_set,
        request.committee_size,
        request.config,
        Protocol::SecretShared,
    )])
}

/// What the node publishes waits until the reader first catches up, recovered or made since: a
/// re-send that falls due at the first tick may be for work the chain already ended. A message
/// waits once: the re-send that falls due at the catch-up joins the held message, which goes alone.
#[tokio::test]
async fn nothing_goes_out_before_the_first_catch_up() {
    use e3_protocol::testing::{operator, ME};
    let dir = tempfile::tempdir().unwrap();
    let configs = stopped_with_its_key(dir.path(), true);
    // The journal read up to block 11: the logs after it do not come.
    let behind = Chain {
        head: 20,
        logs_fail: true,
        ..Chain::default()
    };
    let (mut settings, mut waiting, _peers) = parts(dir.path(), behind).await;
    settings.contracts.crypto_configs = configs;
    waiting.operator = operator(ME);
    let published = waiting.network.0.clone();
    let stop = tokio::time::sleep(Duration::from_millis(300));
    run(settings.clone(), waiting, stop).await.unwrap();
    assert_eq!(published.load(Ordering::SeqCst), 0, "behind the chain");
    let stored = Journal::read_existing(dir.path().join("journal.redb")).unwrap();
    assert_eq!(stored.outbox.len(), 1, "the key's send waits once");

    // The chain node serves the logs at the next start: the reader catches up and the send goes,
    // once, though its re-send is due by then.
    let current = Chain {
        head: 20,
        ..Chain::default()
    };
    let (_, mut caught_up, _peers) = parts(dir.path(), current).await;
    caught_up.operator = operator(ME);
    let published = caught_up.network.0.clone();
    let stop = tokio::time::sleep(Duration::from_millis(500));
    run(settings, caught_up, stop).await.unwrap();
    assert_eq!(published.load(Ordering::SeqCst), 1);
}

/// Until the reader first catches up only chain facts, eligibility answers and the operator's drain
/// change the machine: the chain may have moved on while the node was down. Here the key's re-send
/// falls due at the start and a peer's message waits to be read, and the node takes neither while
/// it is behind the chain: its one step marks it behind.
#[tokio::test]
async fn only_chain_facts_change_the_machine_before_the_first_catch_up() {
    use e3_protocol::testing::{e3, key_from, operator, ME};
    let dir = tempfile::tempdir().unwrap();
    let configs = stopped_with_its_key(dir.path(), true);
    let stopped = last_step(dir.path());
    let behind = Chain {
        head: 20,
        logs_fail: true,
        ..Chain::default()
    };
    let (mut settings, mut waiting, peers) = parts(dir.path(), behind).await;
    settings.contracts.crypto_configs = configs;
    waiting.operator = operator(ME);
    // A message for an E3 the node has not heard of, which it would hold.
    let Input::Peer(message) = key_from(e3(2), 2) else {
        unreachable!("the fixture makes a peer's message")
    };
    assert!(peers.push(message, 1));
    let stop = tokio::time::sleep(Duration::from_millis(300));
    run(settings, waiting, stop).await.unwrap();
    assert_eq!(last_step(dir.path()), stopped + 1, "behind the chain");
    assert!(stored_node(dir.path()).behind());
}

/// The machine the journal in `dir` holds after a clean stop.
fn stored_node(dir: &Path) -> Node {
    let stored = Journal::read_existing(dir.join("journal.redb")).unwrap();
    let (_, snapshot) = stored.snapshot.expect("a clean stop leaves a snapshot");
    bincode::deserialize(&snapshot).unwrap()
}

/// A signature speaks for the node, so it waits for the first catch-up as a message does: the chain
/// may have moved on, as by expelling this node. Here the key's proof is signed only once the
/// reader caught up, and only then does the key go out.
#[tokio::test]
async fn a_signature_waits_for_the_first_catch_up() {
    use e3_protocol::testing::{operator, ME};
    let dir = tempfile::tempdir().unwrap();
    let configs = stopped_with_its_key(dir.path(), false);
    let behind = Chain {
        head: 20,
        logs_fail: true,
        ..Chain::default()
    };
    let (mut settings, mut waiting, _peers) = parts(dir.path(), behind).await;
    settings.contracts.crypto_configs = configs;
    waiting.operator = operator(ME);
    let stop = tokio::time::sleep(Duration::from_millis(300));
    run(settings.clone(), waiting, stop).await.unwrap();
    let stored = Journal::read_existing(dir.path().join("journal.redb")).unwrap();
    let left: Vec<Effect> = stored
        .outbox
        .iter()
        .map(|(_, bytes)| bincode::deserialize(bytes).unwrap())
        .collect();
    assert!(
        matches!(left.as_slice(), [Effect::Sign(_)]),
        "the proof is not signed: {left:?}"
    );

    let current = Chain {
        head: 20,
        ..Chain::default()
    };
    let (_, mut caught_up, _peers) = parts(dir.path(), current).await;
    caught_up.operator = operator(ME);
    let published = caught_up.network.0.clone();
    let sent = published.clone();
    let stop = async move {
        while sent.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), run(settings, caught_up, stop))
        .await
        .expect("the key goes out once the reader caught up")
        .unwrap();
}

/// A journal whose node `ME` took `inputs` at `then` and stopped. It signed what it was asked to
/// at once, and finished every other effect but those `left` keeps in the outbox. Returns the
/// crypto configs of E3 1.
fn stopped_after(
    dir: &Path,
    then: UnixSecs,
    inputs: Vec<Input>,
    left: impl Fn(&Effect) -> bool,
) -> CryptoConfigs {
    use e3_protocol::{
        node::Protocol,
        testing::{address, e3, sign, ME},
    };
    let journal = Journal::open(dir.join("journal.redb")).unwrap();
    let (mut engine, _) = Engine::open(journal, Node::new(address(ME)), 100).unwrap();
    let mut inputs: VecDeque<(Input, Option<EffectKey>)> =
        inputs.into_iter().map(|input| (input, None)).collect();
    while let Some((input, answers)) = inputs.pop_front() {
        let (next, pending) = match answers {
            Some(key) => engine.answer(then, input, key).unwrap(),
            None => engine.apply(then, input).unwrap(),
        };
        engine = next;
        for Pending { key, effect } in pending {
            match effect {
                Effect::Sign(signing) => inputs.push_front((sign(ME, &signing), Some(key))),
                effect if left(&effect) => {}
                _ => engine.acknowledge(key).unwrap(),
            }
        }
    }
    let request = engine.machine().e3(&e3(1)).unwrap().params;
    CryptoConfigs::new([(
        request.param_set,
        request.committee_size,
        request.config,
        Protocol::SecretShared,
    )])
}

/// `event` as the registry logs it in `block`, at block time `time`.
fn registry_log(event: &impl alloy_sol_types::SolEvent, block: u64, time: UnixSecs) -> RawLog {
    let data = event.encode_log_data();
    RawLog {
        address: Address::repeat_byte(2),
        topics: data.topics().to_vec(),
        data: data.data,
        at: e3_protocol::node::LogPosition {
            chain_id: 1,
            block,
            log_index: 0,
        },
        time,
        transaction: B256::repeat_byte(1),
    }
}

/// A recovered DKG reads the chain's logs before the deadlines it slept through. The node stopped
/// before its share checkpoint, holding a dealer's shares and Ready report and a roster of that
/// dealer and itself; while it was down the chain expelled the dealer, and the checkpoint passed.
/// Read first, the expulsion keeps the dealer out of the roster, and the DKG goes on instead of
/// failing for an expelled roster member.
#[tokio::test]
async fn a_recovered_dkg_reads_an_expulsion_before_the_checkpoint_it_slept_through() {
    use e3_evm_contracts::ICiphernodeRegistry::CommitteeMemberExpelled;
    use e3_protocol::{dkg::DkgTiming, node::ChainFact, testing::*};
    let dir = tempfile::tempdir().unwrap();
    // The checkpoint passed half a minute ago.
    let timing = DkgTiming {
        deadline: now() + 2_470,
        window: 10_000,
        finalized_block: 11,
    };
    let then = timing.key_cutoff() - 100;
    let committee = [1, 2, ME];
    let first = *committee.iter().min_by_key(|n| address(**n)).unwrap();
    let finalized = ChainFact::CommitteeFinalized {
        e3: e3(1),
        members: committee.map(address).to_vec(),
        dkg: timing,
    };
    let mut inputs = vec![
        requested(10, e3(1)),
        chain(11, finalized),
        key_made(e3(1), own_key(1)),
    ];
    for n in [1, 2] {
        inputs.extend([key_from(e3(1), n), key_checked(e3(1), n, true)]);
    }
    inputs.extend([
        shares_made(e3(1), own_shares(&[1, 2])),
        shares_from(e3(1), 1, ME),
        shares_checked(e3(1), 1, true),
        ready_from(e3(1), 1, &committee, ME),
    ]);
    if first != ME {
        inputs.push(roster_from(e3(1), first, &[1, ME], ME));
    }
    let configs = stopped_after(dir.path(), then, inputs, |_| false);
    let expelled = CommitteeMemberExpelled {
        e3Id: U256::from(1),
        node: address(1),
        reason: B256::ZERO,
        activeCountAfter: U256::from(2),
    };
    let chain = Chain {
        head: 20,
        logs: vec![registry_log(&expelled, 12, timing.share_checkpoint() - 60)],
        ..Chain::default()
    };
    let (mut settings, mut parts, _peers) = parts(dir.path(), chain).await;
    settings.contracts.crypto_configs = configs;
    parts.operator = operator(ME);
    let stop = tokio::time::sleep(Duration::from_millis(500));
    run(settings, parts, stop).await.unwrap();
    let node = stored_node(dir.path());
    assert!(!node.behind(), "the reader caught up");
    let committee = &node.admission().committees[&e3(1)];
    assert!(!committee.contains(&address(1)), "the log was read");
    let state = node.e3(&e3(1)).unwrap();
    assert_eq!(state.dkg.as_ref().unwrap().failure(), None);
}

/// An eligibility answer goes to the machine while the node catches up: a read the start recovers
/// is answered before the reader caught up, and the machine keeps the answer for the catch-up
/// rather than give up on the read; the read keeps its own time limit.
#[tokio::test]
async fn an_eligibility_answer_applies_before_the_first_catch_up() {
    use e3_committee::CiphernodesCommitteeSize;
    use e3_protocol::{
        node::{ChainFact, CommitteeRequest},
        testing::*,
    };
    let dir = tempfile::tempdir().unwrap();
    let then = now() - 1;
    let request = ChainFact::E3Requested {
        e3: e3(1),
        params: params(CiphernodesCommitteeSize::Minimum),
        interfold: INTERFOLD,
        attestation: ATTESTATION,
        request: CommitteeRequest {
            owner_cap: true,
            ..REQUEST
        },
        committee_deadline: then + 3_600,
        seed: Some(U256::from(7)),
        lifecycle_deadline: LIFECYCLE_DEADLINE,
    };
    let read = |effect: &Effect| matches!(effect, Effect::ReadEligibility(_));
    let configs = stopped_after(dir.path(), then, vec![chain(10, request)], read);
    let behind = Chain {
        head: 20,
        logs_fail: true,
        ..Chain::default()
    };
    let (mut settings, waiting, _peers) = parts(dir.path(), behind).await;
    settings.contracts.crypto_configs = configs;
    let stop = tokio::time::sleep(Duration::from_millis(300));
    run(settings, waiting, stop).await.unwrap();
    let stored = Journal::read_existing(dir.path().join("journal.redb")).unwrap();
    assert!(stored.outbox.is_empty(), "the read was answered");
    assert!(stored_node(dir.path()).behind());
}

/// A signature speaks for the node: during the start it waits with the publications, so the node
/// signs nothing the chain may have taken from it while it was down.
#[test]
fn a_signature_is_held_through_the_start() {
    use e3_protocol::{
        dkg::DkgSignature,
        node::{Purpose, Signing},
        testing::e3,
    };
    let mut start = Start::new();
    let sign = Effect::Sign(Signing {
        e3: e3(1),
        purpose: Purpose::Dkg(DkgSignature::EncryptionKeyProof),
        hashes: vec![B256::ZERO],
    });
    let key = EffectKey { seq: 1, index: 0 };
    assert!(start.pass(vec![Pending { key, effect: sign }]).is_empty());
    let (publications, _) = start.finish();
    assert_eq!(publications.len(), 1);
}

/// A result waits for the catch-up only while its work is owed: one whose E3 the machine no longer
/// holds is done at once, also one that comes after the start found its work ended, so a long
/// start does not pile up results.
#[test]
fn a_result_whose_work_ended_does_not_wait_for_the_catch_up() {
    use e3_protocol::{
        node::Fetch,
        testing::{address, ciphertext_fetched, e3, CIPHERTEXT_DATA, ME},
    };
    let mut start = Start::new();
    let (key, late) = (
        EffectKey { seq: 1, index: 0 },
        EffectKey { seq: 1, index: 1 },
    );
    let fetch = Effect::Fetch(Fetch {
        e3: e3(1),
        data: CIPHERTEXT_DATA,
    });
    let fetches = [key, late].map(|key| Pending {
        key,
        effect: fetch.clone(),
    });
    assert_eq!(start.pass(Vec::from(fetches)).len(), 2);
    let machine = Node::new(address(ME));
    assert!(start
        .defer(Event::Result(key, ciphertext_fetched(e3(1))))
        .is_none());
    assert_eq!(start.judge(&machine), vec![key]);
    assert!(start
        .defer(Event::Result(late, ciphertext_fetched(e3(1))))
        .is_none());
    assert_eq!(start.judge(&machine), vec![late]);
}

/// A chain node that answers but never confirms the block the node needs holds the start up as
/// one that does not answer: the start ends once it went that long without reading further.
#[tokio::test]
async fn a_chain_node_that_never_confirms_the_start_block_ends_the_start() {
    let lagging = Chain {
        head: 10,
        ..Chain::default()
    };
    let dir = tempfile::tempdir().unwrap();
    let (mut settings, parts, _peers) = parts(dir.path(), lagging).await;
    settings.start_block = 11;
    settings.startup_timeout = Duration::from_millis(500);
    let ended = tokio::time::timeout(Duration::from_secs(10), run(settings, parts, pending()))
        .await
        .expect("the start ends");
    assert!(
        matches!(ended, Err(NodeError::ChainSilent { .. })),
        "{ended:?}"
    );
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

/// A clean stop leaves the state in a snapshot and no journal past it. Work still owed stays in
/// the outbox, as the held publications of a start show.
#[tokio::test]
async fn a_clean_stop_leaves_a_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let behind = Chain {
        head: 5,
        logs_fail: true,
        ..Chain::default()
    };
    leave_a_marker(dir.path());
    let (settings, parts, _peers) = parts(dir.path(), behind).await;
    let stop = tokio::time::sleep(Duration::from_millis(100));
    run(settings, parts, stop).await.unwrap();
    let stored = Journal::read_existing(dir.path().join("journal.redb")).unwrap();
    // The marker's step, then the start's own: the node is behind the chain.
    assert_eq!(stored.snapshot.map(|(seq, _)| seq), Some(2));
    assert!(stored.journal.is_empty());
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

/// Also while the reader is behind the chain, and the node reads no peer's message yet.
#[tokio::test]
async fn a_network_that_stops_ends_the_node() {
    let behind = Chain {
        head: 5,
        logs_fail: true,
        ..Chain::default()
    };
    for chain in [Chain::default(), behind] {
        let dir = tempfile::tempdir().unwrap();
        let (settings, parts, peers) = parts(dir.path(), chain).await;
        drop(peers);
        let ended = run(settings, parts, pending()).await.unwrap_err();
        assert!(
            matches!(ended, NodeError::TaskEnded("the network")),
            "{ended}"
        );
    }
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

/// A count that failed is asked again only once the reader is at the head again: the blocks the
/// chain made meanwhile may hold registrations, and the count is compared with the logs read.
#[tokio::test(start_paused = true)]
async fn a_count_that_failed_is_asked_again_only_at_the_head() {
    let dir = tempfile::tempdir().unwrap();
    let chain = Chain {
        head: 5,
        jump: Some((1, 40)),
        listed_failures: 1,
        ..Default::default()
    };
    let asked_at = chain.listed_at.clone();
    let (settings, parts, _peers) = parts(dir.path(), chain).await;
    run(settings, parts, tokio::time::sleep(STARTUP))
        .await
        .unwrap();
    assert_eq!(*asked_at.lock().unwrap(), [5, 40]);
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
fn effects<N: Network, A: Account + Send + Sync + 'static, B: BlobStore>(
    settings: Settings,
    parts: Parts<Chain, NoAccount, Counting, B>,
    network: Arc<N>,
    account: A,
) -> (Effects<Chain, A, N, B>, mpsc::Receiver<Event>) {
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
/// node after its deadline.
#[tokio::test]
async fn a_message_past_its_window_does_not_go_out() {
    use e3_protocol::{testing::*, Machine};
    let dir = tempfile::tempdir().unwrap();
    let (settings, parts, _peers) = parts(dir.path(), Chain::default()).await;
    // The wall clock is long past the fixture's deadlines, which the machine has not seen.
    let mut node = decrypting(DECRYPTION_DEADLINE);
    let members = vec![address(1), address(2), address(ME)];
    node.step(0, requested(14, e3(2)));
    node.step(0, finalized(15, e3(2), members));
    assert!(node.owes(&Owing::new(e3(2), Scope::Dkg)));
    let network = Arc::new(Counting::default());
    let (mut effects, _done) = effects(settings, parts, network.clone(), NoAccount);
    let share = EffectKey { seq: 1, index: 0 };
    let key = EffectKey { seq: 1, index: 1 };
    let pending = vec![
        Pending {
            key: share,
            effect: gossip(decryption_shares(e3(1), ME, ME)),
        },
        Pending {
            key,
            effect: gossip(key_from(e3(2), ME)),
        },
    ];
    let ended = effects.dispatch(&node, pending).events;
    assert!(
        matches!(ended.as_slice(), [Event::Done(a), Event::Done(b)] if *a == share && *b == key)
    );
    assert_eq!(network.0.load(Ordering::SeqCst), 0);
}

/// The slashing manager of the accusation fixtures.
const MANAGER: Address = Address::repeat_byte(0x5a);

/// `params` under a configuration this release supports, so a job that starts does its work.
fn supported(mut params: CryptoParams) -> CryptoParams {
    let profile = e3_fhe_params::BfvProfile::SsInsecure64;
    params.param_set = profile.param_set();
    params.config = profile.crypto_config_id(params.committee_size).unwrap();
    params
}

/// The configuration of `params`, for a node and a job runner that take part in it.
fn configs(params: &CryptoParams) -> CryptoConfigs {
    CryptoConfigs::new([(
        params.param_set,
        params.committee_size,
        params.config,
        params.protocol,
    )])
}

/// A member of E3 1 on the wall clock, under a supported configuration, whose slashing manager
/// takes slashes about it for a day and more, and whose votes may sign `validity` seconds.
fn accusing(validity: u64) -> Node {
    use e3_protocol::{
        dkg::DkgTiming,
        node::ChainFact,
        testing::{
            address, chain, e3, params, ATTESTATION, COMMITTEE_DEADLINE, INTERFOLD, ME, REQUEST,
        },
        Machine,
    };
    let t = now();
    let mut node = Node::new(address(ME));
    node.step(t, chain(2, ChainFact::SlashingManager { manager: MANAGER }));
    node.step(t, chain(3, ChainFact::VoteValidity { secs: validity }));
    let request = ChainFact::E3Requested {
        e3: e3(1),
        params: supported(params(e3_committee::CiphernodesCommitteeSize::Minimum)),
        interfold: INTERFOLD,
        attestation: ATTESTATION,
        request: REQUEST,
        committee_deadline: COMMITTEE_DEADLINE,
        seed: None,
        lifecycle_deadline: t + 3600,
    };
    node.step(t, chain(10, request));
    let mut members: Vec<Address> = [1, 2, 3, ME].map(address).into();
    members.sort();
    let dkg = DkgTiming {
        deadline: t + 3600,
        window: 1000,
        finalized_block: 11,
    };
    let finalized = ChainFact::CommitteeFinalized {
        e3: e3(1),
        members,
        dkg,
    };
    node.step(t, chain(11, finalized));
    node
}

/// Operator 1's C0 proof over the blob `data`, signed by operator 1.
fn accused_proof(data: BlobRef) -> SignedProof {
    use e3_protocol::{
        proof::ZkProof,
        testing::{e3, signature},
    };
    let proof = ZkProof {
        data,
        public_inputs: Vec::new(),
    };
    let hash = proof.payload_signing_hash(e3(1), ProofType::C0PkBfv);
    SignedProof {
        signature: signature(1, hash),
        proof,
    }
}

/// Operator `voter`'s vote against operator 1's C0 proof, issued at `at`, signing `validity`.
fn signed_vote(voter: u64, at: UnixSecs, validity: u64) -> SignedVote {
    use e3_protocol::{
        accusation::{accusation_id, Vote},
        testing::{address, e3, signature},
    };
    let vote = Vote {
        e3: e3(1),
        accusation_id: accusation_id(e3(1), address(1), ProofType::C0PkBfv),
        voter: address(voter),
        data_hash: B256::repeat_byte(0xd1),
        issued_at: at,
        deadline: at + validity,
    };
    let signature = signature(voter, vote.signing_hash(MANAGER));
    SignedVote { vote, signature }
}

/// Operator `accuser`'s accusation of operator 1's `proof`, under a vote issued at `at`.
fn accusation(accuser: u64, proof: &SignedProof, at: UnixSecs, validity: u64) -> Input {
    use e3_protocol::testing::{address, e3};
    Input::Peer(PeerMessage {
        e3: e3(1),
        sender: address(accuser),
        body: Body::Accusation(AccusationMessage::Accuse {
            accused: address(1),
            proof_type: ProofType::C0PkBfv,
            proof: proof.clone(),
            vote: signed_vote(accuser, at, validity),
        }),
    })
}

/// The work a dispatch with no new effects stops, as the next step's would.
fn stopped<R, A, N, B>(effects: &mut Effects<R, A, N, B>, machine: &Node) -> Vec<EffectKey>
where
    R: Rpc + Send + Sync + 'static,
    A: Account + Send + Sync + 'static,
    N: Network,
    B: BlobStore,
{
    effects.dispatch(machine, Vec::new()).ended
}

/// Waits for the wall clock to reach `at`.
async fn wait_until(at: UnixSecs) {
    while now() < at {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// A check that gets its place only after its time does not begin, and gives the place back. A
/// step that moves its time, as a new window on the same proof does, reaches it through the
/// runtime's pass over its tasks, before its worker found it late or after, and it begins.
#[tokio::test]
async fn a_check_past_its_time_begins_only_once_a_step_moves_it() {
    use e3_protocol::{node::Work, testing::e3, Machine};
    #[derive(PartialEq)]
    enum Moved {
        Never,
        Before,
        After,
    }
    for moved in [Moved::Never, Moved::Before, Moved::After] {
        let dir = tempfile::tempdir().unwrap();
        let validity = 2;
        let mut node = accusing(validity);
        let params = node.e3(&e3(1)).unwrap().params;
        let blobs = CountingBlobs::default();
        let (settings, parts, _peers) = parts_with(
            dir.path(),
            Chain::default(),
            blobs.clone(),
            configs(&params),
        )
        .await;
        let proof = accused_proof(blobs.blobs.put(e3(1), b"the accused proof").unwrap());
        let t = now();
        let check = node
            .step(t, accusation(2, &proof, t, validity))
            .into_iter()
            .find(|effect| matches!(effect, Effect::Run(job) if matches!(job.work, Work::Accusation(_))))
            .expect("a check of the accused proof");
        let first_closes = t + validity + 1;
        assert_eq!(node.owed_until(&check.owing()), Some(first_closes));
        // The step that moves the check's time runs before it passes; the runtime's pass can come
        // after.
        let mut later = node.clone();
        later.step(t, accusation(3, &proof, t + 2, validity));
        assert!(later.owed_until(&check.owing()) > Some(first_closes));
        let (mut effects, mut done) =
            effects(settings, parts, Arc::new(Counting::default()), NoAccount);
        let places = effects.hold_job_places().await;
        let key = EffectKey { seq: 1, index: 0 };
        let pending = vec![Pending { key, effect: check }];
        assert!(effects.dispatch(&node, pending).events.is_empty());
        if moved == Moved::Before {
            assert!(stopped(&mut effects, &later).is_empty());
        }
        wait_until(first_closes).await;
        drop(places);
        if moved != Moved::Before {
            let place =
                tokio::time::timeout(Duration::from_secs(10), effects.hold_job_places()).await;
            assert!(place.is_ok(), "the late check gives its place back");
            assert_eq!(blobs.reads.load(Ordering::SeqCst), 0, "it does not begin");
            assert!(done.try_recv().is_err());
        }
        match moved {
            Moved::Never => assert_eq!(stopped(&mut effects, &node), [key]),
            Moved::After => assert!(stopped(&mut effects, &later).is_empty()),
            Moved::Before => {}
        }
        if moved != Moved::Never {
            let result = tokio::time::timeout(Duration::from_secs(10), done.recv()).await;
            assert!(
                matches!(result, Ok(Some(Event::Result(done, _))) if done == key),
                "the moved check runs"
            );
        }
    }
}

/// A vote, an accusation's fetch and a slash carry their ballot's close to the network and the
/// writer, after the E3 failed too: a live vote goes out until then, a vote whose window closed
/// by the clock does not go out though the machine still holds its case, and a slash, as a
/// recovered outbox holds it, goes to the account with its ballot's close.
#[tokio::test]
async fn a_ballot_s_close_reaches_the_network_and_the_writer() {
    use e3_protocol::{
        node::{ChainFact, FailureReason, Submission, Transaction},
        testing::{address, chain, e3, ME},
        Machine,
    };
    let dir = tempfile::tempdir().unwrap();
    let validity = 600;
    let mut node = accusing(validity);
    let params = node.e3(&e3(1)).unwrap().params;
    let (settings, parts, _peers) = parts_with(
        dir.path(),
        Chain::default(),
        MemoryBlobs::default(),
        configs(&params),
    )
    .await;
    let proof = accused_proof(parts.blobs.put(e3(1), b"the accused proof").unwrap());
    let t = now();
    let failed = ChainFact::Failed {
        e3: e3(1),
        reason: FailureReason::DkgTimeout,
    };
    node.step(t, chain(12, failed));
    assert!(
        node.e3(&e3(1)).is_some(),
        "the failed E3 is held for its accusations"
    );
    let network = Arc::new(Stalled::default());
    let account = Recording::default();
    let (mut effects, mut done) = effects(settings, parts, network.clone(), account.clone());
    let vote = |at: UnixSecs| {
        Effect::Gossip(PeerMessage {
            e3: e3(1),
            sender: address(ME),
            body: Body::Accusation(AccusationMessage::Vote(signed_vote(ME, at, validity))),
        })
    };
    let Input::Peer(accused) = accusation(2, &proof, t, validity) else {
        unreachable!("the fixture makes a peer's message")
    };
    let fetch = node
        .step(t, Input::Announced(accused))
        .into_iter()
        .find(|effect| matches!(effect, Effect::FetchBlobs(_)))
        .expect("the accusation's proof is fetched");
    // Another member's accusation of the same proof opens the window this node's vote is in.
    node.step(t, accusation(3, &proof, t, validity));
    // An older window, open at the machine's last step, closes by the clock alone.
    let older = t - validity;
    node.step(t, accusation(2, &proof, older, validity));
    wait_until(older + validity + 1).await;
    let (live, closed, slash, fetched) = (
        EffectKey { seq: 1, index: 0 },
        EffectKey { seq: 1, index: 1 },
        EffectKey { seq: 1, index: 2 },
        EffectKey { seq: 2, index: 0 },
    );
    let proposal = Transaction::ProposeSlash {
        manager: MANAGER,
        accused: address(1),
        proof_type: ProofType::C0PkBfv,
        proof: proof.proof.clone(),
        votes: vec![signed_vote(2, t, validity), signed_vote(ME, t, validity)],
    };
    let pending = vec![
        Pending {
            key: live,
            effect: vote(t),
        },
        Pending {
            key: closed,
            effect: vote(older),
        },
        Pending {
            key: slash,
            effect: Effect::Submit(Submission {
                e3: e3(1),
                transaction: proposal,
            }),
        },
        Pending {
            key: fetched,
            effect: fetch,
        },
    ];
    let ended = effects.dispatch(&node, pending).events;
    assert!(matches!(ended.as_slice(), [Event::Done(done)] if *done == closed));
    let closes = t + validity + 1;
    let asked = async {
        while network.sends.lock().unwrap().is_empty()
            || network.fetches.lock().unwrap().is_empty()
            || account.0.lock().unwrap().is_empty()
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), asked)
        .await
        .expect("the vote, the fetch and the slash go out");
    assert_eq!(network.send_windows(), [Some(closes)]);
    assert_eq!(network.fetch_windows(), [Some(closes)]);
    assert_eq!(*account.0.lock().unwrap(), [Some(closes)]);
    assert!(done.try_recv().is_err());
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
    assert!(effects.dispatch(&node, pending).events.is_empty());
    assert!(
        stopped(&mut effects, &node).is_empty(),
        "owed until the window ends"
    );
    while now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(node.owes(&Owing::new(e3(1), Scope::Decryption)));
    assert_eq!(stopped(&mut effects, &node), [fetch]);
}

/// A network that never finishes a send or a fetch, and keeps the window each was given.
#[derive(Default)]
struct Stalled {
    sends: std::sync::Mutex<Vec<Until>>,
    fetches: std::sync::Mutex<Vec<Until>>,
}

impl Stalled {
    /// Each send's window as it stands now.
    fn send_windows(&self) -> Vec<Option<UnixSecs>> {
        let sends = self.sends.lock().unwrap();
        sends.iter().map(|until| *until.borrow()).collect()
    }

    /// Each fetch's window as it stands now.
    fn fetch_windows(&self) -> Vec<Option<UnixSecs>> {
        let fetches = self.fetches.lock().unwrap();
        fetches.iter().map(|until| *until.borrow()).collect()
    }
}

impl Network for Stalled {
    async fn publish(&self, _: Envelope, until: Until) -> Result<(), NetworkError> {
        self.sends.lock().unwrap().push(until);
        pending().await
    }

    async fn fetch(&self, _: PeerMessage, until: Until) -> Result<(), NetworkError> {
        self.fetches.lock().unwrap().push(until);
        pending().await
    }

    fn admit(&self, _: Admission) {}

    fn connected(&self) -> usize {
        0
    }

    async fn close(&self) {}
}

/// A share fetched before the chain names the ciphertext has no end yet: the step that names it
/// gives the fetch under way its window's end, which the network reads between its reads. An end
/// already passed stops the fetch, and its window closes before the abort reaches it.
#[tokio::test]
async fn an_early_fetch_takes_the_end_its_ciphertext_brings() {
    use e3_protocol::{node::ChainFact, testing::*, Machine};
    for passed in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let (settings, parts, _peers) = parts(dir.path(), Chain::default()).await;
        let network = Arc::new(Stalled::default());
        let (mut effects, _done) = effects(settings, parts, network.clone(), NoAccount);
        let mut node = Node::new(address(ME));
        let members = vec![address(1), address(2), address(ME)];
        node.step(0, requested(10, e3(1)));
        node.step(0, finalized(11, e3(1), members.clone()));
        node.step(0, key_published(12, e3(1), members.clone(), members));
        let Input::Peer(message) = decryption_shares(e3(1), 1, 1) else {
            unreachable!("the fixture makes a peer's message")
        };
        let effect = node
            .step(0, Input::Announced(message))
            .into_iter()
            .find(|effect| matches!(effect, Effect::FetchBlobs(_)))
            .expect("the share's blobs are fetched");
        let owing = effect.owing();
        let key = EffectKey { seq: 1, index: 0 };
        assert!(effects
            .dispatch(&node, vec![Pending { key, effect }])
            .events
            .is_empty());
        let asked = async {
            while network.fetches.lock().unwrap().is_empty() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(10), asked)
            .await
            .expect("the fetch goes out");
        assert_eq!(network.fetch_windows(), [None]);

        let deadline = match passed {
            false => now() + 3600,
            true => now() - 1,
        };
        let ready = ChainFact::CiphertextReady {
            e3: e3(1),
            ciphertext: CIPHERTEXT_DATA,
            commitment: CIPHERTEXT_COMMITMENT,
            deadline,
        };
        node.step(0, chain(13, ready));
        let window = node.owed_until(&owing);
        assert!(window.is_some());
        match passed {
            false => {
                assert!(stopped(&mut effects, &node).is_empty());
                assert_eq!(network.fetch_windows(), [window]);
            }
            true => {
                assert_eq!(stopped(&mut effects, &node), [key]);
                assert_eq!(network.fetch_windows(), [Some(0)]);
            }
        }
    }
}

/// A decryption send still under way at the deadline ends at the first step from then: the
/// effect is done, and the window the network holds has closed, so no later attempt carries the
/// share past it.
#[tokio::test]
async fn a_decryption_send_that_never_finishes_ends_at_its_window() {
    use e3_protocol::testing::*;
    let dir = tempfile::tempdir().unwrap();
    let (settings, parts, _peers) = parts(dir.path(), Chain::default()).await;
    let deadline = now() + 2;
    let node = decrypting(deadline);
    let network = Arc::new(Stalled::default());
    let (mut effects, _done) = effects(settings, parts, network.clone(), NoAccount);
    let share = EffectKey { seq: 1, index: 0 };
    let pending = vec![Pending {
        key: share,
        effect: gossip(decryption_shares(e3(1), ME, ME)),
    }];
    assert!(effects.dispatch(&node, pending).events.is_empty());
    let sent = async {
        while network.sends.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), sent)
        .await
        .expect("the send starts");
    assert_eq!(network.send_windows(), [Some(deadline)]);
    assert!(
        stopped(&mut effects, &node).is_empty(),
        "owed until the deadline"
    );
    while now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(stopped(&mut effects, &node), [share]);
    assert_eq!(network.send_windows(), [Some(0)]);
}

/// Work a step ended stops before the step's new work starts, so no retry of it runs beside the
/// new work: a send past its deadline has its window closed by the time the same dispatch starts
/// another E3's fetch.
#[tokio::test]
async fn ended_work_stops_before_new_work_starts() {
    use e3_protocol::{
        node::{ChainFact, Fetch},
        testing::*,
        Machine,
    };
    let dir = tempfile::tempdir().unwrap();
    let blobs = CountingBlobs::default();
    let crypto = e3_jobs::crypto_configs();
    let (settings, parts, _peers) =
        parts_with(dir.path(), Chain::default(), blobs.clone(), crypto).await;
    let network = Arc::new(Stalled::default());
    let (mut effects, _done) = effects(settings, parts, network.clone(), NoAccount);
    let deadline = now() + 2;
    let mut node = decrypting(deadline);
    let members = vec![address(1), address(2), address(ME)];
    node.step(0, requested(14, e3(2)));
    node.step(0, finalized(15, e3(2), members.clone()));
    node.step(0, key_published(16, e3(2), members.clone(), members));
    let ready = ChainFact::CiphertextReady {
        e3: e3(2),
        ciphertext: CIPHERTEXT_DATA,
        commitment: CIPHERTEXT_COMMITMENT,
        deadline: deadline + 600,
    };
    node.step(0, chain(17, ready));
    let share = EffectKey { seq: 1, index: 0 };
    let send = Pending {
        key: share,
        effect: gossip(decryption_shares(e3(1), ME, ME)),
    };
    assert!(effects.dispatch(&node, vec![send]).events.is_empty());
    let sent = async {
        while network.sends.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), sent)
        .await
        .expect("the send starts");
    blobs.watch(network.sends.lock().unwrap()[0].clone());
    wait_until(deadline).await;
    let fetch = Pending {
        key: EffectKey { seq: 2, index: 0 },
        effect: Effect::Fetch(Fetch {
            e3: e3(2),
            data: CIPHERTEXT_DATA,
        }),
    };
    assert_eq!(effects.dispatch(&node, vec![fetch]).ended, [share]);
    assert_eq!(blobs.seen(), [Some(0)], "closed before the fetch started");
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
        node::{DutyCall, Stage, Submission, Transaction},
        testing::e3,
    };
    let dir = tempfile::tempdir().unwrap();
    let (settings, parts, _peers) = parts(dir.path(), Chain::default()).await;
    let (mut effects, _done) = effects(settings, parts, Arc::new(Counting::default()), NoAccount);
    let call = Effect::Submit(Submission {
        e3: e3(1),
        transaction: Transaction::MarkFailed(DutyCall {
            stage: Stage::Requested,
            deadline: 0,
        }),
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
    let done = effects
        .dispatch(&Node::new(Address::repeat_byte(1)), pending)
        .events;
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
    assert!(effects.dispatch(&node, pending).events.is_empty());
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

/// A store that counts the reads of an E3's data: a job that starts reads what it works on. Each
/// copy of it also reads the window it watches, as that stands at the copy: dispatch copies the
/// store as it starts a fetch.
#[derive(Default)]
struct CountingBlobs {
    blobs: MemoryBlobs,
    reads: Arc<AtomicUsize>,
    watched: Arc<std::sync::Mutex<Watched>>,
}

#[derive(Default)]
struct Watched {
    window: Option<Until>,
    seen: Vec<Option<UnixSecs>>,
}

impl Clone for CountingBlobs {
    fn clone(&self) -> Self {
        let mut watched = self.watched.lock().unwrap();
        if let Some(now) = watched.window.as_ref().map(|window| *window.borrow()) {
            watched.seen.push(now);
        }
        Self {
            blobs: self.blobs.clone(),
            reads: self.reads.clone(),
            watched: self.watched.clone(),
        }
    }
}

impl CountingBlobs {
    fn read(&self) {
        self.reads.fetch_add(1, Ordering::SeqCst);
    }

    /// Reads `window` at each copy from now on.
    fn watch(&self, window: Until) {
        self.watched.lock().unwrap().window = Some(window);
    }

    fn seen(&self) -> Vec<Option<UnixSecs>> {
        self.watched.lock().unwrap().seen.clone()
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
    let sends = {
        let journal = Journal::open(dir.path().join("journal.redb")).unwrap();
        let (mut engine, _) = Engine::open(journal, Node::new(address(ME)), 100).unwrap();
        let mut inputs = VecDeque::from([
            (requested(10, e3(1)), None),
            (finalized(11, e3(1), members), None),
            (key_made(e3(1), own_key(1)), None),
        ]);
        let mut sends = Vec::new();
        while let Some((input, answers)) = inputs.pop_front() {
            let (next, pending) = match answers {
                Some(key) => engine.answer(5, input, key).unwrap(),
                None => engine.apply(5, input).unwrap(),
            };
            engine = next;
            for Pending { key, effect } in pending {
                match effect {
                    Effect::Gossip(_) => sends.push(key),
                    Effect::Sign(signing) => inputs.push_back((sign(ME, &signing), Some(key))),
                    _ => engine.acknowledge(key).unwrap(),
                }
            }
        }
        assert_eq!(sends.len(), 1, "the fixture leaves the node's key to send");
        assert!(engine.machine().owes(&Owing::new(e3(1), Scope::Dkg)));
        let request = engine.machine().e3(&e3(1)).unwrap().params;
        settings.contracts.crypto_configs = CryptoConfigs::new([(
            request.param_set,
            request.committee_size,
            request.config,
            Protocol::SecretShared,
        )]);
        sends
    };
    leave_a_marker(dir.path());
    let (_, mut second, _peers) = parts(dir.path(), Chain::default()).await;
    second.operator = operator(ME);
    let published = second.network.0.clone();
    let stop = recovered(dir.path());
    run(settings, second, stop).await.unwrap();
    assert_eq!(published.load(Ordering::SeqCst), 0);
    let stored = Journal::read_existing(dir.path().join("journal.redb")).unwrap();
    assert!(
        stored.outbox.iter().all(|(key, _)| !sends.contains(key)),
        "the recovered send is ended"
    );
}

/// A check of a member's proof that no accusation needs ends when its verdict stops counting: a
/// restart past that time does not start it again, whether the stopped node committed the end or
/// the start's first tick does. The E3 runs under a configuration this release supports, so a
/// check that started would read the key it checks, as the same check still owed does.
#[tokio::test]
async fn a_recovered_check_past_its_deadline_does_not_run() {
    use e3_protocol::{
        dkg::DkgTiming,
        node::ChainFact,
        testing::{
            address, chain, e3, key_from, operator, params, ATTESTATION, COMMITTEE_DEADLINE,
            INTERFOLD, LIFECYCLE_DEADLINE, ME, REQUEST, TIMING,
        },
    };
    let live = DkgTiming {
        deadline: now() + 3600,
        window: 1000,
        finalized_block: 11,
    };
    for (ended_before_the_stop, timing) in [(false, TIMING), (true, TIMING), (false, live)] {
        let owed = timing == live;
        let dir = tempfile::tempdir().unwrap();
        let params = supported(params(e3_committee::CiphernodesCommitteeSize::Minimum));
        let members = vec![address(1), address(2), address(ME)];
        let check = {
            let journal = Journal::open(dir.path().join("journal.redb")).unwrap();
            let (mut engine, _) = Engine::open(journal, Node::new(address(ME)), 100).unwrap();
            let request = ChainFact::E3Requested {
                e3: e3(1),
                params,
                interfold: INTERFOLD,
                attestation: ATTESTATION,
                request: REQUEST,
                committee_deadline: COMMITTEE_DEADLINE,
                seed: None,
                lifecycle_deadline: LIFECYCLE_DEADLINE,
            };
            let finalized = ChainFact::CommitteeFinalized {
                e3: e3(1),
                members,
                dkg: timing,
            };
            let mut checks = Vec::new();
            for input in [chain(10, request), chain(11, finalized), key_from(e3(1), 1)] {
                let (next, pending) = engine.apply(5, input).unwrap();
                engine = next;
                for Pending { key, effect } in pending {
                    match effect {
                        Effect::Run(job) if job.work.check().is_some() => {
                            checks.push((key, Effect::Run(job).owing()))
                        }
                        _ => engine.acknowledge(key).unwrap(),
                    }
                }
            }
            assert_eq!(checks.len(), 1, "the fixture leaves the key's check to run");
            if ended_before_the_stop {
                let (next, _) = engine.apply(TIMING.key_cutoff(), Input::Tick).unwrap();
                engine = next;
                assert!(!engine.machine().owes(&checks[0].1));
            }
            checks[0].0
        };
        leave_a_marker(dir.path());
        let blobs = CountingBlobs::default();
        // The chain is read late, as after a long stop: the first ticks come before recovery.
        let late = Chain {
            listed_failures: 3,
            ..Chain::default()
        };
        let (settings, mut second, _peers) =
            parts_with(dir.path(), late, blobs.clone(), configs(&params)).await;
        second.operator = operator(ME);
        let (reads, path) = (blobs.reads.clone(), dir.path().to_path_buf());
        let stop = async move {
            match owed {
                true => {
                    let read = async {
                        while reads.load(Ordering::SeqCst) == 0 {
                            tokio::time::sleep(Duration::from_millis(10)).await;
                        }
                    };
                    tokio::time::timeout(Duration::from_secs(60), read)
                        .await
                        .expect("the owed check starts and reads the key");
                }
                false => recovered(&path).await,
            }
        };
        run(settings, second, stop).await.unwrap();
        let read = blobs.reads.load(Ordering::SeqCst);
        assert_eq!(
            read > 0,
            owed,
            "{read} reads (owed: {owed}, ended before the stop: {ended_before_the_stop})"
        );
        if !owed {
            let stored = Journal::read_existing(dir.path().join("journal.redb")).unwrap();
            assert!(
                stored.outbox.iter().all(|(key, _)| *key != check),
                "the recovered check is ended (ended before the stop: {ended_before_the_stop})"
            );
        }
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
    leave_a_marker(dir.path());
    let (_, mut second, _peers) = parts(dir.path(), Chain::default()).await;
    second.operator = signer;
    let stop = recovered(dir.path());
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
