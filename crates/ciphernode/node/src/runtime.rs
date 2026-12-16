// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

use crate::{
    effects::{self, Dispatched, EffectParts, Effects},
    heartbeat::Heartbeat,
    notes::NoteFeed,
    status::{self, Board},
};
use alloy_primitives::Address;
use alloy_signer_local::PrivateKeySigner;
use e3_blobs::BlobStore;
use e3_chain::{Account, Contracts, ReadError, Reader, Rpc, RpcError, Writer};
use e3_data_availability::DataAvailabilityReader;
use e3_engine::{EffectKey, Engine, Pending};
use e3_jobs::JobRunner;
use e3_journal::Journal;
use e3_p2p::{Inbox, Network};
use e3_protocol::{
    node::{Admission, Classified, CryptoConfigs, Effect, Input, Node, Owing, Scope},
    E3Id, UnixSecs,
};
use e3_utils::limited::Limited;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    convert::Infallible,
    future::Future,
    path::PathBuf,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{sync::mpsc, task::JoinSet, time::Instant};
use tracing::{debug, info, warn};

/// How long a failed chain read waits before it runs again.
const RETRY_AFTER: Duration = Duration::from_secs(30);

/// The bonding registry's owner capacity windows start at multiples of this from Unix time zero.
const CAPACITY_WINDOW: UnixSecs = 30 * 24 * 60 * 60;
/// The first refresh waits this long after a start, so a node that restarts in a loop does not
/// refresh at each start.
const FIRST_REFRESH: Duration = Duration::from_secs(10 * 60);
/// A refresh waits this long past a window's start, so the chain's block time is past it too.
const REFRESH_MARGIN: UnixSecs = 60;
const REFRESH_AGAIN: UnixSecs = 60 * 60;
/// A log line about messages the node dropped comes at most this often.
const REFUSED_LOG: Duration = Duration::from_secs(60);
/// How often the status page's picture of the node is brought up to date.
const BOARD_UPDATE: Duration = Duration::from_secs(5);
/// How long a stop waits for cancelled jobs: `bb` ends within a poll, and Rust work that cannot stop
/// midway is not worth holding a shutdown for.
const JOB_STOP_LIMIT: Duration = Duration::from_secs(5);
/// How often the account looks for nonces whose calls no one sends any more.
const FREE_NONCES_EVERY: Duration = Duration::from_secs(60);

/// The node's settings from its operator.
#[derive(Clone, Debug)]
pub struct Settings {
    pub contracts: Contracts,
    /// Where a node with an empty journal starts reading: the contracts' deployment block.
    pub start_block: u64,
    pub confirmations: u64,
    pub max_log_range: u64,
    pub poll_interval: Duration,
    /// How long the reader may go without a successful read before it has first caught up.
    pub startup_timeout: Duration,
    pub snapshot_every: u64,
    /// The node takes no new E3, so it can stop for an upgrade once the E3s it runs end.
    pub drain: bool,
    /// Where the read-only status page is served, if anywhere.
    pub status_port: Option<u16>,
    /// Jobs that hold a thread at once; the others wait without one.
    pub job_slots: usize,
    /// Jobs that make proofs at once.
    pub proof_slots: usize,
}

/// What the node talks to.
pub struct Parts<R, A, N, B> {
    pub operator: PrivateKeySigner,
    pub journal: Journal,
    pub blobs: B,
    pub jobs: JobRunner<B>,
    /// The chain node the reader asks.
    pub rpc: R,
    /// The operator's account that the writer sends from.
    pub account: A,
    pub network: N,
    /// Peer messages from the network, read one at a time when the node is ready for one.
    pub inbox: Inbox,
    pub availability: Arc<dyn DataAvailabilityReader>,
    pub heartbeat: Heartbeat,
    pub notes: NoteFeed,
    /// Where `notes` keeps its feed, which the status page reads.
    pub notes_dir: PathBuf,
}

#[derive(Debug, thiserror::Error)]
pub enum NodeError {
    #[error("journal: {0}")]
    Engine(#[from] e3_engine::Error),
    #[error("chain logs: {0}")]
    Chain(#[from] e3_chain::DecodeError),
    #[error("the inputs of the node stopped")]
    Stopped,
    #[error("{0} stopped unexpectedly")]
    TaskEnded(&'static str),
    #[error("{0} panicked: {1}")]
    TaskPanicked(&'static str, String),
    #[error(
        "no read of the chain succeeded for {waited:?} before the node first caught up: {failure}"
    )]
    ChainSilent { waited: Duration, failure: String },
    #[error(
        "the ciphernode registry lists {listed} operators at block {block}, and this node read \
         {read} from its logs, which start at block {start_block}. Its history is incomplete: set \
         each contract's deploy_block to the block it was deployed in, then run `interfold node \
         reset-data`"
    )]
    MissedRegistrations {
        listed: u64,
        block: u64,
        read: u64,
        start_block: u64,
    },
    #[error(
        "E3 {e3} has not ended, or still has work, under a crypto configuration that this release \
         does not run. Run the release that runs it until it reads the E3's end, then upgrade"
    )]
    RetiredProfile { e3: E3Id },
}

/// What the chain says when the reader first catches up.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Listed {
    block: u64,
    operators: u64,
}

pub(crate) enum Event {
    /// A chain fact or a peer message.
    Input(Input),
    /// The result of one of the node's effects: applied, then the effect is done.
    Result(EffectKey, Input),
    /// An effect that finished without a result.
    Done(EffectKey),
    /// The reader has read every confirmed block for the first time since the start.
    CaughtUp(Listed),
}

/// Runs the node until `stop` completes, or until its inputs, its journal, its chain logs or one
/// of its essential tasks fail.
pub async fn run<R, A, N, B>(
    settings: Settings,
    parts: Parts<R, A, N, B>,
    stop: impl Future<Output = ()>,
) -> Result<(), NodeError>
where
    R: Rpc + Clone + Send + Sync + 'static,
    A: Account + Send + Sync + 'static,
    N: Network,
    B: BlobStore,
{
    let genesis_operator = parts.operator.address();
    let genesis = Node::new(genesis_operator);
    let (mut engine, recovered) = Engine::open(parts.journal, genesis, settings.snapshot_every)?;
    if let Some(e3) = retired_profile(engine.machine(), &settings.contracts.crypto_configs) {
        return Err(NodeError::RetiredProfile { e3 });
    }
    let mut start = Start::new();
    let recovered = start.pass(recovered);
    sweep(&parts.blobs, engine.machine());
    let mut admitted = engine.machine().admission();
    parts.network.admit(admitted.clone());
    let (chain_id, start_block) = (settings.contracts.chain_id, settings.start_block);
    let from = engine
        .machine()
        .applied(chain_id)
        .map_or(settings.start_block, |at| at.block);
    let (events, mut receiver) = mpsc::channel(1_024);
    let mut contracts = settings.contracts.clone();
    let machine = engine.machine();
    contracts
        .randomness
        .extend(machine.randomness_providers(chain_id));
    contracts
        .slashing
        .extend(machine.slashing_managers(chain_id));
    let reader = Reader::new(
        parts.rpc.clone(),
        contracts,
        settings.confirmations,
        settings.max_log_range,
        from,
        settings.poll_interval,
    );
    let board = Board::new(genesis_operator, chain_id);
    let _status = settings.status_port.map(|port| {
        let serving = status::serve(port, board.clone(), parts.notes_dir.clone());
        AbortOnDrop(tokio::spawn(serving))
    });
    let mut essential: JoinSet<NodeError> = JoinSet::new();
    let (heartbeat, poll, sender) = (parts.heartbeat, settings.poll_interval, events.clone());
    let startup_timeout = settings.startup_timeout;
    essential.spawn(read_chain(
        reader,
        heartbeat,
        board.clone(),
        sender,
        poll,
        startup_timeout,
    ));
    let writer = Arc::new(Writer::new(
        parts.account,
        parts.blobs.clone(),
        settings.contracts,
    ));
    let (refresher, operator) = (writer.clone(), parts.operator.address());
    let keeper = writer.clone();
    essential.spawn(async move {
        refresh_each_window(refresher, operator).await;
        NodeError::TaskEnded("the operator refresh")
    });
    let mut effects = Effects::new(EffectParts {
        rpc: Arc::new(parts.rpc),
        operator: parts.operator,
        blobs: parts.blobs,
        jobs: Arc::new(parts.jobs),
        writer,
        network: Arc::new(parts.network),
        availability: parts.availability,
        events,
        notes: parts.notes,
        job_slots: settings.job_slots,
        proof_slots: settings.proof_slots,
    });
    let mut queue: VecDeque<Event> = VecDeque::new();
    let inbox = parts.inbox;
    let refused = Limited::new(REFUSED_LOG);
    let hold_full = Limited::new(REFUSED_LOG);
    let mut board_update = tokio::time::interval(BOARD_UPDATE);
    tokio::pin!(stop);
    let drain = settings.drain;
    let outcome = async {
        // The chain may have moved on while the node was down: until the reader catches up, no
        // deadline pass runs. Draining starts at once. Taking E3s again waits for the first
        // catch-up, so ranking reads the chain as it is now. All go through the queue, so each step
        // ends as every step does.
        if !engine.machine().behind() {
            queue.push_back(Event::Input(Input::Behind));
        }
        if drain && !engine.machine().draining() {
            queue.push_back(Event::Input(Input::Drain(true)));
        }
        for key in start.judge(engine.machine()) {
            engine.acknowledge(key)?;
        }
        queue.extend(dispatch(&mut engine, &mut effects, recovered)?);
        let mut drained = false;
        loop {
            let machine = engine.machine();
            if machine.drained() && !drained {
                info!(
                    held = machine.held().count(),
                    "draining, and no E3 runs: the node can stop for an upgrade; ended E3s it \
                     still holds wait for settlement or governance's release"
                );
            }
            drained = machine.drained();
            let behind = machine.behind();
            let event = match queue.pop_front() {
                Some(event) => event,
                None => tokio::select! {
                    event = next_event(&mut receiver, engine.next_deadline()) => event?,
                    // A peer's message waits in the inbox while the node is behind the chain, but
                    // a network that stopped ends the node then too.
                    () = inbox.closed(), if behind => {
                        return Err(NodeError::TaskEnded("the network"));
                    }
                    message = inbox.next(), if !behind => {
                        let Some(message) = message else {
                            return Err(NodeError::TaskEnded("the network"));
                        };
                        match engine.machine().classify(now(), &message) {
                            Classified::Drop => {
                                if let Some(held_back) = refused.pass() {
                                    debug!(e3 = %message.e3, held_back, "a peer's message is of no use");
                                }
                                continue;
                            }
                            Classified::Full => {
                                if let Some(held_back) = hold_full.pass() {
                                    warn!(
                                        e3 = %message.e3, sender = %message.sender, held_back,
                                        "no room to hold a peer's message; its re-send brings it again"
                                    );
                                }
                                continue;
                            }
                            _ => Event::Input(Input::Announced(message)),
                        }
                    }
                    _ = board_update.tick() => {
                        board.machine(engine.machine());
                        board.peers(effects.network.connected());
                        continue;
                    }
                    ended = essential.join_next() => return Err(ended_task(ended)),
                    () = &mut stop => return Ok(engine),
                },
            };
            let Some(event) = start.defer(event) else {
                for key in start.judge(engine.machine()) {
                    engine.acknowledge(key)?;
                }
                continue;
            };
            let (input, answers) = match event {
                Event::Input(input) => (input, None),
                Event::Result(key, input) => (input, Some(key)),
                Event::Done(key) => {
                    engine.acknowledge(key)?;
                    continue;
                }
                Event::CaughtUp(listed) => {
                    // The node's operators come from logs, so the chain shows whether it read them
                    // all.
                    let read = engine.machine().listed(chain_id);
                    if read != listed.operators {
                        return Err(NodeError::MissedRegistrations {
                            listed: listed.operators,
                            block: listed.block,
                            read,
                            start_block,
                        });
                    }
                    if start.complete() {
                        continue;
                    }
                    // Deadlines that passed while the node was down pass now, after every chain
                    // fact, and end their work first: a decryption share committed before a crash
                    // does not go out after its window. The step's publications join the held
                    // ones, so each message goes once.
                    let working = working_e3s(engine.machine());
                    let (next, pending) = engine.apply(now(), Input::CaughtUp)?;
                    engine = next;
                    let pending = start.pass(pending);
                    queue.extend(after_step(
                        &mut engine,
                        &mut effects,
                        &mut admitted,
                        working,
                        pending,
                    )?);
                    for key in start.judge(engine.machine()) {
                        engine.acknowledge(key)?;
                    }
                    let (publications, results) = start.finish();
                    queue.extend(dispatch(&mut engine, &mut effects, publications)?);
                    queue.extend(results);
                    if !drain && engine.machine().draining() {
                        queue.push_back(Event::Input(Input::Drain(false)));
                    }
                    // The recovered calls go out again from here, so a call no one sends now is one
                    // the node no longer owes.
                    let keeper = keeper.clone();
                    essential.spawn(async move {
                        match free_abandoned_nonces(|| keeper.free_abandoned()).await {}
                    });
                    continue;
                }
            };
            debug!(input = %brief(&input), "applying");
            let working = working_e3s(engine.machine());
            // The answer to an effect and the end of that effect are one commit, so a crash
            // cannot leave an answered effect to run again.
            let (next, pending) = match answers {
                Some(key) => engine.answer(now(), input, key)?,
                None => engine.apply(now(), input)?,
            };
            engine = next;
            let pending = start.pass(pending);
            queue.extend(after_step(
                &mut engine,
                &mut effects,
                &mut admitted,
                working,
                pending,
            )?);
            for key in start.judge(engine.machine()) {
                engine.acknowledge(key)?;
            }
        }
    }
    .await;
    // Producers first, so nothing new starts while the work stops. What did not finish stays in
    // the outbox for the next start. The peers hear last, on every way out.
    essential.abort_all();
    effects.stop_all();
    effects.stopped(JOB_STOP_LIMIT).await;
    effects.network.close().await;
    // A clean stop leaves the state in one snapshot beside the outbox, which is all a later release
    // has to read.
    outcome?.checkpoint()?;
    Ok(())
}

/// The node's start, until the reader first catches up. The chain may have moved on while the node
/// was down, so until the node has read it to the head the machine is behind (see
/// [`Input::Behind`]): chain facts apply and no deadline pass runs. A peer's message waits in the
/// inbox and the result of the node's work waits here while the work is owed, so no decision
/// rests on chain facts the node has not read yet. An eligibility answer goes to the machine on
/// arrival, which keeps it for the catch-up. Work itself runs at once, so a slow start does not eat the time the
/// node has for it. What speaks for the node waits too, judged at every step, so only what is
/// still owed goes, each message once.
struct Start(Option<Waiting>);

#[derive(Default)]
struct Waiting {
    publications: Vec<Pending<Effect>>,
    /// What each effect started during the start serves, for the result it brings.
    started: BTreeMap<EffectKey, Owing>,
    results: Vec<Deferred>,
}

/// A result of the node's work, with what its effect served; none once the start found that work
/// ended, as when it stopped with its result already on the way.
struct Deferred {
    key: EffectKey,
    owing: Option<Owing>,
    input: Input,
}

impl Start {
    fn new() -> Self {
        Self(Some(Waiting::default()))
    }

    fn complete(&self) -> bool {
        self.0.is_none()
    }

    /// The effects that go now: all of them once the start is complete.
    fn pass(&mut self, pending: Vec<Pending<Effect>>) -> Vec<Pending<Effect>> {
        let Some(waiting) = &mut self.0 else {
            return pending;
        };
        let (speak, now): (Vec<_>, Vec<_>) = pending
            .into_iter()
            .partition(|pending| speaks(&pending.effect));
        waiting.publications.extend(speak);
        let started = now
            .iter()
            .map(|pending| (pending.key, pending.effect.owing()));
        waiting.started.extend(started);
        now
    }

    /// The event to apply now: a work result waits until the start is complete.
    fn defer(&mut self, event: Event) -> Option<Event> {
        let Some(waiting) = &mut self.0 else {
            return Some(event);
        };
        match event {
            Event::Result(_, Input::Eligibility(_)) => Some(event),
            Event::Result(key, input) => {
                let owing = waiting.started.remove(&key);
                waiting.results.push(Deferred { key, owing, input });
                None
            }
            Event::Done(key) => {
                waiting.started.remove(&key);
                Some(event)
            }
            event => Some(event),
        }
    }

    /// Ends what waits here that the machine no longer owes: held publications, a re-send of a
    /// message already held, and results of work whose E3 or purpose ended. Returns their keys:
    /// those effects are done. What the started effects serve goes with them.
    fn judge(&mut self, machine: &Node) -> Vec<EffectKey> {
        let Some(waiting) = &mut self.0 else {
            return Vec::new();
        };
        let (mut done, mut messages) = (Vec::new(), BTreeSet::new());
        waiting.publications.retain(|Pending { key, effect }| {
            let keep = effects::owed_now(machine, &effect.owing())
                && match effect {
                    Effect::Gossip(message) => messages.insert(message.id()),
                    _ => true,
                };
            if !keep {
                done.push(*key);
            }
            keep
        });
        waiting.results.retain(|Deferred { key, owing, .. }| {
            let keep = owing
                .as_ref()
                .is_some_and(|owing| effects::owed_now(machine, owing));
            if !keep {
                done.push(*key);
            }
            keep
        });
        waiting
            .started
            .retain(|_, owing| effects::owed_now(machine, owing));
        done
    }

    /// Completes the start: what waited for it, in the order it came.
    fn finish(&mut self) -> (Vec<Pending<Effect>>, Vec<Event>) {
        let waiting = self.0.take().unwrap_or_default();
        let results = waiting.results.into_iter();
        let results = results.map(|Deferred { key, input, .. }| Event::Result(key, input));
        (waiting.publications, results.collect())
    }
}

/// Whether `effect` speaks for the node: a signature, a message to the peers, or a call to the
/// chain.
fn speaks(effect: &Effect) -> bool {
    matches!(
        effect,
        Effect::Sign(_) | Effect::Gossip(_) | Effect::Submit(_)
    )
}

fn working_e3s(machine: &Node) -> BTreeSet<E3Id> {
    machine.working().copied().collect()
}

/// What a committed step changes outside the machine, whatever its input: the peers the node
/// admits, the effects the step made, the work it ended, and the files of E3s that stopped working
/// (`working` is the set from before the step). Returns the events of effects that finished at once.
fn after_step<R, A, N, B>(
    engine: &mut Engine<Node, Journal>,
    effects: &mut Effects<R, A, N, B>,
    admitted: &mut Admission,
    working: BTreeSet<E3Id>,
    pending: Vec<Pending<Effect>>,
) -> Result<Vec<Event>, NodeError>
where
    R: Rpc + Send + Sync + 'static,
    A: Account + Send + Sync + 'static,
    N: Network,
    B: BlobStore,
{
    // Before the step's effects go out: a peer can ask for what they announce at once.
    let admission = engine.machine().admission();
    if admission != *admitted {
        effects.network.admit(admission.clone());
        *admitted = admission;
    }
    let events = dispatch(engine, effects, pending)?;
    let still = working_e3s(engine.machine());
    for e3 in working.difference(&still) {
        if let Err(error) = effects.blobs.close(*e3) {
            warn!(%e3, %error, "deleting the blobs of ended work failed");
        }
        if let Err(error) = effects.jobs.close(*e3) {
            warn!(%e3, %error, "deleting the proving files of ended work failed");
        }
    }
    Ok(events)
}

/// Starts `pending` and journals the work it stopped as done. Returns the events of the effects
/// that finished at once.
fn dispatch<R, A, N, B>(
    engine: &mut Engine<Node, Journal>,
    effects: &mut Effects<R, A, N, B>,
    pending: Vec<Pending<Effect>>,
) -> Result<Vec<Event>, NodeError>
where
    R: Rpc + Send + Sync + 'static,
    A: Account + Send + Sync + 'static,
    N: Network,
    B: BlobStore,
{
    let Dispatched { ended, events } = effects.dispatch(engine.machine(), pending);
    for key in ended {
        engine.acknowledge(key)?;
    }
    Ok(events)
}

/// The first E3 under a crypto configuration this release does not run that has not ended, or that
/// still has crypto or accusation work after its end. Even a request the node only watches can give
/// it a ticket, and then jobs that could not run here; a profile retires only once all its E3s have
/// ended. Settling a failed E3 is a chain call, which needs no profile.
fn retired_profile(machine: &Node, configs: &CryptoConfigs) -> Option<E3Id> {
    machine.held().copied().find(|e3| {
        machine.e3(e3).is_some_and(|state| {
            let owed = machine.owes(&Owing::new(*e3, Scope::Live)) || state.has_work();
            owed && !configs.admits(&state.params)
        })
    })
}

/// An essential task ended while the node runs: the process should end, so its supervisor can
/// restart it, rather than run on without the task.
fn ended_task(ended: Option<Result<NodeError, tokio::task::JoinError>>) -> NodeError {
    match ended {
        Some(Ok(reason)) => reason,
        Some(Err(error)) => NodeError::TaskPanicked("an essential task", error.to_string()),
        None => NodeError::Stopped,
    }
}

/// Looks for nonces whose calls no one sends any more, once a minute, for good. The account frees
/// a nonce on the second look that finds it so.
pub(crate) async fn free_abandoned_nonces<F, Fut>(free: F) -> Infallible
where
    F: Fn() -> Fut,
    Fut: Future<Output = Result<(), RpcError>>,
{
    // The first look comes a minute in, when work dispatched at the start drives its calls.
    let first = tokio::time::Instant::now() + FREE_NONCES_EVERY;
    let mut every = tokio::time::interval_at(first, FREE_NONCES_EVERY);
    loop {
        every.tick().await;
        if let Err(error) = free().await {
            warn!(%error, "looking for abandoned nonces failed");
        }
    }
}

/// Refreshes the operator in each owner capacity window, right after it starts. The node does so
/// whatever the identity policy: the chain offers no view of the policy, and a refresh is a call a
/// month. A refresh counts for the window of its block, which can be the window before when it
/// lands near a window's start, so the node refreshes again an hour in.
async fn refresh_each_window<A, B>(writer: Arc<Writer<A, B>>, operator: Address)
where
    A: Account + Send + Sync + 'static,
    B: BlobStore,
{
    tokio::time::sleep(FIRST_REFRESH).await;
    loop {
        let window = now() / CAPACITY_WINDOW;
        writer.refresh_operator(operator).await;
        let again = window * CAPACITY_WINDOW + REFRESH_AGAIN;
        if now() < again {
            sleep_until(again).await;
            writer.refresh_operator(operator).await;
        }
        sleep_until((window + 1) * CAPACITY_WINDOW + REFRESH_MARGIN).await;
    }
}

async fn sleep_until(at: UnixSecs) {
    tokio::time::sleep(Duration::from_secs(at.saturating_sub(now()))).await;
}

/// Deletes the blobs of the E3s whose work `machine` no longer holds, at a start: the node closes
/// each E3 whose work ends while it runs.
fn sweep(blobs: &impl BlobStore, machine: &Node) {
    let working = |e3: &E3Id| machine.e3(e3).is_some_and(|state| state.has_work());
    if let Err(error) = blobs.retain(working) {
        warn!(%error, "deleting the blobs of ended work failed");
    }
}

/// Stops a task when the node stops.
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The next event, or a tick at the machine's next deadline.
async fn next_event(
    receiver: &mut mpsc::Receiver<Event>,
    deadline: Option<UnixSecs>,
) -> Result<Event, NodeError> {
    let wait = deadline.map(|at| until(at, SystemTime::now()));
    tokio::select! {
        event = receiver.recv() => event.ok_or(NodeError::Stopped),
        _ = sleep(wait) => Ok(Event::Input(Input::Tick)),
    }
}

/// The wait from `now` to the start of second `at`, when the machine's clock reaches it: a wait in
/// whole seconds from `now`'s second would wake up to a second late, and a job could start a retry
/// its check no longer waits for.
fn until(at: UnixSecs, now: SystemTime) -> Duration {
    (UNIX_EPOCH + Duration::from_secs(at))
        .duration_since(now)
        .unwrap_or_default()
}

async fn sleep(wait: Option<Duration>) {
    match wait {
        Some(wait) => tokio::time::sleep(wait).await,
        None => std::future::pending().await,
    }
}

/// The start of a value's debug form, for logs.
pub(crate) fn brief(value: &impl std::fmt::Debug) -> String {
    let mut text = format!("{value:?}");
    if let Some((cut, _)) = text.char_indices().nth(200) {
        text.truncate(cut);
        text.push('…');
    }
    text
}

pub(crate) fn now() -> UnixSecs {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("the clock is after 1970")
        .as_secs()
}

/// How far a start has come, and how long the chain node may still take.
#[derive(Clone, Copy)]
enum Startup {
    /// Reading the history, last with progress at this time: a long catch-up that keeps reading
    /// is fine. Only a poll that read further is progress: a chain node that answers but never
    /// confirms the block the node needs holds the start up as one that does not answer.
    CatchingUp(Instant),
    /// At the head for the first time, with the registry's count due by this time. Later polls do
    /// not move it, or a count that fails, or a reader that keeps falling behind the head, would
    /// hold up what the node publishes for good.
    Counting(Instant),
    Complete,
}

impl Startup {
    /// How long the start went without what it needs, once that is past `limit`.
    fn overdue(self, limit: Duration) -> Option<Duration> {
        match self {
            Startup::CatchingUp(read) => Some(read.elapsed()).filter(|waited| *waited >= limit),
            Startup::Counting(by) => (Instant::now() >= by).then_some(limit),
            Startup::Complete => None,
        }
    }
}

/// Reads the chain for as long as the node runs. Until its start is complete, a chain node that
/// stops answering ends the process for its supervisor: this one may never serve what the node
/// needs. After it the reader waits out any outage.
async fn read_chain<R: Rpc>(
    mut reader: Reader<R>,
    mut heartbeat: Heartbeat,
    board: Board,
    events: mpsc::Sender<Event>,
    poll: Duration,
    startup_timeout: Duration,
) -> NodeError {
    let mut startup = Startup::CatchingUp(Instant::now());
    let mut read_to = reader.read_to();
    loop {
        let read = reader.poll().await;
        if read.is_ok() {
            heartbeat.beat(now(), reader.head(), reader.read_to());
            board.chain_read(reader.head(), reader.read_to());
            if let Startup::CatchingUp(since) = startup {
                startup = if reader.caught_up() {
                    Startup::Counting(Instant::now() + startup_timeout)
                } else if reader.read_to() > read_to {
                    Startup::CatchingUp(Instant::now())
                } else {
                    Startup::CatchingUp(since)
                };
            }
            read_to = reader.read_to();
        }
        match read {
            Ok(facts) => {
                for fact in facts {
                    if events.send(Event::Input(Input::Chain(fact))).await.is_err() {
                        return NodeError::Stopped;
                    }
                }
                if let Startup::CatchingUp(_) = startup {
                    if let Some(waited) = startup.overdue(startup_timeout) {
                        let failure = "the chain node's confirmed head stays behind the \
                                       blocks the node needs"
                            .to_string();
                        return NodeError::ChainSilent { waited, failure };
                    }
                }
                if let Startup::Counting(_) = startup {
                    // After this poll's facts and before the next poll's, so the node compares
                    // the count with exactly the logs up to this block. A reader that fell behind
                    // the head again reads on first.
                    if !reader.caught_up() {
                        if let Some(waited) = startup.overdue(startup_timeout) {
                            let failure = "the registry's operator count: the reader fell behind \
                                           the chain's head before it came"
                                .to_string();
                            return NodeError::ChainSilent { waited, failure };
                        }
                        reader.wait().await;
                        continue;
                    }
                    match reader.listed().await {
                        Ok(operators) => {
                            startup = Startup::Complete;
                            let block = reader.read_to();
                            let caught_up = Event::CaughtUp(Listed { block, operators });
                            if events.send(caught_up).await.is_err() {
                                return NodeError::Stopped;
                            }
                        }
                        Err(failure) => {
                            warn!(
                                %failure,
                                "reading the registry's operator count failed; trying again"
                            );
                            if let Some(waited) = startup.overdue(startup_timeout) {
                                let failure = format!("the registry's operator count: {failure}");
                                return NodeError::ChainSilent { waited, failure };
                            }
                        }
                    }
                }
                reader.wait().await;
            }
            Err(ReadError::Rpc(failure)) => {
                warn!(%failure, "reading the chain failed; trying again");
                if let Some(waited) = startup.overdue(startup_timeout) {
                    let failure = failure.to_string();
                    return NodeError::ChainSilent { waited, failure };
                }
                tokio::time::sleep(poll.max(RETRY_AFTER)).await;
            }
            Err(ReadError::Decode(failure)) => return failure.into(),
        }
    }
}

#[cfg(test)]
mod tests;
