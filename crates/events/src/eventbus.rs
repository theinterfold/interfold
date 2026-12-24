// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

use crate::event_admission::{record_failure, EventReceipt};
use crate::traits::Event;
use crate::{EventBusBarrier, EventType};
use actix::prelude::*;
use e3_utils::{colorize, Color, MAILBOX_LIMIT, MAILBOX_LIMIT_LARGE};
use futures_util::future::join_all;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::hash::Hash;
use std::marker::PhantomData;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::sync::mpsc;

//////////////////////////////////////////////////////////////////////////////
// Configuration
//////////////////////////////////////////////////////////////////////////////

/// Configuration for EventBus behavior
pub struct EventBusConfig {
    pub deduplicate: bool,
}

impl Default for EventBusConfig {
    fn default() -> Self {
        Self { deduplicate: true }
    }
}

/// Number of recently observed event IDs retained for exact deduplication.
///
/// This bounds memory while retaining a large replay window. Once full, IDs are
/// evicted in first-observed order and a later occurrence is accepted again.
const DEFAULT_DEDUP_CAPACITY: usize = 250_000;

/// Actor handlers are expected to hand long-running work to child futures. A
/// full mailbox that cannot accept one event within this window is unhealthy;
/// replay fails closed instead of hanging startup forever.
const FANOUT_ACCEPT_TIMEOUT: Duration = Duration::from_secs(30);

// Only the prefix before snapshot admission can safely be left for journal replay.
// Share one grace period across that queue, reserving time for shutdown handlers and flushes.
const PROJECTION_DRAIN_GRACE: Duration = Duration::from_secs(5);
type Drain = tokio::sync::watch::Receiver<Option<tokio::time::Instant>>;

/// Maximum time for actor shutdown, event flushing, and store flushing.
///
/// The deadline covers queued work too. Multiple slow acknowledgements can exhaust it even
/// when each individual stage succeeds. The caller must report a failed drain in that case.
pub const NODE_SHUTDOWN_DEADLINE: Duration =
    Duration::from_secs(FANOUT_ACCEPT_TIMEOUT.as_secs() + 30);
const _: () = assert!(
    NODE_SHUTDOWN_DEADLINE.as_secs() > FANOUT_ACCEPT_TIMEOUT.as_secs(),
    "shutdown must leave time to flush after a fanout timeout"
);

/// A bounded, exact FIFO set.
///
/// `HashSet` uses equality to resolve hash collisions, so two distinct event IDs
/// can never be treated as duplicates solely because they share a hash. Duplicate
/// observations do not refresh an ID's position, keeping eviction deterministic
/// and preventing duplicate traffic from growing the queue.
struct ExactDedup<I> {
    capacity: usize,
    ids: HashSet<I>,
    insertion_order: VecDeque<I>,
}

impl<I> ExactDedup<I>
where
    I: Clone + Eq + Hash,
{
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            ids: HashSet::new(),
            insertion_order: VecDeque::new(),
        }
    }

    fn contains(&self, id: &I) -> bool {
        self.ids.contains(id)
    }

    fn insert(&mut self, id: I) {
        if self.capacity == 0 || self.ids.contains(&id) {
            return;
        }

        if self.ids.len() == self.capacity {
            let removed = self
                .insertion_order
                .pop_front()
                .is_some_and(|oldest| self.ids.remove(&oldest));
            if !removed {
                tracing::error!("exact dedup state diverged; resetting the bounded window");
                self.ids.clear();
                self.insertion_order.clear();
            }
        }

        if self.ids.insert(id.clone()) {
            self.insertion_order.push_back(id);
        }
    }
}

//////////////////////////////////////////////////////////////////////////////
// EventBus Implementation
//////////////////////////////////////////////////////////////////////////////
/// Central EventBus for each node. Actors publish events to this bus by sending it InterfoldEvents.
/// All events sent to this bus are assumed to be published over the network via pubsub.
/// Other actors such as the NetEventTranslator and Evm actor connect to outside services and control which events
/// actually get published as well as ensure that local events are not rebroadcast locally after
/// being published.
pub struct EventBus<E: Event> {
    config: EventBusConfig,
    ids: ExactDedup<E::Id>,
    pre_fanout: Vec<SubscribePreFanout<E>>,
    listeners: HashMap<String, Vec<Recipient<E>>>,
}

impl<E: Event> Actor for EventBus<E> {
    type Context = Context<Self>;
    fn started(&mut self, ctx: &mut Self::Context) {
        ctx.set_mailbox_capacity(MAILBOX_LIMIT_LARGE)
    }
}

impl<E: Event> EventBus<E> {
    pub fn new(config: EventBusConfig) -> Self {
        Self::with_dedup_capacity(config, DEFAULT_DEDUP_CAPACITY)
    }

    fn with_dedup_capacity(config: EventBusConfig, dedup_capacity: usize) -> Self {
        EventBus {
            config,
            pre_fanout: Vec::new(),
            listeners: HashMap::new(),
            ids: ExactDedup::new(dedup_capacity),
        }
    }

    pub fn history(source: &Addr<EventBus<E>>) -> Addr<HistoryCollector<E>> {
        let addr = HistoryCollector::<E>::new().start();
        source.do_send(Subscribe::new(EventType::All, addr.clone().recipient()));
        addr
    }

    pub fn error<EE: Event>(source: &Addr<EventBus<EE>>) -> Addr<HistoryCollector<EE>> {
        let addr = HistoryCollector::<EE>::new().start();
        source.do_send(Subscribe::new(
            EventType::InterfoldError,
            addr.clone().recipient(),
        ));
        addr
    }

    pub fn pipe(source: &Addr<EventBus<E>>, dest: &Addr<EventBus<E>>) {
        source.do_send(Subscribe::new(EventType::All, dest.clone().recipient()))
    }

    fn track(&mut self, event: &E) {
        if self.config.deduplicate {
            self.ids.insert(event.delivery_id());
        }
    }

    fn is_duplicate(&self, event: &E) -> bool {
        self.config.deduplicate && self.ids.contains(&event.delivery_id())
    }

    fn live_listeners_for(&mut self, event_type: &str) -> Vec<Recipient<E>> {
        let mut listeners = Vec::new();
        if let Some(all) = self.listeners.get_mut("*") {
            all.retain(Recipient::connected);
            listeners.extend(all.iter().cloned());
        }
        if event_type != "*" {
            if let Some(specific) = self.listeners.get_mut(event_type) {
                specific.retain(Recipient::connected);
                listeners.extend(specific.iter().cloned());
            }
        }
        listeners
    }

    // Opening a snapshot batch also records the replay cursor. Validate first so a rejected
    // fact and any queued events behind it stay replayable, including on other aggregates.
    fn admit(&self, event: E) -> impl std::future::Future<Output = anyhow::Result<E>> + 'static {
        let event_type = event.event_type();
        let shutdown = event_type == EventType::Shutdown.as_str();
        let mut projections = Vec::new();
        let mut rejections = Vec::new();
        let mut drain = None;
        let mut observers = Vec::new();
        for subscriber in &self.pre_fanout {
            // Shutdown opens no batch. Notify all infrastructure listeners together so a
            // recorded rejection can't block the drain or cost it a second timeout.
            if let Some(reason) = subscriber.rejection.as_ref().filter(|_| !shutdown) {
                projections.push(subscriber.listener.clone());
                rejections.push(reason.clone());
                if drain.is_none() {
                    drain = subscriber.drain.clone();
                }
            } else {
                observers.push(subscriber.listener.clone());
            }
        }
        async move {
            let label = format!("{event_type} pre-fanout");
            if !projections.is_empty() {
                if let Some(reason) = rejections.iter().find_map(|r| r.get()) {
                    anyhow::bail!("{reason}");
                }
                let admission = fanout(event.clone(), label.clone(), projections);
                if let Some(mut drain) = drain {
                    let remaining = async {
                        let start = *drain.wait_for(Option::is_some).await?;
                        tokio::time::sleep_until(start.unwrap() + PROJECTION_DRAIN_GRACE).await;
                        anyhow::bail!(
                            "projection drain expired before snapshot admission; replay required"
                        )
                    };
                    tokio::select! {
                        biased;
                        result = remaining => return result,
                        result = admission => result?,
                    }
                } else {
                    admission.await?;
                }
                // A unit mailbox response alone does not imply acceptance.
                if let Some(reason) = rejections.iter().find_map(|r| r.get()) {
                    anyhow::bail!("{reason}");
                }
            }
            fanout(event.clone(), label, observers).await?;
            Ok(event)
        }
    }

    fn record_pre_fanout_failure(&self, error: &anyhow::Error) {
        let reason = format!("EventBus pre-fanout failed: {error:#}");
        for subscriber in &self.pre_fanout {
            if let Some(rejection) = &subscriber.rejection {
                let _ = rejection.set(reason.clone());
            }
            if let Some(signal) = &subscriber.failure_signal {
                record_failure(signal, reason.clone());
            }
        }
    }

    fn prepare_fanout(&mut self, event: &E) -> Option<(String, Vec<Recipient<E>>)> {
        if self.is_duplicate(event) {
            return None;
        }

        let event_type = event.event_type();
        let listeners = self.live_listeners_for(&event_type);
        if event_type == EventType::Shutdown.as_str() {
            tracing::info!(
                listeners = listeners.len(),
                "Acknowledging Shutdown across EventBus subscribers"
            );
        }

        // The logger crate's `EventLogging::log` already emits each protocol event as a
        // structured line at a calibrated severity; this full dump is for tracing only.
        tracing::debug!("{} {}", colorize(">>>", Color::Yellow), event);
        self.track(event);
        Some((event_type, listeners))
    }

    /// Fans `event` out to pre-fanout recipients and then to subscribers, one event at a time.
    /// The receipt is settled when the fanout ends, whatever its outcome.
    fn dispatch(&mut self, event: E, receipt: EventReceipt, ctx: &mut Context<Self>) {
        // Snapshot admission precedes deduplication even for source and forked buses.
        ctx.wait(
            self.admit(event)
                .into_actor(self)
                .map(|result, actor, _| match result {
                    Ok(event) => actor
                        .prepare_fanout(&event)
                        .map(|(event_type, listeners)| (event, event_type, listeners)),
                    Err(error) => {
                        actor.record_pre_fanout_failure(&error);
                        tracing::error!(%error, "EventBus pre-fanout did not complete");
                        None
                    }
                })
                .then(|prepared, actor, _| {
                    async move {
                        let Some((event, event_type, listeners)) = prepared else {
                            return Ok(());
                        };
                        fanout(event, event_type, listeners).await
                    }
                    .into_actor(actor)
                })
                .map(move |result, _, _| {
                    receipt.settle();
                    if let Err(error) = result {
                        tracing::error!(%error, "EventBus fanout did not complete");
                    }
                }),
        );
    }
}

async fn fanout<E: Event>(
    event: E,
    event_type: String,
    listeners: Vec<Recipient<E>>,
) -> anyhow::Result<()> {
    let deliveries = listeners.into_iter().map(|listener| {
        let event = event.clone();
        async move { tokio::time::timeout(FANOUT_ACCEPT_TIMEOUT, listener.send(event)).await }
    });

    for delivery in join_all(deliveries).await {
        match delivery {
            Ok(Ok(())) => {}
            Ok(Err(error)) => anyhow::bail!(
                "EventBus subscriber was unavailable while accepting {event_type}: {error}"
            ),
            Err(_) => anyhow::bail!(
                "EventBus subscriber did not accept {event_type} within {:?}",
                FANOUT_ACCEPT_TIMEOUT
            ),
        }
    }
    Ok(())
}

/// Replay-only acknowledged delivery. Unlike the ordinary event message, this
/// returns mailbox saturation to the sync caller so startup can fail closed.
#[derive(Message)]
#[rtype(result = "anyhow::Result<()>")]
pub struct EventBusFanout<E: Event>(pub E);

impl<E: Event> Default for EventBus<E> {
    fn default() -> Self {
        Self {
            config: EventBusConfig::default(),
            pre_fanout: Vec::new(),
            listeners: HashMap::new(),
            ids: ExactDedup::new(DEFAULT_DEDUP_CAPACITY),
        }
    }
}

/// A stored event from the Sequencer, with the receipt of its admission.
#[derive(Message)]
#[rtype(result = "()")]
pub(crate) struct Dispatch<E: Event> {
    pub(crate) event: E,
    pub(crate) receipt: EventReceipt,
}

impl<E: Event> Handler<E> for EventBus<E> {
    type Result = ();

    fn handle(&mut self, event: E, ctx: &mut Context<Self>) {
        self.dispatch(event, EventReceipt::untracked(), ctx);
    }
}

impl<E: Event> Handler<Dispatch<E>> for EventBus<E> {
    type Result = ();

    fn handle(&mut self, msg: Dispatch<E>, ctx: &mut Context<Self>) {
        self.dispatch(msg.event, msg.receipt, ctx);
    }
}

impl<E: Event> Handler<EventBusFanout<E>> for EventBus<E> {
    type Result = AtomicResponse<Self, anyhow::Result<()>>;

    fn handle(&mut self, msg: EventBusFanout<E>, _: &mut Context<Self>) -> Self::Result {
        AtomicResponse::new(Box::pin(
            self.admit(msg.0)
                .into_actor(self)
                .map(|result, actor, _| {
                    if let Err(error) = &result {
                        actor.record_pre_fanout_failure(error);
                    }
                    result.map(|event| {
                        actor
                            .prepare_fanout(&event)
                            .map(|(event_type, listeners)| (event, event_type, listeners))
                    })
                })
                .then(|prepared, actor, _| {
                    async move {
                        let Some((event, event_type, listeners)) = prepared? else {
                            return Ok(());
                        };
                        fanout(event, event_type, listeners).await
                    }
                    .into_actor(actor)
                }),
        ))
    }
}

impl<E: Event> Handler<EventBusBarrier> for EventBus<E> {
    type Result = ();

    fn handle(&mut self, _: EventBusBarrier, _: &mut Context<Self>) -> Self::Result {}
}

//////////////////////////////////////////////////////////////////////////////
// Subscribe Message
//////////////////////////////////////////////////////////////////////////////

#[derive(Message)]
#[rtype(result = "()")]
pub struct Subscribe<E: Event> {
    pub event_type: String,
    pub listener: Recipient<E>,
}

/// Register an infrastructure recipient that must accept each event before domain fanout.
#[derive(Message)]
#[rtype(result = "()")]
pub struct SubscribePreFanout<E: Event> {
    listener: Recipient<E>,
    failure_signal: Option<tokio::sync::watch::Sender<Option<String>>>,
    rejection: Option<Arc<OnceLock<String>>>,
    drain: Option<Drain>,
}

#[derive(Message)]
#[rtype(result = "()")]
pub struct Unsubscribe<E: Event> {
    pub event_type: String,
    pub listener: Recipient<E>,
}

impl<E: Event> Subscribe<E> {
    pub fn new(event_type: impl Into<String>, listener: Recipient<E>) -> Self {
        Self {
            event_type: event_type.into(),
            listener,
        }
    }
}

impl<E: Event> SubscribePreFanout<E> {
    pub fn new(listener: Recipient<E>) -> Self {
        Self {
            listener,
            failure_signal: None,
            rejection: None,
            drain: None,
        }
    }

    /// Run before snapshot admission. A fatal projection error blocks this occurrence and all
    /// later delivery except Shutdown. Set the reason before acknowledging the offending event.
    pub fn with_rejection(mut self, reason: Arc<OnceLock<String>>) -> Self {
        self.rejection = Some(reason);
        self
    }

    pub(crate) fn with_drain(mut self, drain: Drain) -> Self {
        self.drain = Some(drain);
        self
    }

    pub fn with_failure_signal(
        mut self,
        signal: tokio::sync::watch::Sender<Option<String>>,
    ) -> Self {
        self.failure_signal = Some(signal);
        self
    }
}

impl<E: Event> Unsubscribe<E> {
    pub fn new(event_type: impl Into<String>, listener: Recipient<E>) -> Self {
        Self {
            event_type: event_type.into(),
            listener,
        }
    }
}

impl<E: Event> Handler<Subscribe<E>> for EventBus<E> {
    type Result = ();

    fn handle(&mut self, msg: Subscribe<E>, _: &mut Context<Self>) {
        self.listeners
            .entry(msg.event_type)
            .or_default()
            .push(msg.listener);
    }
}

impl<E: Event> Handler<SubscribePreFanout<E>> for EventBus<E> {
    type Result = ();

    fn handle(&mut self, msg: SubscribePreFanout<E>, _: &mut Context<Self>) {
        if !self
            .pre_fanout
            .iter()
            .any(|subscriber| subscriber.listener.eq(&msg.listener))
        {
            self.pre_fanout.push(msg);
        }
    }
}

impl<E: Event> Handler<Unsubscribe<E>> for EventBus<E> {
    type Result = ();

    fn handle(&mut self, msg: Unsubscribe<E>, _: &mut Context<Self>) {
        if let Some(listeners) = self.listeners.get_mut(&msg.event_type) {
            listeners.retain(|listener| listener != &msg.listener);
        }
    }
}

//////////////////////////////////////////////////////////////////////////////
// History Management
//////////////////////////////////////////////////////////////////////////////

#[derive(Message)]
#[rtype(result = "Vec<E>")]
pub struct GetEvents<E: Event>(PhantomData<E>);

impl<E: Event> Default for GetEvents<E> {
    fn default() -> Self {
        Self::new()
    }
}

impl<E: Event> GetEvents<E> {
    pub fn new() -> Self {
        Self(PhantomData)
    }
}

#[derive(Message)]
#[rtype(result = "TakeEventsResult<E>")]
pub struct TakeEvents<E: Event> {
    amount: usize,
    timeout: Duration,
    _d: PhantomData<E>,
}

#[derive(Debug)]
pub struct TakeEventsResult<E: Event> {
    pub events: Vec<E>,
    pub timed_out: bool,
}

impl<E: Event> TakeEvents<E> {
    pub fn new(amount: usize) -> Self {
        Self {
            amount,
            timeout: Duration::from_secs(1),
            _d: PhantomData,
        }
    }

    pub fn with_per_evt_timeout(amount: usize, timeout: Duration) -> Self {
        Self {
            amount,
            timeout,
            _d: PhantomData,
        }
    }
}

#[derive(Message)]
#[rtype(result = "()")]
pub struct ResetHistory;

//////////////////////////////////////////////////////////////////////////////
// History Collector
//////////////////////////////////////////////////////////////////////////////

struct HistoryCollectorWaiter<E: Event> {
    rx: Option<mpsc::UnboundedReceiver<E>>,
}

impl<E: Event> Actor for HistoryCollectorWaiter<E> {
    type Context = Context<Self>;
}

impl<E: Event + fmt::Debug> Handler<TakeEvents<E>> for HistoryCollectorWaiter<E> {
    type Result = ResponseActFuture<Self, TakeEventsResult<E>>;
    fn handle(&mut self, msg: TakeEvents<E>, _: &mut Context<Self>) -> Self::Result {
        let count = msg.amount;
        let timeout = msg.timeout;
        let mut rx = self.rx.take().unwrap();
        Box::pin(
            async move {
                let mut events = Vec::with_capacity(count);
                let mut timed_out = false;
                for _ in 0..count {
                    match tokio::time::timeout(timeout, rx.recv()).await {
                        Ok(Some(e)) => events.push(e),
                        Ok(None) => break,
                        Err(_) => {
                            timed_out = true;
                            break;
                        }
                    }
                }
                (TakeEventsResult { events, timed_out }, rx)
            }
            .into_actor(self)
            .map(|(result, rx), actor, _| {
                actor.rx = Some(rx);
                result
            }),
        )
    }
}

impl<E: Event> Handler<ResetHistory> for HistoryCollectorWaiter<E> {
    type Result = ();
    fn handle(&mut self, _: ResetHistory, _: &mut Context<Self>) {
        if let Some(ref mut rx) = self.rx {
            while rx.try_recv().is_ok() {}
        }
    }
}

pub struct HistoryCollector<E: Event> {
    history: Vec<E>,
    tx: mpsc::UnboundedSender<E>,
    waiter: Addr<HistoryCollectorWaiter<E>>,
}

impl<E: Event> Default for HistoryCollector<E> {
    fn default() -> Self {
        Self::new()
    }
}

impl<E: Event> HistoryCollector<E> {
    pub fn new() -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        let waiter = HistoryCollectorWaiter { rx: Some(rx) }.start();
        Self {
            history: Vec::new(),
            tx,
            waiter,
        }
    }
}

impl<E: Event> Actor for HistoryCollector<E> {
    type Context = Context<Self>;
    fn started(&mut self, ctx: &mut Self::Context) {
        ctx.set_mailbox_capacity(MAILBOX_LIMIT);
    }
}

impl<E: Event> Handler<E> for HistoryCollector<E> {
    type Result = E::Result;
    fn handle(&mut self, msg: E, _ctx: &mut Self::Context) -> Self::Result {
        self.history.push(msg.clone());
        let _ = self.tx.send(msg);
    }
}

impl<E: Event> Handler<ResetHistory> for HistoryCollector<E> {
    type Result = ();
    fn handle(&mut self, _: ResetHistory, _: &mut Context<Self>) {
        self.history.clear();
        self.waiter.do_send(ResetHistory);
    }
}

impl<E: Event + fmt::Debug> Handler<TakeEvents<E>> for HistoryCollector<E> {
    type Result = ResponseActFuture<Self, TakeEventsResult<E>>;
    fn handle(&mut self, msg: TakeEvents<E>, _: &mut Context<Self>) -> Self::Result {
        let fut = self.waiter.send(msg);
        Box::pin(async move { fut.await.unwrap() }.into_actor(self))
    }
}

impl<E: Event> Handler<GetEvents<E>> for HistoryCollector<E> {
    type Result = Vec<E>;
    fn handle(&mut self, _: GetEvents<E>, _: &mut Context<Self>) -> Vec<E> {
        self.history.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AggregateId, WithAggregateId};
    use std::hash::{Hash, Hasher};
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };
    use tokio::sync::{mpsc, Notify};

    #[derive(Clone, Debug, Eq, PartialEq)]
    struct CollidingId(u64);

    impl Hash for CollidingId {
        fn hash<H: Hasher>(&self, state: &mut H) {
            // Deliberately give every ID the same hash. Exact deduplication must
            // still distinguish IDs by equality.
            0_u8.hash(state);
        }
    }

    impl fmt::Display for CollidingId {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "collision:{}", self.0)
        }
    }

    #[derive(Clone, Debug)]
    struct TestData;

    impl WithAggregateId for TestData {
        fn get_aggregate_id(&self) -> AggregateId {
            AggregateId::new(0)
        }
    }

    #[derive(Clone, Debug, Message)]
    #[rtype(result = "()")]
    struct CollidingEvent {
        id: CollidingId,
        delivery_id: CollidingId,
        data: TestData,
        event_type: &'static str,
    }

    impl CollidingEvent {
        fn new(id: u64) -> Self {
            Self {
                id: CollidingId(id),
                delivery_id: CollidingId(id),
                data: TestData,
                event_type: "CollidingEvent",
            }
        }

        fn with_delivery_id(id: u64, delivery_id: u64) -> Self {
            Self {
                id: CollidingId(id),
                delivery_id: CollidingId(delivery_id),
                data: TestData,
                event_type: "CollidingEvent",
            }
        }

        fn shutdown(id: u64) -> Self {
            Self {
                id: CollidingId(id),
                delivery_id: CollidingId(id),
                data: TestData,
                event_type: EventType::Shutdown.as_str(),
            }
        }
    }

    impl fmt::Display for CollidingEvent {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "CollidingEvent({})", self.id)
        }
    }

    impl Event for CollidingEvent {
        type Id = CollidingId;
        type Data = TestData;

        fn event_id(&self) -> Self::Id {
            self.id.clone()
        }

        fn delivery_id(&self) -> Self::Id {
            self.delivery_id.clone()
        }

        fn event_type(&self) -> String {
            self.event_type.to_owned()
        }

        fn get_data(&self) -> &Self::Data {
            &self.data
        }

        fn into_data(self) -> Self::Data {
            self.data
        }
    }

    struct BlockingSubscriber {
        gate: Arc<Notify>,
        completed: Arc<AtomicBool>,
    }

    impl Actor for BlockingSubscriber {
        type Context = actix::Context<Self>;
    }

    impl Handler<CollidingEvent> for BlockingSubscriber {
        type Result = ResponseFuture<()>;

        fn handle(&mut self, _: CollidingEvent, _: &mut Self::Context) -> Self::Result {
            let gate = Arc::clone(&self.gate);
            let completed = Arc::clone(&self.completed);
            Box::pin(async move {
                gate.notified().await;
                completed.store(true, Ordering::SeqCst);
            })
        }
    }

    struct NotifyingSubscriber(mpsc::UnboundedSender<u64>);

    impl Actor for NotifyingSubscriber {
        type Context = actix::Context<Self>;
    }

    impl Handler<CollidingEvent> for NotifyingSubscriber {
        type Result = ();

        fn handle(&mut self, event: CollidingEvent, _: &mut Self::Context) {
            let _ = self.0.send(event.id.0);
        }
    }

    struct DelayedSubscriber(Duration);

    impl Actor for DelayedSubscriber {
        type Context = Context<Self>;
    }

    impl Handler<CollidingEvent> for DelayedSubscriber {
        type Result = ResponseFuture<()>;

        fn handle(&mut self, _: CollidingEvent, _: &mut Self::Context) -> Self::Result {
            Box::pin(tokio::time::sleep(self.0))
        }
    }

    fn delayed(seconds: u64) -> Recipient<CollidingEvent> {
        DelayedSubscriber(Duration::from_secs(seconds))
            .start()
            .recipient()
    }

    #[actix::test]
    async fn pre_fanout_stages_have_separate_timeouts_live_and_on_replay() -> anyhow::Result<()> {
        tokio::time::pause();
        let bus = EventBus::with_dedup_capacity(EventBusConfig::default(), 4).start();
        let history = EventBus::history(&bus);
        let rejection = Arc::new(OnceLock::new());
        let (failure, health) = tokio::sync::watch::channel(None);
        bus.send(SubscribePreFanout::new(delayed(20)).with_rejection(rejection.clone()))
            .await?;
        bus.send(SubscribePreFanout::new(delayed(15)).with_failure_signal(failure))
            .await?;

        let start = tokio::time::Instant::now();
        bus.send(CollidingEvent::new(1)).await?;
        bus.send(EventBusBarrier).await?;
        assert!(health.borrow().is_none(), "{:?}", *health.borrow());
        assert!(start.elapsed() >= Duration::from_secs(35));

        let start = tokio::time::Instant::now();
        bus.send(EventBusFanout(CollidingEvent::new(2))).await??;
        assert!(start.elapsed() >= Duration::from_secs(35));

        // Shutdown opens no snapshot batch and must still fit a single admission window.
        rejection.set("broken history".into()).unwrap();
        let start = tokio::time::Instant::now();
        bus.send(CollidingEvent::shutdown(3)).await?;
        bus.send(EventBusBarrier).await?;
        assert!(start.elapsed() < FANOUT_ACCEPT_TIMEOUT);
        assert!(health.borrow().is_none(), "{:?}", *health.borrow());
        let events = history.send(GetEvents::new()).await?;
        assert_eq!(
            events.iter().map(|event| event.id.0).collect::<Vec<_>>(),
            [1, 2, 3]
        );
        Ok(())
    }

    #[actix::test]
    async fn shutdown_leaves_a_slow_projection_and_its_queue_for_replay() -> anyhow::Result<()> {
        tokio::time::pause();
        let bus = EventBus::with_dedup_capacity(EventBusConfig::default(), 4).start();
        let history = EventBus::history(&bus);
        let (failure, health) = tokio::sync::watch::channel(None);
        let (signal, drain) = tokio::sync::watch::channel(None);
        let (observations, mut observed) = tokio::sync::mpsc::unbounded_channel();
        bus.send(
            SubscribePreFanout::new(delayed(24))
                .with_rejection(Arc::default())
                .with_drain(drain),
        )
        .await?;
        bus.send(SubscribePreFanout::new(
            NotifyingSubscriber(observations).start().recipient(),
        ))
        .await?;
        bus.send(SubscribePreFanout::new(delayed(24)).with_failure_signal(failure))
            .await?;
        bus.send(Subscribe::new(EventType::All, delayed(24)))
            .await?;
        bus.send(CollidingEvent::new(1)).await?;
        let start = tokio::time::Instant::now();
        signal.send(Some(start))?;
        bus.send(CollidingEvent::new(2)).await?;
        bus.send(CollidingEvent::shutdown(3)).await?;
        bus.send(EventBusBarrier).await?;
        assert!(start.elapsed() < NODE_SHUTDOWN_DEADLINE);
        assert!(health
            .borrow()
            .as_ref()
            .is_some_and(|s| s.contains("replay required")));
        assert_eq!(observed.try_recv()?, 3);
        assert!(observed.try_recv().is_err());
        let seen = history.send(GetEvents::new()).await?;
        assert_eq!(seen.iter().map(|event| event.id.0).collect::<Vec<_>>(), [3]);
        Ok(())
    }

    #[actix::test]
    async fn either_pre_fanout_stage_can_time_out_and_fail_replay() -> anyhow::Result<()> {
        tokio::time::pause();
        for (projection, observer) in [(31, 0), (0, 31)] {
            let bus = EventBus::with_dedup_capacity(EventBusConfig::default(), 4).start();
            let history = EventBus::history(&bus);
            let (failure, health) = tokio::sync::watch::channel(None);
            bus.send(SubscribePreFanout::new(delayed(projection)).with_rejection(Arc::default()))
                .await?;
            bus.send(SubscribePreFanout::new(delayed(observer)).with_failure_signal(failure))
                .await?;

            let start = tokio::time::Instant::now();
            assert!(bus
                .send(EventBusFanout(CollidingEvent::new(1)))
                .await?
                .is_err());
            assert_eq!(start.elapsed().as_secs(), FANOUT_ACCEPT_TIMEOUT.as_secs());
            assert!(health.borrow().is_some());
            assert!(history.send(GetEvents::new()).await?.is_empty());
        }
        Ok(())
    }

    #[actix::test]
    async fn distinct_ids_with_identical_hashes_are_both_delivered() -> anyhow::Result<()> {
        let bus = EventBus::with_dedup_capacity(EventBusConfig::default(), 4).start();
        let history = EventBus::history(&bus);

        bus.send(CollidingEvent::new(1)).await?;
        bus.send(CollidingEvent::new(2)).await?;

        let received = history.send(TakeEvents::new(2)).await?;
        assert!(!received.timed_out);
        assert_eq!(
            received
                .events
                .into_iter()
                .map(|event| event.id.0)
                .collect::<Vec<_>>(),
            vec![1, 2]
        );
        Ok(())
    }

    #[actix::test]
    async fn equal_logical_ids_with_distinct_delivery_ids_are_both_delivered() -> anyhow::Result<()>
    {
        let bus = EventBus::with_dedup_capacity(EventBusConfig::default(), 4).start();
        let history = EventBus::history(&bus);

        bus.send(CollidingEvent::with_delivery_id(1, 100)).await?;
        bus.send(CollidingEvent::with_delivery_id(1, 101)).await?;

        let received = history.send(TakeEvents::new(2)).await?;
        assert!(!received.timed_out);
        assert_eq!(received.events.len(), 2);
        assert!(received
            .events
            .iter()
            .all(|event| event.id == CollidingId(1)));
        Ok(())
    }

    #[actix::test]
    async fn fifo_eviction_is_deterministic_and_evicted_ids_are_reaccepted() -> anyhow::Result<()> {
        let bus = EventBus::with_dedup_capacity(EventBusConfig::default(), 2).start();
        let history = EventBus::history(&bus);

        bus.send(CollidingEvent::new(1)).await?;
        bus.send(CollidingEvent::new(2)).await?;
        bus.send(CollidingEvent::new(1)).await?; // duplicate; does not refresh FIFO position
        bus.send(CollidingEvent::new(3)).await?; // evicts 1
        bus.send(CollidingEvent::new(2)).await?; // duplicate; 2 is still retained
        bus.send(CollidingEvent::new(1)).await?; // reaccepted; evicts 2
        bus.send(CollidingEvent::new(2)).await?; // reaccepted

        let received = history.send(TakeEvents::new(5)).await?;
        assert!(!received.timed_out);
        assert_eq!(
            received
                .events
                .into_iter()
                .map(|event| event.id.0)
                .collect::<Vec<_>>(),
            vec![1, 2, 3, 1, 2]
        );
        Ok(())
    }

    #[actix::test]
    async fn disabled_deduplication_delivers_repeated_ids() -> anyhow::Result<()> {
        let config = EventBusConfig { deduplicate: false };
        let bus = EventBus::with_dedup_capacity(config, 2).start();
        let history = EventBus::history(&bus);

        bus.send(CollidingEvent::new(1)).await?;
        bus.send(CollidingEvent::new(1)).await?;

        let received = history.send(TakeEvents::new(2)).await?;
        assert!(!received.timed_out);
        assert_eq!(received.events.len(), 2);
        Ok(())
    }

    #[actix::test]
    async fn pre_fanout_completes_before_domain_delivery() -> anyhow::Result<()> {
        let bus = EventBus::with_dedup_capacity(EventBusConfig::default(), 2).start();
        let gate = Arc::new(Notify::new());
        let admitted = Arc::new(AtomicBool::new(false));
        let pre_fanout = BlockingSubscriber {
            gate: Arc::clone(&gate),
            completed: Arc::clone(&admitted),
        }
        .start();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let domain = NotifyingSubscriber(tx).start();

        bus.send(SubscribePreFanout::new(pre_fanout.recipient()))
            .await?;
        bus.send(Subscribe::new("CollidingEvent", domain.recipient()))
            .await?;
        bus.send(CollidingEvent::new(9)).await?;

        assert!(
            tokio::time::timeout(Duration::from_millis(20), rx.recv())
                .await
                .is_err(),
            "domain delivery completed before pre-fanout admission"
        );

        gate.notify_one();
        let received = tokio::time::timeout(Duration::from_millis(100), rx.recv())
            .await?
            .expect("domain subscriber stopped");
        assert_eq!(received, 9);
        assert!(admitted.load(Ordering::SeqCst));
        Ok(())
    }

    #[actix::test]
    async fn pre_fanout_observes_events_suppressed_by_domain_deduplication() -> anyhow::Result<()> {
        let bus = EventBus::with_dedup_capacity(EventBusConfig::default(), 2).start();
        let (pre_tx, mut pre_rx) = mpsc::unbounded_channel();
        let pre_fanout = NotifyingSubscriber(pre_tx).start();
        let history = EventBus::history(&bus);

        bus.send(SubscribePreFanout::new(pre_fanout.recipient()))
            .await?;
        bus.send(CollidingEvent::new(9)).await?;
        bus.send(CollidingEvent::new(9)).await?;

        assert_eq!(pre_rx.recv().await, Some(9));
        assert_eq!(pre_rx.recv().await, Some(9));
        let received = history.send(TakeEvents::new(1)).await?;
        assert_eq!(received.events.len(), 1);
        Ok(())
    }

    #[actix::test]
    async fn shutdown_pauses_event_bus_until_subscriber_acknowledges() -> anyhow::Result<()> {
        let bus = EventBus::with_dedup_capacity(EventBusConfig::default(), 2).start();
        let gate = Arc::new(Notify::new());
        let completed = Arc::new(AtomicBool::new(false));
        let subscriber = BlockingSubscriber {
            gate: Arc::clone(&gate),
            completed: Arc::clone(&completed),
        }
        .start();

        bus.send(Subscribe::new(EventType::Shutdown, subscriber.recipient()))
            .await?;
        bus.send(CollidingEvent::shutdown(9)).await?;

        let mut fence = Box::pin(bus.send(EventBusBarrier));
        assert!(
            tokio::time::timeout(Duration::from_millis(20), &mut fence)
                .await
                .is_err(),
            "EventBus fence completed before the shutdown subscriber"
        );

        gate.notify_one();
        fence.await?;
        assert!(completed.load(Ordering::SeqCst));
        Ok(())
    }

    #[actix::test]
    async fn ordinary_fanout_pauses_event_bus_until_subscriber_acknowledges() -> anyhow::Result<()>
    {
        let bus = EventBus::with_dedup_capacity(EventBusConfig::default(), 2).start();
        let gate = Arc::new(Notify::new());
        let completed = Arc::new(AtomicBool::new(false));
        let subscriber = BlockingSubscriber {
            gate: Arc::clone(&gate),
            completed: Arc::clone(&completed),
        }
        .start();

        bus.send(Subscribe::new("CollidingEvent", subscriber.recipient()))
            .await?;
        bus.send(CollidingEvent::new(9)).await?;

        let mut fence = Box::pin(bus.send(EventBusBarrier));
        assert!(
            tokio::time::timeout(Duration::from_millis(20), &mut fence)
                .await
                .is_err(),
            "EventBus fence completed before the ordinary subscriber"
        );

        gate.notify_one();
        fence.await?;
        assert!(completed.load(Ordering::SeqCst));
        Ok(())
    }

    #[actix::test]
    async fn acknowledged_fanout_does_not_head_of_line_block_other_subscribers(
    ) -> anyhow::Result<()> {
        let bus = EventBus::with_dedup_capacity(EventBusConfig::default(), 2).start();
        let gate = Arc::new(Notify::new());
        let completed = Arc::new(AtomicBool::new(false));
        let blocked = BlockingSubscriber {
            gate: Arc::clone(&gate),
            completed,
        }
        .start();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let immediate = NotifyingSubscriber(tx).start();

        bus.send(Subscribe::new("CollidingEvent", blocked.recipient()))
            .await?;
        bus.send(Subscribe::new("CollidingEvent", immediate.recipient()))
            .await?;

        let mut fanout = Box::pin(bus.send(EventBusFanout(CollidingEvent::new(9))));
        let received = tokio::time::timeout(Duration::from_millis(100), rx.recv())
            .await?
            .expect("healthy subscriber stopped");
        assert_eq!(
            received, 9,
            "the healthy subscriber should receive concurrently"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(20), &mut fanout)
                .await
                .is_err(),
            "acknowledged fanout completed while one subscriber was still blocked"
        );

        gate.notify_one();
        fanout.await??;
        Ok(())
    }
}
