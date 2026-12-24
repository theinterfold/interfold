// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

use actix::{Actor, Addr, Handler, Recipient};
use anyhow::{ensure, Result};
use derivative::Derivative;
use e3_utils::{actix::channel::oneshot, MAILBOX_LIMIT};
use std::{future::Future, marker::PhantomData, pin::Pin, sync::Arc};
use tokio::sync::watch;
use tracing::error;

use crate::{
    event_admission::{EventAdmission, EventReceipt},
    event_context::EventContext,
    hlc::{Hlc, HlcMethods, HlcTimestamp},
    hlc_factory::HlcFactory,
    sequencer::{SequenceEvent, Sequencer},
    traits::{
        ErrorDispatcher, ErrorFactory, EventConstructorWithTimestamp, EventContextAccessors,
        EventFactory, EventPublisher, EventSubscriber,
    },
    EType, ErrorEvent, EventBus, EventBusBarrier, EventContextManager, EventSource, EventType,
    FlushEventStores, HistoryCollector, InterfoldEvent, InterfoldEventData, Sequenced,
    SequencerBarrier, Shutdown, Subscribe, Unsequenced, Unsubscribe,
};

/// Typestate marker indicating the BusHandle has not yet been enabled with an HLC clock.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Disabled;

/// Typestate marker indicating the BusHandle has been enabled and is ready for use.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Enabled;

#[derive(Derivative)]
#[derivative(
    Clone(bound = ""),
    Debug(bound = ""),
    PartialEq(bound = ""),
    Eq(bound = "")
)]
pub struct BusHandle<S = Enabled> {
    /// EventBus that actors can consume sequenced events from
    event_bus: Addr<EventBus<InterfoldEvent<Sequenced>>>,
    /// Sequencer that new events should be produced from
    sequencer: Addr<Sequencer>,
    /// Hlc clock used to time all events created on this BusHandle
    #[derivative(Debug = "ignore", PartialEq = "ignore")]
    hlc: HlcFactory,
    /// Temporary context for events the bus publishes
    ctx: Option<EventContext<Sequenced>>,
    /// Shared admission of live events: the shutdown fence and the bounded window.
    #[derivative(Debug = "ignore", PartialEq = "ignore")]
    admission: Arc<EventAdmission>,
    #[derivative(Debug = "ignore", PartialEq = "ignore")]
    drain: watch::Sender<Option<tokio::time::Instant>>,
    #[derivative(Debug = "ignore", PartialEq = "ignore")]
    _state: PhantomData<S>,
}

impl BusHandle<Disabled> {
    /// Create a new disabled BusHandle. Call `enable()` or `enable_with_hlc()` to activate it.
    pub fn new(
        event_bus: Addr<EventBus<InterfoldEvent<Sequenced>>>,
        sequencer: Addr<Sequencer>,
        hlc: HlcFactory,
    ) -> Self {
        Self {
            event_bus,
            sequencer,
            hlc,
            ctx: None,
            admission: Arc::new(EventAdmission::new()),
            drain: watch::channel(None).0,
            _state: PhantomData,
        }
    }

    /// Report admitted events that the pipeline loses on `signal`, and refuse new events once it
    /// holds a failure.
    pub fn with_failure_signal(self, signal: watch::Sender<Option<String>>) -> Self {
        self.admission.set_failure_signal(signal);
        self
    }

    /// Enable the BusHandle by providing a node ID string used to create the HLC clock.
    pub fn enable(self, node_id: &str) -> BusHandle<Enabled> {
        let hlc = Hlc::from_str(node_id);
        self.hlc.enable(hlc);
        BusHandle {
            event_bus: self.event_bus,
            sequencer: self.sequencer,
            hlc: self.hlc,
            ctx: None,
            admission: self.admission,
            drain: self.drain,
            _state: PhantomData,
        }
    }

    /// Enable the BusHandle by providing a pre-configured HLC clock.
    pub fn enable_with_hlc(self, hlc: Hlc) -> BusHandle<Enabled> {
        self.hlc.enable(hlc);
        BusHandle {
            event_bus: self.event_bus,
            sequencer: self.sequencer,
            hlc: self.hlc,
            ctx: None,
            admission: self.admission,
            drain: self.drain,
            _state: PhantomData,
        }
    }
}

impl BusHandle<Enabled> {
    /// Fail closed when an infrastructure projection cannot interpret an admitted durable fact.
    /// Uses the same admission fence and node health signal as storage/fanout failures.
    pub fn fail_event_pipeline(&self, reason: impl Into<String>) {
        self.admission.fail(reason.into());
    }

    /// The bus may already be waiting for this projection when the shutdown fence closes.
    pub async fn subscribe_projection(
        &self,
        listener: Recipient<InterfoldEvent>,
        rejection: Arc<std::sync::OnceLock<String>>,
    ) -> Result<()> {
        self.event_bus
            .send(
                crate::SubscribePreFanout::new(listener)
                    .with_rejection(rejection)
                    .with_drain(self.drain.subscribe()),
            )
            .await?;
        Ok(())
    }

    /// Return a HistoryCollector for examining events that have passed through on the events bus
    pub fn history(&self) -> Addr<HistoryCollector<InterfoldEvent<Sequenced>>> {
        EventBus::<InterfoldEvent<Sequenced>>::history(&self.event_bus)
    }

    /// Return a HistoryCollector that is subscribed only to InterfoldError events.
    pub fn errors(&self) -> Addr<HistoryCollector<InterfoldEvent<Sequenced>>> {
        EventBus::<InterfoldEvent<Sequenced>>::error(&self.event_bus)
    }

    /// Access the event_bus to internally subscribe to events
    pub fn event_bus(&self) -> &Addr<EventBus<InterfoldEvent<Sequenced>>> {
        &self.event_bus
    }

    /// Get a new timestamp. Note this ticks over the internal Hlc.
    /// The latest event time that this node accepts from a peer now; a later one exceeds the
    /// clock-drift allowance.
    pub fn latest_admissible_ts(&self) -> Result<u128> {
        Ok(self.hlc.latest_admissible()?.to_u128())
    }

    pub fn ts(&self) -> Result<u128> {
        let ts = self.hlc.tick()?;
        Ok(ts.into())
    }

    /// Restore the HLC ordering floor from the greatest persisted packed timestamp.
    pub fn seed_clock(&self, packed_ts: u128) -> Result<()> {
        self.hlc.seed_from_history(HlcTimestamp::from(packed_ts))?;
        Ok(())
    }

    pub fn with_ec(&self, ec: &EventContext<Sequenced>) -> Self {
        let mut bus = self.clone();
        bus.set_ctx(ec.clone());
        bus
    }
}

impl EventPublisher<InterfoldEvent<Unsequenced>> for BusHandle<Enabled> {
    fn publish(
        &self,
        data: impl Into<InterfoldEventData>,
        caused_by: impl Into<EventContext<Sequenced>>,
    ) -> Result<()> {
        self.publish_local(data, Some(caused_by.into()))
    }

    fn publish_without_context(&self, data: impl Into<InterfoldEventData>) -> Result<()> {
        self.publish_local(data, None)
    }

    fn publish_from_remote(
        &self,
        data: impl Into<InterfoldEventData>,
        remote_ts: u128,
        block: Option<u64>,
        source: EventSource,
    ) -> Result<()> {
        self.publish_from_remote_impl(data, remote_ts, None, block, source)
    }

    fn publish_from_remote_as_response(
        &self,
        data: impl Into<InterfoldEventData>,
        remote_ts: u128,
        caused_by: impl Into<EventContext<Sequenced>>,
        block: Option<u64>,
        source: EventSource,
    ) -> Result<()> {
        self.publish_from_remote_impl(data, remote_ts, Some(caused_by.into()), block, source)
    }

    fn naked_dispatch(&self, event: InterfoldEvent<Unsequenced>) -> Result<()> {
        let _fence = self.admission.enter()?;
        self.sequence(event)
    }
}

impl BusHandle<Enabled> {
    /// Like `naked_dispatch`, but waits while the admission window is full. Waiting publishers
    /// use a share of the window, which leaves room for publishers that cannot wait.
    pub async fn naked_dispatch_async(&self, event: InterfoldEvent<Unsequenced>) -> Result<()> {
        loop {
            let released = self.admission.released();
            tokio::pin!(released);
            released.as_mut().enable();
            {
                let _fence = self.admission.enter()?;
                self.ensure_sequencer()?;
                if let Some(receipt) = self.admission.reserve_waiting(&event)? {
                    self.sequencer
                        .send(SequenceEvent { event, receipt })
                        .await?;
                    return Ok(());
                }
            }
            released.await;
        }
    }

    /// Persist and broadcast `Shutdown`, waiting until every live EventBus
    /// subscriber has completed its shutdown handler.
    pub async fn publish_shutdown_and_wait(&self) -> Result<InterfoldEvent<Sequenced>> {
        // Close before waiting on a mailbox that may itself be blocked on projection.
        self.drain.send_if_modified(|start| {
            if start.is_some() {
                return false;
            }
            *start = Some(tokio::time::Instant::now());
            true
        });
        self.admission.close_and_wait().await;
        let (recipient, response) = oneshot::<InterfoldEvent<Sequenced>>();
        self.event_bus
            .send(Subscribe::new(EventType::Shutdown, recipient.clone()))
            .await?;

        let event = self.event_from(Shutdown, None)?;
        // Shutdown bypasses the window and failure checks: it must still be attempted.
        let receipt = EventReceipt::untracked();
        self.sequencer
            .send(SequenceEvent { event, receipt })
            .await?;

        let shutdown = response.await?;
        // Awaiting this mailbox operation also proves the EventBus has
        // completed its paused, acknowledged Shutdown fanout.
        self.event_bus
            .send(Unsubscribe::new(EventType::Shutdown, recipient))
            .await?;
        Ok(shutdown)
    }

    /// Drain and flush the event pipeline after producers have observed
    /// `Shutdown`: sequencer -> event-store router -> logs -> sequencer
    /// responses -> EventBus fanout.
    pub async fn flush_event_pipeline(&self) -> Result<()> {
        self.sequencer.send(FlushEventStores).await??;
        self.sequencer.send(SequencerBarrier).await?;
        self.event_bus.send(EventBusBarrier).await?;
        Ok(())
    }

    fn publish_from_remote_impl(
        &self,
        data: impl Into<InterfoldEventData>,
        remote_ts: u128,
        caused_by: Option<EventContext<Sequenced>>,
        block: Option<u64>,
        source: EventSource,
    ) -> Result<()> {
        let _fence = self.admission.enter()?;
        let event = self.event_from_remote_source(data, caused_by, remote_ts, block, source)?;
        self.sequence(event)
    }

    fn publish_local(
        &self,
        data: impl Into<InterfoldEventData>,
        caused_by: Option<EventContext<Sequenced>>,
    ) -> Result<()> {
        let _fence = self.admission.enter()?;
        let event = self.event_from(data, caused_by)?;
        self.sequence(event)
    }
}

impl<S> BusHandle<S> {
    /// Whether this boot has begun shutting down. This does not reflect replayed `Shutdown`
    /// events, temporary admission saturation, or an unexpectedly stopped sequencer.
    pub fn is_shutting_down(&self) -> bool {
        self.admission.is_closed()
    }

    fn ensure_sequencer(&self) -> Result<()> {
        ensure!(
            self.sequencer.connected(),
            "event admission is closed because the Sequencer stopped"
        );
        Ok(())
    }

    /// Admits `event` into the window, failing when the pipeline cannot take it. Call it inside
    /// the shutdown fence.
    fn reserve(&self, event: &InterfoldEvent<Unsequenced>) -> Result<EventReceipt> {
        self.ensure_sequencer()?;
        self.admission.reserve(event)
    }

    fn sequence(&self, event: InterfoldEvent<Unsequenced>) -> Result<()> {
        let receipt = self.reserve(&event)?;
        self.sequencer.do_send(SequenceEvent { event, receipt });
        Ok(())
    }
}

impl<S> ErrorDispatcher<InterfoldEvent<Unsequenced>> for BusHandle<S> {
    fn err(&self, err_type: EType, error: anyhow::Error) {
        let Ok(_fence) = self.admission.enter() else {
            error!(%error, "Error event not admitted because node shutdown has started");
            return;
        };
        let event = match self.event_from_error(err_type, error, self.get_ctx()) {
            Ok(event) => event,
            Err(e) => return error!("{e}"),
        };
        match self.reserve(&event) {
            Ok(receipt) => self.sequencer.do_send(SequenceEvent { event, receipt }),
            Err(reason) => error!(%reason, %event, "Error event not admitted"),
        }
    }
}

impl EventFactory<InterfoldEvent<Unsequenced>> for BusHandle<Enabled> {
    fn event_from(
        &self,
        data: impl Into<InterfoldEventData>,
        caused_by: Option<EventContext<Sequenced>>,
    ) -> Result<InterfoldEvent<Unsequenced>> {
        let ts = self.hlc.tick()?;
        Ok(InterfoldEvent::<Unsequenced>::new_with_timestamp(
            data.into(),
            caused_by,
            ts.into(),
            None,
            EventSource::Local,
        ))
    }

    fn event_from_remote_source(
        &self,
        data: impl Into<InterfoldEventData>,
        caused_by: Option<EventContext<Sequenced>>,
        ts: u128,
        block: Option<u64>,
        source: EventSource,
    ) -> Result<InterfoldEvent<Unsequenced>> {
        let ts = self.hlc.receive(&ts.into())?;
        Ok(InterfoldEvent::<Unsequenced>::new_with_timestamp(
            data.into(),
            caused_by,
            ts.into(),
            block,
            source,
        ))
    }
}

impl<S> ErrorFactory<InterfoldEvent<Unsequenced>> for BusHandle<S> {
    fn event_from_error(
        &self,
        err_type: EType,
        error: impl Into<anyhow::Error>,
        caused_by: Option<EventContext<Sequenced>>,
    ) -> Result<InterfoldEvent<Unsequenced>> {
        let ts = self.hlc.tick()?;
        InterfoldEvent::<Unsequenced>::from_error(err_type, error, ts.into(), caused_by)
    }
}

impl<S> EventSubscriber<InterfoldEvent<Sequenced>> for BusHandle<S> {
    fn subscribe(&self, event_type: EventType, recipient: Recipient<InterfoldEvent<Sequenced>>) {
        self.event_bus
            .do_send(Subscribe::new(event_type, recipient))
    }

    fn subscribe_all(
        &self,
        event_types: &[EventType],
        recipient: Recipient<InterfoldEvent<Sequenced>>,
    ) {
        for event_type in event_types.iter() {
            self.event_bus
                .do_send(Subscribe::new(*event_type, recipient.clone()));
        }
    }

    fn unsubscribe(&self, event_type: &str, recipient: Recipient<InterfoldEvent<Sequenced>>) {
        self.event_bus
            .do_send(Unsubscribe::new(event_type, recipient));
    }

    fn wait_for(
        &self,
        event_type: EventType,
    ) -> Pin<Box<dyn Future<Output = Result<InterfoldEvent<Sequenced>>> + Send>> {
        let (addr, rx) = oneshot::<InterfoldEvent<Sequenced>>();
        self.subscribe(event_type, addr.clone());
        let bus = self.event_bus.clone();
        Box::pin(async move {
            let r = rx.await?;
            bus.do_send(Unsubscribe::new(event_type, addr));
            Ok(r)
        })
    }
}

impl<S> EventContextManager for BusHandle<S> {
    fn set_ctx<C>(&mut self, value: C)
    where
        C: Into<EventContext<Sequenced>>,
    {
        self.ctx = Some(value.into().clone());
    }
    fn get_ctx(&self) -> Option<EventContext<Sequenced>> {
        self.ctx.clone()
    }
}

/// Actor for piping between BusHandles.
pub struct BusHandlePipe<F>
where
    F: Fn(&InterfoldEvent<Sequenced>) -> bool + Unpin + 'static,
{
    handle: BusHandle<Enabled>,
    predicate: F,
}

impl<F> BusHandlePipe<F>
where
    F: Fn(&InterfoldEvent<Sequenced>) -> bool + Unpin + 'static,
{
    /// Create a new BusHandlePipe only forwarding events to the wrapped handle when the predicate
    /// function returns true
    pub fn new(handle: BusHandle<Enabled>, predicate: F) -> Self {
        Self { handle, predicate }
    }
}

impl<F> Actor for BusHandlePipe<F>
where
    F: Fn(&InterfoldEvent<Sequenced>) -> bool + Unpin + 'static,
{
    type Context = actix::Context<Self>;
    fn started(&mut self, ctx: &mut Self::Context) {
        ctx.set_mailbox_capacity(MAILBOX_LIMIT)
    }
}

impl<F> Handler<InterfoldEvent<Sequenced>> for BusHandlePipe<F>
where
    F: Fn(&InterfoldEvent<Sequenced>) -> bool + Unpin + 'static,
{
    type Result = ();
    fn handle(&mut self, msg: InterfoldEvent<Sequenced>, _: &mut Self::Context) -> Self::Result {
        if (self.predicate)(&msg) {
            let source = msg.source();
            let block = msg.block();
            let (data, ts) = msg.split();
            if let Err(e) = self.handle.publish_from_remote(data, ts, block, source) {
                error!("{e}");
            }
        }
    }
}
