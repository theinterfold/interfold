// SPDX-License-Identifier: LGPL-3.0-only

//! Actix routing for local replay, remote sync requests, and readiness signals.

use super::effects::history_source::LatestTs;
use super::*;
use e3_events::E3Stage;
use std::sync::Arc;

impl Actor for NetSyncManager {
    type Context = actix::Context<Self>;
    fn started(&mut self, ctx: &mut Self::Context) {
        ctx.set_mailbox_capacity(MAILBOX_LIMIT);
        ctx.run_interval(REANNOUNCE_TICK, |this, _| {
            this.reannounce_due(Instant::now());
        });
    }
}

/// Event broadcast from event bus
impl Handler<InterfoldEvent> for NetSyncManager {
    type Result = ();
    fn handle(&mut self, msg: InterfoldEvent, ctx: &mut Self::Context) -> Self::Result {
        let original = msg.clone();
        let (msg, ec) = msg.into_components();
        match msg {
            // We are making a sync request of another node.
            InterfoldEventData::HistoricalNetSyncStart(data) => {
                // Capture the snapshot-cursor map so we can bound the post-restart re-broadcast of
                // our own forwardable artifacts to the in-flight window (H3/H11).
                self.rebroadcast_since = Some(data.since.clone().into_iter().collect());
                self.finish_local_replay();
                self.maybe_rebroadcast_own_artifacts(ctx);
                ctx.notify(TypedEvent::new(data, ec));
            }
            InterfoldEventData::DkgCoordination(_) => {
                self.remember_dkg_coordination(original);
            }
            InterfoldEventData::DecryptionshareCreated(_)
            | InterfoldEventData::SynchronizedDecryptionMessage(_) => {
                self.remember_decryption_share(original);
            }
            InterfoldEventData::SynchronizedDecryptionRelay(relay)
                if original.source() == EventSource::Local =>
            {
                // Only a local collector can request repair. Preserve the signed owner's
                // logical message ID, so a peer already holding it won't store a new copy.
                let message = InterfoldEvent::<Unsequenced>::new_with_timestamp(
                    relay.0.into(),
                    Some(ec),
                    original.ts(),
                    None,
                    EventSource::Local,
                )
                .into_sequenced(original.seq());
                self.repair_decryption_message(message);
            }
            InterfoldEventData::E3StageChanged(data) => {
                if matches!(
                    data.new_stage,
                    E3Stage::KeyPublished
                        | E3Stage::CiphertextReady
                        | E3Stage::Complete
                        | E3Stage::Failed
                ) {
                    self.forget_dkg_coordination(&data.e3_id);
                }
                if data.new_stage.is_terminal() {
                    // Only a stage change from the chain ends an E3 for good, as for documents.
                    if original.source() == EventSource::Evm {
                        self.mark_e3_ended(&data.e3_id);
                    } else {
                        self.forget_e3_announcements(&data.e3_id);
                    }
                }
            }
            // `E3Failed` and `E3RequestComplete` can come from this node alone while the E3
            // continues on chain. They stop the current re-sends, but a later message of the E3 is
            // still re-sent.
            InterfoldEventData::E3Failed(data) => {
                self.forget_e3_announcements(&data.e3_id);
            }
            InterfoldEventData::E3RequestComplete(data) => {
                self.forget_e3_announcements(&data.e3_id);
            }
            _ => {}
        }
    }
}

/// SyncRequest is called on start up to fetch remote events
impl Handler<TypedEvent<HistoricalNetSyncStart>> for NetSyncManager {
    type Result = ResponseFuture<()>;
    fn handle(
        &mut self,
        msg: TypedEvent<HistoricalNetSyncStart>,
        ctx: &mut Self::Context,
    ) -> Self::Result {
        info!("HISTORICAL_NET_SYNC_START");
        let bus = self.bus.with_ec(msg.get_ctx());
        let event_context = msg.get_ctx().clone();
        let failure = msg.failure.clone();
        self.history_failure = failure.clone();
        let address = ctx.address();
        // Peers' events must stay within the clock-drift allowance, which the node applies again
        // when it publishes the history. The allowance grows with the clock, so each source is
        // checked against it when its history is complete. A clock that cannot tell it fails the
        // fetch before any peer is asked.
        if let Err(error) = self.bus.latest_admissible_ts() {
            report_required_history_failure(&bus, failure, error);
            return Box::pin(async {});
        }
        let clock = self.bus.clone();
        let latest_ts: LatestTs = Arc::new(move || clock.latest_admissible_ts());
        let fetch = handle_sync_request_event(
            self.tx.clone(),
            self.rx.clone(),
            msg,
            address.clone(),
            !self.readiness_all_peers_dialed(),
            self.network.clone(),
            HistoryBounds {
                latest_ts,
                eventstore: self.eventstore.clone(),
            },
        );
        if !self.peer_history_optional {
            return Box::pin(async move {
                if let Err(error) = fetch.await {
                    report_required_history_failure(&bus, failure, error);
                }
            });
        }
        // A node that uses no E3 history continues with none when no peer can serve it.
        Box::pin(async move {
            let Err(error) = fetch.await else {
                return;
            };
            warn!("No peer served the startup history; continuing without it: {error:#}");
            let empty = SyncRequestSucceeded {
                response: SyncResponseValue {
                    events: vec![],
                    ts: 0,
                },
            };
            if let Err(error) = address.try_send(TypedEvent::new(empty, event_context)) {
                bus.err(EType::Net, anyhow::anyhow!("{error}"));
            }
        })
    }
}

/// Startup cannot continue without the required history, so the failure goes back to the startup
/// coordinator, which stops at once instead of at its deadline. The bus reports the failure only
/// when no coordinator receives it.
fn report_required_history_failure(
    bus: &BusHandle,
    failure: Option<Recipient<HistoricalNetSyncFailed>>,
    error: anyhow::Error,
) {
    let reason = format!("{error:#}");
    let delivered = failure.is_some_and(|recipient| {
        recipient
            .try_send(HistoricalNetSyncFailed { reason })
            .is_ok()
    });
    if !delivered {
        bus.err(EType::Net, error);
    }
}

impl NetSyncManager {
    fn readiness_all_peers_dialed(&self) -> bool {
        // `handle_sync_request_event` waits for a connection only if we have not yet observed the
        // AllPeersDialed signal. The readiness machine tracks this; mirror its view here.
        self.readiness.all_peers_dialed()
    }
}

/// We have received the sync response from the remote peer
impl Handler<TypedEvent<SyncRequestSucceeded>> for NetSyncManager {
    type Result = ();
    fn handle(
        &mut self,
        msg: TypedEvent<SyncRequestSucceeded>,
        _: &mut Self::Context,
    ) -> Self::Result {
        info!("SYNC REQUEST SUCCEEDED");
        let bus = self.bus.with_ec(msg.get_ctx());
        let (msg, ctx) = msg.into_components();
        let SyncResponseValue { events, ts } = msg.response;
        // The event log takes a record above its inline limit only from this node: it stores a
        // large local record beside the log. The history can pass that limit; its events keep
        // their network source inside.
        if let Err(error) = self.bus.publish_from_remote_as_response(
            HistoricalNetSyncEventsReceived { events },
            ts,
            ctx,
            None,
            EventSource::Local,
        ) {
            // Startup waits for this history; without it, it would wait until its deadline.
            let error = error.context("failed to publish the fetched peer history");
            if self.peer_history_optional {
                bus.err(EType::Net, error);
            } else {
                report_required_history_failure(&bus, self.history_failure.take(), error);
            }
        }
    }
}

/// We have received a sync request from a remote peer
impl Handler<IncomingRequest> for NetSyncManager {
    type Result = ();
    fn handle(&mut self, msg: IncomingRequest, ctx: &mut Self::Context) -> Self::Result {
        trap(EType::Net, &self.bus.clone(), || {
            let IncomingRequest { peer, responder } = msg;
            let fetch_request: FetchEventsSince = match responder.try_request_into() {
                Ok(request) => request,
                Err(error) => {
                    warn!(%peer, %error, "Rejecting malformed historical-sync request");
                    responder.bad_request("malformed historical sync request")?;
                    return Ok(());
                }
            };
            if fetch_request.limit() == 0 {
                responder.bad_request("limit must be greater than 0")?;
                return Ok(());
            }
            let Some(chain_id) = fetch_request.aggregate_id().to_chain_id() else {
                responder.bad_request("aggregate ID does not contain a chain ID")?;
                return Ok(());
            };
            if !self.network.allows_chain(chain_id) {
                responder.bad_request("aggregate chain is not part of this network")?;
                return Ok(());
            }
            if let Some(reason) = self.request_capacity_error(&peer) {
                warn!(
                    %peer,
                    in_flight = self.requests.len(),
                    "Rejecting historical-sync request: {reason}"
                );
                responder.bad_request(reason)?;
                return Ok(());
            }

            let id = CorrelationId::new();
            let scan_limit = sync_scan_limit(fetch_request.limit());
            info!(
                peer = %peer,
                correlation_id = %id,
                requested_limit = fetch_request.limit(),
                scan_limit,
                "Processing incoming historical-sync request"
            );
            let query: HashMap<AggregateId, u128> =
                HashMap::from([(fetch_request.aggregate_id(), fetch_request.since())]);
            self.requests.insert(
                id,
                PendingSyncRequest {
                    peer,
                    responder,
                    observed_from: self.live_history.since(),
                },
            );
            let storage_query =
                EventStoreQueryBy::<TsAgg>::new(id, query, ctx.address().recipient())
                    .with_limit(scan_limit as u64)
                    .with_max_bytes(MAX_SYNC_SCAN_BYTES)
                    .in_timestamp_order();
            if let Err(error) = self.eventstore.try_send(storage_query) {
                if let Some(pending) = self.requests.remove(&id) {
                    pending.responder.respond(ProtocolResponse::Error(
                        "historical sync storage unavailable".to_string(),
                    ))?;
                }
                warn!(%peer, correlation_id = %id, %error, "Failed to query EventStore for sync");
                return Ok(());
            }
            ctx.run_later(INCOMING_SYNC_REQUEST_TIMEOUT, move |this, _| {
                this.expire_sync_request(id);
            });
            Ok(())
        });
    }
}

/// Receive Events from EventStore
impl Handler<EventStoreQueryResponse> for NetSyncManager {
    type Result = ();
    fn handle(&mut self, msg: EventStoreQueryResponse, _: &mut Self::Context) -> Self::Result {
        let response_id = msg.id();
        let is_rebroadcast = self.rebroadcast_query_ids.remove(&response_id);
        let history = msg.history();
        trap(EType::Net, &self.bus.clone(), || {
            let events = match msg.into_events() {
                Ok(events) => events,
                Err(error) => {
                    if !is_rebroadcast {
                        if let Some(pending) = self.requests.remove(&response_id) {
                            pending.responder.respond(ProtocolResponse::Error(
                                "historical sync storage unavailable".to_string(),
                            ))?;
                        }
                    }
                    return Err(error);
                }
            };

            // Post-restart re-broadcast response (own forwardable artifacts) — handled separately from
            // peer sync-request responses.
            if is_rebroadcast {
                self.handle_rebroadcast_response(events);
                return Ok(());
            }

            info!("Received response from eventstore.");
            let Some(pending) = self.requests.remove(&response_id) else {
                bail!("responder not found for {response_id}");
            };

            let fetch_request: FetchEventsSince = pending.responder.try_request_into()?;
            for event in &events {
                if event.get_data().is_forwardable() {
                    if let Err(error) = self.network.validate_event(event) {
                        pending.responder.respond(ProtocolResponse::Error(
                            "historical sync returned an event outside this network policy"
                                .to_string(),
                        ))?;
                        return Err(error
                            .context("event store returned an invalid event for historical sync"));
                    }
                }
            }
            let Some(history) = history else {
                pending.responder.respond(ProtocolResponse::Error(
                    "historical sync storage returned no scan progress".to_string(),
                ))?;
                bail!("event store answered a historical-sync page without scan progress");
            };
            // The live-history time from the admission counts only if it still holds: a reply
            // must not say that the node observed a range live after the node lost gossip.
            let observed_from = pending
                .observed_from
                .filter(|_| self.live_history.since() == pending.observed_from);
            match build_sync_batch(events, history, observed_from, &fetch_request) {
                SyncBatchOutcome::BadRequest(reason) => pending.responder.bad_request(reason)?,
                SyncBatchOutcome::Failed(reason) => {
                    warn!(%reason, "Cannot serve a historical-sync request");
                    pending.responder.respond(ProtocolResponse::Error(reason))?
                }
                SyncBatchOutcome::Batch(batch) => pending.responder.ok(batch)?,
            }

            Ok(())
        })
    }
}

impl Handler<AllPeersDialed> for NetSyncManager {
    type Result = ();
    fn handle(&mut self, msg: AllPeersDialed, ctx: &mut Self::Context) -> Self::Result {
        info!(
            "NetSyncManager: AllPeersDialed (connected={}, total={})",
            msg.connected, msg.total
        );
        let decision = self.readiness.on_all_peers_dialed(msg.connected, msg.total);
        self.apply_readiness(decision, ctx);
    }
}

impl Handler<PeerConnected> for NetSyncManager {
    type Result = ();
    fn handle(&mut self, _: PeerConnected, ctx: &mut Self::Context) -> Self::Result {
        let decision = self.readiness.on_peer_connected();
        if let ReadinessDecision::PublishReady = decision {
            info!("NetSyncManager: first peer connected");
        }
        self.apply_readiness(decision, ctx);
    }
}

#[derive(Message)]
#[rtype(result = "()")]
pub(super) struct AllPeersDialed {
    pub(super) connected: usize,
    pub(super) total: usize,
}

#[derive(Message)]
#[rtype(result = "()")]
pub(super) struct PeerConnected;
