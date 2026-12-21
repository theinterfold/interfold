// SPDX-License-Identifier: LGPL-3.0-only

//! Own network readiness, fallback timing, and ingress task setup.

use super::*;
use crate::net_interface_handle::NetEventSubscriber;

impl NetSyncManager {
    /// Apply a readiness decision: publish `NetReady`, or schedule the fallback timeout.
    pub(in crate::actors::net_sync_manager) fn apply_readiness(
        &mut self,
        decision: ReadinessDecision,
        ctx: &mut actix::Context<Self>,
    ) {
        match decision {
            ReadinessDecision::PublishReady => {
                if let Err(e) = self.publish_net_ready() {
                    error!("Failed to publish NetReady: {e}");
                }
                self.net_ready = true;
                self.maybe_rebroadcast_own_artifacts(ctx);
            }
            ReadinessDecision::WaitForConnection => {
                info!(
                    "All peer dials failed, waiting for connections before publishing NetReady..."
                );
                ctx.run_later(NET_READY_CONNECT_TIMEOUT, move |this, ctx| {
                    if let ReadinessDecision::PublishReady = this.readiness.on_connect_timeout() {
                        warn!("No peer connections established within 60s timeout, publishing NetReady anyway");
                        if let Err(e) = this.publish_net_ready() {
                            error!("Failed to publish NetReady: {e}");
                        }
                        this.net_ready = true;
                        this.maybe_rebroadcast_own_artifacts(ctx);
                    }
                });
            }
            ReadinessDecision::Idle => {}
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn setup(
        bus: &BusHandle,
        tx: &mpsc::Sender<NetCommand>,
        rx: &NetEventSubscriber,
        eventstore: Recipient<EventStoreQueryBy<TsAgg>>,
        topic: &str,
        network: NetworkPolicy,
        peer_history_optional: bool,
        live_history: LiveHistory,
    ) -> Addr<Self> {
        let mut events = rx.subscribe();
        let mut manager =
            Self::new(bus, tx, rx, eventstore, topic, network).with_live_history(live_history);
        manager.peer_history_optional = peer_history_optional;
        let addr = manager.start();

        bus.subscribe(EventType::HistoricalNetSyncStart, addr.clone().recipient());
        bus.subscribe(EventType::DkgCoordination, addr.clone().recipient());
        bus.subscribe(EventType::DecryptionshareCreated, addr.clone().recipient());
        bus.subscribe(
            EventType::SynchronizedDecryptionMessage,
            addr.clone().recipient(),
        );
        bus.subscribe(
            EventType::SynchronizedDecryptionRelay,
            addr.clone().recipient(),
        );
        bus.subscribe(EventType::E3StageChanged, addr.clone().recipient());
        bus.subscribe(EventType::E3Failed, addr.clone().recipient());
        bus.subscribe(EventType::E3RequestComplete, addr.clone().recipient());

        // Forward from NetEvent
        tokio::spawn({
            debug!("Spawning event receive loop!");
            let addr = addr.clone();
            async move {
                while let Some(event) =
                    crate::event_subscription::recv_net_event(&mut events, "NetSyncManager").await
                {
                    debug!("Received event {:?}", event);
                    let delivery = match event {
                        // Someone is asking for our sync
                        NetEvent::IncomingRequest(value) => addr.send(value).await,
                        NetEvent::AllPeersDialed { connected, total } => {
                            addr.send(AllPeersDialed { connected, total }).await
                        }
                        NetEvent::ConnectionEstablished { .. } => addr.send(PeerConnected).await,
                        _ => continue,
                    };
                    if let Err(error) = delivery {
                        warn!(%error, "NetSyncManager stopped; ending sync ingress");
                        break;
                    }
                }
            }
        });

        addr
    }
}
