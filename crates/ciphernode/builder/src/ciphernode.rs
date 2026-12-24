// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

use actix::Addr;
use anyhow::{Context, Result};
use e3_data::DataStore;
use e3_events::{BusHandle, HistoryCollector, InterfoldEvent};
use e3_evm::GatewayFailureReceiver;
use e3_net::{NetChannelBridge, NetworkStatus};
use libp2p::PeerId;
use std::{future::Future, time::Duration};
use tracing::info;

use e3_event_system::global_eventstore_cache::EventStoreReader;

async fn enforce_shutdown_deadline<F>(deadline: Duration, shutdown: F) -> Result<()>
where
    F: Future<Output = Result<()>>,
{
    tokio::time::timeout(deadline, shutdown)
        .await
        .with_context(|| {
            format!(
                "ciphernode shutdown exceeded its {:.3}s deadline",
                deadline.as_secs_f64()
            )
        })?
}

/// The kind of network interface backing a ciphernode.
#[derive(Debug, Clone)]
pub enum NetInterfaceKind {
    /// Real libp2p networking (production).
    Libp2p,
    /// In-process channel bridge (tests / benchmarks).
    ChannelBridge(NetChannelBridge),
}

/// A sharable handle to a Ciphernode. Clones are available for use in the
/// CiphernodeSystem but they cannot await the task.
#[derive(Debug)]
pub struct CiphernodeHandle {
    pub address: String,
    pub store: DataStore,
    pub bus: BusHandle,
    /// Optional event history collector. Populated when the builder is configured
    /// with [`CiphernodeBuilder::with_history_collector`].
    pub history: Option<Addr<HistoryCollector<InterfoldEvent>>>,
    pub peer_id: PeerId,
    pub net_interface: NetInterfaceKind,
    pub network_status: NetworkStatus,
    pub eventstore: EventStoreReader,
    pub aggregate_ids: Vec<usize>,
    pub persistence_health: tokio::sync::watch::Receiver<Option<String>>,
    pub gateway_failures: Vec<GatewayFailureReceiver>,
}

impl PartialEq for CiphernodeHandle {
    fn eq(&self, other: &Self) -> bool {
        self.address == other.address && self.peer_id == other.peer_id
    }
}

impl Eq for CiphernodeHandle {}

impl CiphernodeHandle {
    pub fn bus(&self) -> &BusHandle {
        &self.bus
    }

    pub fn history(&self) -> Option<Addr<HistoryCollector<InterfoldEvent>>> {
        self.history.clone()
    }

    pub fn address(&self) -> String {
        self.address.clone()
    }

    pub fn network_status(&self) -> NetworkStatus {
        self.network_status.clone()
    }

    pub fn eventstore(&self) -> EventStoreReader {
        self.eventstore.clone()
    }

    pub fn persistence_health(&self) -> tokio::sync::watch::Receiver<Option<String>> {
        self.persistence_health.clone()
    }

    /// Resolve when a chain gateway fails closed after startup.
    pub fn gateway_failure(&self) -> impl Future<Output = String> + Send + 'static {
        let mut receivers = self.gateway_failures.clone();
        async move {
            if receivers.is_empty() {
                return std::future::pending().await;
            }

            let waits = receivers.iter_mut().map(|receiver| {
                Box::pin(async move {
                    match receiver.wait_for(|reason| reason.is_some()).await {
                        Ok(reason) => reason
                            .clone()
                            .unwrap_or_else(|| "EVM chain gateway failed closed".to_owned()),
                        Err(_) => "EVM chain gateway stopped without reporting a reason".to_owned(),
                    }
                })
            });
            futures::future::select_all(waits).await.0
        }
    }

    pub fn aggregate_ids(&self) -> &[usize] {
        &self.aggregate_ids
    }

    /// Extract the channel bridge for test network simulation.
    /// Returns an error if the node is using libp2p networking.
    pub fn channel_bridge(&self) -> Result<NetChannelBridge> {
        match &self.net_interface {
            NetInterfaceKind::ChannelBridge(bridge) => Ok(bridge.clone()),
            NetInterfaceKind::Libp2p => Err(anyhow::anyhow!(
                "No channel bridge exists — node is using libp2p networking"
            )),
        }
    }

    /// Stop protocol actors and make persisted state durable within `deadline`.
    ///
    /// The ordering is deliberate: the persisted `Shutdown` event first stops
    /// producers and awaits subscriber final-state handlers; the event pipeline
    /// is then flushed; finally snapshot batches drain before the backing store
    /// is flushed and closed.
    pub async fn shutdown(self, deadline: Duration) -> Result<()> {
        enforce_shutdown_deadline(deadline, async move {
            info!(stage = "actor-drain", "Ciphernode shutdown barrier started");
            self.bus
                .publish_shutdown_and_wait()
                .await
                .context("failed to persist or acknowledge Shutdown")?;

            info!(
                stage = "event-flush",
                "Ciphernode shutdown barrier advanced"
            );
            self.bus
                .flush_event_pipeline()
                .await
                .context("failed to drain or flush the event pipeline")?;

            info!(
                stage = "store-flush",
                "Ciphernode shutdown barrier advanced"
            );
            self.store
                .shutdown()
                .await
                .context("failed to drain snapshots or flush the data store")?;
            // A shutdown signal can win the CLI's select before a pending projection fails.
            // Finish the durability barriers before reporting that failure.
            if let Some(reason) = self.persistence_health.borrow().as_ref() {
                anyhow::bail!("fatal event pipeline failure: {reason}");
            }
            Ok(())
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[actix::test]
    async fn shutdown_reports_pipeline_failure_during_drain() -> Result<()> {
        use actix::{Actor, Handler};

        struct FailDuringDrain(BusHandle);
        impl Actor for FailDuringDrain {
            type Context = actix::Context<Self>;
        }
        impl Handler<InterfoldEvent> for FailDuringDrain {
            type Result = ();
            fn handle(&mut self, _: InterfoldEvent, _: &mut Self::Context) {
                assert!(self.0.is_shutting_down());
                self.0.fail_event_pipeline("projection drain failed");
            }
        }

        let system = e3_event_system::EventSystem::new().with_fresh_bus();
        let bus = system.handle()?.enable("shutdown-health");
        bus.subscribe_projection(
            FailDuringDrain(bus.clone()).start().recipient(),
            Default::default(),
        )
        .await?;
        let node = CiphernodeHandle {
            address: String::new(),
            store: system.store()?,
            bus,
            history: None,
            peer_id: PeerId::random(),
            net_interface: NetInterfaceKind::Libp2p,
            network_status: NetworkStatus::default(),
            eventstore: system.eventstore_reader()?,
            aggregate_ids: vec![],
            persistence_health: system.failure_receiver(),
            gateway_failures: vec![],
        };
        let health = node.persistence_health();
        assert!(health.borrow().is_none());
        let result = node.shutdown(e3_events::NODE_SHUTDOWN_DEADLINE).await;
        assert_eq!(health.borrow().as_deref(), Some("projection drain failed"));
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("projection drain failed"));
        Ok(())
    }

    #[tokio::test]
    async fn shutdown_deadline_is_enforced() {
        let error = enforce_shutdown_deadline(
            Duration::from_millis(10),
            std::future::pending::<Result<()>>(),
        )
        .await
        .expect_err("pending shutdown must time out")
        .to_string();

        assert!(error.contains("shutdown exceeded its 0.010s deadline"));
    }
}
