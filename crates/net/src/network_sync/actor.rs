// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

use crate::net_interface_handle::NetEventSubscriber;
use actix::{Actor, Addr, AsyncContext, Handler, Message, Recipient, ResponseFuture};
use anyhow::{bail, Context, Result};
use e3_events::{
    prelude::*, trap, AggregateId, BusHandle, CorrelationId, DkgCoordinationKind, E3id, EType,
    EventSource, EventStoreFilter, EventStoreQueryBy, EventStoreQueryResponse, EventType,
    HistoricalNetSyncEventsReceived, HistoricalNetSyncFailed, HistoricalNetSyncStart,
    InterfoldEvent, InterfoldEventData, NetReady, Sequenced, TsAgg, TypedEvent, Unsequenced,
};
use e3_utils::MAILBOX_LIMIT;
use libp2p::PeerId;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    convert::TryInto,
    time::{Duration, Instant},
};
use tokio::sync::mpsc;
use tracing::{debug, error, info, warn};

use crate::{
    direct_requester::DirectRequester,
    direct_responder::DirectResponder,
    domain::{
        build_sync_batch,
        history_messages::FetchEventsSince,
        sync_coordinator::sync_scan_limit,
        wire::{decode_sync, encode_sync, SyncMessageKind},
        EventTranslationService, NetReadiness, ReadinessDecision, SyncBatchOutcome,
    },
    events::{
        await_event, GossipData, IncomingRequest, NetCommand, NetEvent, PeerTarget,
        ProtocolResponse,
    },
    LiveHistory, NetworkPolicy,
};

/// Maximum time to wait for a `ConnectionEstablished` event after all dials
/// failed before publishing `NetReady` anyway.
const NET_READY_CONNECT_TIMEOUT: Duration = Duration::from_secs(60);

/// Bound remote work independently of the actor mailbox. Per-peer admission prevents one
/// authenticated transport identity from occupying the global allowance.
const MAX_IN_FLIGHT_SYNC_REQUESTS: usize = 16;
const MAX_IN_FLIGHT_SYNC_REQUESTS_PER_PEER: usize = 2;

/// Expire storage requests before libp2p's 30-second request timeout so a failed local query cannot
/// retain a responder and permanently consume one of the bounded in-flight slots.
const INCOMING_SYNC_REQUEST_TIMEOUT: Duration = Duration::from_secs(25);
const MAX_SYNC_SCAN_BYTES: u64 = 32 * 1024 * 1024;
const MAX_REBROADCAST_SCAN_EVENTS: u64 = 2_048;
const MAX_REBROADCAST_SCAN_BYTES: u64 = 256 * 1024 * 1024;
/// How often the manager checks for due re-announcements.
const REANNOUNCE_TICK: Duration = Duration::from_secs(15);
/// First re-send of a DKG Ready or Roster message. Later re-sends back off up to the cap.
const DKG_REANNOUNCE_BASE: Duration = Duration::from_secs(30);
const DKG_REANNOUNCE_CAP: Duration = Duration::from_secs(5 * 60);
/// First re-send of this node's decryption share. Later re-sends back off up to the cap.
const SHARE_REANNOUNCE_BASE: Duration = Duration::from_secs(60);
const SHARE_REANNOUNCE_CAP: Duration = Duration::from_secs(10 * 60);
/// Longest time one message is re-sent. It bounds the work when the node misses the event that
/// ends the phase, for example after a restart.
const REANNOUNCE_LIFETIME: Duration = Duration::from_secs(8 * 60 * 60);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncResponseValue {
    pub events: Vec<InterfoldEvent<Unsequenced>>,
    pub ts: u128,
}

impl TryInto<Vec<u8>> for SyncResponseValue {
    type Error = anyhow::Error;

    fn try_into(self) -> Result<Vec<u8>, Self::Error> {
        encode_sync(SyncMessageKind::SyncResponse, &self)
            .context("failed to serialize sync response")
    }
}

impl TryFrom<Vec<u8>> for SyncResponseValue {
    type Error = anyhow::Error;

    fn try_from(value: Vec<u8>) -> Result<Self, Self::Error> {
        decode_sync(&value, SyncMessageKind::SyncResponse)
            .context("failed to deserialize sync response")
    }
}

#[derive(Debug, Clone)]
pub struct SyncRequestSucceeded {
    pub response: SyncResponseValue,
}

struct PendingSyncRequest {
    peer: PeerId,
    responder: DirectResponder,
    /// The live-history time when the request was admitted, before its storage read. The reply
    /// vouches only for what that read can see.
    observed_from: Option<u128>,
}

pub struct NetSyncManager {
    /// Interfold EventBus
    bus: BusHandle,
    /// NetCommand sender to forward commands to the Libp2pNetInterface
    tx: mpsc::Sender<NetCommand>,
    /// NetEvents receiver to receive events
    rx: NetEventSubscriber,
    eventstore: Recipient<EventStoreQueryBy<TsAgg>>,
    requests: HashMap<CorrelationId, PendingSyncRequest>,
    /// Pure readiness state machine.
    readiness: NetReadiness,
    /// Gossipsub topic used to re-broadcast our own forwardable artifacts after a restart.
    topic: String,
    /// Network and deployment identity applied to historical-sync ingress and egress.
    network: NetworkPolicy,
    /// Snapshot-cursor map captured from `HistoricalNetSyncStart`. Bounds the post-restart
    /// re-broadcast query to the in-flight (un-snapshotted) window.
    rebroadcast_since: Option<HashMap<AggregateId, u128>>,
    /// Correlation ids of in-flight re-broadcast EventStore queries, so their responses can be
    /// distinguished from ordinary sync-request responses.
    rebroadcast_query_ids: HashSet<CorrelationId>,
    /// Set once `NetReady` has been published (peers connected or fallback timeout elapsed).
    net_ready: bool,
    /// Guard so the post-restart re-broadcast fires at most once per process.
    rebroadcast_started: bool,
    /// Start without peer history when no peer can serve it, instead of failing the fetch. A
    /// bootstrap node sets this because it uses no E3 history.
    peer_history_optional: bool,
    /// The startup coordinator's recipient for a failed history fetch, from
    /// `HistoricalNetSyncStart`. A history that the node fetched but cannot publish fails startup
    /// through it too.
    history_failure: Option<Recipient<HistoricalNetSyncFailed>>,
    /// Local messages that are gossiped again until their phase ends: the latest signed Ready and
    /// Roster messages, and this node's decryption shares. They go directly to libp2p with a new
    /// delivery ID because EventBus stable-ID dedup suppresses identical re-publications.
    announcements: HashMap<AnnouncementKey, Reannouncement>,
    /// E3s whose terminal stage came from the chain, also in replayed history, newest last. The
    /// node does not re-send their messages, also when the restart re-broadcast returns them.
    ended_e3s: VecDeque<E3id>,
    /// Set when local replay has finished, at `HistoricalNetSyncStart`. Re-sends wait for it, so
    /// that a replayed message is not sent before the replay reaches the end of its E3.
    replay_finished: bool,
    /// Time from which this node stores the network's history live. History replies carry it, so
    /// a requester knows which range a reply vouches for.
    live_history: LiveHistory,
}

/// Identifies one message that the node keeps re-sending.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum AnnouncementKey {
    Dkg(E3id, u64, DkgCoordinationKind),
    DecryptionShare(E3id, u64),
    Commitment(E3id, u32, u32, [u8; 32]),
    Bundle(E3id, u32, u32),
    Ready(E3id, u32),
}

impl AnnouncementKey {
    /// The key of an event that the node re-sends until its phase ends, or `None` for an event
    /// that it does not re-send.
    fn for_event(data: &InterfoldEventData) -> Option<Self> {
        match data {
            InterfoldEventData::DkgCoordination(message) => Some(Self::Dkg(
                message.e3_id.clone(),
                message.party_id,
                message.kind,
            )),
            InterfoldEventData::DecryptionshareCreated(share) => {
                Some(Self::DecryptionShare(share.e3_id.clone(), share.party_id))
            }
            InterfoldEventData::SynchronizedDecryptionMessage(message) => {
                let v = &message.vote;
                let id = v.e3_id.clone();
                Some(match v.statement {
                    e3_events::DecryptionStatement::Ready(_) => Self::Ready(id, v.party_id),
                    _ if message.bundle.is_some() => Self::Bundle(id, v.attempt, v.party_id),
                    e3_events::DecryptionStatement::Commitment(hash) => {
                        Self::Commitment(id, v.attempt, v.party_id, hash)
                    }
                })
            }
            _ => None,
        }
    }

    fn e3_id(&self) -> &E3id {
        match self {
            Self::Dkg(e3_id, ..)
            | Self::DecryptionShare(e3_id, _)
            | Self::Commitment(e3_id, ..)
            | Self::Bundle(e3_id, ..)
            | Self::Ready(e3_id, _) => e3_id,
        }
    }
}

/// Re-send schedule for one message.
struct Reannouncement {
    event: InterfoldEvent<Sequenced>,
    base: Duration,
    cap: Duration,
    sent: u32,
    next_due: Instant,
    expires: Instant,
}

impl NetSyncManager {
    pub fn new(
        bus: &BusHandle,
        tx: &mpsc::Sender<NetCommand>,
        rx: &NetEventSubscriber,
        eventstore: Recipient<EventStoreQueryBy<TsAgg>>,
        topic: &str,
        network: NetworkPolicy,
    ) -> Self {
        Self {
            bus: bus.clone(),
            tx: tx.clone(),
            rx: rx.clone(),
            eventstore,
            requests: HashMap::new(),
            readiness: NetReadiness::new(),
            topic: topic.to_string(),
            network,
            rebroadcast_since: None,
            rebroadcast_query_ids: HashSet::new(),
            net_ready: false,
            rebroadcast_started: false,
            peer_history_optional: false,
            history_failure: None,
            announcements: HashMap::new(),
            ended_e3s: VecDeque::new(),
            replay_finished: false,
            live_history: LiveHistory::default(),
        }
    }

    /// Serve history with the live-history time that the translator begins.
    pub(crate) fn with_live_history(mut self, live_history: LiveHistory) -> Self {
        self.live_history = live_history;
        self
    }
}

#[path = "effects/mod.rs"]
mod effects;
#[path = "handlers.rs"]
mod handlers;

use effects::historical_sync::{handle_sync_request_event, HistoryBounds};
use handlers::{AllPeersDialed, PeerConnected};

#[cfg(test)]
use effects::historical_sync::{
    ask_further_peers, eligible_sync_cursor, fetch_historical_events_for_aggregate,
    fetch_history_from_peers, stored_event_ids, AggregateHistory,
};
#[cfg(test)]
use effects::history_source::{
    FetchDeadline, HistoryRange, HistorySize, MergedEvents, SourceHistory, MAX_KEPT_HISTORY,
};

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
