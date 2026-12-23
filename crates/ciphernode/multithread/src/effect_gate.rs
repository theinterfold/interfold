// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! Replay-safe gate for value-bearing compute effects.

use actix::{Actor, Context, Handler, Recipient};
use alloy::primitives::Address;
use e3_events::{
    BusHandle, ComputeRequest, ComputeRequestError, ComputeRequestKind, ComputeResponse,
    CorrelationId, E3Stage, E3id, Event, EventContextAccessors, EventPublisher, EventSubscriber,
    EventType, InterfoldEvent, InterfoldEventData, ProofType, TypedEvent, VerifyShareProofsRequest,
    ZkRequest,
};
use e3_request::canonical_key::{
    CanonicalDkgAnchors, CanonicalPublicKey, CanonicalPublicKeys, SynchronizedDkgAuthority,
};
use e3_utils::MAILBOX_LIMIT;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use tracing::{debug, info};

use e3_trbfv::lbfv_operation::LbfvOperationId;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum RequestIdentity {
    Legacy(ComputeRequestKind),
    Lbfv(LbfvOperationId),
}

type RequestKey = (E3id, RequestIdentity);

#[derive(Clone)]
#[allow(clippy::large_enum_variant)]
enum ComputeOutcome {
    Response(ComputeResponse),
    Error(ComputeRequestError),
}

struct ForwardedRequest {
    /// IDs under which the request went to the worker, the first one first.
    correlation_ids: Vec<CorrelationId>,
    forwarded_at: Instant,
    waiting: Vec<CorrelationId>,
    outcome: Option<ComputeOutcome>,
}

/// A request that comes again under a new ID this long after it went to the worker, with no
/// result in the gate and no run of it left in the worker, goes to the worker again. EventBus
/// fan-out can drop the result on its way to the gate, and the gate would otherwise keep every
/// later ID waiting for good. The value must stay below the public-key aggregator's l-BFV
/// correlation timeouts, which bound the only in-process re-publishers of an identical l-BFV
/// request. The rule applies to every compute kind: a re-published legacy request (for example a
/// streaming nodes-fold step) must also run again, and a duplicated job is harmless because
/// responses still resolve by correlation ID.
const REFORWARD_AFTER: Duration = Duration::from_secs(10 * 60);

/// Attempts from mailbox handoff through completion. IDs restart each boot, so more than one
/// attempt can share an E3/correlation. A guard owns every entry, even before worker intake.
#[derive(Clone, Default)]
pub(crate) struct RunningJobs(Arc<Mutex<HashMap<(E3id, CorrelationId), RunningState>>>);

struct RunningState {
    runs: usize,
    cancelled: tokio::sync::watch::Sender<bool>,
}

impl Default for RunningState {
    fn default() -> Self {
        Self {
            runs: 0,
            cancelled: tokio::sync::watch::channel(false).0,
        }
    }
}

impl RunningJobs {
    /// Track an attempt until its mailbox item or worker future drops.
    pub(crate) fn start(&self, e3_id: &E3id, correlation: CorrelationId) -> RunningJob {
        let id = (e3_id.clone(), correlation);
        let mut jobs = self.lock();
        let state = jobs.entry(id.clone()).or_default();
        state.runs += 1;
        RunningJob {
            jobs: self.clone(),
            id,
            cancellation: state.cancelled.subscribe(),
        }
    }

    pub(crate) fn any(&self, e3_id: &E3id, ids: &[CorrelationId]) -> bool {
        let running = self.lock();
        ids.iter().any(|id| {
            running
                .get(&(e3_id.clone(), *id))
                .is_some_and(|state| state.runs > 0)
        })
    }

    fn cancel(&self, e3_id: &E3id, id: CorrelationId) {
        if let Some(state) = self.lock().get(&(e3_id.clone(), id)) {
            state.cancelled.send_replace(true);
        }
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<(E3id, CorrelationId), RunningState>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A compute request that the worker runs. Dropping it ends the run.
pub(crate) struct RunningJob {
    jobs: RunningJobs,
    id: (E3id, CorrelationId),
    pub(crate) cancellation: tokio::sync::watch::Receiver<bool>,
}

impl Drop for RunningJob {
    fn drop(&mut self) {
        let mut running = self.jobs.lock();
        if let Some(state) = running.get_mut(&self.id) {
            state.runs -= 1;
            if state.runs == 0 {
                running.remove(&self.id);
            }
        }
    }
}

#[derive(actix::Message)]
#[rtype(result = "()")]
pub(crate) struct ForwardedCompute {
    pub(crate) request: TypedEvent<ComputeRequest>,
    pub(crate) running: RunningJob,
}

/// Buffers compute effects observed during EventStore replay. Legacy requests
/// use their complete payload as the deduplication key. l-BFV requests use
/// their stable operation ID. Identical semantic requests are deduplicated
/// independently of their correlation ID; the newest HLC context wins so a
/// request regenerated by a hydrated actor is preferred over its stale
/// pre-crash copy.
///
/// Deduplication spans the replay-to-live boundary. A later request with the
/// same identity does not repeat the compute. A successful response found during
/// replay satisfies a regenerated request, while a replayed error leaves that
/// request eligible for recovery. The gate sends the result to each requester's
/// correlation ID, including IDs created after restart. Terminal events clear
/// the per-E3 keys.
pub(crate) struct ComputeEffectGate {
    target: Recipient<ForwardedCompute>,
    bus: Option<BusHandle>,
    enabled: bool,
    pending: HashMap<RequestKey, InterfoldEvent>,
    forwarded: HashMap<RequestKey, ForwardedRequest>,
    request_keys_by_correlation: HashMap<CorrelationId, RequestKey>,
    superseded: HashSet<(E3id, CorrelationId)>,
    replayed_responses: HashMap<RequestKey, ComputeOutcome>,
    stages: HashMap<E3id, E3Stage>,
    canonical_keys: CanonicalPublicKeys,
    local_signer: Option<Address>,
    running: RunningJobs,
    reforward_after: Duration,
}

impl ComputeEffectGate {
    fn new(target: Recipient<ForwardedCompute>, initial_stages: HashMap<E3id, E3Stage>) -> Self {
        Self {
            target,
            bus: None,
            enabled: false,
            pending: HashMap::new(),
            forwarded: HashMap::new(),
            request_keys_by_correlation: HashMap::new(),
            superseded: HashSet::new(),
            replayed_responses: HashMap::new(),
            stages: initial_stages,
            canonical_keys: Default::default(),
            local_signer: None,
            running: RunningJobs::default(),
            reforward_after: REFORWARD_AFTER,
        }
    }

    fn with_bus(mut self, bus: BusHandle) -> Self {
        self.bus = Some(bus);
        self
    }

    fn stage_rank(stage: &E3Stage) -> u8 {
        match stage {
            E3Stage::None => 0,
            E3Stage::Requested => 1,
            E3Stage::CommitteeFinalized => 2,
            E3Stage::KeyPublished => 3,
            E3Stage::CiphertextReady => 4,
            E3Stage::Complete => 5,
            E3Stage::Failed => 6,
        }
    }

    fn is_dkg_request(kind: &ComputeRequestKind) -> bool {
        match kind {
            ComputeRequestKind::TrBFV(request) => matches!(
                request,
                e3_trbfv::TrBFVRequest::GenEsiSss(_)
                    | e3_trbfv::TrBFVRequest::GenPkShareAndSkSss(_)
                    | e3_trbfv::TrBFVRequest::CalculateDecryptionKey(_)
                    | e3_trbfv::TrBFVRequest::GenLbfvKeyShares(_)
                    | e3_trbfv::TrBFVRequest::GenLbfvPkShareAndSkSss(_)
            ),
            ComputeRequestKind::Zk(request) => {
                matches!(
                    request,
                    ZkRequest::PkBfv(_)
                        | ZkRequest::PkGeneration(_)
                        | ZkRequest::ShareComputation(_)
                        | ZkRequest::ShareEncryption(_)
                        | ZkRequest::DkgShareDecryption(_)
                        | ZkRequest::VerifyShareDecryptionProofs(_)
                        | ZkRequest::PkAggregation(_)
                        | ZkRequest::NodeDkgFold(_)
                        | ZkRequest::NodesFoldStep(_)
                        | ZkRequest::DkgAggregation(_)
                        | ZkRequest::SynchronizedDkg(_)
                        | ZkRequest::LbfvPkGeneration(_)
                        | ZkRequest::RlkGeneration(_)
                        | ZkRequest::LbfvPkAggregation(_)
                        | ZkRequest::RlkAggregation(_)
                        | ZkRequest::LbfvGenerationFold(_)
                        | ZkRequest::NodeDkgFoldV2(_)
                        | ZkRequest::NodesFoldV2Step(_)
                        | ZkRequest::LbfvAggregationFold(_)
                        | ZkRequest::DkgAggregationV2(_)
                        | ZkRequest::LbfvNodeDkgFold(_)
                        | ZkRequest::LbfvDkgShareDecryption(_)
                ) || matches!(
                    request,
                    ZkRequest::VerifyShareProofs(request)
                        if !Self::is_threshold_decryption_verification(request)
                )
            }
        }
    }

    /// `VerifyShareProofs` carries both DKG proofs (C1-C3) and final
    /// threshold-decryption proofs (C6). Inspect the signed proof type so a
    /// lifecycle filter cannot discard valid C6 work after key publication.
    fn is_threshold_decryption_verification(request: &VerifyShareProofsRequest) -> bool {
        let mut proofs = request
            .party_proofs
            .iter()
            .flat_map(|party| party.signed_proofs.iter());
        let Some(first) = proofs.next() else {
            return false;
        };

        first.payload.proof_type == ProofType::C6ThresholdShareDecryption
            && proofs.all(|proof| proof.payload.proof_type == ProofType::C6ThresholdShareDecryption)
    }

    fn request_is_obsolete(&self, e3_id: &E3id, kind: &ComputeRequestKind) -> bool {
        let key = if Self::is_dkg_request(kind) {
            self.canonical_keys.get(e3_id)
        } else {
            None
        };
        Self::request_is_obsolete_at_stage(
            self.stages.get(e3_id),
            kind,
            key.as_ref(),
            self.local_signer,
        )
    }

    /// Accusation work of a failed E3 runs until the request completes, so that a node can still
    /// vote on an accusation whose proof it has not verified.
    fn is_accusation_request(kind: &ComputeRequestKind) -> bool {
        matches!(
            kind,
            ComputeRequestKind::Zk(ZkRequest::ReverifyAccusedProof(_))
        )
    }

    fn request_is_obsolete_at_stage(
        stage: Option<&E3Stage>,
        kind: &ComputeRequestKind,
        key: Option<&CanonicalPublicKey>,
        signer: Option<Address>,
    ) -> bool {
        if stage.is_some_and(E3Stage::is_terminal) {
            return stage != Some(&E3Stage::Failed) || !Self::is_accusation_request(kind);
        }
        let published = matches!(
            stage,
            Some(E3Stage::KeyPublished | E3Stage::CiphertextReady)
        ) || key
            .is_some_and(|key| matches!(key.dkg_anchors, CanonicalDkgAnchors::Synchronized(_)));
        if !published {
            return false;
        }
        match kind {
            ComputeRequestKind::Zk(ZkRequest::SynchronizedDkg(work)) => !key
                .zip(signer)
                .is_some_and(|(key, owner)| key.matches_late_recipient_work(owner, work)),
            _ => Self::is_dkg_request(kind),
        }
    }

    /// Every l-BFV operation ID belongs to DKG work, so an l-BFV key ends where DKG work ends.
    fn identity_is_obsolete_at_stage(
        stage: Option<&E3Stage>,
        identity: &RequestIdentity,
        key: Option<&CanonicalPublicKey>,
        signer: Option<Address>,
    ) -> bool {
        match identity {
            RequestIdentity::Legacy(kind) => {
                Self::request_is_obsolete_at_stage(stage, kind, key, signer)
            }
            RequestIdentity::Lbfv(_) => match stage {
                Some(E3Stage::Complete | E3Stage::Failed) => true,
                Some(stage) => Self::stage_rank(stage) >= Self::stage_rank(&E3Stage::KeyPublished),
                None => false,
            },
        }
    }

    fn record_stage(&mut self, e3_id: E3id, new_stage: E3Stage) {
        // A complete request is final, also after a failure: its accusation work ended too.
        let should_advance = self
            .stages
            .get(&e3_id)
            .map(|current| {
                *current != E3Stage::Complete
                    && Self::stage_rank(&new_stage) > Self::stage_rank(current)
            })
            .unwrap_or(true);
        if should_advance {
            self.stages.insert(e3_id, new_stage);
        }
    }

    fn request_identity(kind: &ComputeRequestKind) -> RequestIdentity {
        let operation_id = match kind {
            ComputeRequestKind::TrBFV(request) => request.lbfv_operation_id(),
            ComputeRequestKind::Zk(request) => request.lbfv_operation_id(),
        };
        operation_id
            .map(RequestIdentity::Lbfv)
            .unwrap_or_else(|| RequestIdentity::Legacy(kind.clone()))
    }

    /// Extract the dedup key from a ComputeRequest event, if it is one.
    fn request_key(event: &InterfoldEvent) -> Option<RequestKey> {
        match event.get_data() {
            InterfoldEventData::ComputeRequest(request)
                if event.source() == e3_events::EventSource::Local
                    || !Self::synchronized_generation(&request.request) =>
            {
                Some((
                    request.e3_id.clone(),
                    Self::request_identity(&request.request),
                ))
            }
            _ => None,
        }
    }

    fn synchronized_generation(kind: &ComputeRequestKind) -> bool {
        match kind {
            ComputeRequestKind::Zk(ZkRequest::SynchronizedDkg(_)) => true,
            ComputeRequestKind::Zk(ZkRequest::PkAggregation(request)) => {
                request.params_profile.protocol()
                    == e3_fhe_params::BfvDecryptionProtocol::Synchronized
            }
            _ => false,
        }
    }

    /// l-BFV aggregation steps that have no operation ID, so the gate keys them by their whole
    /// payload. The aggregator's redrive publishes them again unchanged under a new correlation.
    fn redriven_lbfv_aggregation(kind: &ComputeRequestKind) -> bool {
        matches!(
            kind,
            ComputeRequestKind::Zk(
                ZkRequest::LbfvAggregationFold(_)
                    | ZkRequest::NodesFoldV2Step(_)
                    | ZkRequest::DkgAggregationV2(_)
            )
        )
    }

    fn legacy_kind(identity: &RequestIdentity) -> Option<&ComputeRequestKind> {
        match identity {
            RequestIdentity::Legacy(kind) => Some(kind),
            RequestIdentity::Lbfv(_) => None,
        }
    }

    /// Forward a compute once. Send its outcome to later request IDs.
    fn forward(&mut self, event: InterfoldEvent) -> bool {
        if let Some(key) = Self::request_key(&event) {
            let InterfoldEventData::ComputeRequest(request) = event.get_data() else {
                return false;
            };
            if self.request_is_obsolete(&request.e3_id, &request.request) {
                debug!(e3_id = %request.e3_id, "dropping compute effect made obsolete by lifecycle stage");
                return false;
            }
            if let ComputeRequestKind::Zk(ZkRequest::ThresholdShareDecryption(proof)) =
                &request.request
            {
                if !self.canonical_keys.accepts_request(&request.e3_id, proof) {
                    debug!(e3_id = %request.e3_id, "Discarding C6 compute work without canonical public inputs");
                    return false;
                }
            }
            let correlation_id = request.correlation_id;
            if self.superseded.contains(&(key.0.clone(), correlation_id)) {
                return false;
            }
            self.supersede_publication(&key);
            self.request_keys_by_correlation
                .insert(correlation_id, key.clone());
            if let Some(outcome) = self.replayed_responses.get(&key) {
                self.publish_outcome(outcome, correlation_id, &event);
                debug!(
                    e3_id = %key.0,
                    "reused a durable compute response instead of repeating completed work"
                );
                return false;
            }
            match self.forwarded.get_mut(&key) {
                Some(forwarded) if forwarded.correlation_ids.contains(&correlation_id) => {
                    debug!("dropping duplicate compute effect with the same correlation ID");
                    return false;
                }
                Some(forwarded) => {
                    // A cached local worker error must not answer a fresh attempt: the
                    // aggregator's redrive publishes an l-BFV operation again under a new ID, and
                    // the cached error would keep key publication stalled until a restart.
                    let failed_generation = match forwarded.outcome.clone() {
                        Some(ComputeOutcome::Error(_))
                            if matches!(key.1, RequestIdentity::Lbfv(_))
                                || Self::legacy_kind(&key.1).is_some_and(|kind| {
                                    Self::synchronized_generation(kind)
                                        || Self::redriven_lbfv_aggregation(kind)
                                }) =>
                        {
                            true
                        }
                        Some(outcome) => {
                            self.publish_outcome(&outcome, correlation_id, &event);
                            return false;
                        }
                        None => false,
                    };
                    if self.running.any(&key.0, &forwarded.correlation_ids)
                        || (!failed_generation
                            && forwarded.forwarded_at.elapsed() < self.reforward_after)
                    {
                        if !forwarded.waiting.contains(&correlation_id) {
                            forwarded.waiting.push(correlation_id);
                        }
                        return false;
                    }
                    info!(
                        e3_id = %key.0,
                        failed_generation,
                        "Sending a fresh correlated compute attempt to the worker"
                    );
                    forwarded.correlation_ids.push(correlation_id);
                    forwarded.forwarded_at = Instant::now();
                    forwarded.outcome = None;
                }
                None => {
                    self.forwarded.insert(
                        key,
                        ForwardedRequest {
                            correlation_ids: vec![correlation_id],
                            forwarded_at: Instant::now(),
                            waiting: Vec::new(),
                            outcome: None,
                        },
                    );
                }
            }
            let running = self.running.start(&request.e3_id, correlation_id);
            let (data, ec) = event.into_components();
            let InterfoldEventData::ComputeRequest(request) = data else {
                unreachable!("checked compute request above")
            };
            self.target.do_send(ForwardedCompute {
                request: TypedEvent::new(request, ec),
                running,
            });
            return true;
        }
        false
    }

    fn supersede_publication(&mut self, current: &RequestKey) {
        let publication = |identity: &RequestIdentity| {
            matches!(identity,
                RequestIdentity::Legacy(ComputeRequestKind::Zk(ZkRequest::SynchronizedDkg(work)))
                    if matches!(work.job, e3_events::SynchronizedDkgProofJob::Publication { .. })
            )
        };
        if !publication(&current.1) {
            return;
        }
        let obsolete = self
            .forwarded
            .keys()
            .filter(|key| key.0 == current.0 && *key != current && publication(&key.1))
            .cloned()
            .collect::<Vec<_>>();
        for key in obsolete {
            if let Some(old) = self.forwarded.remove(&key) {
                self.superseded.extend(
                    old.correlation_ids
                        .iter()
                        .chain(&old.waiting)
                        .map(|id| (key.0.clone(), *id)),
                );
                if old.outcome.is_none() {
                    for id in old.correlation_ids {
                        self.running.cancel(&key.0, id);
                    }
                }
            }
            self.replayed_responses.remove(&key);
            self.request_keys_by_correlation
                .retain(|_, value| value != &key);
        }
    }

    fn on_outcome(&mut self, event: &InterfoldEvent) {
        let (correlation_id, outcome) = match event.get_data() {
            InterfoldEventData::ComputeResponse(response) => (
                response.correlation_id,
                ComputeOutcome::Response(response.clone()),
            ),
            InterfoldEventData::ComputeRequestError(error) => (
                *error.correlation_id(),
                ComputeOutcome::Error(error.clone()),
            ),
            _ => return,
        };
        // An ID names one request. An outcome of another E3 under the same ID answers a request of
        // an earlier boot, so it must not answer, or be kept for, the request that holds the ID now.
        let outcome_e3 = match &outcome {
            ComputeOutcome::Response(response) => &response.e3_id,
            ComputeOutcome::Error(error) => &error.request().e3_id,
        };
        let key = self
            .request_keys_by_correlation
            .get(&correlation_id)
            .filter(|key| &key.0 == outcome_e3)
            .filter(|key| {
                event.source() == e3_events::EventSource::Local
                    || !Self::legacy_kind(&key.1).is_some_and(Self::synchronized_generation)
            })
            .cloned();
        let forwarded_key = key.as_ref().filter(|key| {
            self.forwarded
                .get(*key)
                .is_some_and(|forwarded| forwarded.correlation_ids.contains(&correlation_id))
        });
        let Some(forwarded_key) = forwarded_key else {
            // During EventStore replay, a successful response can arrive before effects are
            // enabled. Keep it by semantic request so a freshly hydrated actor receives the same
            // value under its new correlation ID. Do not cache errors: an old OOM or process
            // failure must not suppress a fresh recovery attempt.
            if matches!(outcome, ComputeOutcome::Response(_)) {
                if let Some(key) = key {
                    self.replayed_responses.insert(key, outcome);
                }
            }
            return;
        };
        let forwarded = self
            .forwarded
            .get_mut(forwarded_key)
            .expect("forwarded key was checked above");
        if matches!(forwarded.outcome, Some(ComputeOutcome::Response(_))) {
            // A request sent to the worker again can finish twice. Keep the first success.
            return;
        }
        if matches!(outcome, ComputeOutcome::Error(_))
            && forwarded.correlation_ids.last() != Some(&correlation_id)
        {
            // A late failure cannot answer a newer attempt or its waiting correlations.
            return;
        }
        forwarded.outcome = Some(outcome.clone());
        // The worker answers each ID it ran itself.
        let waiting = std::mem::take(&mut forwarded.waiting);
        for waiting_id in waiting {
            self.publish_outcome(&outcome, waiting_id, event);
        }
    }

    fn publish_outcome(
        &self,
        outcome: &ComputeOutcome,
        correlation_id: CorrelationId,
        cause: &InterfoldEvent,
    ) {
        let Some(bus) = &self.bus else {
            return;
        };
        let result = match outcome {
            ComputeOutcome::Response(response) => bus.publish(
                ComputeResponse::new(
                    response.response.clone(),
                    correlation_id,
                    response.e3_id.clone(),
                ),
                cause.get_ctx().clone(),
            ),
            ComputeOutcome::Error(error) => {
                let mut request = error.request().clone();
                request.correlation_id = correlation_id;
                bus.publish(
                    ComputeRequestError::new(error.get_err().clone(), request),
                    cause.get_ctx().clone(),
                )
            }
        };
        if let Err(error) = result {
            tracing::error!("failed to send compute outcome to a retried request: {error}");
        }
    }

    pub(crate) fn attach(
        bus: &BusHandle,
        target: Recipient<ForwardedCompute>,
        initial_stages: HashMap<E3id, E3Stage>,
        canonical_keys: CanonicalPublicKeys,
        local_signer: Option<Address>,
        running: RunningJobs,
    ) {
        let mut gate = Self::new(target, initial_stages).with_bus(bus.clone());
        gate.canonical_keys = canonical_keys;
        gate.local_signer = local_signer;
        gate.running = running;
        let gate = gate.start();
        bus.subscribe_all(
            &[
                EventType::ComputeRequest,
                EventType::ComputeResponse,
                EventType::ComputeRequestError,
                EventType::EffectsEnabled,
                EventType::E3Requested,
                EventType::SynchronizedDkgContextEstablished,
                EventType::E3RequestComplete,
                EventType::E3Failed,
                EventType::E3StageChanged,
                EventType::EvmLogObserved,
            ],
            gate.recipient(),
        );
    }

    fn queue(&mut self, event: InterfoldEvent) {
        let InterfoldEventData::ComputeRequest(request) = event.get_data() else {
            return;
        };
        let Some(key) = Self::request_key(&event) else {
            return;
        };
        self.request_keys_by_correlation
            .insert(request.correlation_id, key.clone());
        match self.pending.entry(key) {
            std::collections::hash_map::Entry::Occupied(mut entry)
                if event.ts() > entry.get().ts() =>
            {
                entry.insert(event);
            }
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(event);
            }
            _ => {}
        }
    }

    fn enable(&mut self) {
        self.enabled = true;
        let mut pending: Vec<_> = self.pending.drain().map(|(_, event)| event).collect();
        pending.sort_by_key(EventContextAccessors::ts);
        let count = pending.len();
        for event in pending {
            self.forward(event);
        }
        info!(count, "released replay-safe compute effects");
    }

    /// Clear the keys of the work of `e3_id` that its stage makes obsolete. A failure keeps the
    /// accusation work; a complete request keeps nothing.
    fn cancel(&mut self, e3_id: &E3id) {
        let stage = self.stages.get(e3_id).cloned();
        let key = self.canonical_keys.get(e3_id);
        let obsolete = |(id, identity): &RequestKey| {
            id == e3_id
                && Self::identity_is_obsolete_at_stage(
                    stage.as_ref(),
                    identity,
                    key.as_ref(),
                    self.local_signer,
                )
        };
        self.pending.retain(|work, _| !obsolete(work));
        let selection = self.canonical_keys.synchronized_selection(e3_id);
        let synchronized =
            selection.is_some() || self.canonical_keys.synchronized_context(e3_id).is_some();
        let local_owner = |party: u32| {
            self.local_signer.is_some_and(|signer| {
                selection
                    .as_ref()
                    .is_none_or(|s| s.committee.get(party as usize) == Some(&signer))
            })
        };
        let ends = |work @ (_, identity): &RequestKey| {
            if !obsolete(work) {
                return false;
            }
            if stage.as_ref().is_some_and(E3Stage::is_terminal) {
                return true;
            }
            // The controller callback precedes the two registry logs. A join dispatched locally
            // before that callback may finish; no new dispatch or setup is authorized in the gap.
            if key.is_none()
                && matches!(Self::legacy_kind(identity), Some(ComputeRequestKind::Zk(ZkRequest::SynchronizedDkg(work)))
                    if matches!(&work.job, e3_events::SynchronizedDkgProofJob::Recipient { expected, .. }
                        if expected.recipient == work.context.party_id && local_owner(expected.recipient)
                        && !expected.dealers.contains(&expected.recipient)))
            {
                return false;
            }
            // C0–C4 use shared job shapes. Retire them for a known synchronized request;
            // already-dispatched SS work still owes its outcomes to waiting correlations.
            synchronized || Self::legacy_kind(identity).is_some_and(Self::synchronized_generation)
        };
        for (_, request) in self.forwarded.iter().filter(|(key, _)| ends(key)) {
            if request.outcome.is_none() {
                for id in &request.correlation_ids {
                    self.running.cancel(e3_id, *id);
                }
            }
        }
        self.forwarded.retain(|key, _| !ends(key));
        self.replayed_responses.retain(|key, _| !ends(key));
        self.request_keys_by_correlation.retain(|_, key| !ends(key));
        if stage.as_ref().is_some_and(|stage| {
            Self::stage_rank(stage) >= Self::stage_rank(&E3Stage::KeyPublished)
        }) {
            self.superseded.retain(|(id, _)| id != e3_id);
        }
    }
}

impl Actor for ComputeEffectGate {
    type Context = Context<Self>;

    fn started(&mut self, ctx: &mut Self::Context) {
        ctx.set_mailbox_capacity(MAILBOX_LIMIT);
    }
}

impl Handler<InterfoldEvent> for ComputeEffectGate {
    type Result = ();

    fn handle(&mut self, event: InterfoldEvent, _: &mut Self::Context) {
        match event.get_data() {
            InterfoldEventData::ComputeRequest(_) if self.enabled => {
                self.forward(event);
            }
            InterfoldEventData::ComputeRequest(_) => self.queue(event),
            InterfoldEventData::ComputeResponse(_) | InterfoldEventData::ComputeRequestError(_) => {
                self.on_outcome(&event);
            }
            InterfoldEventData::EffectsEnabled(_) => self.enable(),
            InterfoldEventData::E3RequestComplete(complete) => {
                // The request ends after a failure too, so Complete replaces Failed here.
                self.stages
                    .insert(complete.e3_id.clone(), E3Stage::Complete);
                self.cancel(&complete.e3_id);
            }
            InterfoldEventData::E3Failed(failed) => {
                self.record_stage(failed.e3_id.clone(), E3Stage::Failed);
                self.cancel(&failed.e3_id);
            }
            InterfoldEventData::E3StageChanged(stage) => {
                self.record_stage(stage.e3_id.clone(), stage.new_stage.clone());
                self.cancel(&stage.e3_id);
            }
            data if event.source() == e3_events::EventSource::Evm => {
                if let Some(id) = SynchronizedDkgAuthority::observation_id(data) {
                    if self.canonical_keys.get(id).is_some_and(|key| {
                        matches!(key.dkg_anchors, CanonicalDkgAnchors::Synchronized(_))
                    }) {
                        self.record_stage(id.clone(), E3Stage::KeyPublished);
                        self.cancel(id);
                    }
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    mod late_recipient;

    use super::*;
    use actix::{Addr, Message, ResponseFuture};
    use e3_committee::CiphernodesCommitteeSize;
    use e3_crypto::SensitiveBytes;
    use e3_events::{
        hlc_factory::HlcFactory, ComputeRequest, ComputeRequestErrorKind, ComputeResponseKind,
        E3RequestComplete, EffectsEnabled, EventBus, EventBusConfig, EventConstructorWithTimestamp,
        EventSource, HistoryCollector, LbfvPkAggregationProofRequest, LbfvPkGenerationProofRequest,
        PartyProofsToVerify, PkBfvProofRequest, Proof, ProofPayload, RlkAggregationProofRequest,
        RlkGenerationProofRequest, Sequencer, SignedProofPayload, StoreEventRequested, TakeEvents,
        Unsequenced, VerifyShareProofsRequest, ZkError, ZkRequest, ZkResponse,
    };
    use e3_fhe_params::BfvPreset;
    use e3_trbfv::lbfv_operation::LbfvOperationId;
    use e3_utils::ArcBytes;
    use e3_zk_config::CircuitName;

    fn proof_domain() -> e3_committee_hash::LbfvProofDomainContext {
        e3_zk_samples::lbfv_proof_domain::sample_lbfv_proof_domain()
    }

    #[derive(Message)]
    #[rtype(result = "Vec<CorrelationId>")]
    struct Received;

    #[derive(Default)]
    struct Recorder(Vec<CorrelationId>);

    impl Actor for Recorder {
        type Context = Context<Self>;
    }

    impl Handler<ForwardedCompute> for Recorder {
        type Result = ();

        fn handle(&mut self, msg: ForwardedCompute, _: &mut Self::Context) {
            self.0.push(msg.request.correlation_id);
        }
    }

    impl Handler<Received> for Recorder {
        type Result = ResponseFuture<Vec<CorrelationId>>;

        fn handle(&mut self, _: Received, _: &mut Self::Context) -> Self::Result {
            let received = self.0.clone();
            Box::pin(async move { received })
        }
    }

    #[derive(Default)]
    struct TestEventStore {
        next_seq: u64,
    }

    impl Actor for TestEventStore {
        type Context = Context<Self>;
    }

    impl Handler<StoreEventRequested> for TestEventStore {
        type Result = ();

        fn handle(&mut self, msg: StoreEventRequested, _: &mut Self::Context) {
            let seq = self.next_seq;
            self.next_seq += 1;
            let (sender, response) = msg.into_stored(seq);
            let _ = sender.try_send(response);
        }
    }

    impl Handler<e3_events::FlushEventStores> for TestEventStore {
        type Result = anyhow::Result<()>;
        fn handle(
            &mut self,
            _: e3_events::FlushEventStores,
            _: &mut Self::Context,
        ) -> Self::Result {
            Ok(())
        }
    }

    pub(crate) fn test_bus() -> (BusHandle, Addr<HistoryCollector<InterfoldEvent>>) {
        let event_bus =
            EventBus::<InterfoldEvent>::new(EventBusConfig { deduplicate: true }).start();
        let store = TestEventStore::default().start();
        let sequencer =
            Sequencer::new_with_flush(&event_bus, store.clone().recipient(), store.recipient())
                .start();
        let bus = BusHandle::new(event_bus, sequencer, HlcFactory::new()).enable("test-gate");
        let history = bus.history();
        (bus, history)
    }

    fn outcome_event(data: impl Into<InterfoldEventData>) -> InterfoldEvent {
        InterfoldEvent::<Unsequenced>::new_with_timestamp(
            data.into(),
            None,
            50,
            None,
            EventSource::Local,
        )
        .into_sequenced(4)
    }

    async fn next_outcome(history: &Addr<HistoryCollector<InterfoldEvent>>) -> InterfoldEvent {
        let mut result = history
            .send(TakeEvents::<InterfoldEvent>::new(1))
            .await
            .unwrap();
        assert!(!result.timed_out, "expected a mirrored compute outcome");
        result.events.pop().unwrap()
    }

    fn response(correlation_id: CorrelationId) -> ComputeResponse {
        ComputeResponse::new(
            ComputeResponseKind::Zk(ZkResponse::PkBfv(e3_events::PkBfvProofResponse::new(
                Proof::new(
                    CircuitName::PkBfv,
                    ArcBytes::from_bytes(&[1]),
                    ArcBytes::from_bytes(&[2]),
                ),
            ))),
            correlation_id,
            E3id::new("4", 1),
        )
    }

    fn failure(correlation_id: CorrelationId) -> ComputeRequestError {
        let InterfoldEventData::ComputeRequest(request) = compute(correlation_id, 10).into_data()
        else {
            unreachable!();
        };
        ComputeRequestError::new(
            ComputeRequestErrorKind::Zk(ZkError::ProofGenerationFailed("failed".into())),
            request,
        )
    }

    fn compute(correlation_id: CorrelationId, timestamp: u128) -> InterfoldEvent {
        let request = ComputeRequest::zk(
            ZkRequest::PkBfv(PkBfvProofRequest::new(
                ArcBytes::from_bytes(&[]),
                e3_fhe_params::BfvProfile::SsInsecure64,
                CiphernodesCommitteeSize::Micro,
            )),
            correlation_id,
            E3id::new("4", 1),
        );
        InterfoldEvent::<Unsequenced>::new_with_timestamp(
            request.into(),
            None,
            timestamp,
            None,
            EventSource::Local,
        )
        .into_sequenced(1)
    }

    fn lbfv_compute(
        correlation_id: CorrelationId,
        timestamp: u128,
        artifact: &[u8],
    ) -> InterfoldEvent {
        let mut proof_request = LbfvPkGenerationProofRequest {
            operation_id: LbfvOperationId([0; 32]),
            proof_domain: proof_domain(),
            party_id: 0,
            public_key_share_bytes: ArcBytes::from_bytes(artifact),
            secret_key_bytes: SensitiveBytes::from_encrypted(&[]),
            row_index: 0,
            params_preset: BfvPreset::SecureThreshold16384,
            committee_size: CiphernodesCommitteeSize::Minimum,
        };
        proof_request.operation_id = proof_request.expected_operation_id();
        let request = ComputeRequest::zk(
            ZkRequest::LbfvPkGeneration(proof_request),
            correlation_id,
            E3id::new("4", 1),
        );
        InterfoldEvent::<Unsequenced>::new_with_timestamp(
            request.into(),
            None,
            timestamp,
            None,
            EventSource::Local,
        )
        .into_sequenced(1)
    }

    fn share_verification_compute(
        correlation_id: CorrelationId,
        timestamp: u128,
        proof_type: ProofType,
        circuit: CircuitName,
    ) -> InterfoldEvent {
        let proof = SignedProofPayload {
            payload: ProofPayload {
                e3_id: E3id::new("4", 1),
                proof_type,
                proof: Proof::new(
                    circuit,
                    ArcBytes::from_bytes(&[1]),
                    ArcBytes::from_bytes(&[2]),
                ),
            },
            signature: ArcBytes::from_bytes(&[3]),
        };
        let request = ComputeRequest::zk(
            ZkRequest::VerifyShareProofs(VerifyShareProofsRequest {
                party_proofs: vec![PartyProofsToVerify {
                    sender_party_id: 0,
                    signed_proofs: vec![proof],
                }],
                params_profile: e3_fhe_params::BfvProfile::SsInsecure64,
                committee_size: CiphernodesCommitteeSize::Micro,
            }),
            correlation_id,
            E3id::new("4", 1),
        );
        InterfoldEvent::<Unsequenced>::new_with_timestamp(
            request.into(),
            None,
            timestamp,
            None,
            EventSource::Local,
        )
        .into_sequenced(1)
    }

    /// An accusation's re-verification of the forwarded C3a proof of `party`.
    fn accusation_compute(
        correlation_id: CorrelationId,
        timestamp: u128,
        party: u64,
    ) -> InterfoldEvent {
        let InterfoldEventData::ComputeRequest(mut request) = share_verification_compute(
            correlation_id,
            timestamp,
            ProofType::C3aSkShareEncryption,
            CircuitName::ShareEncryption,
        )
        .into_data() else {
            unreachable!();
        };
        let ComputeRequestKind::Zk(ZkRequest::VerifyShareProofs(mut proofs)) = request.request
        else {
            unreachable!();
        };
        proofs.party_proofs[0].sender_party_id = party;
        request.request = ComputeRequestKind::Zk(ZkRequest::ReverifyAccusedProof(proofs));
        InterfoldEvent::<Unsequenced>::new_with_timestamp(
            request.into(),
            None,
            timestamp,
            None,
            EventSource::Local,
        )
        .into_sequenced(1)
    }

    /// `compute` for another E3: the request that a fresh boot can number like an old one.
    fn compute_for_other_e3(correlation_id: CorrelationId, timestamp: u128) -> InterfoldEvent {
        let InterfoldEventData::ComputeRequest(mut request) =
            compute(correlation_id, timestamp).into_data()
        else {
            unreachable!();
        };
        request.e3_id = E3id::new("4", 2);
        InterfoldEvent::<Unsequenced>::new_with_timestamp(
            request.into(),
            None,
            timestamp,
            None,
            EventSource::Local,
        )
        .into_sequenced(1)
    }

    fn failed() -> InterfoldEvent {
        InterfoldEvent::<Unsequenced>::new_with_timestamp(
            e3_events::E3Failed {
                e3_id: E3id::new("4", 1),
                failed_at_stage: E3Stage::CommitteeFinalized,
                reason: e3_events::FailureReason::DKGInvalidShares,
            }
            .into(),
            None,
            35,
            None,
            EventSource::Evm,
        )
        .into_sequenced(3)
    }

    fn effects_enabled() -> InterfoldEvent {
        InterfoldEvent::<Unsequenced>::new_with_timestamp(
            EffectsEnabled::new().into(),
            None,
            30,
            None,
            EventSource::Local,
        )
        .into_sequenced(2)
    }

    fn completed() -> InterfoldEvent {
        InterfoldEvent::<Unsequenced>::new_with_timestamp(
            E3RequestComplete {
                e3_id: E3id::new("4", 1),
            }
            .into(),
            None,
            25,
            None,
            EventSource::Local,
        )
        .into_sequenced(2)
    }

    #[test]
    fn classifies_all_lbfv_row_requests_as_dkg_work() {
        let preset = BfvPreset::SecureThreshold16384;
        let committee_size = CiphernodesCommitteeSize::Minimum;
        let bytes = || ArcBytes::from_bytes(&[]);
        let sensitive = || SensitiveBytes::from_encrypted(&[]);
        let requests = [
            ZkRequest::LbfvPkGeneration(LbfvPkGenerationProofRequest {
                operation_id: LbfvOperationId([1; 32]),
                proof_domain: proof_domain(),
                party_id: 0,
                public_key_share_bytes: bytes(),
                secret_key_bytes: sensitive(),
                row_index: 0,
                params_preset: preset,
                committee_size,
            }),
            ZkRequest::RlkGeneration(RlkGenerationProofRequest {
                operation_id: LbfvOperationId([2; 32]),
                proof_domain: proof_domain(),
                party_id: 0,
                rlk_share_bytes: bytes(),
                secret_key_bytes: sensitive(),
                r_bytes: sensitive(),
                errors_d0_bytes: Vec::new(),
                errors_d2_bytes: Vec::new(),
                row_index: 0,
                params_preset: preset,
                committee_size,
            }),
            ZkRequest::LbfvPkAggregation(LbfvPkAggregationProofRequest {
                operation_id: LbfvOperationId([3; 32]),
                proof_domain: proof_domain(),
                aggregator_party_id: 0,
                party_ids: Vec::new(),
                share_bytes: Vec::new(),
                row_index: 0,
                params_preset: preset,
                committee_size,
            }),
            ZkRequest::RlkAggregation(RlkAggregationProofRequest {
                operation_id: LbfvOperationId([4; 32]),
                proof_domain: proof_domain(),
                aggregator_party_id: 0,
                party_ids: Vec::new(),
                share_bytes: Vec::new(),
                row_index: 0,
                component: e3_zk_witness::threshold::rlk_aggregation::RlkAggregationComponent::D0,
                params_preset: preset,
                committee_size,
            }),
        ];

        assert!(requests.into_iter().all(|request| {
            ComputeEffectGate::is_dkg_request(&ComputeRequestKind::Zk(request))
        }));

        assert!(ComputeEffectGate::is_dkg_request(
            &ComputeRequestKind::TrBFV(e3_trbfv::TrBFVRequest::GenLbfvKeyShares(
                e3_trbfv::gen_lbfv_key_shares::GenLbfvKeySharesRequest {
                    operation_id: LbfvOperationId([0; 32]),
                    session_id: [1; 32],
                    party_id: 0,
                    secret_key_bytes: sensitive(),
                    generation_seed: sensitive(),
                    params_preset: preset,
                    ciphertext_level: 0,
                    key_level: 0,
                }
            ))
        ));
    }

    #[actix::test]
    async fn buffers_until_enabled_and_keeps_newest_semantic_retry() {
        let recorder = Recorder::default().start();
        let gate = ComputeEffectGate::new(recorder.clone().recipient(), HashMap::new()).start();
        let stale = CorrelationId::new();
        let regenerated = CorrelationId::new();

        gate.send(compute(stale, 10)).await.unwrap();
        gate.send(compute(regenerated, 20)).await.unwrap();
        assert!(recorder.send(Received).await.unwrap().is_empty());

        gate.send(effects_enabled()).await.unwrap();
        assert_eq!(recorder.send(Received).await.unwrap(), vec![regenerated]);
    }

    #[actix::test]
    async fn replayed_success_satisfies_regenerated_request_without_recomputing() {
        let (bus, history) = test_bus();
        let recorder = Recorder::default().start();
        let gate = ComputeEffectGate::new(recorder.clone().recipient(), HashMap::new())
            .with_bus(bus)
            .start();
        let durable = CorrelationId::new();
        let regenerated = CorrelationId::new();

        gate.send(compute(durable, 10)).await.unwrap();
        gate.send(outcome_event(response(durable))).await.unwrap();
        gate.send(compute(regenerated, 20)).await.unwrap();
        gate.send(effects_enabled()).await.unwrap();

        assert!(recorder.send(Received).await.unwrap().is_empty());
        assert!(matches!(
            next_outcome(&history).await.into_data(),
            InterfoldEventData::ComputeResponse(result)
                if result.correlation_id == regenerated
        ));
    }

    #[actix::test]
    async fn replayed_native_success_reuses_exact_encrypted_bytes() {
        use e3_crypto::{Cipher, SensitiveBytes};
        use e3_trbfv::{
            gen_esi_sss::{GenEsiSssRequest, GenEsiSssResponse},
            shares::{Encrypted, SharedSecret},
            TrBFVConfig, TrBFVRequest, TrBFVResponse,
        };

        let cipher = Cipher::from_password("native-replay-test").await.unwrap();
        let work = TrBFVRequest::GenEsiSss(GenEsiSssRequest {
            trbfv_config: TrBFVConfig::new(ArcBytes::default(), 3, 1),
            e_sm_raw: SensitiveBytes::new(vec![1, 2, 3], &cipher).unwrap(),
        });
        // Opaque encrypted fixtures exercise byte reuse, not validity of the underlying share.
        let material = TrBFVResponse::GenEsiSss(GenEsiSssResponse {
            esi_sss: vec![Encrypted::new(SharedSecret::new(Vec::new()), &cipher).unwrap()],
        });
        let durable = CorrelationId::new();
        let regenerated = CorrelationId::new();
        let event = |id, time| {
            InterfoldEvent::<Unsequenced>::new_with_timestamp(
                ComputeRequest::trbfv(work.clone(), id, E3id::new("4", 1)).into(),
                None,
                time,
                None,
                EventSource::Local,
            )
            .into_sequenced(1)
        };
        let (bus, history) = test_bus();
        let recorder = Recorder::default().start();
        let gate = ComputeEffectGate::new(recorder.clone().recipient(), HashMap::new())
            .with_bus(bus)
            .start();
        gate.send(event(durable, 10)).await.unwrap();
        gate.send(outcome_event(ComputeResponse::trbfv(
            material.clone(),
            durable,
            E3id::new("4", 1),
        )))
        .await
        .unwrap();
        gate.send(event(regenerated, 20)).await.unwrap();
        gate.send(effects_enabled()).await.unwrap();
        assert!(
            recorder.send(Received).await.unwrap().is_empty(),
            "replayed random material was recomputed"
        );
        let InterfoldEventData::ComputeResponse(result) = next_outcome(&history).await.into_data()
        else {
            panic!("wrong outcome")
        };
        assert_eq!(result.correlation_id, regenerated);
        assert_eq!(result.e3_id, E3id::new("4", 1));
        assert_eq!(result.try_into_trbfv().unwrap(), material);
    }

    #[actix::test]
    async fn an_earlier_boots_response_does_not_answer_a_request_with_the_same_id() {
        let (bus, _history) = test_bus();
        let recorder = Recorder::default().start();
        let gate = ComputeEffectGate::new(recorder.clone().recipient(), HashMap::new())
            .with_bus(bus)
            .start();
        let reused = CorrelationId::new();

        // Replay delivers an old request of E3 1 and, later, its response. In between, a hydrated
        // actor of E3 2 issues a fresh request that carries the same ID.
        gate.send(compute(reused, 10)).await.unwrap();
        gate.send(compute_for_other_e3(reused, 20)).await.unwrap();
        gate.send(outcome_event(response(reused))).await.unwrap();
        gate.send(effects_enabled()).await.unwrap();

        // Both requests reach the worker. Without the ownership check the gate answers E3 2 with
        // E3 1's proof and sends only the E3 1 request.
        assert_eq!(recorder.send(Received).await.unwrap(), vec![reused, reused]);
    }

    #[actix::test]
    async fn replayed_success_survives_actor_redrive_interleaving() {
        let (bus, history) = test_bus();
        let recorder = Recorder::default().start();
        let gate = ComputeEffectGate::new(recorder.clone().recipient(), HashMap::new())
            .with_bus(bus)
            .start();
        let durable = CorrelationId::new();
        let regenerated = CorrelationId::new();

        // A hydrated actor can redrive work while historical events are still reaching other
        // subscribers. The newer request must remain selected even if its historical request and
        // successful response arrive afterward.
        gate.send(compute(regenerated, 20)).await.unwrap();
        gate.send(compute(durable, 10)).await.unwrap();
        gate.send(outcome_event(response(durable))).await.unwrap();
        gate.send(effects_enabled()).await.unwrap();

        assert!(recorder.send(Received).await.unwrap().is_empty());
        assert!(matches!(
            next_outcome(&history).await.into_data(),
            InterfoldEventData::ComputeResponse(result)
                if result.correlation_id == regenerated
        ));
    }

    #[actix::test]
    async fn replayed_failure_does_not_suppress_a_recovery_attempt() {
        let recorder = Recorder::default().start();
        let gate = ComputeEffectGate::new(recorder.clone().recipient(), HashMap::new()).start();
        let failed = CorrelationId::new();
        let regenerated = CorrelationId::new();

        gate.send(compute(failed, 10)).await.unwrap();
        gate.send(outcome_event(failure(failed))).await.unwrap();
        gate.send(compute(regenerated, 20)).await.unwrap();
        gate.send(effects_enabled()).await.unwrap();

        assert_eq!(recorder.send(Received).await.unwrap(), vec![regenerated]);
    }

    #[actix::test]
    async fn terminal_e3_cancels_buffered_effects() {
        let recorder = Recorder::default().start();
        let gate = ComputeEffectGate::new(recorder.clone().recipient(), HashMap::new()).start();

        gate.send(compute(CorrelationId::new(), 10)).await.unwrap();
        gate.send(completed()).await.unwrap();
        gate.send(effects_enabled()).await.unwrap();

        assert!(recorder.send(Received).await.unwrap().is_empty());
    }

    #[actix::test]
    async fn drops_redriven_duplicate_after_enable() {
        let recorder = Recorder::default().start();
        let gate = ComputeEffectGate::new(recorder.clone().recipient(), HashMap::new()).start();
        let buffered = CorrelationId::new();
        let redriven = CorrelationId::new();

        // Released from the replay buffer on enable.
        gate.send(compute(buffered, 10)).await.unwrap();
        gate.send(effects_enabled()).await.unwrap();
        assert_eq!(recorder.send(Received).await.unwrap(), vec![buffered]);

        // Same (e3_id, kind) re-driven by a hydrated actor after EffectsEnabled
        // is suppressed — only one compute reaches the target.
        gate.send(compute(redriven, 40)).await.unwrap();
        assert_eq!(recorder.send(Received).await.unwrap(), vec![buffered]);
    }

    fn request_key(event: &InterfoldEvent) -> RequestKey {
        let InterfoldEventData::ComputeRequest(request) = event.get_data() else {
            unreachable!("expected a compute request event");
        };
        (
            request.e3_id.clone(),
            ComputeEffectGate::request_identity(&request.request),
        )
    }

    #[actix::test]
    async fn stale_outcome_less_entry_is_evicted_and_run_again() {
        let recorder = Recorder::default().start();
        let mut gate = ComputeEffectGate::new(recorder.clone().recipient(), HashMap::new());
        let first = CorrelationId::new();
        let parked = CorrelationId::new();
        let retry = CorrelationId::new();

        let event = compute(first, 10);
        let key = request_key(&event);
        assert!(gate.forward(event));
        assert_eq!(recorder.send(Received).await.unwrap(), vec![first]);

        // Same payload, fresh entry: parked while the first outcome is pending.
        assert!(!gate.forward(compute(parked, 11)));
        assert_eq!(recorder.send(Received).await.unwrap(), vec![first]);

        // The first outcome never arrives. After the stale threshold the retry
        // must run again instead of parking forever.
        assert!(gate.forwarded.get(&key).unwrap().outcome.is_none());
        gate.reforward_after = Duration::ZERO;
        assert!(gate.forward(compute(retry, 12)));
        assert_eq!(recorder.send(Received).await.unwrap(), vec![first, retry]);
    }

    #[actix::test]
    async fn evicted_entry_keeps_parked_waiters_for_the_retry_outcome() {
        let recorder = Recorder::default().start();
        let (bus, history) = test_bus();
        let mut gate =
            ComputeEffectGate::new(recorder.clone().recipient(), HashMap::new()).with_bus(bus);
        let first = CorrelationId::new();
        let parked = CorrelationId::new();
        let retry = CorrelationId::new();

        let event = compute(first, 10);
        let key = request_key(&event);
        assert!(gate.forward(event));
        // The worker takes the first attempt off its mailbox, so no run of it is left.
        assert_eq!(recorder.send(Received).await.unwrap(), vec![first]);
        assert!(!gate.forward(compute(parked, 11)));
        assert!(gate.forwarded.get(&key).unwrap().outcome.is_none());
        gate.reforward_after = Duration::ZERO;
        assert!(gate.forward(compute(retry, 12)));
        gate.on_outcome(&outcome_event(response(retry)));

        // The waiter parked behind the evicted entry receives the retry
        // outcome under its own correlation ID.
        assert!(matches!(
            next_outcome(&history).await.into_data(),
            InterfoldEventData::ComputeResponse(result) if result.correlation_id == parked
        ));
        assert_eq!(recorder.send(Received).await.unwrap(), vec![first, retry]);
    }

    #[actix::test]
    async fn forwarded_entry_with_outcome_is_never_evicted() {
        let recorder = Recorder::default().start();
        let mut gate = ComputeEffectGate::new(recorder.clone().recipient(), HashMap::new());
        let first = CorrelationId::new();
        let retry = CorrelationId::new();

        let event = compute(first, 10);
        let key = request_key(&event);
        assert!(gate.forward(event));
        gate.on_outcome(&outcome_event(response(first)));

        // An aged entry with an outcome still answers the retry from the
        // outcome instead of running the compute again.
        gate.reforward_after = Duration::ZERO;
        assert!(!gate.forward(compute(retry, 11)));
        assert_eq!(recorder.send(Received).await.unwrap(), vec![first]);
        assert!(gate.forwarded.get(&key).unwrap().outcome.is_some());
    }

    #[actix::test]
    async fn lbfv_effects_deduplicate_by_operation_id() {
        let recorder = Recorder::default().start();
        let gate = ComputeEffectGate::new(recorder.clone().recipient(), HashMap::new()).start();
        let first = CorrelationId::new();
        let retry = CorrelationId::new();
        let distinct = CorrelationId::new();

        gate.send(effects_enabled()).await.unwrap();
        gate.send(lbfv_compute(first, 40, &[1])).await.unwrap();
        gate.send(lbfv_compute(retry, 41, &[1])).await.unwrap();
        gate.send(lbfv_compute(distinct, 42, &[2])).await.unwrap();

        assert_eq!(
            recorder.send(Received).await.unwrap(),
            vec![first, distinct]
        );
    }

    #[actix::test]
    async fn lbfv_effect_with_a_cached_error_runs_again_under_a_fresh_id() {
        let recorder = Recorder::default().start();
        let mut gate = ComputeEffectGate::new(recorder.clone().recipient(), HashMap::new());
        let first = CorrelationId::new();
        let retry = CorrelationId::new();
        let after_success = CorrelationId::new();

        let event = lbfv_compute(first, 40, &[1]);
        let InterfoldEventData::ComputeRequest(request) = event.get_data().clone() else {
            unreachable!("expected a compute request event");
        };
        assert!(gate.forward(event));
        // The worker takes the first attempt off its mailbox, so no run of it is left.
        assert_eq!(recorder.send(Received).await.unwrap(), vec![first]);
        gate.on_outcome(&outcome_event(ComputeRequestError::new(
            ComputeRequestErrorKind::Zk(ZkError::ProofGenerationFailed("worker OOM".into())),
            request,
        )));

        // The same ID stays deduplicated; a fresh ID runs the worker again.
        assert!(!gate.forward(lbfv_compute(first, 41, &[1])));
        assert!(gate.forward(lbfv_compute(retry, 42, &[1])));
        assert_eq!(recorder.send(Received).await.unwrap(), vec![first, retry]);

        // A cached success still answers later IDs without a new run.
        gate.on_outcome(&outcome_event(response(retry)));
        assert!(!gate.forward(lbfv_compute(after_success, 43, &[1])));
        assert_eq!(recorder.send(Received).await.unwrap(), vec![first, retry]);
    }

    #[actix::test]
    async fn redriven_lbfv_aggregation_fold_with_a_cached_error_runs_again() {
        let proof = || {
            Proof::new(
                CircuitName::PkAggregation,
                ArcBytes::from_bytes(&[1]),
                ArcBytes::from_bytes(&[2]),
            )
        };
        let request = |correlation_id| {
            let request = ComputeRequest::zk(
                ZkRequest::LbfvAggregationFold(e3_events::LbfvAggregationFoldRequest {
                    pk_proof: proof(),
                    rlk_d0_proof: proof(),
                    rlk_d2_proof: proof(),
                    prior_accumulator: None,
                    row_index: 0,
                    params_preset: BfvPreset::SecureThreshold16384,
                    committee_size: CiphernodesCommitteeSize::Minimum,
                }),
                correlation_id,
                E3id::new("4", 1),
            );
            InterfoldEvent::<Unsequenced>::new_with_timestamp(
                request.into(),
                None,
                10,
                None,
                EventSource::Local,
            )
            .into_sequenced(1)
        };
        let recorder = Recorder::default().start();
        let mut gate = ComputeEffectGate::new(recorder.clone().recipient(), HashMap::new());
        let first = CorrelationId::new();
        let retry = CorrelationId::new();
        let after_success = CorrelationId::new();

        let event = request(first);
        let InterfoldEventData::ComputeRequest(compute_request) = event.get_data().clone() else {
            unreachable!("expected a compute request event");
        };
        assert!(gate.forward(event));
        // The worker takes the first attempt off its mailbox, so no run of it is left.
        assert_eq!(recorder.send(Received).await.unwrap(), vec![first]);
        gate.on_outcome(&outcome_event(ComputeRequestError::new(
            ComputeRequestErrorKind::Zk(ZkError::ProofGenerationFailed("worker OOM".into())),
            compute_request,
        )));

        // The same ID stays deduplicated; the unchanged request under a fresh ID runs again.
        assert!(!gate.forward(request(first)));
        assert!(gate.forward(request(retry)));
        assert_eq!(recorder.send(Received).await.unwrap(), vec![first, retry]);

        // A cached success still answers later IDs without a new run.
        gate.on_outcome(&outcome_event(response(retry)));
        assert!(!gate.forward(request(after_success)));
        assert_eq!(recorder.send(Received).await.unwrap(), vec![first, retry]);
    }

    #[actix::test]
    async fn redriven_request_receives_success_under_its_own_id() {
        let (bus, history) = test_bus();
        let recorder = Recorder::default().start();
        let gate = ComputeEffectGate::new(recorder.clone().recipient(), HashMap::new())
            .with_bus(bus)
            .start();
        let old = CorrelationId::new();
        let current = CorrelationId::new();

        gate.send(compute(old, 10)).await.unwrap();
        gate.send(effects_enabled()).await.unwrap();
        gate.send(compute(current, 40)).await.unwrap();
        assert_eq!(recorder.send(Received).await.unwrap(), vec![old]);
        gate.send(outcome_event(response(old))).await.unwrap();

        assert!(matches!(
            next_outcome(&history).await.into_data(),
            InterfoldEventData::ComputeResponse(result) if result.correlation_id == current
        ));
    }

    #[actix::test]
    async fn redriven_request_receives_failure_under_its_own_id() {
        let (bus, history) = test_bus();
        let recorder = Recorder::default().start();
        let gate = ComputeEffectGate::new(recorder.clone().recipient(), HashMap::new())
            .with_bus(bus)
            .start();
        let old = CorrelationId::new();
        let current = CorrelationId::new();

        gate.send(compute(old, 10)).await.unwrap();
        gate.send(effects_enabled()).await.unwrap();
        gate.send(compute(current, 40)).await.unwrap();
        assert_eq!(recorder.send(Received).await.unwrap(), vec![old]);
        gate.send(outcome_event(failure(old))).await.unwrap();

        let InterfoldEventData::ComputeRequestError(result) =
            next_outcome(&history).await.into_data()
        else {
            panic!("expected a compute error");
        };
        assert_eq!(result.correlation_id(), &current);
        assert_eq!(result.request().request, failure(old).request().request);
    }

    #[actix::test]
    async fn live_synchronized_generation_failures_allow_fresh_correlated_attempts() {
        use e3_events::{
            PkAggregationProofRequest, SynchronizedDkgProofJob, SynchronizedDkgProofRequest,
            SynchronizedProofContext,
        };
        use e3_fhe_params::BfvProfile;
        let c5 = |params_profile| {
            ZkRequest::PkAggregation(PkAggregationProofRequest {
                keyshare_bytes: vec![],
                aggregated_pk_bytes: ArcBytes::default(),
                params_profile,
                committee_n: 3,
                committee_h: 2,
                committee_threshold: 1,
            })
        };
        let proof = Proof::new(
            CircuitName::PkGeneration,
            ArcBytes::default(),
            ArcBytes::default(),
        );
        let join = ZkRequest::SynchronizedDkg(Box::new(SynchronizedDkgProofRequest {
            params_profile: BfvProfile::SyncDecInsecure64,
            committee_size: CiphernodesCommitteeSize::Minimum,
            context: SynchronizedProofContext {
                party_id: 0,
                setup: e3_committee_hash::DkgSetupContext {
                    interfold_address: alloy::primitives::Address::repeat_byte(1),
                    committee_hash: [2; 32].into(),
                    crypto_config_id: [3; 32].into(),
                },
            },
            job: SynchronizedDkgProofJob::Dealer {
                c1: proof.clone(),
                c2: proof,
                c3: vec![],
            },
        }));
        for (job, rerun) in [
            (join, true),
            (c5(BfvProfile::SyncDecInsecure64), true),
            (c5(BfvProfile::SsInsecure64), false),
        ] {
            let (bus, _) = test_bus();
            let recorder = Recorder::default().start();
            let gate = ComputeEffectGate::new(recorder.clone().recipient(), HashMap::new())
                .with_bus(bus)
                .start();
            let first = CorrelationId::new();
            let retry = CorrelationId::new();
            let request = |id| ComputeRequest::zk(job.clone(), id, E3id::new("4", 1));
            let work = |id| {
                InterfoldEvent::<Unsequenced>::new_with_timestamp(
                    request(id).into(),
                    None,
                    10,
                    None,
                    EventSource::Local,
                )
                .into_sequenced(1)
            };
            gate.send(effects_enabled()).await.unwrap();
            gate.send(work(first)).await.unwrap();
            gate.send(outcome_event(ComputeRequestError::new(
                ComputeRequestErrorKind::Zk(ZkError::ProofGenerationFailed(
                    "missing local VK".into(),
                )),
                request(first),
            )))
            .await
            .unwrap();
            gate.send(work(first)).await.unwrap(); // same-correlation dedup remains intact
            gate.send(work(retry)).await.unwrap();
            assert_eq!(
                recorder.send(Received).await.unwrap(),
                if rerun {
                    vec![first, retry]
                } else {
                    vec![first]
                },
            );
        }
    }

    #[actix::test]
    async fn replacement_publication_cancels_only_superseded_attempts_in_this_node() {
        use e3_events::{
            SynchronizedDkgProofJob, SynchronizedDkgProofRequest, SynchronizedProofContext,
            SynchronizedPublicationExpectation,
        };
        let target = Recorder::default().start();
        let mut gate = ComputeEffectGate::new(target.clone().recipient(), HashMap::new());
        let work = |correlation_id, byte| {
            outcome_event(ComputeRequest::zk(
                ZkRequest::SynchronizedDkg(Box::new(SynchronizedDkgProofRequest {
                    params_profile: e3_fhe_params::BfvProfile::SyncDecInsecure64,
                    committee_size: CiphernodesCommitteeSize::Minimum,
                    context: SynchronizedProofContext {
                        party_id: 0,
                        setup: e3_committee_hash::DkgSetupContext {
                            interfold_address: alloy::primitives::Address::repeat_byte(1),
                            committee_hash: [2; 32].into(),
                            crypto_config_id: [3; 32].into(),
                        },
                    },
                    job: SynchronizedDkgProofJob::Publication {
                        recipients: vec![Proof::new(
                            CircuitName::NodesFold,
                            ArcBytes::from_bytes(&[byte]),
                            ArcBytes::default(),
                        )],
                        c5: Proof::new(
                            CircuitName::PkAggregation,
                            ArcBytes::default(),
                            ArcBytes::default(),
                        ),
                        expected: SynchronizedPublicationExpectation {
                            dealers: vec![0, 2],
                            threshold_keys: vec![[0; 32]; 2],
                            dealer_batch: [0; 32],
                            sk_commitments: vec![[0; 32]; 2],
                            key_bundles: vec![[0; 32]; 2],
                            public_key: ArcBytes::default(),
                        },
                    },
                })),
                correlation_id,
                E3id::new("4", 1),
            ))
        };
        let first = CorrelationId::new();
        let sibling = CorrelationId::new();
        let id = E3id::new("4", 1);
        let other_node = RunningJobs::default().start(&id, first);
        let other_e3 = gate.running.start(&E3id::new("5", 1), first);
        let sibling_job = gate.running.start(&id, sibling);
        assert!(gate.forward(compute(sibling, 10)));
        assert!(gate.forward(work(first, 1)));
        let next = CorrelationId::new();
        assert!(gate.forward(work(next, 2)));
        // Cancellation also precedes a forwarded mailbox item reaching the worker.
        let old = gate.running.start(&id, first);
        assert!(*old.cancellation.borrow());
        assert!(!*other_node.cancellation.borrow());
        assert!(!*other_e3.cancellation.borrow());
        assert!(!*sibling_job.cancellation.borrow());
        let current = gate.running.start(&id, next);
        assert!(!*current.cancellation.borrow());
        assert!(
            !gate.forward(work(first, 1)),
            "late delivery cannot resurrect retired work"
        );
        assert!(!*current.cancellation.borrow());
        assert!(
            gate.running.any(&id, &[first]),
            "cancellation must not pretend executing work ended"
        );
        drop(old);
        // Intake of the actual mailbox item releases the reservation even if work never starts.
        assert_eq!(
            target.send(Received).await.unwrap(),
            vec![sibling, first, next]
        );
        assert!(!gate.running.any(&id, &[first]));
    }

    #[actix::test]
    async fn stale_synchronized_error_cannot_bypass_a_new_running_attempt() {
        let recorder = Recorder::default().start();
        let mut gate = ComputeEffectGate::new(recorder.clone().recipient(), HashMap::new());
        let running = gate.running.clone();
        let request = |correlation_id| {
            ComputeRequest::zk(
                ZkRequest::PkAggregation(e3_events::PkAggregationProofRequest {
                    keyshare_bytes: vec![],
                    aggregated_pk_bytes: ArcBytes::default(),
                    params_profile: e3_fhe_params::BfvProfile::SyncDecInsecure64,
                    committee_n: 3,
                    committee_h: 2,
                    committee_threshold: 1,
                }),
                correlation_id,
                E3id::new("4", 1),
            )
        };
        let failure = |id| {
            outcome_event(ComputeRequestError::new(
                ComputeRequestErrorKind::Zk(ZkError::ProofGenerationFailed(
                    "old local error".into(),
                )),
                request(id),
            ))
        };
        let first = CorrelationId::new();
        let second = CorrelationId::new();
        assert!(gate.forward(outcome_event(request(first))));
        assert_eq!(recorder.send(Received).await.unwrap(), vec![first]);
        gate.on_outcome(&failure(first));
        assert!(gate.forward(outcome_event(request(second))));
        let _job = running.start(&E3id::new("4", 1), second);
        gate.on_outcome(&failure(first));
        assert!(!gate.forward(outcome_event(request(CorrelationId::new()))));
        let key = (
            E3id::new("4", 1),
            ComputeEffectGate::request_identity(&request(second).request),
        );
        assert!(
            gate.forwarded[&key].outcome.is_none(),
            "stale error must not answer current waiters"
        );
    }

    #[actix::test]
    async fn late_redriven_request_receives_cached_outcome() {
        let (bus, history) = test_bus();
        let recorder = Recorder::default().start();
        let gate = ComputeEffectGate::new(recorder.clone().recipient(), HashMap::new())
            .with_bus(bus)
            .start();
        let old = CorrelationId::new();
        let current = CorrelationId::new();

        gate.send(compute(old, 10)).await.unwrap();
        gate.send(effects_enabled()).await.unwrap();
        gate.send(outcome_event(response(old))).await.unwrap();
        gate.send(compute(current, 40)).await.unwrap();
        assert_eq!(recorder.send(Received).await.unwrap(), vec![old]);

        assert!(matches!(
            next_outcome(&history).await.into_data(),
            InterfoldEventData::ComputeResponse(result) if result.correlation_id == current
        ));
    }

    #[actix::test]
    async fn a_failed_e3_keeps_its_accusation_work_until_the_request_completes() {
        let recorder = Recorder::default().start();
        let stages = HashMap::from([(E3id::new("4", 1), E3Stage::Failed)]);
        let gate = ComputeEffectGate::new(recorder.clone().recipient(), stages).start();
        let dkg = CorrelationId::new();
        let accusation = CorrelationId::new();

        gate.send(effects_enabled()).await.unwrap();
        gate.send(share_verification_compute(
            dkg,
            40,
            ProofType::C3aSkShareEncryption,
            CircuitName::ShareEncryption,
        ))
        .await
        .unwrap();
        gate.send(accusation_compute(accusation, 41, 0))
            .await
            .unwrap();
        assert_eq!(recorder.send(Received).await.unwrap(), vec![accusation]);

        // Another accused proof after the request completed.
        gate.send(completed()).await.unwrap();
        gate.send(accusation_compute(CorrelationId::new(), 42, 1))
            .await
            .unwrap();
        assert_eq!(recorder.send(Received).await.unwrap(), vec![accusation]);
    }

    #[actix::test]
    async fn a_failure_keeps_queued_accusation_work_and_drops_the_rest() {
        let recorder = Recorder::default().start();
        let gate = ComputeEffectGate::new(recorder.clone().recipient(), HashMap::new()).start();
        let accusation = CorrelationId::new();

        gate.send(compute(CorrelationId::new(), 10)).await.unwrap();
        gate.send(accusation_compute(accusation, 11, 0))
            .await
            .unwrap();
        gate.send(failed()).await.unwrap();
        gate.send(effects_enabled()).await.unwrap();

        assert_eq!(recorder.send(Received).await.unwrap(), vec![accusation]);
    }

    #[actix::test]
    async fn stalled_request_goes_to_the_worker_again() {
        let (bus, history) = test_bus();
        let recorder = Recorder::default().start();
        let mut gate =
            ComputeEffectGate::new(recorder.clone().recipient(), HashMap::new()).with_bus(bus);
        gate.reforward_after = Duration::from_millis(500);
        let gate = gate.start();
        let lost = CorrelationId::new();
        let waiting = CorrelationId::new();
        let again = CorrelationId::new();
        let late = CorrelationId::new();

        // The answer to `lost` never reaches the gate. A new ID soon after waits for it, and a
        // new ID after the window sends the request to the worker again.
        gate.send(compute(lost, 10)).await.unwrap();
        gate.send(effects_enabled()).await.unwrap();
        gate.send(compute(waiting, 40)).await.unwrap();
        assert_eq!(recorder.send(Received).await.unwrap(), vec![lost]);
        actix::clock::sleep(Duration::from_millis(600)).await;
        gate.send(compute(again, 50)).await.unwrap();
        gate.send(compute(again, 50)).await.unwrap();
        assert_eq!(recorder.send(Received).await.unwrap(), vec![lost, again]);

        // The second run answers the waiting ID. A late error from the first run does not
        // replace that success.
        gate.send(outcome_event(response(again))).await.unwrap();
        gate.send(outcome_event(failure(lost))).await.unwrap();
        gate.send(compute(late, 60)).await.unwrap();
        for expected in [waiting, late] {
            assert!(matches!(
                next_outcome(&history).await.into_data(),
                InterfoldEventData::ComputeResponse(result) if result.correlation_id == expected
            ));
        }
        assert_eq!(recorder.send(Received).await.unwrap(), vec![lost, again]);
    }

    #[actix::test]
    async fn a_request_that_the_worker_still_runs_goes_to_it_once() {
        let (bus, history) = test_bus();
        let recorder = Recorder::default().start();
        let running = RunningJobs::default();
        let mut gate =
            ComputeEffectGate::new(recorder.clone().recipient(), HashMap::new()).with_bus(bus);
        gate.reforward_after = Duration::from_millis(100);
        gate.running = running.clone();
        let gate = gate.start();
        let first = CorrelationId::new();
        let waiting = CorrelationId::new();
        let again = CorrelationId::new();

        // The worker still runs `first` after the window, as a slow proof under load does: a new
        // ID waits for that run.
        let job = running.start(&E3id::new("4", 1), first);
        gate.send(compute(first, 10)).await.unwrap();
        gate.send(effects_enabled()).await.unwrap();
        actix::clock::sleep(Duration::from_millis(200)).await;
        gate.send(compute(waiting, 40)).await.unwrap();
        assert_eq!(recorder.send(Received).await.unwrap(), vec![first]);

        // The run ends, and its result never reaches the gate: a new ID sends the request again,
        // and that result answers the waiting ID.
        drop(job);
        gate.send(compute(again, 50)).await.unwrap();
        assert_eq!(recorder.send(Received).await.unwrap(), vec![first, again]);
        gate.send(outcome_event(response(again))).await.unwrap();
        assert!(matches!(
            next_outcome(&history).await.into_data(),
            InterfoldEventData::ComputeResponse(result) if result.correlation_id == waiting
        ));
    }

    /// A replayed run can share its correlation ID with a new run, since IDs restart in each
    /// process. The ID runs until both end.
    #[test]
    fn an_id_runs_until_its_last_run_ends() {
        let running = RunningJobs::default();
        let id = CorrelationId::new();
        let e3 = E3id::new("4", 1);
        let replayed = running.start(&e3, id);
        let new = running.start(&e3, id);
        drop(replayed);
        assert!(running.any(&e3, &[id]));
        drop(new);
        assert!(!running.any(&e3, &[id]));
    }

    #[actix::test]
    async fn publication_keeps_already_forwarded_ss_outcomes_and_waiters() {
        let (bus, history) = test_bus();
        let worker = Recorder::default().start();
        let mut gate = ComputeEffectGate::new(worker.recipient(), HashMap::new()).with_bus(bus);
        let id = E3id::new("4", 1);
        let first = CorrelationId::new();
        let waiting = CorrelationId::new();
        assert!(gate.forward(compute(first, 10)));
        let job = gate.running.start(&id, first);
        assert!(!gate.forward(compute(waiting, 20)));

        gate.record_stage(id.clone(), E3Stage::KeyPublished);
        gate.cancel(&id);
        assert!(
            !*job.cancellation.borrow(),
            "key publication must not cancel work already sent for SS"
        );
        assert!(!gate.forward(compute(CorrelationId::new(), 30)));
        gate.on_outcome(&outcome_event(response(first)));
        assert!(matches!(
            next_outcome(&history).await.into_data(),
            InterfoldEventData::ComputeResponse(result) if result.correlation_id == waiting
        ));
    }

    #[test]
    fn cancelling_an_already_finished_correlation_leaves_no_entry() {
        let running = RunningJobs::default();
        let id = E3id::new("4", 1);
        let correlation = CorrelationId::new();
        drop(running.start(&id, correlation));
        running.cancel(&id, correlation);
        assert!(running.lock().is_empty());
    }

    #[actix::test]
    async fn key_published_snapshot_discards_obsolete_dkg_work() {
        let recorder = Recorder::default().start();
        let stages = HashMap::from([(E3id::new("4", 1), E3Stage::KeyPublished)]);
        let gate = ComputeEffectGate::new(recorder.clone().recipient(), stages).start();

        gate.send(compute(CorrelationId::new(), 10)).await.unwrap();
        gate.send(effects_enabled()).await.unwrap();
        gate.send(compute(CorrelationId::new(), 40)).await.unwrap();

        assert!(recorder.send(Received).await.unwrap().is_empty());
    }

    #[actix::test]
    async fn synchronized_join_work_waits_for_effects_and_ends_at_key_publication() {
        use alloy::primitives::Address;
        use e3_events::{
            SynchronizedDkgProofJob, SynchronizedDkgProofRequest, SynchronizedProofContext,
        };
        let recorder = Recorder::default().start();
        let gate = ComputeEffectGate::new(recorder.clone().recipient(), HashMap::new()).start();
        let first = CorrelationId::new();
        let work = |correlation, timestamp, proof_byte| {
            let proof = Proof::new(
                CircuitName::PkGeneration,
                ArcBytes::from_bytes(&[proof_byte]),
                ArcBytes::default(),
            );
            let request = ComputeRequest::zk(
                ZkRequest::SynchronizedDkg(Box::new(SynchronizedDkgProofRequest {
                    params_profile: e3_fhe_params::BfvProfile::SyncDecInsecure64,
                    committee_size: CiphernodesCommitteeSize::Minimum,
                    context: SynchronizedProofContext {
                        party_id: 0,
                        setup: e3_committee_hash::DkgSetupContext {
                            interfold_address: Address::repeat_byte(1),
                            committee_hash: [2; 32].into(),
                            crypto_config_id: [3; 32].into(),
                        },
                    },
                    job: SynchronizedDkgProofJob::Dealer {
                        c1: proof.clone(),
                        c2: proof,
                        c3: vec![],
                    },
                })),
                correlation,
                E3id::new("4", 1),
            );
            InterfoldEvent::<Unsequenced>::new_with_timestamp(
                request.into(),
                None,
                timestamp,
                None,
                EventSource::Local,
            )
            .into_sequenced(1)
        };
        gate.send(work(first, 10, 1)).await.unwrap();
        assert!(recorder.send(Received).await.unwrap().is_empty());
        gate.send(effects_enabled()).await.unwrap();
        assert_eq!(recorder.send(Received).await.unwrap(), vec![first]);
        gate.send(
            InterfoldEvent::<Unsequenced>::new_with_timestamp(
                e3_events::E3StageChanged {
                    e3_id: E3id::new("4", 1),
                    previous_stage: E3Stage::CommitteeFinalized,
                    new_stage: E3Stage::KeyPublished,
                }
                .into(),
                None,
                30,
                Some(1),
                EventSource::Evm,
            )
            .into_sequenced(2),
        )
        .await
        .unwrap();
        // A new payload cannot be suppressed by semantic dedup of the earlier request.
        gate.send(work(CorrelationId::new(), 40, 2)).await.unwrap();
        assert_eq!(recorder.send(Received).await.unwrap(), vec![first]);
    }

    #[actix::test]
    async fn key_published_snapshot_keeps_threshold_decryption_verification() {
        let recorder = Recorder::default().start();
        let stages = HashMap::from([(E3id::new("4", 1), E3Stage::CiphertextReady)]);
        let gate = ComputeEffectGate::new(recorder.clone().recipient(), stages).start();
        let dkg_correlation_id = CorrelationId::new();
        let correlation_id = CorrelationId::new();

        gate.send(share_verification_compute(
            dkg_correlation_id,
            5,
            ProofType::C1PkGeneration,
            CircuitName::PkGeneration,
        ))
        .await
        .unwrap();
        gate.send(share_verification_compute(
            correlation_id,
            10,
            ProofType::C6ThresholdShareDecryption,
            CircuitName::ThresholdShareDecryption,
        ))
        .await
        .unwrap();
        gate.send(effects_enabled()).await.unwrap();

        assert_eq!(recorder.send(Received).await.unwrap(), vec![correlation_id]);
    }
    #[actix::test]
    async fn replayed_c6_compute_requires_canonical_public_inputs() -> anyhow::Result<()> {
        use alloy::primitives::Address;
        use e3_fhe_params::BfvParamSet;
        use e3_request::canonical_key::{CanonicalPublicKey, CanonicalPublicKeys};
        let id = E3id::new("84", 1);
        let params = BfvParamSet::from(BfvPreset::InsecureThreshold64);
        let bytes = e3_bfv_client::client::generate_public_key(
            params.degree,
            params.plaintext_modulus,
            params.moduli.to_vec(),
        )?;
        let key = CanonicalPublicKey {
            pk_commitment: e3_bfv_client::compute_pk_commitment(
                bytes.clone(),
                params.degree,
                params.plaintext_modulus,
                params.moduli.to_vec(),
            )?,
            committee: vec![
                Address::repeat_byte(1),
                Address::repeat_byte(2),
                Address::repeat_byte(3),
            ],
            honest_committee: vec![Address::repeat_byte(1), Address::repeat_byte(3)],
            params_profile: e3_fhe_params::BfvProfile::SsInsecure64,
            committee_size: CiphernodesCommitteeSize::Minimum,
            interfold_address: Address::repeat_byte(9),
            dkg_anchors: e3_request::canonical_key::CanonicalDkgAnchors::SecretShared {
                sk_agg_commits: vec![],
                esm_agg_commits: vec![],
            },
        };
        let keys = CanonicalPublicKeys::default();
        keys.insert(id.clone(), key.clone())?;
        let mut request = e3_events::ThresholdShareDecryptionProofRequest {
            ciphertext_bytes: vec![ArcBytes::from_bytes(&[5])],
            aggregated_pk_bytes: ArcBytes::from_bytes(&bytes),
            sk_poly_sum: e3_crypto::SensitiveBytes::from_encrypted(&[2]),
            es_poly_sum: vec![e3_crypto::SensitiveBytes::from_encrypted(&[3])],
            d_share_bytes: vec![ArcBytes::from_bytes(&[4])],
            decryption_domain: key.domain(Address::ZERO),
            params_profile: key.params_profile,
            committee_size: key.committee_size,
        };
        let target = Recorder::default().start();
        let mut gate = ComputeEffectGate::new(target.clone().recipient(), HashMap::new());
        gate.canonical_keys = keys;
        let gate = gate.start();
        gate.send(outcome_event(ComputeRequest::zk(
            ZkRequest::ThresholdShareDecryption(request.clone()),
            CorrelationId::new(),
            id.clone(),
        )))
        .await?;
        request.decryption_domain = key.domain(key.interfold_address);
        let accepted = CorrelationId::new();
        gate.send(outcome_event(ComputeRequest::zk(
            ZkRequest::ThresholdShareDecryption(request),
            accepted,
            id,
        )))
        .await?;
        assert!(target.send(Received).await?.is_empty());
        gate.send(outcome_event(EffectsEnabled::new())).await?;
        assert_eq!(target.send(Received).await?, vec![accepted]);
        Ok(())
    }
}
