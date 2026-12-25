// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

use actix::prelude::*;
use alloy::primitives::Address;
use alloy::signers::local::PrivateKeySigner;
use anyhow::{anyhow, bail, Context, Result};
use e3_crypto::{Cipher, SensitiveBytes};
use e3_data::{DurableIntent, Persistable};
use e3_events::{
    prelude::*, trap, AggregationInputsReady, AggregationPhase, AggregatorChanged, BusHandle,
    CiphernodeSelected, CiphertextOutputPublished, CommitmentRosterSelected,
    CommitteeMemberExcluded, CommitteeMemberExpelled, ComputeRequest, ComputeRequestError,
    ComputeRequestErrorKind, ComputeResponse, ComputeResponseKind, CorrelationId,
    DecryptionKeyShared, DecryptionShareProofSigned, DecryptionShareProofsPending, Die,
    DkgCoordination, DkgCoordinationKind, DkgDealer, DkgProofSigned,
    DkgShareDecryptionProofRequest, E3Failed, E3RequestComplete, E3Stage, E3id, EType,
    EncryptionKey, EncryptionKeyCollectionFailed, EncryptionKeyCreated, EncryptionKeyPending,
    EventContext, EventId, FailureReason, InterfoldEvent, InterfoldEventData, KeyshareCreated,
    LbfvKeyShareDocumentCreated, LbfvKeyShareManifestPublished, PartyProofsToVerify,
    PartyShareDecryptionProofsToVerify, PkGenerationProofSigned, ProofPayload, ProofType,
    Sequenced, ShareDecryptionProofPending, ShareVerificationComplete, ShareVerificationDispatched,
    SignedLbfvKeyShareManifest, SignedProofPayload, ThresholdShare, ThresholdShareCollectionFailed,
    ThresholdShareCreated, ThresholdShareDecryptionProofRequest, ThresholdSharePending, TypedEvent,
    VerificationKind, ZkRequest, ZkResponse,
};
use e3_fhe_params::create_deterministic_crp_from_default_seed;
use e3_fhe_params::{BfvPreset, BfvProfile};
use e3_trbfv::{
    calculate_decryption_key::CalculateDecryptionKeyResponse,
    calculate_decryption_share::{
        CalculateDecryptionShareRequest, CalculateDecryptionShareResponse,
    },
    gen_esi_sss::{GenEsiSssRequest, GenEsiSssResponse},
    gen_lbfv_key_shares::GenLbfvKeySharesRequest,
    gen_pk_share_and_sk_sss::{
        GenLbfvPkShareAndSkSssRequest, GenPkShareAndSkSssRequest, GenPkShareAndSkSssResponse,
    },
    lbfv_operation::LbfvOperationId,
    shares::SharedSecret,
    TrBFVConfig, TrBFVRequest, TrBFVResponse,
};
use e3_utils::utility_types::ArcBytes;
use e3_utils::{NotifySync, MAILBOX_LIMIT};
use fhe_traits::Serialize;
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    future::Future,
    pin::Pin,
    sync::Arc,
};
use tracing::{debug, error, info, trace, warn};

use crate::actors::decryption_key_shared_collector::{
    AllDecryptionKeySharesCollected, DecryptionKeySharedCollectionFailed,
    DecryptionKeySharedCollector, ExpelPartyFromDecryptionKeySharedCollection,
};
use crate::actors::encryption_key_collector::{
    AllEncryptionKeysCollected, EncryptionKeyCollector, EncryptionKeysReplayed,
    ExpelPartyFromKeyCollection,
};
use crate::actors::threshold_share_collector::{
    DealersWithoutKey, ExpelPartyFromShareCollection, ThresholdShareCollector,
};
use crate::domain::timeout_policy::{
    past_dkg_deadline, past_phase_cutoff, resolve_encryption_key_timeout,
    resolve_threshold_share_schedule, resolve_timeout, DerivedTimeout, DkgTimeoutPhase,
};
use crate::domain::{
    batch_grows, build_decryption_key_plan, build_shares_generated_plan,
    dealer_identity_for_profile, dispatch_verifies_batch, generate_bfv_keypair,
    select_ready_roster, AggregatingDecryptionKey, BfvKeypairMaterial,
    CollectingEncryptionKeysData, Decrypting, DecryptionKeyPlan, GeneratingDecryptionProof,
    GeneratingThresholdShareData, KeyshareState, LbfvGenerationStateV1, ProofRequestData,
    ReadyForDecryption, ReadySummaryGate, ReceivedShareProofs, ThresholdKeyshareState,
};

#[path = "recovery_state.rs"]
mod recovery_state;
pub use recovery_state::{
    BfvKeyIntent, RecoveryPayloadRef, ThresholdKeyshareRecoveryState,
    THRESHOLD_KEYSHARE_RECOVERY_SCHEMA_VERSION,
};
#[path = "recovery_payloads.rs"]
mod recovery_payloads;
pub use recovery_payloads::ThresholdKeyshareRecoveryPayloads;
#[path = "validation.rs"]
mod validation;

#[derive(Message, Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[rtype(result = "()")]
pub struct GenPkShareAndSkSss(CiphernodeSelected);

#[derive(Message, Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[rtype(result = "()")]
pub struct GenEsiSss {
    pub ciphernode_selected: CiphernodeSelected,
    pub e_sm_raw: SensitiveBytes,
}

#[derive(Message)]
#[rtype(result = "()")]
pub struct AllThresholdSharesCollected {
    /// Threshold shares sorted by ascending `party_id`.
    shares: Vec<Arc<ThresholdShare>>,
    /// Proofs from each sender, ordered by party_id (parallel to shares).
    share_proofs: Vec<ReceivedShareProofs>,
}

impl AllThresholdSharesCollected {
    pub fn new(
        shares: HashMap<u64, Arc<ThresholdShare>>,
        proofs: HashMap<u64, ReceivedShareProofs>,
    ) -> Self {
        let mut entries: Vec<_> = shares.into_iter().collect();
        entries.sort_by_key(|(k, _)| *k);
        let (party_ids, shares): (Vec<_>, Vec<_>) = entries.into_iter().unzip();
        let share_proofs = party_ids
            .iter()
            .map(|pid| {
                proofs.get(pid).cloned().unwrap_or(ReceivedShareProofs {
                    signed_c2a_proof: None,
                    signed_c2b_proof: None,
                    signed_c3a_proofs: Vec::new(),
                    signed_c3b_proofs: Vec::new(),
                })
            })
            .collect();
        Self {
            shares,
            share_proofs,
        }
    }
}

pub struct ThresholdKeyshareParams {
    pub bus: BusHandle,
    pub cipher: Arc<Cipher>,
    pub state: Persistable<ThresholdKeyshareState>,
    pub params_profile: BfvProfile,
    pub interfold_address: Address,
    pub recovery: Persistable<ThresholdKeyshareRecoveryState>,
    pub lbfv_generation: Persistable<LbfvGenerationStateV1>,
    pub recovery_payloads: ThresholdKeyshareRecoveryPayloads,
    /// Where this node's BFV encryption keypair is recorded.
    pub bfv_key: DurableIntent<BfvKeyIntent>,
    pub dkg_timing_reader: DkgTimingReader,
    pub signer: PrivateKeySigner,
    pub effects_enabled: bool,
}

pub type DkgTimingFuture = Pin<Box<dyn Future<Output = Result<(u64, u64)>> + Send>>;
pub type DkgTimingReader = Arc<dyn Fn(E3id) -> DkgTimingFuture + Send + Sync>;

/// Process-local bridge data rebuilt from the versioned keyshare recovery record.
#[derive(Default)]
struct PendingKeyshareWork {
    c4_history: Option<Recipient<e3_events::EventStoreQueryBy<e3_events::SeqAgg>>>,
    c4_scanned: Option<alloy::primitives::B256>,
    c4_relay: Option<crate::synchronized::C4Relay>,
    c4_attempt: Option<SpawnHandle>,
    c4_retries: crate::synchronized::C4Retries,
    c4_start_retry: Option<SpawnHandle>,
    c4_start_failures: u32,
    c4_calculation: Option<CorrelationId>,
    c4_dispatch: Option<EventId>,
    c4_resume: Option<CorrelationId>,
    /// Local verdicts awaiting a rebuilt dispatch or retry of a refused write or publication.
    held_c4_verdicts: HashMap<EventId, TypedEvent<ShareVerificationComplete>>,
    synchronized_result: Option<TypedEvent<e3_events::SynchronizedRecipientProofReady>>,
    synchronized_consent: Option<e3_events::SynchronizedDkgConsentPublished>,
    /// Replayed key-generation output waiting for encryption-key recovery.
    gen_pk_response: Option<TypedEvent<ComputeResponse>>,
    /// Replayed ESI output waiting for key-generation recovery.
    gen_esi_response: Option<TypedEvent<ComputeResponse>>,
    /// Shares awaiting the C2/C3 verification result.
    shares: Vec<Arc<ThresholdShare>>,
    /// C2/C3 results of dispatches that this process has not sent for the current batch, by
    /// dispatch ID. A result applies when this actor sends a dispatch with its ID. There is at
    /// most one entry for each distinct dispatch payload of the E3.
    parked_share_verdicts: HashMap<EventId, TypedEvent<ShareVerificationComplete>>,
    /// C4 requests awaiting the threshold-decryption-key result.
    share_decryption_data: Option<(
        DkgShareDecryptionProofRequest,
        Vec<DkgShareDecryptionProofRequest>,
    )>,
    /// Peer C4 artifacts awaiting verification.
    c4_verification_shares: Option<HashMap<u64, DecryptionKeyShared>>,
    /// Own plaintext DKG shares awaiting the aggregation transition.
    own_dkg_shares: Option<(SensitiveBytes, Vec<SensitiveBytes>)>,
    /// C4 completed before the signed C1 artifact became available.
    keyshare_publish: bool,
    /// This node's BFV keypair whose record failed. The selection records the same keypair again.
    bfv_key: Option<BfvKeyIntent>,
    /// Decryption work issued in this process. The worker owns local retries; the actor redelivers
    /// a request whose result did not arrive.
    decryption_share_request: Option<IssuedDecryptionWork>,
    decryption_proof_request: Option<IssuedDecryptionWork>,
}

/// One outstanding decryption request of this process and its redelivery count.
#[derive(Clone)]
pub(crate) struct IssuedDecryptionWork {
    /// Cause of the first request; each redelivery uses it too.
    pub(crate) ec: EventContext<Sequenced>,
    pub(crate) last_sent: std::time::Instant,
    pub(crate) redeliveries: u32,
}

/// EventBus fan-out logs a subscriber that misses its acceptance timeout and does not retry, so a
/// decryption request or result can be lost. The actor sends the request again after this delay,
/// at most `MAX_DECRYPTION_REDELIVERIES` times per phase. The compute gate and ProofRequestActor
/// deduplicate the work, so a copy costs one event.
pub(crate) const DECRYPTION_REDELIVERY_DELAY: std::time::Duration =
    std::time::Duration::from_secs(5 * 60);
pub(crate) const MAX_DECRYPTION_REDELIVERIES: u32 = 6;

/// Check the outstanding decryption work at `now` and redeliver what is overdue.
#[derive(Message)]
#[rtype(result = "()")]
pub(crate) struct RedeliverDecryptionWork(pub(crate) std::time::Instant);

pub struct ThresholdKeyshare {
    decryption_runtime: Option<e3_zk_prover::synchronized::fixed_set::DecryptionRuntime>,
    live_opening: bool,
    live_reservation: crate::synchronized::LiveReservation,
    contribution_running: Option<SpawnHandle>,
    contribution_delivered: bool,
    synchronized_setup: Option<crate::synchronized::SynchronizedSetupIntent>,
    synchronized_setup_retry: Option<SpawnHandle>,
    synchronized_setup_blocked: bool,
    synchronized_setup_failures: u32,
    synchronized_consent_published: bool,
    canonical_keys: crate::canonical_key::CanonicalPublicKeys,
    bus: BusHandle,
    cipher: Arc<Cipher>,
    decryption_key_collector: Option<Addr<ThresholdShareCollector>>,
    encryption_key_collector: Option<Addr<EncryptionKeyCollector>>,
    decryption_key_shared_collector: Option<Addr<DecryptionKeySharedCollector>>,
    state: Persistable<ThresholdKeyshareState>,
    recovery: Persistable<ThresholdKeyshareRecoveryState>,
    recovery_payloads: ThresholdKeyshareRecoveryPayloads,
    bfv_keys: DurableIntent<BfvKeyIntent>,
    /// This node's BFV keypair for the E3, read when the actor starts and set when it records it.
    bfv_key: Option<BfvKeyIntent>,
    params_profile: BfvProfile,
    interfold_address: Address,
    lbfv_generation: Persistable<LbfvGenerationStateV1>,
    dkg_timing_reader: DkgTimingReader,
    signer: PrivateKeySigner,
    active_aggregator_party_id: Option<u64>,
    is_aggregator: bool,
    effects_enabled: bool,
    /// Whether the E3 ended. The actor then ignores events, collector results and deadlines, and
    /// selection retries and timing reads, but stays alive until its terminal cleanup succeeds.
    ended: bool,
    // Derived from canonical events and the lifecycle projection at hydration.
    canonical_key_published: bool,
    roster_inputs_ready: bool,
    roster_proposal_pending: bool,
    ready_summary: ReadySummaryGate,
    selection_timing_pending: bool,
    pending: PendingKeyshareWork,
}

impl ThresholdKeyshare {
    fn share_enc_preset(&self) -> Result<BfvPreset> {
        self.params_profile.ensure_admission_enabled()?;
        Ok(self.params_profile.dkg_preset()?)
    }

    fn buffer_replayed_compute_response(
        slot: &mut Option<TypedEvent<ComputeResponse>>,
        response: TypedEvent<ComputeResponse>,
        operation: &str,
    ) -> Result<()> {
        if let Some(existing) = slot.as_ref() {
            anyhow::ensure!(
                existing.response == response.response && existing.e3_id == response.e3_id,
                "conflicting replayed {operation} responses"
            );
        } else {
            *slot = Some(response);
        }
        Ok(())
    }

    pub fn new(params: ThresholdKeyshareParams) -> Self {
        let recovered = params.recovery.get().unwrap_or_default();
        let own_party_id = params.state.get().map(|state| state.party_id);
        let pending_shares = params
            .recovery_payloads
            .shares()
            .values()
            .filter(|event| Some(event.share.party_id) != own_party_id)
            .map(|event| event.share.clone())
            .collect();
        let share_decryption_data = recovered
            .decryption_share_proofs_pending
            .as_ref()
            .map(|event| (event.sk_request.clone(), event.esm_requests.clone()));
        let c4_verification_shares = (!recovered.decryption_key_shares.is_empty()).then(|| {
            recovered
                .decryption_key_shares
                .values()
                .map(|event| (event.party_id, event.clone().into_inner()))
                .collect()
        });
        Self {
            synchronized_setup: None,
            decryption_runtime: None,
            live_opening: false,
            live_reservation: Default::default(),
            contribution_running: None,
            contribution_delivered: false,
            synchronized_setup_retry: None,
            synchronized_setup_blocked: false,
            synchronized_setup_failures: 0,
            synchronized_consent_published: false,
            canonical_keys: Default::default(),
            bus: params.bus,
            cipher: params.cipher,
            decryption_key_collector: None,
            encryption_key_collector: None,
            decryption_key_shared_collector: None,
            state: params.state,
            recovery: params.recovery,
            recovery_payloads: params.recovery_payloads,
            bfv_keys: params.bfv_key,
            bfv_key: None,
            params_profile: params.params_profile,
            interfold_address: params.interfold_address,
            lbfv_generation: params.lbfv_generation,
            dkg_timing_reader: params.dkg_timing_reader,
            signer: params.signer,
            active_aggregator_party_id: recovered.active_aggregator_party_id,
            is_aggregator: recovered.is_aggregator,
            effects_enabled: params.effects_enabled,
            ended: false,
            canonical_key_published: false,
            roster_inputs_ready: false,
            roster_proposal_pending: false,
            ready_summary: ReadySummaryGate::default(),
            selection_timing_pending: false,
            pending: PendingKeyshareWork {
                shares: pending_shares,
                share_decryption_data,
                c4_verification_shares,
                keyshare_publish: recovered.keyshare_publish_authorized,
                ..Default::default()
            },
        }
    }

    pub fn with_canonical_keys(mut self, keys: crate::canonical_key::CanonicalPublicKeys) -> Self {
        self.canonical_keys = keys;
        self
    }

    pub(crate) fn with_c4_history(
        mut self,
        history: Option<Recipient<e3_events::EventStoreQueryBy<e3_events::SeqAgg>>>,
    ) -> Self {
        if self.params_profile.is_sync_x3() {
            self.pending.c4_history = history;
        }
        self
    }

    pub(crate) fn with_decryption_runtime(
        mut self,
        runtime: Option<e3_zk_prover::synchronized::fixed_set::DecryptionRuntime>,
    ) -> Self {
        self.decryption_runtime = runtime;
        self
    }

    fn store_signed_pk_generation_proof(
        &mut self,
        ec: &EventContext<Sequenced>,
        signed: SignedProofPayload,
    ) -> Result<()> {
        self.state.try_mutate(ec, |mut s| {
            match &mut s.state {
                KeyshareState::AggregatingDecryptionKey(adk) => {
                    adk.signed_pk_generation_proof = Some(signed.clone());
                }
                KeyshareState::ReadyForDecryption(rfd) => {
                    rfd.signed_pk_generation_proof = Some(signed.clone());
                }
                KeyshareState::Decrypting(d) => {
                    d.signed_pk_generation_proof = Some(signed.clone());
                }
                other => {
                    warn!(
                        "PkGenerationProofSigned in {:?} — C1 proof not stored (unexpected state)",
                        other.variant_name()
                    );
                }
            }
            Ok(s)
        })
    }

    /// Whether this E3 proves C1. The l-BFV path proves none, so its `KeyshareCreated` carries
    /// no C1 proof.
    pub(in crate::actors::threshold_keyshare) fn proves_c1(&self) -> bool {
        !e3_fhe_params::is_lbfv_path(self.params_profile.threshold_preset())
    }

    fn keyshare_created_fields(
        state: &KeyshareState,
    ) -> Option<(&ArcBytes, &Option<SignedProofPayload>)> {
        use KeyshareState as K;
        match state {
            K::ReadyForDecryption(s) => Some((&s.pk_share, &s.signed_pk_generation_proof)),
            K::Decrypting(s) => Some((&s.pk_share, &s.signed_pk_generation_proof)),
            _ => None,
        }
    }

    fn try_finish_deferred_keyshare_publish(&mut self, ec: EventContext<Sequenced>) -> Result<()> {
        if !self.pending.keyshare_publish {
            return Ok(());
        }
        let state = self.state.try_get()?;
        let Some((_, signed)) = Self::keyshare_created_fields(&state.state) else {
            return Ok(());
        };
        if signed.is_none() && self.proves_c1() {
            return Ok(());
        }
        self.pending.keyshare_publish = false;
        self.publish_keyshare_created(ec)
    }

    /// Drop the l-BFV generation secrets and, once the E3 ends or fails, the publication
    /// documents and signed row proofs too. The peers hold the published copies, so this node
    /// has no later use for its own. A completed generation is not marked as a failure.
    fn discard_pending_lbfv_generation(&mut self) -> Result<()> {
        let Some(state) = self.lbfv_generation.get() else {
            return Ok(());
        };
        if state.is_discarded() || (state.failure.is_some() && !state.holds_payloads()) {
            return Ok(());
        }
        self.lbfv_generation
            .try_mutate_without_context(|mut state| {
                state.discard_payloads();
                Ok(state)
            })
    }
}

impl Actor for ThresholdKeyshare {
    type Context = actix::Context<Self>;
    fn started(&mut self, ctx: &mut Self::Context) {
        ctx.set_mailbox_capacity(MAILBOX_LIMIT);
        // Read this node's BFV keypair before any input, also for a keyshare that a replayed event
        // created: the mailbox holds every input until the read completes.
        let keys = self.bfv_keys.clone();
        ctx.wait(async move { keys.restore().await }.into_actor(self).map(
            |restored, actor, ctx| match restored {
                Ok(key) => actor.bfv_key = key,
                Err(error) => {
                    error!(%error, "Could not restore the keyshare's recorded BFV key");
                    actor.bus.err(EType::KeyGeneration, error);
                    ctx.stop();
                }
            },
        ));
        if self.effects_enabled
            || self.params_profile.protocol() != e3_fhe_params::BfvDecryptionProtocol::Synchronized
        {
            Self::start_decryption_redelivery(ctx);
        }
    }

    fn stopped(&mut self, _: &mut Self::Context) {
        if let Err(error) = self.stop_threshold_share_collector() {
            error!(%error, "Could not stop threshold-share collection");
        }
    }
}

impl ThresholdKeyshare {
    fn start_decryption_redelivery(ctx: &mut actix::Context<Self>) {
        ctx.run_interval(DECRYPTION_REDELIVERY_DELAY / 5, |_, ctx| {
            ctx.notify(RedeliverDecryptionWork(std::time::Instant::now()));
        });
    }
}

#[path = "effects/mod.rs"]
mod effects;
#[path = "handlers.rs"]
mod handlers;

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
