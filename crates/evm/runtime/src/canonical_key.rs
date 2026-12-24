// SPDX-License-Identifier: LGPL-3.0-only

//! Rebuild key authority from confirmed registry observations before domain delivery.

use actix::{Actor, ActorFutureExt, AtomicResponse, Context, Handler, Recipient, WrapFuture};
use alloy::{
    primitives::{Address, Bytes, B256, U256},
    sol_types::{SolEvent, SolValue},
};
use anyhow::{ensure, Context as _, Result};
use e3_committee::CiphernodesCommitteeSize;
use e3_data_availability::public_key::MAX_PUBLIC_KEY_BYTES;
use e3_events::{
    prelude::*, AggregateId, BusHandle, CommitteePublished, CorrelationId, E3Requested, E3id,
    EventSource, EventStoreQueryBy, EventStoreQueryResponse, InterfoldEvent, InterfoldEventData,
    PublicKeyAggregated, SeqAgg,
};
use e3_request::canonical_key::{CanonicalDkgAnchors, CanonicalPublicKey, CanonicalPublicKeys};
use e3_utils::{actix::channel, ArcBytes};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, OnceLock};

use crate::{actors::data_availability::KeyAssembly, ICiphernodeRegistry};

mod early_shares;
mod synchronized;
use early_shares::EarlyShares;
use synchronized::SynchronizedPublicationObservation;

type Candidate = (E3id, String, [u8; 32]);

pub struct CanonicalKeyProjection {
    bus: Option<BusHandle>,
    rejection: Arc<OnceLock<String>>,
    keys: CanonicalPublicKeys,
    interfold_addresses: HashMap<u64, Address>,
    requests: HashMap<E3id, E3Requested>,
    assemblies: HashMap<Candidate, KeyAssembly>,
    publications: HashMap<E3id, CommitteePublished>,
    candidates: HashMap<E3id, Vec<PublicKeyAggregated>>,
    closed: HashMap<E3id, bool>,
    hydrating_contexts: HashSet<E3id>,
    early_shares: EarlyShares,
    synchronized_authorities:
        HashMap<E3id, crate::contracts::ISynchronizedDkgPublication::Authority>,
    synchronized_proofs: HashMap<E3id, SynchronizedPublicationObservation>,
    attempts_before_request: HashSet<E3id>,
}

impl CanonicalKeyProjection {
    pub fn new(keys: CanonicalPublicKeys, interfold_addresses: HashMap<u64, Address>) -> Self {
        Self {
            bus: None,
            rejection: Arc::default(),
            keys,
            interfold_addresses,
            requests: HashMap::new(),
            assemblies: HashMap::new(),
            publications: HashMap::new(),
            candidates: HashMap::new(),
            closed: HashMap::new(),
            hydrating_contexts: HashSet::new(),
            early_shares: EarlyShares::default(),
            synchronized_authorities: HashMap::new(),
            synchronized_proofs: HashMap::new(),
            attempts_before_request: HashSet::new(),
        }
    }

    /// Scan the full retained log, including the prefix covered by actor snapshots.
    pub async fn recover(
        &mut self,
        store: &Recipient<EventStoreQueryBy<SeqAgg>>,
        aggregates: &[AggregateId],
        hydrating_contexts: HashSet<E3id>,
    ) -> Result<()> {
        self.hydrating_contexts = hydrating_contexts;
        for aggregate in aggregates {
            let mut cursor = 1;
            loop {
                let (recipient, response) = channel::oneshot::<EventStoreQueryResponse>();
                store
                    .send(
                        EventStoreQueryBy::<SeqAgg>::new(
                            CorrelationId::new(),
                            HashMap::from([(*aggregate, cursor)]),
                            recipient,
                        )
                        .with_limit(1024)
                        .with_max_bytes(16 * 1024 * 1024),
                    )
                    .await?;
                let events = response
                    .await
                    .context("key recovery query had no response")?
                    .into_events()?;
                if events.is_empty() {
                    break;
                }
                for event in events {
                    ensure!(
                        event.aggregate_id() == *aggregate && event.seq() == cursor,
                        "key recovery event-store sequence gap"
                    );
                    cursor += 1;
                    self.observe_ordered(&event).await?;
                }
            }
        }
        self.hydrating_contexts.clear();
        Ok(())
    }

    pub async fn attach(mut self, bus: &BusHandle) -> Result<()> {
        self.bus = Some(bus.clone());
        let rejection = self.rejection.clone();
        bus.subscribe_projection(self.start().recipient(), rejection)
            .await
    }

    /// Terminal chain observations remain authoritative when snapshot cursors skip their replay.
    pub fn confirmed_terminal_e3s(&self) -> HashSet<E3id> {
        self.closed
            .iter()
            .filter(|(_, confirmed)| **confirmed)
            .map(|(id, _)| id.clone())
            .collect()
    }

    fn observe_ordered(
        &mut self,
        event: &InterfoldEvent,
    ) -> impl std::future::Future<Output = Result<()>> + 'static {
        let mut io = None;
        let result = self.project(event, &mut io);
        async move {
            early_shares::finish(io).await?;
            result
        }
    }

    #[cfg(test)]
    fn observe(&mut self, event: &InterfoldEvent) -> Result<()> {
        let mut io = None;
        let result = self.project(event, &mut io);
        if let Some(io) = io {
            io()?;
        }
        result
    }

    fn project(
        &mut self,
        event: &InterfoldEvent,
        io: &mut Option<early_shares::SpillIo>,
    ) -> Result<()> {
        if self.rejection.get().is_some() {
            return Ok(());
        }
        // Only the configured chain ingestion pipeline can establish authority. Its EVM events
        // have already passed the chain's confirmation policy and watched-contract filter.
        let chain_fact = event.source() == EventSource::Evm && event.block().is_some();
        let terminal = match event.get_data() {
            InterfoldEventData::E3StageChanged(data)
                if chain_fact && data.new_stage.is_terminal() =>
            {
                Some(data.e3_id.clone())
            }
            InterfoldEventData::E3Failed(data) if chain_fact => Some(data.e3_id.clone()),
            InterfoldEventData::E3RequestComplete(data) if event.source() != EventSource::Net => {
                Some(data.e3_id.clone())
            }
            _ => None,
        };
        if let Some(id) = terminal {
            *io = self.early_shares.take(&id, None);
            self.keys.retire_synchronized_output(&id);
            // An older context snapshot still needs its rosters to hydrate before terminal replay.
            if self.hydrating_contexts.contains(&id) {
                self.keys.forget_bytes(&id);
            } else {
                self.keys.remove(&id);
            }
            self.requests.remove(&id);
            self.publications.remove(&id);
            self.candidates.remove(&id);
            self.assemblies.retain(|candidate, _| candidate.0 != id);
            self.synchronized_authorities.remove(&id);
            self.synchronized_proofs.remove(&id);
            self.attempts_before_request.remove(&id);
            self.closed
                .entry(id)
                .and_modify(|confirmed| *confirmed |= chain_fact)
                .or_insert(chain_fact);
            return Ok(());
        }
        if event
            .get_e3_id()
            .is_some_and(|id| self.closed.contains_key(&id))
        {
            return Ok(());
        }
        match event.get_data() {
            InterfoldEventData::CommitteeMemberExpelled(data)
                if chain_fact && self.synchronized_request(&data.e3_id) =>
            {
                self.keys
                    .remember_synchronized_expulsion(&data.e3_id, data.node);
            }
            InterfoldEventData::DecryptionshareCreated(e3_events::DecryptionshareCreated {
                e3_id: id,
                ..
            })
            | InterfoldEventData::SynchronizedDecryptionMessage(
                e3_events::SynchronizedDecryptionMessage {
                    vote: e3_events::DecryptionVote { e3_id: id, .. },
                    ..
                },
            ) => {
                if event.aggregate_id() != AggregateId::from_chain_id(Some(id.chain_id())) {
                    return Ok(());
                }
                if self.synchronized_request(id)
                    || (!self.requests.contains_key(id) && self.hydrating_contexts.contains(id))
                {
                    if self.keys.is_synchronized_candidate(id, event.get_data()) {
                        self.keys.note_synchronized_candidate(id, event.seq());
                    }
                } else if !self.requests.contains_key(id)
                    && self.interfold_addresses.contains_key(&id.chain_id())
                {
                    *io = self.early_shares.note(id, event.seq());
                }
            }
            InterfoldEventData::CiphertextOutputReferencePublished(output)
                if chain_fact && self.synchronized_request(&output.e3_id) =>
            {
                self.keys.remember_synchronized_output(
                    &output.e3_id,
                    output.content_hash.into(),
                    output.ciphertext_commitment,
                )?;
            }
            InterfoldEventData::E3StageChanged(stage)
                if chain_fact
                    && stage.new_stage == e3_events::E3Stage::CiphertextReady
                    && self.synchronized_request(&stage.e3_id) =>
            {
                self.keys
                    .remember_synchronized_ciphertext_ready(&stage.e3_id);
            }
            InterfoldEventData::CiphertextOutputPublished(output)
                if self.synchronized_request(&output.e3_id) =>
            {
                if chain_fact {
                    let [bytes] = output.ciphertext_output.as_slice() else {
                        anyhow::bail!("expected one published synchronized ciphertext")
                    };
                    self.keys.remember_synchronized_output(
                        &output.e3_id,
                        alloy::primitives::keccak256(&bytes[..]),
                        output.ciphertext_commitment,
                    )?;
                }
                if chain_fact || event.source() == EventSource::Local {
                    self.keys.remember_synchronized_opening(
                        &output.e3_id,
                        &output.ciphertext_output,
                        event.get_ctx(),
                        self.bus.is_some(),
                    )?;
                }
            }
            InterfoldEventData::CiphertextOutputPublished(output)
                if (chain_fact || event.source() == EventSource::Local)
                    && self.requests.contains_key(&output.e3_id) =>
            {
                self.keys
                    .remember_ciphertexts(&output.e3_id, &output.ciphertext_output)?;
            }
            InterfoldEventData::E3Requested(request) if chain_fact => {
                // Dormant synchronized setup facts can be read without admitting an E3 or effects.
                // The reader/router/worker admission guards remain in force.
                let dormant_setup = request.params_profile.protocol()
                    == e3_fhe_params::BfvDecryptionProtocol::Synchronized
                    && e3_request::E3Meta::from(request)
                        .validate_identity()
                        .is_ok();
                if self
                    .interfold_addresses
                    .contains_key(&request.e3_id.chain_id())
                    && (request.params_profile.admission_enabled() || dormant_setup)
                {
                    if dormant_setup && self.attempts_before_request.contains(&request.e3_id) {
                        return self.reject_attempt_history(
                            Some(&request.e3_id),
                            anyhow::anyhow!("confirmed decryption attempt preceded its request"),
                        );
                    }
                    if let Some(previous) = self.requests.get(&request.e3_id) {
                        if dormant_setup
                            || previous.params_profile.protocol()
                                == e3_fhe_params::BfvDecryptionProtocol::Synchronized
                        {
                            ensure!(
                                previous == request,
                                "confirmed synchronized request changed"
                            );
                        }
                    }
                    if !self.requests.contains_key(&request.e3_id) {
                        let target = (dormant_setup
                            && !self.hydrating_contexts.contains(&request.e3_id))
                        .then_some(&self.keys);
                        *io = self.early_shares.take(&request.e3_id, target);
                    }
                    self.requests
                        .entry(request.e3_id.clone())
                        .or_insert_with(|| request.clone());
                    self.finish_synchronized(&request.e3_id)?;
                }
            }
            InterfoldEventData::SynchronizedDkgContextEstablished(context) if chain_fact => {
                self.record_synchronized_context(context)?;
            }
            InterfoldEventData::CommitteeFinalized(committee) if chain_fact => {
                if let Some(request) = self.requests.get(&committee.e3_id) {
                    if request.params_profile.protocol()
                        == e3_fhe_params::BfvDecryptionProtocol::Synchronized
                    {
                        self.keys.remember_synchronized_selection(
                            committee.e3_id.clone(),
                            e3_request::canonical_key::SynchronizedDkgSelection {
                                params_profile: request.params_profile,
                                committee_size: CiphernodesCommitteeSize::from_threshold(
                                    request.threshold_m,
                                    request.threshold_n,
                                )?,
                                interfold_address: self.interfold_addresses
                                    [&committee.e3_id.chain_id()],
                                committee: committee
                                    .committee
                                    .iter()
                                    .map(|node| node.parse())
                                    .collect::<Result<_, _>>()?,
                            },
                        )?;
                    }
                }
            }
            InterfoldEventData::EvmLogObserved(log)
                if chain_fact
                    && log.contract == "CiphernodeRegistry"
                    && log.event_name == "SynchronizedDecryptionAttemptAuthorized" =>
            {
                if let Err(error) = self.record_synchronized_attempt(event, log) {
                    return self.reject_attempt_history(log.e3_id.as_ref(), error);
                }
            }
            InterfoldEventData::EvmLogObserved(log)
                if chain_fact
                    && log.contract == "CiphernodeRegistry"
                    && log.event_name == "SynchronizedDkgAuthorityPublished" =>
            {
                self.record_synchronized_authority(event, log)?;
            }
            InterfoldEventData::EvmLogObserved(log)
                if chain_fact
                    && log.contract == "CiphernodeRegistry"
                    && log.event_name == "CommitteeProofPublished" =>
            {
                let topics = log
                    .topics
                    .iter()
                    .map(|topic| topic.parse::<B256>())
                    .collect::<Result<Vec<_>, _>>()?;
                if topics.first()
                    != Some(&ICiphernodeRegistry::CommitteeProofPublished::SIGNATURE_HASH)
                {
                    return Ok(());
                }
                let decoded = ICiphernodeRegistry::CommitteeProofPublished::decode_raw_log(
                    topics, &log.data,
                )?;
                let id = E3id::new(decoded.e3Id.to_string(), log.chain_id);
                ensure!(
                    log.e3_id.as_ref() == Some(&id)
                        && event.aggregate_id().to_chain_id() == Some(log.chain_id),
                    "registry key observation has inconsistent request identity"
                );
                self.record_proof(&id, decoded.nodes, decoded.pkCommitment.0, &decoded.proof)?;
                self.restore_bytes(&id)?;
            }
            InterfoldEventData::CommitteePublicKeyChunkPublished(chunk) if chain_fact => {
                let Some(request) = self.requests.get(&chunk.e3_id) else {
                    return Ok(());
                };
                if self.keys.public_key(&chunk.e3_id).is_some()
                    || !KeyAssembly::event_shape_is_valid(chunk)
                {
                    return Ok(());
                }
                let nodes = chunk
                    .nodes
                    .iter()
                    .map(|node| node.parse::<Address>())
                    .collect::<Result<Vec<_>, _>>()?;
                let publisher = chunk.publisher.parse::<Address>()?;
                if nodes.len() != request.threshold_n || !nodes.contains(&publisher) {
                    return Ok(());
                }
                // The registry admits one candidate per publisher. Retain the same bound on replay.
                if self.assemblies.keys().any(|key| {
                    key.0 == chunk.e3_id
                        && key.1 == chunk.publisher
                        && key.2 != chunk.candidate_hash
                }) {
                    return Ok(());
                }
                let key = (
                    chunk.e3_id.clone(),
                    chunk.publisher.clone(),
                    chunk.candidate_hash,
                );
                let assembly = self
                    .assemblies
                    .entry(key)
                    .or_insert_with(|| KeyAssembly::new(chunk));
                if !assembly.insert(chunk) {
                    return Ok(());
                }
                self.restore_bytes(&chunk.e3_id)?;
            }
            InterfoldEventData::CommitteePublished(publication)
                if event.source() != EventSource::Net =>
            {
                if !self.requests.contains_key(&publication.e3_id) {
                    return Ok(());
                }
                // Legacy chain publications include the verified proof; chunk-derived ones do not.
                if chain_fact && !publication.proof.is_empty() {
                    let (_, inputs) = <(Bytes, Vec<B256>)>::abi_decode_params(&publication.proof)?;
                    let request = &self.requests[&publication.e3_id];
                    let h = CiphernodesCommitteeSize::from_threshold(
                        request.threshold_m,
                        request.threshold_n,
                    )?
                    .values()
                    .h;
                    let commitment = registry_proof_commitment(
                        request.params_profile.threshold_preset(),
                        h,
                        &inputs,
                    )?;
                    let nodes = publication
                        .nodes
                        .iter()
                        .map(|node| node.parse::<Address>())
                        .collect::<Result<Vec<_>, _>>()?;
                    self.record_proof(&publication.e3_id, nodes, commitment, &publication.proof)?;
                }
                self.publications
                    .entry(publication.e3_id.clone())
                    .or_insert_with(|| publication.clone());
                self.restore_bytes(&publication.e3_id)?;
            }
            InterfoldEventData::PublicKeyAggregated(publication) => {
                if let Some(key) = self.keys.get(&publication.e3_id) {
                    if key.accepts(publication) {
                        self.keys
                            .remember_key(&publication.e3_id, publication.pubkey.clone())?;
                    }
                } else if let Some(request) = self.requests.get(&publication.e3_id) {
                    // Early gossip supplies candidate bytes only. It never supplies authority.
                    let candidates = self
                        .candidates
                        .entry(publication.e3_id.clone())
                        .or_default();
                    if publication.pubkey.len() <= MAX_PUBLIC_KEY_BYTES
                        && publication.committee_addresses.len() == request.threshold_n
                        && publication.honest_committee_addresses.len() <= request.threshold_n
                        && candidates.len() < request.threshold_n
                    {
                        let mut candidate = publication.clone();
                        candidate.nodes = Default::default();
                        candidate.dkg_aggregator_proof = None;
                        candidate.dkg_attestation_bundle = None;
                        if !candidates.contains(&candidate) {
                            candidates.push(candidate);
                        }
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn synchronized_request(&self, id: &E3id) -> bool {
        self.requests.get(id).is_some_and(|r| {
            r.params_profile.protocol() == e3_fhe_params::BfvDecryptionProtocol::Synchronized
        })
    }

    fn reject_attempt_history(&self, id: Option<&E3id>, error: anyhow::Error) -> Result<()> {
        // Fence the previous live authorization before snapshot admission or domain delivery.
        if let Some(bus) = &self.bus {
            if let Some(id) = id {
                self.keys.retire_synchronized_output(id);
            }
            let reason = format!("canonical key projection: {error:#}");
            let _ = self.rejection.set(reason.clone());
            bus.fail_event_pipeline(reason);
        }
        Err(error)
    }

    fn record_synchronized_attempt(
        &mut self,
        event: &InterfoldEvent,
        log: &e3_events::EvmLogObserved,
    ) -> Result<()> {
        use crate::contracts::ISynchronizedDkgPublication::SynchronizedDecryptionAttemptAuthorized;

        if !self.interfold_addresses.contains_key(&log.chain_id) {
            return Ok(());
        }
        let topics = log
            .topics
            .iter()
            .map(|t| t.parse::<B256>())
            .collect::<Result<Vec<_>, _>>()?;
        let decoded = SynchronizedDecryptionAttemptAuthorized::decode_raw_log(topics, &log.data)?;
        let id = E3id::new(decoded.e3Id.to_string(), log.chain_id);
        ensure!(
            log.e3_id.as_ref() == Some(&id)
                && event.aggregate_id().to_chain_id() == Some(log.chain_id),
            "attempt observation has inconsistent request identity"
        );
        // The reader skips unsupported requests but still journals registry logs. Remember
        // only the ID: a later supported request cannot safely restart at attempt zero.
        if !self.requests.contains_key(&id) {
            self.attempts_before_request.insert(id);
            return Ok(());
        }
        self.keys.remember_synchronized_attempt(
            &id,
            decoded.removedMask,
            e3_request::canonical_key::DecryptionAttempt {
                number: decoded.attempt,
                designated: decoded.designatedMask,
                eligible: decoded.eligibleMask,
                activated_at: decoded.activatedAt,
            },
            self.bus.is_some().then_some(event.get_ctx()),
        )
    }

    fn record_proof(
        &mut self,
        id: &E3id,
        committee: Vec<Address>,
        commitment: [u8; 32],
        proof: &[u8],
    ) -> Result<()> {
        let Some(request) = self.requests.get(id) else {
            return Ok(());
        };
        if request.params_profile.protocol() == e3_fhe_params::BfvDecryptionProtocol::Synchronized {
            return self.record_synchronized_proof(id, committee, commitment, proof);
        }
        let committee_size =
            CiphernodesCommitteeSize::from_threshold(request.threshold_m, request.threshold_n)?;
        let h = committee_size.values().h;
        let (_, inputs) = <(Bytes, Vec<B256>)>::abi_decode_params(proof)?;
        let layout = registry_proof_layout(
            request.params_profile.threshold_preset(),
            h,
            &inputs,
            commitment,
        )?;
        ensure!(
            committee.len() == request.threshold_n
                && committee.iter().all(|node| !node.is_zero())
                && committee.windows(2).all(|nodes| nodes[0] < nodes[1]),
            "registry committee is not ordered"
        );
        let party_ids = layout.party_ids;
        ensure!(
            party_ids.windows(2).all(|ids| ids[0] < ids[1])
                && party_ids.iter().all(|id| *id < committee.len()),
            "registry party IDs are not ordered committee slots"
        );
        let honest_committee = party_ids.iter().map(|id| committee[*id]).collect();
        self.keys.insert(
            id.clone(),
            CanonicalPublicKey {
                pk_commitment: commitment,
                committee,
                honest_committee,
                params_profile: request.params_profile,
                committee_size,
                interfold_address: self.interfold_addresses[&id.chain_id()],
                dkg_anchors: CanonicalDkgAnchors::SecretShared {
                    sk_agg_commits: layout.sk_agg_commits,
                    esm_agg_commits: layout.esm_agg_commits,
                },
            },
        )
    }

    fn restore_bytes(&mut self, id: &E3id) -> Result<()> {
        let Some(key) = self.keys.get(id) else {
            return Ok(());
        };
        if let Some(publication) = self.publications.remove(id) {
            let nodes = publication
                .nodes
                .iter()
                .map(|node| node.parse::<Address>())
                .collect::<Result<Vec<_>, _>>()?;
            if nodes == key.committee && key.validate_dkg_key(&publication.public_key).is_ok() {
                self.keys.remember_dkg_key(id, publication.public_key)?;
            }
        }
        if let Some(candidates) = self.candidates.remove(id) {
            for candidate in candidates {
                if key.accepts(&candidate) {
                    self.keys.remember_key(id, candidate.pubkey)?;
                    break;
                }
            }
        }
        for (candidate, assembly) in &self.assemblies {
            if &candidate.0 != id {
                continue;
            }
            let Some(bytes) =
                assembly.validated_bytes(candidate.2, key.params_profile.threshold_preset())
            else {
                continue;
            };
            if assembly.matches_authority(&key.committee, key.pk_commitment) {
                self.keys
                    .remember_dkg_key(id, ArcBytes::from_bytes(&bytes))?;
                break;
            }
        }
        if self.keys.public_key(id).is_some() {
            self.assemblies.retain(|candidate, _| &candidate.0 != id);
        }
        Ok(())
    }
}

impl Actor for CanonicalKeyProjection {
    type Context = Context<Self>;
}
impl Handler<InterfoldEvent> for CanonicalKeyProjection {
    type Result = AtomicResponse<Self, ()>;
    fn handle(&mut self, event: InterfoldEvent, _: &mut Self::Context) -> Self::Result {
        AtomicResponse::new(Box::pin(self.observe_ordered(&event).into_actor(self).map(
            |result, actor, _| {
                if let Err(error) = result {
                    if error.is::<synchronized::UnsupportedVersion>()
                        || error.is::<early_shares::SpillFailure>()
                    {
                        if let Some(bus) = &actor.bus {
                            bus.fail_event_pipeline(format!("canonical key projection: {error:#}"));
                        }
                    }
                    tracing::warn!(%error, "Rejected canonical key observation");
                }
            },
        )))
    }
}

/// The fields a canonical key takes from the registry's public-key proof.
#[derive(Debug, PartialEq, Eq)]
struct RegistryProofLayout {
    party_ids: Vec<usize>,
    sk_agg_commits: Vec<[u8; 32]>,
    esm_agg_commits: Vec<[u8; 32]>,
}

/// The input count and the party, commitment and key-commitment offsets of a registry proof.
fn registry_proof_offsets(
    preset: e3_fhe_params::BfvPreset,
    h: usize,
) -> Result<(usize, usize, usize, usize)> {
    if e3_fhe_params::is_lbfv_path(preset) {
        let rows =
            e3_fhe_params::lbfv_row_count(preset).context("l-BFV preset has no row count")?;
        Ok((39 + 3 * h + 3 * rows, 1, 21 + h, 21 + 3 * h))
    } else {
        Ok((6 + 3 * h, 2, 5 + h, 5 + 3 * h))
    }
}

/// Read the key commitment from a registry proof's public inputs at the slot its verifier checks:
/// the last input for trBFV, `21 + 3h` for l-BFV.
fn registry_proof_commitment(
    preset: e3_fhe_params::BfvPreset,
    h: usize,
    inputs: &[B256],
) -> Result<[u8; 32]> {
    let (len, _, _, commitment_index) = registry_proof_offsets(preset, h)?;
    ensure!(
        inputs.len() == len,
        "registry proof has {} inputs, expected {len}",
        inputs.len()
    );
    Ok(inputs[commitment_index].0)
}

/// Read a registry public-key proof's public inputs in the layout its verifier checks on chain.
///
/// - trBFV (`DkgAggregator`, `BfvPkVerifier`): `6 + 3h` inputs; party IDs at `[2, 2 + h)`, the
///   aggregated sk and e_sm commitments at `[5 + h, 5 + 3h)`, the key commitment last.
/// - l-BFV (`DkgAggregatorV2`, `BfvPkVerifierV2`): `39 + 3h + 3 * rows` inputs; party IDs at
///   `[1, 1 + h)`, the sk and e_sm commitments at `[21 + h, 21 + 3h)`, the key-envelope
///   commitment at `21 + 3h`.
fn registry_proof_layout(
    preset: e3_fhe_params::BfvPreset,
    h: usize,
    inputs: &[B256],
    commitment: [u8; 32],
) -> Result<RegistryProofLayout> {
    let (len, party_start, commits_start, commitment_index) = registry_proof_offsets(preset, h)?;
    ensure!(
        inputs.len() == len && inputs.get(commitment_index) == Some(&B256::from(commitment)),
        "registry proof does not match the key commitment or committee size"
    );
    let party_ids = inputs[party_start..party_start + h]
        .iter()
        .map(|id| usize::try_from(U256::from_be_bytes(id.0)))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(RegistryProofLayout {
        party_ids,
        sk_agg_commits: inputs[commits_start..commits_start + h]
            .iter()
            .map(|v| v.0)
            .collect(),
        esm_agg_commits: inputs[commits_start + h..commits_start + 2 * h]
            .iter()
            .map(|v| v.0)
            .collect(),
    })
}

#[cfg(test)]
#[path = "canonical_key/tests.rs"]
mod tests;
#[cfg(test)]
pub(crate) use tests::synchronized_writer_fixture;
