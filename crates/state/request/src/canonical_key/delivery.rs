// SPDX-License-Identifier: LGPL-3.0-only

//! Local, journal-derived observations. They may justify signing READY, never a new allocation.
use super::*;
use alloy::sol_types::SolValue;
use e3_events::{
    synchronized_dkg_roster_hash, DecryptionReady, DecryptionStatement, DecryptionVote,
    DeliveryPhase, SynchronizedAdvanceReady, SynchronizedDecryptionMessage,
};
use e3_zk_config::synchronized::public_signals::PublicSignals;
use std::collections::BTreeMap;

/// Local wake-up only. The recipient must reread the current plan and evidence.
#[derive(actix::Message)]
#[rtype(result = "()")]
pub(super) struct DeliveryChecked;

/// Qualification supplies the E3's frozen window and explicit, measured phase budgets in seconds.
/// There are no production defaults until distributed qualification has established them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FailoverTiming {
    pub opened_at: u64,
    pub deadline: u64,
    pub commitment_window: u64,
    pub proof_window: u64,
    pub ready_ttl: u64,
    pub proposer_stagger: u64,
    pub completion_reserve: u64,
}

impl FailoverTiming {
    fn cutoff(&self, attempt: DecryptionAttempt, phase: DeliveryPhase) -> Option<u64> {
        let start = if attempt.number == 0 {
            self.opened_at
        } else {
            attempt.activated_at
        };
        let commitment = start.checked_add(self.commitment_window)?;
        match phase {
            DeliveryPhase::Commitment => Some(commitment),
            DeliveryPhase::Proof => commitment.checked_add(self.proof_window),
        }
    }

    fn last_advance(&self) -> Option<u64> {
        self.deadline
            .checked_sub(self.completion_reserve)?
            .checked_sub(self.proof_window)?
            .checked_sub(self.commitment_window)
    }
}

impl SynchronizedDecryptionPlan {
    pub fn scope(&self) -> B256 {
        let a = self.authority();
        keccak256(
            (
                B256::from(a.setup_binding),
                B256::from(a.dealer_batch),
                B256::from(synchronized_dkg_roster_hash(&a.party_ids)),
                self.ciphertext_hash(),
                B256::from(self.ciphertext_commitment()),
            )
                .abi_encode(),
        )
    }

    pub fn vote(&self, party_id: u32, statement: DecryptionStatement) -> DecryptionVote {
        DecryptionVote {
            e3_id: self.e3_id().clone(),
            attempt: self.attempt().number,
            designated: self.attempt().designated,
            party_id,
            statement,
        }
    }

    pub fn authenticate_vote(&self, message: &SynchronizedDecryptionMessage) -> Result<usize> {
        let v = &message.vote;
        let a = self.attempt();
        let i = self.roster_position(v.party_id)?;
        let bit = 1u64 << i;
        ensure!(
            self.designated_mask() == Some(v.designated)
                && v.attempt == a.number
                && v.e3_id == *self.e3_id()
                && a.eligible & bit != 0,
            "unauthorized vote"
        );
        match v.statement {
            DecryptionStatement::Commitment(hash) => {
                ensure!(
                    a.designated & bit != 0 && PublicSignals::canonical_field(&hash),
                    "invalid decryption commitment"
                );
            }
            DecryptionStatement::Ready(r) => {
                ensure!(
                    message.bundle.is_none()
                        && r.removed != 0
                        && r.removed & !a.designated == 0
                        && r.removed & bit == 0
                        && (a.eligible & !r.removed).count_ones() as usize
                            >= self.designated().len(),
                    "invalid replacement vote"
                );
            }
        }
        ensure!(
            message.recover(self.authority().context.registry, self.scope())?
                == self.roster_signer(v.party_id)?,
            "wrong decryption vote signer"
        );
        Ok(i)
    }
}

#[derive(Clone, Debug, Default)]
pub struct AttemptDelivery {
    commitments: BTreeMap<usize, SynchronizedDecryptionMessage>,
    conflicts: BTreeMap<usize, SynchronizedDecryptionMessage>,
    verified: u64,
    // Per signer, phase and missing count: each repair narrows the mask, so
    // two expiry intervals per count cover renewal without evicting wider votes.
    votes: BTreeMap<(usize, u8, u32), Vec<(DecryptionReady, ArcBytes)>>,
    pub checked_through: u64,
}

impl AttemptDelivery {
    /// Projection sees retransmissions even when domain deduplication suppresses the wake.
    /// A known header can still carry the first valid proof or a correction.
    pub(super) fn already_observed(
        &self,
        position: usize,
        message: &SynchronizedDecryptionMessage,
    ) -> bool {
        match message.vote.statement {
            DecryptionStatement::Commitment(hash) => {
                self.conflicts.contains_key(&position)
                    || (self.committed(position) == Some(hash)
                        && (message.bundle.is_none() || self.verified & (1 << position) != 0))
            }
            DecryptionStatement::Ready(r) => self
                .votes
                .get(&(position, r.phase as u8, r.removed.count_ones()))
                .is_some_and(|votes| votes.iter().any(|(old, _)| *old == r)),
        }
    }

    /// Validate before reserving any slot. A bundle carries its own signed opening commitment.
    /// A competing signature never overwrites a stored commitment or verified row.
    pub fn observe(
        &mut self,
        plan: &SynchronizedDecryptionPlan,
        message: &SynchronizedDecryptionMessage,
    ) -> Result<()> {
        let i = plan.authenticate_vote(message)?;
        match message.vote.statement {
            DecryptionStatement::Commitment(_) => {
                let header = || SynchronizedDecryptionMessage {
                    vote: message.vote.clone(),
                    signature: message.signature.clone(),
                    bundle: None,
                };
                let first = self.commitments.entry(i).or_insert_with(header);
                if first.vote.statement != message.vote.statement {
                    // Retain exactly one signed pair, never the unverified attachments.
                    // A conflict learned before completion disqualifies even a previously
                    // verified row. A late signature cannot undo a complete pinned batch.
                    if !self.complete(plan) {
                        self.verified &= !(1 << i);
                    }
                    self.conflicts.entry(i).or_insert_with(header);
                    anyhow::bail!("conflicting signed commitment");
                }
            }
            DecryptionStatement::Ready(r) => {
                let votes = self
                    .votes
                    .entry((i, r.phase as u8, r.removed.count_ones()))
                    .or_default();
                if !votes.iter().any(|(old, _)| *old == r) {
                    votes.push((r, message.signature.clone()));
                    votes.sort_by_key(|(r, _)| r.valid_until);
                    if votes.len() > 2 {
                        votes.remove(0);
                    }
                }
            }
        }
        Ok(())
    }

    pub fn commitments_complete(&self, plan: &SynchronizedDecryptionPlan) -> bool {
        self.commitment_mask() == plan.attempt().designated
    }

    fn commitment_mask(&self) -> u64 {
        self.commitments
            .keys()
            .filter(|i| !self.conflicts.contains_key(i))
            .fold(0, |mask, i| mask | (1 << i))
    }

    pub fn committed(&self, position: usize) -> Option<[u8; 32]> {
        if self.conflicts.contains_key(&position) {
            return None;
        }
        let DecryptionStatement::Commitment(hash) = self.commitments.get(&position)?.vote.statement
        else {
            return None;
        };
        Some(hash)
    }

    /// A signed disagreement is a request for the missing originals. Only attach bodies from
    /// independently verified slots; a peer's READY mask alone never changes our observations.
    pub fn repairs(&self) -> Vec<(SynchronizedDecryptionMessage, bool)> {
        let mut missing = 0;
        let mut proofs = 0;
        for (r, _) in self.votes.values().flatten() {
            match r.phase {
                DeliveryPhase::Commitment => missing |= r.removed,
                DeliveryPhase::Proof => proofs |= r.removed,
            }
        }
        let mut repairs = Vec::new();
        for (&i, header) in &self.commitments {
            let bit = 1 << i;
            if let Some(other) = self.conflicts.get(&i) {
                repairs.push((header.clone(), false));
                repairs.push((other.clone(), false));
            } else if proofs & self.verified & bit != 0 {
                repairs.push((header.clone(), true));
            } else if missing & bit != 0 {
                repairs.push((header.clone(), false));
            }
        }
        repairs
    }

    /// Only the collector calls this after signature, polynomial and cryptographic verification.
    pub fn record_verified(
        &mut self,
        plan: &SynchronizedDecryptionPlan,
        owner: u32,
        hash: [u8; 32],
    ) -> Result<()> {
        let row = plan.designated_position(owner)?;
        ensure!(
            self.committed(row) == Some(hash),
            "C6 does not open the signed commitment"
        );
        self.verified |= 1 << row;
        Ok(())
    }

    pub fn complete(&self, plan: &SynchronizedDecryptionPlan) -> bool {
        self.verified == plan.attempt().designated
    }

    /// Late deliveries monotonically narrow the missing set. Completing the commitments
    /// switches phase and invalidates local commitment-timeout proposals.
    pub fn ready(
        &self,
        plan: &SynchronizedDecryptionPlan,
        timing: FailoverTiming,
        now: u64,
        active: u64,
    ) -> Option<DecryptionReady> {
        if self.complete(plan) {
            return None;
        }
        let a = plan.attempt();
        let (phase, delivered) = if self.commitments_complete(plan) {
            (DeliveryPhase::Proof, self.verified)
        } else {
            (DeliveryPhase::Commitment, self.commitment_mask())
        };
        let removed = a.designated & !delivered;
        let cutoff = timing.cutoff(a, phase)?;
        let last = timing.last_advance()?;
        if removed == 0
            || now <= cutoff
            || now >= last
            || timing.ready_ttl == 0
            || ((a.eligible & active & !removed).count_ones() as usize) < plan.designated().len()
        {
            return None;
        }
        // All observers of this chain-time interval sign the same expiry. Refresh on rollover.
        let valid_until = now
            .checked_add(timing.ready_ttl - (now - cutoff) % timing.ready_ttl)?
            .min(last);
        Some(DecryptionReady {
            phase,
            removed,
            valid_until,
        })
    }

    pub fn certificate(
        &self,
        plan: &SynchronizedDecryptionPlan,
        timing: FailoverTiming,
        now: u64,
        active: u64,
        proposer: u32,
    ) -> Option<SynchronizedAdvanceReady> {
        let ready = self.ready(plan, timing, now, active)?;
        let a = plan.attempt();
        let proposer = plan.roster_position(proposer).ok()?;
        let candidates = active & a.eligible & !ready.removed;
        if candidates & (1 << proposer) == 0 {
            return None;
        }
        let rank = (candidates & ((1 << proposer) - 1)).count_ones();
        if now
            < timing
                .cutoff(a, ready.phase)?
                .checked_add(timing.proposer_stagger.checked_mul(rank.into())?)?
        {
            return None;
        }
        // Retain parent deliverers first, then spares. Encode signatures in roster order.
        let mut signers: Vec<_> = (0..plan.authority().party_ids.len())
            .filter_map(|i| {
                if active & a.eligible & !ready.removed & (1 << i) == 0 {
                    return None;
                }
                let votes = self
                    .votes
                    .get(&(i, ready.phase as u8, ready.removed.count_ones()))?;
                let (_, signature) = votes.iter().find(|(r, _)| *r == ready)?;
                Some((i, signature.clone()))
            })
            .collect();
        signers.sort_by_key(|(i, _)| (a.designated & (1 << i) == 0, *i));
        if signers.len() < plan.designated().len() {
            return None;
        }
        signers.truncate(plan.designated().len());
        signers.sort_by_key(|(i, _)| *i);
        Some(SynchronizedAdvanceReady {
            e3_id: plan.e3_id().clone(),
            parent: a.number,
            ready,
            designated: signers.iter().fold(0, |mask, (i, _)| mask | (1 << i)),
            signatures: signers.into_iter().map(|(_, sig)| sig).collect(),
        })
    }
}

impl CanonicalPublicKeys {
    /// The writer can bound a pending certificate even while verification is catching up.
    pub fn synchronized_ready_ttl(&self, id: &E3id) -> Option<u64> {
        self.0
            .read()
            .expect("canonical key lock")
            .synchronized_outputs
            .get(id)?
            .timing
            .map(|timing| timing.ready_ttl)
    }

    pub fn needs_failover_timing(&self, id: &E3id) -> bool {
        let state = self.0.read().expect("canonical key lock");
        state
            .authority
            .get(id)
            .is_some_and(|k| k.params_profile.supports_replacement(k.committee_size))
            && state
                .synchronized_outputs
                .get(id)
                .is_some_and(|p| p.timing.is_none())
    }

    pub fn configure_synchronized_failover(&self, id: &E3id, timing: FailoverTiming) -> Result<()> {
        ensure!(
            timing.commitment_window > 0
                && timing.proof_window > 0
                && timing.ready_ttl >= 3
                && timing.completion_reserve > 0
                && timing
                    .opened_at
                    .checked_add(timing.commitment_window)
                    .and_then(|at| at.checked_add(timing.proof_window))
                    .and_then(|at| at.checked_add(3))
                    .zip(timing.last_advance())
                    .is_some_and(|(earliest_expiry, last)| earliest_expiry <= last),
            "invalid decryption attempt budgets"
        );
        let mut state = self.0.write().expect("canonical key lock");
        let p = state
            .synchronized_outputs
            .get_mut(id)
            .ok_or_else(|| anyhow::anyhow!("unknown ciphertext"))?;
        ensure!(
            p.timing.is_none_or(|t| t == timing),
            "frozen decryption timing changed"
        );
        p.timing = Some(timing);
        Ok(())
    }

    pub fn remember_synchronized_expulsion(&self, id: &E3id, node: Address) {
        self.0
            .write()
            .expect("canonical key lock")
            .synchronized_outputs
            .entry(id.clone())
            .or_default()
            .expelled
            .insert(node);
    }

    pub fn synchronized_delivery(
        &self,
        plan: &SynchronizedDecryptionPlan,
    ) -> Option<AttemptDelivery> {
        self.0
            .read()
            .expect("canonical key lock")
            .synchronized_outputs
            .get(plan.e3_id())?
            .delivery
            .get(&plan.attempt().number)
            .cloned()
    }

    /// Register before reading evidence so a scan racing this drive cannot be missed.
    /// One waiter per local owner, discarded with the publication on retirement.
    pub fn watch_synchronized_delivery(
        &self,
        plan: &SynchronizedDecryptionPlan,
        owner: u32,
    ) -> impl std::future::Future<Output = bool> + 'static {
        let (waiter, checked) = e3_utils::actix::channel::oneshot();
        if let Some(p) = self
            .0
            .write()
            .expect("canonical key lock")
            .synchronized_outputs
            .get_mut(plan.e3_id())
        {
            p.waiting.insert(owner, waiter);
        }
        async move { checked.await.is_ok() }
    }

    pub fn record_synchronized_delivery(
        &self,
        plan: &SynchronizedDecryptionPlan,
        evidence: AttemptDelivery,
    ) {
        let waiting = {
            let mut keys = self.0.write().expect("canonical key lock");
            let Some(p) = keys.synchronized_outputs.get_mut(plan.e3_id()) else {
                return;
            };
            p.delivery.insert(plan.attempt().number, evidence);
            // The collector publishes all authorized attempts in order.
            if p.attempts.len() != plan.attempt().number as usize {
                return;
            }
            std::mem::take(&mut p.waiting)
        };
        for waiter in waiting.into_values() {
            // Each registration has its own one-shot mailbox. A busy owner can
            // observe the last header without another scan or retransmission.
            if let Err(error) = waiter.try_send(DeliveryChecked) {
                tracing::warn!(%error, "synchronized delivery waiter unavailable");
            }
        }
    }

    /// Outstanding contributions, including an inconclusive verification, defer READY.
    pub fn synchronized_failover(
        &self,
        plan: &SynchronizedDecryptionPlan,
    ) -> Option<(AttemptDelivery, FailoverTiming, u64)> {
        self.preflight_synchronized_failover(plan).ok().flatten()
    }

    /// A writer holding a live certificate must distinguish pending verification
    /// from a completed batch or superseded attempt, under the same read lock.
    pub fn preflight_synchronized_failover(
        &self,
        plan: &SynchronizedDecryptionPlan,
    ) -> Result<Option<(AttemptDelivery, FailoverTiming, u64)>> {
        let state = self.0.read().expect("canonical key lock");
        let Some(p) = state.synchronized_outputs.get(plan.e3_id()) else {
            return Ok(None);
        };
        let (Some(timing), Some(_)) = (p.timing, p.candidates) else {
            return Ok(None);
        };
        if p.attempts.len() != plan.attempt().number as usize
            || p.delivery
                .values()
                .any(|d| d.verified.count_ones() as usize == plan.designated().len())
        {
            return Ok(None);
        }
        let through = p.contributions_through;
        let evidence = p
            .delivery
            .get(&plan.attempt().number)
            .filter(|d| d.checked_through >= through)
            .ok_or_else(|| {
                anyhow::anyhow!("collector has not verified through sequence {through}")
            })?;
        let active = plan
            .authority()
            .party_ids
            .iter()
            .enumerate()
            .fold(0, |mask, (i, &id)| {
                if plan
                    .roster_signer(id)
                    .is_ok_and(|node| !p.expelled.contains(&node))
                {
                    mask | (1 << i)
                } else {
                    mask
                }
            });
        Ok(Some((evidence.clone(), timing, active)))
    }
}
