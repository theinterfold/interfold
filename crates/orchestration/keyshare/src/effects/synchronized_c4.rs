// SPDX-License-Identifier: LGPL-3.0-only

//! Opt-in x3 definition. Any relayer can assemble approvals; only a confirmed wrapper
//! observation can replace the fixed roster. The admission gate remains closed.

use super::*;
use crate::domain::timeout_policy::now_unix_secs;
use crate::synchronized::{ApproveC4, C4Relay, ProposeC4, StartC4};
use alloy::{primitives::Signature, signers::SignerSync};
use anyhow::ensure;
use e3_request::canonical_key::{C4Progress, C4Proposal, C4Round};
use std::collections::BTreeMap;

pub(super) enum C4Intake {
    Inactive,
    EvidenceOnly,
    Active,
}

fn interrupted(state: &ThresholdKeyshareState, round: &C4Round) -> bool {
    round
        .proposal
        .dealers
        .iter()
        .any(|d| state.expelled_parties.contains(&d.party_id))
}

fn installed(recovery: &ThresholdKeyshareRecoveryState, round: &C4Round) -> bool {
    recovery
        .dkg_roster
        .as_ref()
        .is_some_and(|r| r.dealers == round.proposal.dealers)
}

impl ThresholdKeyshare {
    /// One active relayer per local role. Promotion and restart use the same path. A demotion
    /// may race a broadcast; the wrapper orders it against the next relayer's transaction.
    pub(in crate::actors::threshold_keyshare) fn drive_c4_relay(
        &mut self,
        ctx: &mut actix::Context<Self>,
    ) {
        let Some(relay) = &self.pending.c4_relay else {
            return;
        };
        let active = self.effects_enabled
            && self.is_aggregator
            && !self.ended
            && !self.bus.is_shutting_down();
        let deadline = self
            .state
            .get()
            .filter(|s| {
                active
                    && self.canonical_keys.uses_c4_rounds(&s.e3_id)
                    && !self.synchronized_dkg_published(&s.e3_id)
                    && matches!(
                        s.state,
                        KeyshareState::AggregatingDecryptionKey(_)
                            | KeyshareState::ReadyForDecryption(_)
                    )
            })
            .and_then(|s| {
                let mut deadline = s.dkg_deadline_unix_secs?;
                if let Some(round) = self.canonical_keys.c4_round(&s.e3_id) {
                    if round.retired.len() + round.proposal.dealers.len()
                        == s.committee_size().ok()?.values().n
                    {
                        return None;
                    }
                    deadline = deadline.min(round.proposal.deadline);
                }
                (deadline > now_unix_secs()).then_some(deadline)
            });
        let Some(deadline) = deadline else {
            if let Some(attempt) = self.pending.c4_attempt.take() {
                ctx.cancel_future(attempt);
            }
            return;
        };
        if self.pending.c4_attempt.is_some() {
            return;
        }
        let relay = relay.clone();
        let retry = relay.retry;
        let proposer = ctx.address().recipient();
        let mut retries = std::mem::take(&mut self.pending.c4_retries);
        self.pending.c4_attempt = Some(
            ctx.spawn(
                async move {
                    let budget = std::time::Duration::from_secs(
                        deadline.saturating_sub(now_unix_secs()).min(120),
                    );
                    let result =
                        actix::clock::timeout(budget, relay.attempt(proposer, &mut retries)).await;
                    (result, retries)
                }
                .into_actor(self)
                .map(move |(outcome, retries), actor, ctx| {
                    actor.pending.c4_retries = retries;
                    match outcome {
                        Ok(Ok(())) => (),
                        Ok(Err(error)) => warn!(%error, "C4 relay will reconcile before retry"),
                        Err(_) => warn!("C4 relay timed out; reconciling before retry"),
                    }
                    actor.pending.c4_attempt = Some(ctx.run_later(retry, |actor, ctx| {
                        actor.pending.c4_attempt = None;
                        actor.drive_c4_relay(ctx);
                    }));
                }),
            ),
        );
    }

    /// Confirmation can precede this actor's last Ready report or verification. Reconsider
    /// only missing local work. Duplicate deliveries must not restart a successful C4.
    pub(in crate::actors::threshold_keyshare) fn reconcile_c4(
        &mut self,
        ec: EventContext<Sequenced>,
        ctx: &mut actix::Context<Self>,
    ) {
        if !self.effects_enabled || self.ended || !self.params_profile.is_sync_x3() {
            return;
        }
        let Some(state) = self.state.get() else {
            return;
        };
        let Some(round) = self.canonical_keys.c4_round(&state.e3_id) else {
            return;
        };
        if self.synchronized_dkg_published(&state.e3_id)
            || now_unix_secs() >= round.proposal.deadline
            || interrupted(&state, &round)
            || !matches!(
                state.state,
                KeyshareState::AggregatingDecryptionKey(_) | KeyshareState::ReadyForDecryption(_)
            )
        {
            return;
        }
        let Some(recovery) = self.recovery.get() else {
            return;
        };
        if recovery.share_verification_complete.is_none()
            || (installed(&recovery, &round)
                && (self.pending.c4_calculation.is_some()
                    || matches!(state.state, KeyshareState::ReadyForDecryption(_))))
        {
            return;
        }
        ctx.notify(StartC4(ec));
    }

    fn c4_window(&self, state: &ThresholdKeyshareState, deadline: u64) -> Result<()> {
        ensure!(
            self.effects_enabled
                && !self.ended
                && !self.bus.is_shutting_down()
                && self.params_profile.is_sync_x3()
                && !self.synchronized_dkg_published(&state.e3_id)
                && matches!(
                    state.state,
                    KeyshareState::AggregatingDecryptionKey(_)
                        | KeyshareState::ReadyForDecryption(_)
                )
                && now_unix_secs() < deadline
                && deadline
                    <= state
                        .dkg_deadline_unix_secs
                        .context("missing DKG deadline")?,
            "C4 window closed"
        );
        Ok(())
    }

    // EffectsEnabled can be the last input after restart. A failed flush must retry
    // even for an already fixed roster whose persisted proof job needs redelivery.
    pub(in crate::actors::threshold_keyshare) fn retry_c4_start(
        &mut self,
        msg: StartC4,
        ctx: &mut actix::Context<Self>,
    ) {
        if self.pending.c4_start_retry.is_some() {
            return;
        }
        let Some(state) = self.state.get() else {
            return;
        };
        let Some(round) = self.canonical_keys.c4_round(&state.e3_id) else {
            return;
        };
        if self.c4_window(&state, round.proposal.deadline).is_err()
            || (interrupted(&state, &round)
                && !self
                    .recovery
                    .get()
                    .is_some_and(|r| self.c4_history_to_scan(&round, &r).is_some()))
        {
            return;
        }
        let delay = e3_utils::backoff_delay(
            std::time::Duration::from_secs(1),
            self.pending.c4_start_failures,
            std::time::Duration::from_secs(30),
        );
        self.pending.c4_start_failures = self.pending.c4_start_failures.saturating_add(1);
        self.pending.c4_start_retry = Some(ctx.run_later(delay, move |actor, ctx| {
            actor.pending.c4_start_retry = None;
            // StartC4 reloads the confirmed round and flushes its own authority slot.
            ctx.notify(msg);
        }));
    }

    fn ready_c4(
        &self,
        state: &ThresholdKeyshareState,
        recovery: &ThresholdKeyshareRecoveryState,
    ) -> Result<BTreeMap<u64, Vec<DkgDealer>>> {
        let selection = self
            .canonical_keys
            .synchronized_selection(&state.e3_id)
            .context("missing C4 selection")?;
        let selected = recovery
            .ciphernode_selected
            .as_ref()
            .context("missing local selection")?;
        ensure!(
            selected.e3_id == state.e3_id
                && selected.party_id == state.party_id
                && selection.params_profile == self.params_profile
                && selected.params_profile == self.params_profile
                && selection.committee_size == state.committee_size()?
                && selection.interfold_address == self.interfold_address
                && selection.committee
                    == selected
                        .committee
                        .iter()
                        .map(|s| s.parse::<Address>())
                        .collect::<Result<Vec<_>, _>>()?
                && selection.committee.get(state.party_id as usize) == Some(&self.signer.address()),
            "C4 has another selection or owner"
        );
        let mut ready = BTreeMap::new();
        for (&id, report) in &recovery.ready_by_party {
            if state.expelled_parties.contains(&id)
                || recovery
                    .share_verification_complete
                    .as_ref()
                    .is_some_and(|result| result.dishonest_parties.contains(&id))
                || recovery
                    .decryption_verification_complete
                    .as_ref()
                    .is_some_and(|result| result.dishonest_parties.contains(&id))
            {
                continue;
            }
            ensure!(
                report.kind == DkgCoordinationKind::Ready
                    && report.party_id == id
                    && report.e3_id == state.e3_id
                    && report.interfold_address == self.interfold_address
                    && report.has_canonical_dealers(selection.committee.len())
                    && selection.committee.get(id as usize) == Some(&report.recover_address()?),
                "unauthenticated C4 Ready"
            );
            ready.insert(id, report.dealers.clone());
        }
        Ok(ready)
    }

    // Peer verification can finish before the reserve's prover emits its signed batch.
    // Once C2 arrives the batch has finished; delayed C1/C3 events fill their original slots.
    pub(super) fn resume_c4_dealer_work(
        &self,
        state: &ThresholdKeyshareState,
        recovery: &ThresholdKeyshareRecoveryState,
        round: &C4Round,
    ) -> Result<()> {
        let KeyshareState::AggregatingDecryptionKey(current) = &state.state else {
            return Ok(());
        };
        if current.signed_sk_share_computation_proof.is_some()
            || state.dkg_roster_fixed
            || state.expelled_parties.contains(&state.party_id)
            || round.retired.contains(&state.party_id)
        {
            return Ok(());
        }
        self.ready_c4(state, recovery)?;
        let selected = recovery
            .ciphernode_selected
            .as_ref()
            .context("missing selection")?;
        let pending = self.c4_dealer_plan(recovery, selected)?;
        ensure!(
            current.pk_share == pending.full_share.pk_share
                && current.own_sk_share_raw == pending.own_sk_share_raw
                && current.sk_bfv == self.bfv_key.as_ref().context("missing C0 key")?.sk_bfv,
            "retained generation changed"
        );
        self.c4_window(state, round.proposal.deadline)?;
        let (plan, ec) = pending.clone().into_components();
        self.bus.publish(plan, ec)
    }

    fn c4_dealer_plan(
        &self,
        recovery: &ThresholdKeyshareRecoveryState,
        selected: &CiphernodeSelected,
    ) -> Result<&TypedEvent<ThresholdSharePending>> {
        let material = recovery.synchronized.as_ref().context("lost generation")?;
        let pending = self
            .recovery_payloads
            .pending()
            .context("missing dealer plan")?;
        material.validate(selected, self.interfold_address, &self.cipher)?;
        material.validate_pending(selected, pending, &self.cipher)?;
        Ok(pending)
    }

    /// Reconstruct the original sealed local contribution after native C4 has consumed
    /// AggregatingDecryptionKey. Never derive new randomness from a successor roster.
    fn c4_inputs(
        &self,
        state: &ThresholdKeyshareState,
        proposal: &C4Proposal,
    ) -> Result<AggregatingDecryptionKey> {
        let recovery = self.recovery.try_get()?;
        let ready = self.ready_c4(state, &recovery)?;
        let selected = recovery
            .ciphernode_selected
            .as_ref()
            .context("missing selection")?;
        let verdict = recovery
            .share_verification_complete
            .as_ref()
            .context("missing C2/C3 result")?;
        ensure!(
            verdict.e3_id == state.e3_id
                && verdict.kind == VerificationKind::ShareProofs
                && verdict.get_ctx().source() == e3_events::EventSource::Local
                && recovery
                    .share_dispatch_ids
                    .contains(&verdict.get_ctx().causation_id())
                && proposal.dealers.iter().all(|d| ready
                    .get(&d.party_id)
                    .is_some_and(|seen| proposal.dealers.iter().all(|v| seen.contains(v)))),
            "missing dispatch or reciprocal versioned Ready"
        );
        let pending = self.c4_dealer_plan(&recovery, selected)?;
        let key = self.bfv_key.as_ref().context("missing C0 key")?;
        let transport = &recovery
            .encryption_keys
            .get(&state.party_id)
            .context("lost C0")?
            .key;
        let c0 = transport
            .signed_payload
            .as_ref()
            .context("missing C0 proof")?;
        ensure!(
            transport.pk_bfv == key.pk_bfv
                && c0.payload.e3_id == state.e3_id
                && c0.payload.proof_type == ProofType::C0PkBfv
                && c0.payload.proof.circuit == e3_zk_config::CircuitName::PkBfv
                && c0.recover_address()? == self.signer.address(),
            "C0 key or signer changed"
        );
        let commitment = e3_zk_config::CircuitName::PkBfv
            .output_layout()
            .extract_field(&c0.payload.proof.public_signals, "pk_commitment")
            .context("missing C0 commitment")?
            .try_into()?;
        let current = match &state.state {
            KeyshareState::AggregatingDecryptionKey(current) => current.clone(),
            KeyshareState::ReadyForDecryption(current) => AggregatingDecryptionKey {
                sk_bfv: key.sk_bfv.clone(),
                own_sk_share_raw: pending.own_sk_share_raw.clone(),
                own_esi_shares_raw: vec![],
                pk_share: current.pk_share.clone(),
                signed_pk_generation_proof: current.signed_pk_generation_proof.clone(),
                signed_sk_share_computation_proof: current
                    .signed_sk_share_computation_proof
                    .clone(),
                signed_sk_share_encryption_proofs: current
                    .signed_sk_share_encryption_proofs
                    .clone(),
                signed_e_sm_share_computation_proof: None,
                signed_e_sm_share_encryption_proofs: vec![],
            },
            _ => bail!("not in C4"),
        };
        ensure!(
            current.pk_share == pending.full_share.pk_share
                && current.own_sk_share_raw == pending.own_sk_share_raw
                && current.sk_bfv == key.sk_bfv,
            "retained generation changed"
        );
        if proposal
            .dealers
            .iter()
            .any(|d| d.party_id == state.party_id)
        {
            ensure!(
                proposal
                    .dealers
                    .iter()
                    .all(|d| pending.recipient_party_ids.contains(&d.party_id)),
                "selected recipient absent from original transport"
            );
            let plan = e3_zk_prover::synchronized::dealer::DealerPlan::from_pending(pending)?;
            let mut leaves = BTreeMap::new();
            for (index, signed) in current
                .signed_pk_generation_proof
                .iter()
                .chain(&current.signed_sk_share_computation_proof)
                .chain(&current.signed_sk_share_encryption_proofs)
                .enumerate()
            {
                let kind = match index {
                    0 => ProofType::C1PkGeneration,
                    1 => ProofType::C2aSkShareComputation,
                    _ => ProofType::C3aSkShareEncryption,
                };
                ensure!(
                    signed.payload.e3_id == state.e3_id
                        && signed.payload.proof_type == kind
                        && signed.recover_address()? == self.signer.address(),
                    "retained dealer proof changed"
                );
                leaves.insert(
                    index + 1,
                    e3_events::DKGInnerProofReady {
                        e3_id: state.e3_id.clone(),
                        party_id: state.party_id,
                        seq: index + 1,
                        proof: signed.payload.proof.clone(),
                    },
                );
            }
            ensure!(
                plan.request(&state.e3_id, &leaves)?.is_some(),
                "incomplete local dealer proofs"
            );
        }
        for dealer in &proposal.dealers {
            let id = dealer.party_id;
            let (pk, c2) = if id == state.party_id {
                (
                    &current.pk_share,
                    current.signed_sk_share_computation_proof.as_ref(),
                )
            } else {
                ensure!(
                    !verdict.dishonest_parties.contains(&id)
                        && recovery
                            .verified_dealer_ids
                            .as_ref()
                            .is_some_and(|set| set.contains(&id))
                        && recovery
                            .collected_threshold_share_ids
                            .as_ref()
                            .is_some_and(|set| set.contains(&id)),
                    "unverified replacement dealer"
                );
                let share = self
                    .recovery_payloads
                    .share(id)
                    .context("missing retained dealer share")?;
                ensure!(
                    share.share.party_id == id
                        && Some(share.recover_address()?)
                            == self.dkg_dealer_address(&state.e3_id, id)?,
                    "retained share signer changed"
                );
                crate::synchronized::validate_received_share(
                    selected,
                    self.interfold_address,
                    share,
                )?;
                ensure!(
                    share.signed_c3a_proofs.iter().all(|proof| {
                        super::verify_threshold_shares::c3_targets_public_key(
                            &proof.payload.proof.public_signals,
                            &commitment,
                        )
                    }),
                    "retained C3 targets another C0"
                );
                (&share.share.pk_share, share.signed_c2a_proof.as_ref())
            };
            ensure!(
                dealer_identity_for_profile(
                    self.params_profile,
                    &state.e3_id,
                    id,
                    pk,
                    c2.context("missing C2")?,
                    None
                )? == *dealer,
                "C4 dealer version changed"
            );
        }
        Ok(current)
    }

    pub(in crate::actors::threshold_keyshare) fn current_c4(
        &self,
        round: &C4Round,
    ) -> Result<bool> {
        Ok(matches!(self.c4_intake(round)?, C4Intake::Active))
    }

    // An expulsion stops the old calculation and publication. Authenticated deliveries
    // still matter when deciding which other incumbents may be removed after grace.
    pub(super) fn c4_intake(&self, round: &C4Round) -> Result<C4Intake> {
        let state = self.state.try_get()?;
        if self.ended
            || self.synchronized_dkg_published(&state.e3_id)
            || now_unix_secs() >= round.proposal.deadline
            || self.canonical_keys.c4_round(&state.e3_id).as_ref() != Some(round)
            || !installed(&self.recovery.try_get()?, round)
        {
            return Ok(C4Intake::Inactive);
        }
        Ok(if interrupted(&state, round) {
            C4Intake::EvidenceOnly
        } else {
            C4Intake::Active
        })
    }

    // Only an installed round has the local C2 batch needed to validate journaled C4 rows.
    fn c4_history_to_scan(
        &self,
        round: &C4Round,
        recovery: &ThresholdKeyshareRecoveryState,
    ) -> Option<&Recipient<e3_events::EventStoreQueryBy<e3_events::SeqAgg>>> {
        self.pending.c4_history.as_ref().filter(|_| {
            self.pending.c4_scanned != Some(round.digest)
                && recovery.decryption_verification_complete.is_none()
                && installed(recovery, round)
        })
    }

    fn can_infer_c4_stall(
        &self,
        round: &C4Round,
        recovery: &ThresholdKeyshareRecoveryState,
        now: u64,
    ) -> bool {
        // A missing snapshot row is not evidence of peer silence until recovery succeeds.
        now >= round.replace_after && self.c4_history_to_scan(round, recovery).is_none()
    }

    /// A peer can see the confirmed roster before we do. Its first delivery is already
    /// journaled and a retransmission may be deduplicated, even across a snapshot cursor.
    fn recover_c4_shares(
        &mut self,
        round: C4Round,
        msg: StartC4,
        ctx: &mut actix::Context<Self>,
    ) -> Result<()> {
        let recovery = self.recovery.try_get()?;
        let Some(history) = self.c4_history_to_scan(&round, &recovery).cloned() else {
            if self.pending.c4_calculation.is_none() && self.pending.c4_dispatch.is_none() {
                self.pending.c4_start_failures = 0;
            }
            return Ok(());
        };
        // A retry can follow a partially admitted batch. Leave those slots intact.
        let recorded: BTreeSet<_> = recovery.decryption_key_shares.into_keys().collect();
        let selected = recovery
            .ciphernode_selected
            .context("missing C4 selection")?;
        let material = recovery.synchronized.context("missing C4 material")?;
        let ids = round
            .dealers()
            .into_iter()
            .map(u64::from)
            .collect::<BTreeSet<_>>();
        let interfold = self.interfold_address;
        ctx.wait(
            async move {
                let mut shares = BTreeMap::new();
                e3_request::history::visit_e3_history(&history, &selected.e3_id, |event| {
                    if let InterfoldEventData::DecryptionKeyShared(row) = event.get_data() {
                        if row.external
                            && row.party_id != selected.party_id
                            && ids.contains(&row.party_id)
                            && !recorded.contains(&row.party_id)
                            && !shares.contains_key(&row.party_id)
                            && crate::synchronized::validate_c4_message(
                                &selected,
                                interfold,
                                row,
                                Some(&ids),
                                Some(&material),
                            )
                            .is_ok()
                        {
                            shares.insert(row.party_id, (row.clone(), event.get_ctx().clone()));
                        }
                    }
                    Ok(())
                })
                .await?;
                Ok::<_, anyhow::Error>(shares)
            }
            .into_actor(self)
            .map(move |result, actor, ctx| {
                if !matches!(
                    actor.c4_intake(&round),
                    Ok(C4Intake::Active | C4Intake::EvidenceOnly)
                ) {
                    return;
                }
                let result = result.and_then(|shares| {
                    for (row, ec) in shares.into_values() {
                        actor.handle_decryption_key_shared(row, ec, ctx.address())?;
                    }
                    Ok(())
                });
                if let Err(error) = result {
                    warn!(%error, "Cannot recover early C4 shares");
                    actor.retry_c4_start(msg, ctx);
                    return;
                }
                actor.pending.c4_scanned = Some(round.digest);
                if actor.pending.c4_calculation.is_none() && actor.pending.c4_dispatch.is_none() {
                    actor.pending.c4_start_failures = 0;
                }
            }),
        );
        Ok(())
    }

    fn start_c4(
        &mut self,
        round: C4Round,
        ec: EventContext<Sequenced>,
        ctx: &mut actix::Context<Self>,
    ) -> Result<()> {
        let state = self.state.try_get()?;
        self.c4_window(&state, round.proposal.deadline)?;
        ensure!(
            self.canonical_keys.c4_round(&state.e3_id).as_ref() == Some(&round),
            "C4 changed during flush"
        );
        if interrupted(&state, &round) {
            // The roster write can succeed before cleanup is accepted. A parent row must
            // not occupy a successor's slot when we scan the journal for delivery evidence.
            if installed(&self.recovery.try_get()?, &round) {
                self.discard_unanchored_synchronized_c4(&ec)?;
            }
            return Ok(());
        }
        let current = self.c4_inputs(&state, &round.proposal)?;
        let ids = round
            .proposal
            .dealers
            .iter()
            .map(|d| d.party_id)
            .collect::<BTreeSet<_>>();
        let recovery = self.recovery.try_get()?;
        if self.current_c4(&round)?
            && state.honest_parties.as_ref() == Some(&ids)
            && recovery
                .synchronized
                .as_ref()
                .is_some_and(|m| round.matches(&m.dealer_ids))
        {
            if self.pending.c4_calculation.is_some() {
                return Ok(());
            }
            if let (KeyshareState::ReadyForDecryption(_), Some(pending)) =
                (&state.state, &recovery.decryption_share_proofs_pending)
            {
                ensure!(
                    pending
                        .sk_request
                        .synchronized
                        .as_ref()
                        .is_some_and(|s| round.matches(&s.dealer_ids)),
                    "saved C4 job differs from roster"
                );
                self.discard_unanchored_synchronized_c4(&ec)?;
                if recovery.decryption_verification_complete.is_none()
                    && self.pending.c4_dispatch.is_none()
                    && (self.decryption_key_shared_collector.is_none()
                        || self.pending.c4_verification_shares.is_some())
                {
                    self.replay_decryption_key_shares(&self.recovery.try_get()?, ctx.address())?;
                }
                self.pending.share_decryption_data = None;
                self.pending.c4_verification_shares = None;
                self.publish_synchronized_recipient_inputs(ec.clone())?;
                self.bus.publish((**pending).clone(), ec.clone())?;
                if let Some(dispatch) = self.pending.c4_dispatch {
                    self.request_c4_resume(dispatch)?;
                } else if let Some(verification) = recovery.decryption_verification_complete {
                    self.handle_share_verification_complete(verification)?;
                }
                self.drive_synchronized_setup_definition(ctx)?;
                return Ok(());
            }
        }
        let plan = self.plan_for_dealers(&state, &current, &ids, None)?;
        let DecryptionKeyPlan::Proceed {
            synchronized: Some(ref material),
            ..
        } = plan
        else {
            bail!("incomplete replacement C4 inputs");
        };
        ensure!(
            round.matches(&material.dealer_ids),
            "C4 plan changed roster"
        );
        // A local signed description for existing DKG consumers. It cannot authorize a round.
        let roster = DkgCoordination::sign(
            state.e3_id,
            self.interfold_address,
            state.party_id,
            DkgCoordinationKind::Roster,
            round.proposal.dealers.clone(),
            &self.signer,
        )?;
        self.discard_synchronized_consent(ctx);
        self.cancel_synchronized_setup_retry(ctx);
        self.synchronized_setup = None;
        self.synchronized_consent_published = false;
        self.synchronized_setup_failures = 0;
        if self
            .pending
            .synchronized_result
            .as_ref()
            .is_some_and(|r| !round.matches(&r.setup.dealers))
        {
            self.pending.synchronized_result = None;
        }
        self.pending.keyshare_publish = false;
        self.pending.c4_dispatch = None;
        self.pending.c4_resume = None;
        self.pending.c4_calculation = None;
        self.pending.share_decryption_data = None;
        self.decryption_key_shared_collector = None;
        self.stop_threshold_share_collector()?;
        self.state.try_mutate(&ec, |mut s| {
            s.state = KeyshareState::AggregatingDecryptionKey(current);
            s.keyshare_published = false;
            s.honest_parties = Some(ids);
            s.dkg_roster_fixed = true;
            Ok(s)
        })?;
        self.recovery.try_mutate(&ec, |mut r| {
            r.pending_rosters.clear();
            r.dkg_roster = Some(roster);
            r.synchronized = Some(material.clone());
            r.decryption_share_proofs_pending = None;
            r.decryption_verification_complete = None;
            r.keyshare_publish_authorized = false;
            r.last_ec = Some(ec.clone());
            Ok(r)
        })?;
        self.discard_unanchored_synchronized_c4(&ec)?;
        self.pending.c4_verification_shares = Some(
            self.recovery
                .try_get()?
                .decryption_key_shares
                .iter()
                .map(|(&id, row)| (id, (**row).clone()))
                .collect(),
        );
        self.bus.publish(
            CommitmentRosterSelected {
                e3_id: self.state.try_get()?.e3_id,
                party_ids: round.dealers().into_iter().map(u64::from).collect(),
            },
            ec.clone(),
        )?;
        ensure!(
            self.current_c4(&round)?,
            "C4 changed before calculation dispatch"
        );
        self.apply_decryption_key_plan(plan, ec)?;
        self.drive_synchronized_setup_definition(ctx)
    }
}

impl Handler<C4Relay> for ThresholdKeyshare {
    type Result = Result<()>;
    fn handle(&mut self, relay: C4Relay, ctx: &mut Self::Context) -> Self::Result {
        ensure!(
            !self.ended
                && self.params_profile.is_sync_x3()
                && self
                    .canonical_keys
                    .uses_c4_rounds(&self.state.try_get()?.e3_id)
                && self.pending.c4_relay.is_none()
                && !relay.retry.is_zero(),
            "invalid C4 relay"
        );
        self.pending.c4_relay = Some(relay);
        self.drive_c4_relay(ctx);
        Ok(())
    }
}

// A later exchange cannot identify a missing dealer while the earlier one is incomplete.
// In particular, a signer never relies on the relayer's report of who is missing.
fn stalled_c4(
    state: &ThresholdKeyshareState,
    recovery: &ThresholdKeyshareRecoveryState,
    round: &C4Round,
    allow_stalls: bool,
    progress: Option<C4Progress>,
) -> BTreeSet<u64> {
    let active: BTreeSet<_> = round.proposal.dealers.iter().map(|d| d.party_id).collect();
    let expelled: BTreeSet<_> = active
        .iter()
        .copied()
        .filter(|id| state.expelled_parties.contains(id))
        .collect();
    if !allow_stalls {
        return expelled;
    }
    // An expulsion is independent of which exchange has stalled.
    let mut missing = BTreeSet::new();
    if installed(recovery, round) {
        missing.extend(active.iter().copied().filter(|id| {
            *id != state.party_id && !recovery.decryption_key_shares.contains_key(id)
        }));
        if let Some(verdict) = &recovery.decryption_verification_complete {
            missing.extend(
                active
                    .iter()
                    .filter(|id| verdict.dishonest_parties.contains(id)),
            );
        }
    }
    if missing.is_empty() {
        if let Some(progress) = progress.filter(|p| p.parent == round.digest) {
            missing.extend(active.difference(&progress.recipients));
            if missing.is_empty() {
                missing.extend(active.difference(&progress.consents));
            }
        }
    }
    missing.extend(expelled);
    missing
}

impl Handler<ProposeC4> for ThresholdKeyshare {
    type Result = Result<Option<C4Proposal>>;
    fn handle(&mut self, msg: ProposeC4, _: &mut Self::Context) -> Self::Result {
        let state = self.state.try_get()?;
        let deadline = msg.window.deadline;
        self.c4_window(&state, deadline)?;
        let prior = self.canonical_keys.c4_round(&state.e3_id);
        ensure!(
            msg.window.timestamp < deadline
                && msg.window.parent == prior.as_ref().map(|p| p.digest).unwrap_or_default(),
            "stale C4 scheduling window"
        );
        let recovery = self.recovery.try_get()?;
        let mut ready = self.ready_c4(&state, &recovery)?;
        let mut unavailable = msg.unavailable;
        let mut active = BTreeSet::new();
        let mut missing = BTreeSet::new();
        if let Some(round) = &prior {
            ensure!(deadline == round.proposal.deadline, "C4 deadline changed");
            active.extend(round.proposal.dealers.iter().map(|d| d.party_id));
            missing = stalled_c4(
                &state,
                &recovery,
                round,
                self.can_infer_c4_stall(round, &recovery, msg.window.timestamp),
                msg.progress,
            );
            if missing.is_empty() {
                return Ok(None);
            }
            // Expulsion interrupts every unfinished incumbent. Try them in the successor
            // before excluding any that also miss their approval and its retry.
            if !interrupted(&state, round) || !installed(&recovery, round) {
                unavailable.extend(&missing);
            }
            ready.retain(|id, _| !round.retired.contains(id));
        }
        ready.retain(|id, _| !unavailable.contains(id));
        let Some(dealers) =
            crate::domain::select_ready_roster_preferring(&ready, state.committee_h()?, &active)
        else {
            return Ok(None);
        };
        if let Some(round) = prior {
            if round.proposal.dealers == dealers
                || round
                    .proposal
                    .dealers
                    .iter()
                    .any(|d| !missing.contains(&d.party_id) && !dealers.contains(d))
            {
                return Ok(None);
            }
        }
        let proposal = C4Proposal {
            parent: msg.window.parent,
            dealers,
            deadline,
        };
        self.canonical_keys
            .c4_approval_digest(&state.e3_id, &proposal)?;
        Ok(Some(proposal))
    }
}

impl Handler<ApproveC4> for ThresholdKeyshare {
    type Result = Result<Signature>;
    fn handle(&mut self, ApproveC4(proposal): ApproveC4, _: &mut Self::Context) -> Self::Result {
        let state = self.state.try_get()?;
        self.c4_window(&state, proposal.deadline)?;
        let digest = self
            .canonical_keys
            .c4_approval_digest(&state.e3_id, &proposal)?;
        ensure!(
            proposal
                .dealers
                .iter()
                .any(|d| d.party_id == state.party_id),
            "outside C4 owner"
        );
        self.c4_inputs(&state, &proposal)?;
        if let Some(round) = self.canonical_keys.c4_round(&state.e3_id) {
            let recovery = self.recovery.try_get()?;
            let missing = stalled_c4(
                &state,
                &recovery,
                &round,
                self.can_infer_c4_stall(&round, &recovery, now_unix_secs()),
                self.canonical_keys.c4_progress(&state.e3_id),
            );
            ensure!(
                proposal.parent == round.digest
                    && round
                        .proposal
                        .dealers
                        .iter()
                        .all(|d| proposal.dealers.contains(d) || missing.contains(&d.party_id)),
                "C4 removal lacks local evidence after grace or confirmed inactivity"
            );
        }
        Ok(self.signer.sign_hash_sync(&digest)?)
    }
}

impl Handler<StartC4> for ThresholdKeyshare {
    type Result = AtomicResponse<Self, Result<()>>;
    fn handle(&mut self, msg: StartC4, _: &mut Self::Context) -> Self::Result {
        let transition = self.state.try_get().and_then(|state| {
            let round = self
                .canonical_keys
                .c4_round(&state.e3_id)
                .context("no confirmed C4 roster")?;
            self.c4_window(&state, round.proposal.deadline)?;
            let store = DurableIntent::new(
                self.recovery_payloads
                    .c4_store(round.index)
                    .scope("authority"),
            );
            Ok((round, store))
        });
        AtomicResponse::new(Box::pin(
            async move {
                let (round, store) = transition?;
                store.record(&round.digest.0).await?;
                Ok::<_, anyhow::Error>(round)
            }
            .into_actor(self)
            .map(move |round, actor, ctx| {
                let result = round.and_then(|round| {
                    actor.start_c4(round.clone(), msg.0.clone(), ctx)?;
                    actor.recover_c4_shares(round, StartC4(msg.0.clone()), ctx)
                });
                if let Err(error) = &result {
                    warn!(%error, "Cannot start confirmed C4 round");
                    actor.retry_c4_start(msg, ctx);
                } else if let Some(retry) = actor.pending.c4_start_retry.take() {
                    ctx.cancel_future(retry);
                }
                result
            }),
        ))
    }
}
