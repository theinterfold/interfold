// SPDX-License-Identifier: LGPL-3.0-only

//! Typed Actix handlers, failure mapping, and actor cleanup.

use super::*;
use crate::synchronized::StartC4;

impl ThresholdKeyshare {
    pub(crate) fn observe_canonical_stage(&mut self, e3_id: &E3id, stage: &E3Stage) {
        if self.state.get().is_some_and(|state| state.e3_id == *e3_id)
            && matches!(
                stage,
                E3Stage::KeyPublished | E3Stage::CiphertextReady | E3Stage::Complete
            )
        {
            self.canonical_key_published = true;
        }
    }

    fn collector_failure_is_current(&self, e3_id: &E3id, phase: DkgTimeoutPhase) -> Result<bool> {
        let state = self.state.try_get()?;
        if self.ended || state.e3_id != *e3_id || self.canonical_key_published {
            return Ok(false);
        }
        if self.canonical_keys.c4_round(e3_id).is_some() {
            // Only confirmed timeout can close the replacement window.
            return Ok(false);
        }

        Ok(match phase {
            DkgTimeoutPhase::EncryptionKeyCollection => matches!(
                state.state,
                KeyshareState::Init | KeyshareState::CollectingEncryptionKeys(_)
            ),
            DkgTimeoutPhase::ThresholdShareCollection => matches!(
                state.state,
                KeyshareState::Init
                    | KeyshareState::CollectingEncryptionKeys(_)
                    | KeyshareState::GeneratingThresholdShare(_)
                    | KeyshareState::AggregatingDecryptionKey(_)
            ),
            DkgTimeoutPhase::DecryptionKeySharedCollection => {
                // ReadyForDecryption still collects C4 shares until publication is authorized.
                if !matches!(state.state, KeyshareState::ReadyForDecryption(_))
                    || state.keyshare_published
                {
                    return Ok(false);
                }
                let recovery = self.recovery.try_get()?;
                !recovery.keyshare_publish_authorized
                    && recovery.decryption_verification_complete.is_none()
            }
        })
    }

    fn persist_terminal_failure(
        &mut self,
        failed_at_stage: E3Stage,
        reason: FailureReason,
    ) -> Result<()> {
        self.state.try_mutate_without_context(|state| {
            state.new_state(KeyshareState::Failed {
                failed_at_stage,
                reason,
            })
        })?;
        if let Err(error) = self.discard_pending_lbfv_generation() {
            error!("Failed to clear l-BFV generation secrets after the main failure: {error}");
        }
        Ok(())
    }

    /// End this node's DKG because it cannot continue with H encryption keys.
    pub(in crate::actors::threshold_keyshare) fn fail_encryption_key_collection(
        &mut self,
        failure: EncryptionKeyCollectionFailed,
    ) -> Result<()> {
        if !self.collector_failure_is_current(
            &failure.e3_id,
            DkgTimeoutPhase::EncryptionKeyCollection,
        )? {
            return Ok(());
        }
        warn!(
            e3_id = %failure.e3_id,
            missing_parties = ?failure.missing_parties,
            "Encryption key collection failed: {}",
            failure.reason
        );

        // Clear the collector reference since it's stopped
        self.encryption_key_collector = None;

        self.persist_terminal_failure(E3Stage::CommitteeFinalized, FailureReason::DKGTimeout)?;

        // Publish failure event to event bus for sync tracking
        self.bus.publish_without_context(failure.clone())?;

        self.bus.publish_without_context(E3Failed {
            e3_id: failure.e3_id,
            failed_at_stage: E3Stage::CommitteeFinalized,
            reason: FailureReason::DKGTimeout,
        })?;

        Ok(())
    }
}

impl Handler<TypedEvent<DecryptionShareProofSigned>> for ThresholdKeyshare {
    type Result = ();
    fn handle(
        &mut self,
        msg: TypedEvent<DecryptionShareProofSigned>,
        _ctx: &mut Self::Context,
    ) -> Self::Result {
        trap(
            EType::KeyGeneration,
            &self.bus.with_ec(msg.get_ctx()),
            || self.handle_decryption_share_proof_signed(msg),
        )
    }
}

impl Handler<TypedEvent<ComputeResponse>> for ThresholdKeyshare {
    type Result = ();
    fn handle(
        &mut self,
        msg: TypedEvent<ComputeResponse>,
        ctx: &mut Self::Context,
    ) -> Self::Result {
        let ec = msg.get_ctx().clone();
        trap(EType::KeyGeneration, &self.bus.with_ec(&ec), || {
            let calculating = self.pending.c4_calculation.is_some();
            let result = self.handle_compute_response(msg, ctx.address());
            if result.is_err() && calculating && self.pending.c4_calculation.is_none() {
                self.retry_c4_start(StartC4(ec), ctx);
            }
            result
        })
    }
}

impl Handler<RedeliverDecryptionWork> for ThresholdKeyshare {
    type Result = ();

    fn handle(&mut self, msg: RedeliverDecryptionWork, ctx: &mut Self::Context) -> Self::Result {
        if self.params_profile.protocol() == e3_fhe_params::BfvDecryptionProtocol::Synchronized {
            if let Err(error) = self.drive_contribution(ctx) {
                self.bus.err(EType::Decryption, error);
            }
            return;
        }
        if let Err(error) = self.redeliver_decryption_work(msg.0) {
            error!(%error, "Could not redeliver decryption work");
        }
    }
}

impl Handler<TypedEvent<ComputeRequestError>> for ThresholdKeyshare {
    type Result = ();

    fn handle(
        &mut self,
        msg: TypedEvent<ComputeRequestError>,
        ctx: &mut Self::Context,
    ) -> Self::Result {
        let (msg, ec) = msg.into_components();
        let Some(state) = self.state.get() else {
            return;
        };
        if msg.request().e3_id != state.e3_id {
            return;
        }

        let ComputeRequestErrorKind::TrBFV(error_kind) = msg.get_err() else {
            return;
        };
        if matches!(error_kind, e3_trbfv::TrBFVError::CalculateDecryptionKey(_))
            && self.canonical_keys.uses_c4_rounds(&state.e3_id)
        {
            if ec.source() != e3_events::EventSource::Local
                || self.pending.c4_calculation.as_ref() != Some(msg.correlation_id())
            {
                return;
            }
            self.pending.c4_calculation = None;
            self.retry_c4_start(StartC4(ec), ctx);
        }
        let owned = matches!(
            error_kind,
            e3_trbfv::TrBFVError::GenPkShareAndSkSss(_)
                | e3_trbfv::TrBFVError::GenEsiSss(_)
                | e3_trbfv::TrBFVError::CalculateDecryptionKey(_)
                | e3_trbfv::TrBFVError::CalculateDecryptionShare(_)
        );
        if owned {
            error!(
                e3_id = %state.e3_id,
                state = state.variant_name(),
                error = %msg,
                "Threshold-BFV work failed locally; protocol-invalid shares were not reported"
            );
        }
    }
}

impl Handler<TypedEvent<CiphernodeSelected>> for ThresholdKeyshare {
    type Result = ResponseActFuture<Self, ()>;
    fn handle(
        &mut self,
        msg: TypedEvent<CiphernodeSelected>,
        ctx: &mut Self::Context,
    ) -> Self::Result {
        if self.ended
            || self
                .state
                .get()
                .is_some_and(|state| !matches!(state.state, KeyshareState::Init))
        {
            return Box::pin(async {}.into_actor(self));
        }
        let timing = self
            .state
            .get()
            .and_then(|state| state.dkg_deadline_unix_secs.zip(state.dkg_window_secs));
        if timing.is_some() {
            trap(
                EType::KeyGeneration,
                &self.bus.with_ec(msg.get_ctx()),
                || self.handle_ciphernode_selected(msg, ctx),
            );
            return Box::pin(async {}.into_actor(self));
        }
        if self.selection_timing_pending {
            return Box::pin(async {}.into_actor(self));
        }

        self.selection_timing_pending = true;
        let reader = self.dkg_timing_reader.clone();
        let e3_id = msg.e3_id.clone();
        Box::pin(async move { reader(e3_id).await }.into_actor(self).map(
            move |result, actor, ctx| {
                actor.selection_timing_pending = false;
                // The E3 can end while the timing read runs.
                if actor.ended {
                    return;
                }
                let result = result.and_then(|(deadline, window)| {
                    anyhow::ensure!(deadline > 0 && window > 0, "invalid frozen DKG timing");
                    actor.state.try_mutate_without_context(|mut state| {
                        state.dkg_deadline_unix_secs = Some(deadline);
                        state.dkg_window_secs = Some(window);
                        Ok(state)
                    })?;
                    actor.handle_ciphernode_selected(msg.clone(), ctx)
                });
                if let Err(error) = result {
                    actor.bus.err(EType::KeyGeneration, error);
                    ctx.notify_later(msg, std::time::Duration::from_secs(15));
                }
            },
        ))
    }
}

impl Handler<TypedEvent<AllEncryptionKeysCollected>> for ThresholdKeyshare {
    type Result = ();
    fn handle(
        &mut self,
        msg: TypedEvent<AllEncryptionKeysCollected>,
        _: &mut Self::Context,
    ) -> Self::Result {
        if self.ended {
            return;
        }
        trap(
            EType::KeyGeneration,
            &self.bus.with_ec(msg.get_ctx()),
            || self.handle_all_encryption_keys_collected(msg),
        )
    }
}

impl Handler<TypedEvent<ShareVerificationComplete>> for ThresholdKeyshare {
    type Result = ();
    fn handle(
        &mut self,
        msg: TypedEvent<ShareVerificationComplete>,
        ctx: &mut Self::Context,
    ) -> Self::Result {
        if self
            .state
            .get()
            .is_some_and(|state| state.e3_id != msg.e3_id)
        {
            return;
        }
        trap(
            EType::KeyGeneration,
            &self.bus.with_ec(msg.get_ctx()),
            || {
                if !self.share_verification_applies(&msg)? {
                    return Ok(());
                }
                let ready = msg.kind == VerificationKind::ShareProofs;
                let ec = msg.get_ctx().clone();
                if msg.kind == VerificationKind::DecryptionProofs
                    && self.canonical_keys.uses_c4_rounds(&msg.e3_id)
                {
                    return self.apply_c4_verdict(msg, ec, ctx);
                }
                self.apply_share_verification(msg)?;
                if ready {
                    self.reconcile_c4(ec, ctx);
                }
                Ok(())
            },
        )
    }
}

impl Handler<TypedEvent<AllThresholdSharesCollected>> for ThresholdKeyshare {
    type Result = ();
    fn handle(
        &mut self,
        msg: TypedEvent<AllThresholdSharesCollected>,
        _: &mut Self::Context,
    ) -> Self::Result {
        if self.ended {
            return;
        }
        trap(
            EType::KeyGeneration,
            &self.bus.with_ec(msg.get_ctx()),
            || {
                if self.record_collected_threshold_shares(&msg)? {
                    self.handle_all_threshold_shares_collected(msg)?;
                }
                Ok(())
            },
        )
    }
}

impl Handler<TypedEvent<CiphertextOutputPublished>> for ThresholdKeyshare {
    type Result = ();
    fn handle(
        &mut self,
        msg: TypedEvent<CiphertextOutputPublished>,
        _: &mut Self::Context,
    ) -> Self::Result {
        trap(
            EType::KeyGeneration,
            &self.bus.with_ec(msg.get_ctx()),
            || self.handle_ciphertext_output_published(msg),
        )
    }
}

impl Handler<EncryptionKeyCollectionFailed> for ThresholdKeyshare {
    type Result = ();
    fn handle(
        &mut self,
        msg: EncryptionKeyCollectionFailed,
        _ctx: &mut Self::Context,
    ) -> Self::Result {
        trap(EType::KeyGeneration, &self.bus.clone(), || {
            self.fail_encryption_key_collection(msg)
        })
    }
}

impl Handler<ThresholdShareCollectionFailed> for ThresholdKeyshare {
    type Result = ();
    fn handle(
        &mut self,
        msg: ThresholdShareCollectionFailed,
        _ctx: &mut Self::Context,
    ) -> Self::Result {
        trap(EType::KeyGeneration, &self.bus.clone(), || {
            if !self.collector_failure_is_current(
                &msg.e3_id,
                DkgTimeoutPhase::ThresholdShareCollection,
            )? {
                return Ok(());
            }
            warn!(
                e3_id = %msg.e3_id,
                missing_parties = ?msg.missing_parties,
                "Threshold share collection failed: {}",
                msg.reason
            );

            // Clear the collector reference since it's stopped
            self.decryption_key_collector = None;

            self.persist_terminal_failure(E3Stage::CommitteeFinalized, FailureReason::DKGTimeout)?;

            // Publish failure event to event bus for sync tracking
            self.bus.publish_without_context(msg.clone())?;

            self.bus.publish_without_context(E3Failed {
                e3_id: msg.e3_id,
                failed_at_stage: E3Stage::CommitteeFinalized,
                reason: FailureReason::DKGTimeout,
            })?;

            Ok(())
        })
    }
}

impl Handler<TypedEvent<AllDecryptionKeySharesCollected>> for ThresholdKeyshare {
    type Result = ();
    fn handle(
        &mut self,
        msg: TypedEvent<AllDecryptionKeySharesCollected>,
        ctx: &mut Self::Context,
    ) -> Self::Result {
        if self.ended {
            return;
        }
        trap(
            EType::KeyGeneration,
            &self.bus.with_ec(msg.get_ctx()),
            || {
                let (msg, ec) = msg.into_components();
                let state = self.state.try_get()?;
                if let Some(round) = self.canonical_keys.c4_round(&state.e3_id) {
                    let recovery = self.recovery.try_get()?;
                    let external = round
                        .proposal
                        .dealers
                        .iter()
                        .filter(|d| d.party_id != state.party_id)
                        .count();
                    if !self.current_c4(&round)?
                        || msg.shares.len() != external
                        || msg.shares.iter().any(|(id, share)| {
                            recovery
                                .decryption_key_shares
                                .get(id)
                                .is_none_or(|saved| **saved != *share)
                        })
                    {
                        return Ok(());
                    }
                }
                self.decryption_key_shared_collector = None;
                let result = self.dispatch_c4_verification(msg.shares, ec.clone(), ctx.address());
                if result.is_err() && self.canonical_keys.uses_c4_rounds(&state.e3_id) {
                    self.retry_c4_start(StartC4(ec), ctx);
                }
                result
            },
        )
    }
}

impl Handler<DecryptionKeySharedCollectionFailed> for ThresholdKeyshare {
    type Result = ();
    fn handle(
        &mut self,
        msg: DecryptionKeySharedCollectionFailed,
        _ctx: &mut Self::Context,
    ) -> Self::Result {
        trap(EType::KeyGeneration, &self.bus.clone(), || {
            if !self.collector_failure_is_current(
                &msg.e3_id,
                DkgTimeoutPhase::DecryptionKeySharedCollection,
            )? {
                return Ok(());
            }
            warn!(
                e3_id = %msg.e3_id,
                missing_parties = ?msg.missing_parties,
                "DecryptionKeyShared collection failed: {}",
                msg.reason
            );

            self.decryption_key_shared_collector = None;

            self.persist_terminal_failure(E3Stage::CommitteeFinalized, FailureReason::DKGTimeout)?;

            self.bus.publish_without_context(E3Failed {
                e3_id: msg.e3_id.clone(),
                failed_at_stage: E3Stage::CommitteeFinalized,
                reason: FailureReason::DKGTimeout,
            })?;

            Ok(())
        })
    }
}

impl Handler<TypedEvent<E3RequestComplete>> for ThresholdKeyshare {
    type Result = ();
    fn handle(
        &mut self,
        event: TypedEvent<E3RequestComplete>,
        ctx: &mut Self::Context,
    ) -> Self::Result {
        // No event, collector result or deadline, or selection starts work and no decryption
        // work is redelivered after the end, also while the cleanup below retries.
        self.ended = true;
        self.drive_c4_relay(ctx);
        if let Some(handle) = self.contribution_running.take() {
            ctx.cancel_future(handle);
        }
        if let Some(retry) = self.synchronized_setup_retry.take() {
            ctx.cancel_future(retry);
        }
        self.pending.synchronized_consent = None;
        self.pending.decryption_share_request = None;
        self.pending.decryption_proof_request = None;
        if let Err(error) = self.discard_pending_lbfv_generation() {
            error!("Failed to discard pending l-BFV generation secrets: {error}");
        }
        if let Err(error) = self.clear_large_recovery_payloads(event.get_ctx()) {
            error!(%error, "Could not clear terminal DKG recovery payloads");
            ctx.notify_later(event, std::time::Duration::from_secs(1));
            return;
        }
        // The BFV keypair lives until the E3 ends. The actor stops only once its removal is on disk.
        let keys = self.bfv_keys.clone();
        let rounds = self
            .state
            .get()
            .filter(|_| self.params_profile.is_sync_x3())
            .and_then(|state| state.committee_size().ok())
            .map(|size| size.values().n - size.values().h + 1)
            .unwrap_or(0);
        let c4 = (0..rounds)
            .map(|i| self.recovery_payloads.c4_store(i))
            .collect::<Vec<_>>();
        let setup = (self.params_profile.protocol()
            == e3_fhe_params::BfvDecryptionProtocol::Synchronized)
            .then(|| {
                (
                    self.recovery_payloads.synchronized_setup(),
                    self.recovery_payloads.repositories(),
                    event.e3_id.clone(),
                )
            });
        ctx.wait(
            async move {
                keys.settle().await.context("BFV keypair removal failed")?;
                for round in c4 {
                    round.scope("setup").remove_sync().await?;
                    round.scope("authority").remove_sync().await?;
                }
                if let Some((setup, repos, id)) = setup {
                    crate::synchronized::ContributionStore::retire(&repos, &id)
                        .await
                        .context("synchronized contribution removal failed")?;
                    setup
                        .settle()
                        .await
                        .context("synchronized setup removal failed")?;
                }
                Ok::<_, anyhow::Error>(())
            }
            .into_actor(self)
            .map(move |settled, actor, ctx| {
                if let Err(error) = settled {
                    error!(error = %format!("{error:#}"), "Could not finish ended E3 key cleanup");
                    ctx.notify_later(event, std::time::Duration::from_secs(1));
                    return;
                }
                actor.bfv_key = None;
                actor.encryption_key_collector = None;
                actor.decryption_key_shared_collector = None;
                actor.pending = PendingKeyshareWork::default();
                actor.notify_sync(ctx, Die);
            }),
        );
    }
}

impl Handler<Die> for ThresholdKeyshare {
    type Result = ();
    fn handle(&mut self, _: Die, ctx: &mut Self::Context) -> Self::Result {
        warn!("ThresholdKeyshare is shutting down");
        ctx.stop();
    }
}
