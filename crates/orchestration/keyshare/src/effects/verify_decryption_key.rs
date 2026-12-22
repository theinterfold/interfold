// SPDX-License-Identifier: LGPL-3.0-only

//! C4 verification and keyshare publication.

use super::*;

impl ThresholdKeyshare {
    // The confirmed log can precede both EffectsEnabled and the actor's roster write. Keep
    // authenticated rows in the existing snapshot, without handing them to the old collector.
    // The replacement plan checks the full batch before using any of them.
    fn hold_confirmed_c4(
        &mut self,
        round: &e3_request::canonical_key::C4Round,
        data: DecryptionKeyShared,
        ec: EventContext<Sequenced>,
    ) -> Result<()> {
        let state = self.state.try_get()?;
        let ids = round
            .dealers()
            .into_iter()
            .map(u64::from)
            .collect::<BTreeSet<_>>();
        if !data.external
            || state.e3_id != data.e3_id
            || state.party_id == data.party_id
            || !ids.contains(&data.party_id)
            || self.synchronized_dkg_published(&data.e3_id)
            || crate::domain::timeout_policy::now_unix_secs() >= round.proposal.deadline
            || ids.iter().any(|id| state.expelled_parties.contains(id))
        {
            return Ok(());
        }
        let selected = self
            .recovery
            .try_get()?
            .ciphernode_selected
            .context("missing C4 selection")?;
        let check = |row: &DecryptionKeyShared| {
            crate::synchronized::validate_c4_message(
                &selected,
                self.interfold_address,
                row,
                Some(&ids),
                None,
            )
        };
        check(&data)?;
        self.recovery.try_mutate(&ec, |mut recovery| {
            if recovery
                .decryption_key_shares
                .get(&data.party_id)
                .is_none_or(|old| check(old).is_err())
            {
                recovery
                    .decryption_key_shares
                    .insert(data.party_id, TypedEvent::new(data, ec.clone()));
                recovery.last_ec = Some(ec.clone());
            }
            Ok(recovery)
        })
    }

    /// Early authenticated C4 messages are provisional until the complete accepted C2 batch exists.
    /// An invalid provisional message must not reserve its owner's slot across restart.
    pub(in crate::actors::threshold_keyshare) fn discard_unanchored_synchronized_c4(
        &mut self,
        ec: &EventContext<Sequenced>,
    ) -> Result<()> {
        if self.params_profile.protocol() != e3_fhe_params::BfvDecryptionProtocol::Synchronized {
            return Ok(());
        }
        let recovery = self.recovery.try_get()?;
        let Some(material) = recovery
            .synchronized
            .as_ref()
            .filter(|saved| saved.incoming_keys.is_some())
        else {
            return Ok(());
        };
        let selected = recovery
            .ciphernode_selected
            .as_ref()
            .ok_or_else(|| anyhow!("missing synchronized C4 selection"))?;
        let roster = self.state.try_get()?.honest_parties;
        let invalid: HashSet<_> = recovery
            .decryption_key_shares
            .iter()
            .filter_map(|(&party, message)| {
                crate::synchronized::validate_c4_message(
                    selected,
                    self.interfold_address,
                    message,
                    roster.as_ref(),
                    Some(material),
                )
                .is_err()
                .then_some(party)
            })
            .collect();
        if invalid.is_empty() {
            return Ok(());
        }
        self.recovery.try_mutate(ec, |mut recovery| {
            recovery
                .decryption_key_shares
                .retain(|party, _| !invalid.contains(party));
            recovery.last_ec = Some(ec.clone());
            Ok(recovery)
        })?;
        if let Some(early) = self.pending.c4_verification_shares.as_mut() {
            early.retain(|party, _| !invalid.contains(party));
        }
        Ok(())
    }

    /// Route a C4 share. A peer's share passes `validation::admit_peer_decryption_key_share`, is
    /// saved for recovery, and goes to early buffering or to the C4 collector. This node's own share
    /// can complete C4 directly when it is the only honest party.
    pub(in crate::actors::threshold_keyshare) fn handle_decryption_key_shared(
        &mut self,
        data: DecryptionKeyShared,
        ec: EventContext<Sequenced>,
        self_addr: Addr<Self>,
    ) {
        if self.canonical_keys.uses_c4_rounds(&data.e3_id) {
            let Some(round) = self.canonical_keys.c4_round(&data.e3_id) else {
                return;
            };
            if !self.current_c4(&round).unwrap_or(false) {
                if let Err(error) = self.hold_confirmed_c4(&round, data, ec) {
                    warn!(%error, "Could not retain early C4 delivery");
                }
                return;
            }
        }
        if !data.external {
            return self.handle_own_decryption_key_share(data, ec);
        }
        let dealer = self
            .dkg_dealer_address(&data.e3_id, data.party_id)
            .ok()
            .flatten();
        let Some(state) = self.state.get() else {
            warn!(
                party_id = data.party_id,
                e3_id = %data.e3_id,
                "Dropping decryption key share without its dealer's signature"
            );
            return;
        };
        let recovery = match self.recovery.try_get() {
            Ok(recovery) => recovery,
            Err(err) => {
                error!("Failed to inspect DecryptionKeyShared recovery state: {err}");
                return;
            }
        };
        let admission = validation::admit_peer_decryption_key_share(
            &data,
            dealer,
            &state,
            &recovery,
            self.decryption_key_shared_collector.is_some(),
        );
        if let Err(rejection) = admission {
            use validation::DecryptionKeyShareRejection as Rejection;
            match rejection {
                Rejection::UnsignedDealer => warn!(
                    party_id = data.party_id,
                    e3_id = %data.e3_id,
                    "Dropping decryption key share without its dealer's signature"
                ),
                Rejection::ExpelledDealer => info!(
                    "Dropping DecryptionKeyShared from expelled party {}",
                    data.party_id
                ),
                Rejection::InvalidSender => warn!(
                    party_id = data.party_id,
                    e3_id = %data.e3_id,
                    "Dropping DecryptionKeyShared with an invalid sender party"
                ),
                Rejection::OutsideHonestCommittee => warn!(
                    party_id = data.party_id,
                    e3_id = %data.e3_id,
                    "Dropping DecryptionKeyShared from outside the honest committee"
                ),
                Rejection::CollectionComplete => trace!(
                    party_id = data.party_id,
                    e3_id = %data.e3_id,
                    "Ignoring DecryptionKeyShared after C4 collection completed"
                ),
            }
            return;
        }
        if self.params_profile.protocol() == e3_fhe_params::BfvDecryptionProtocol::Synchronized {
            let result = recovery
                .ciphernode_selected
                .as_ref()
                .ok_or_else(|| anyhow!("missing synchronized C4 committee"))
                .and_then(|selected| {
                    crate::synchronized::validate_c4_message(
                        selected,
                        self.interfold_address,
                        &data,
                        state.honest_parties.as_ref(),
                        recovery.synchronized.as_ref(),
                    )
                });
            if let Err(error) = result {
                warn!(%error, "Dropping synchronized C4 before reserving its owner slot");
                return;
            }
        }
        let recovered_event = TypedEvent::new(data.clone(), ec.clone());
        if let Err(err) = self.record_decryption_key_share(&recovered_event) {
            error!("Failed to persist DecryptionKeyShared recovery input: {err}");
            return;
        }
        let result = match &state.state {
            KeyshareState::AggregatingDecryptionKey(_) => {
                self.handle_early_decryption_key_share(data, ec)
            }
            // While startup replays the event log, the share stays recorded:
            // `resume_in_flight_work` sends the recorded shares to a new collector at
            // `EffectsEnabled`, if C4 still needs them.
            KeyshareState::ReadyForDecryption(_) if !self.effects_enabled => Ok(()),
            KeyshareState::ReadyForDecryption(_) => self
                .ensure_decryption_key_shared_collector(self_addr)
                .map(|collector| {
                    collector.do_send(TypedEvent::new(data, ec));
                }),
            other => {
                trace!(
                    "DecryptionKeyShared from party {} in unexpected state {:?}, ignoring",
                    data.party_id,
                    other.variant_name()
                );
                Ok(())
            }
        };
        if let Err(err) = result {
            error!("Failed to handle DecryptionKeyShared: {err}");
        }
    }

    /// This node's own C4 share, published by ProofRequestActor. With no other honest party, it
    /// completes C4 and publishes `KeyshareCreated` directly.
    fn handle_own_decryption_key_share(
        &mut self,
        data: DecryptionKeyShared,
        ec: EventContext<Sequenced>,
    ) {
        let Some(state) = self.state.get() else {
            return;
        };
        if data.party_id != state.party_id
            || !matches!(state.state, KeyshareState::ReadyForDecryption(_))
        {
            return;
        }
        if self.params_profile.protocol() == e3_fhe_params::BfvDecryptionProtocol::Synchronized {
            let result = self.recovery.try_get().and_then(|recovery| {
                let selected = recovery
                    .ciphernode_selected
                    .as_ref()
                    .ok_or_else(|| anyhow!("missing synchronized C4 committee"))?;
                anyhow::ensure!(
                    recovery
                        .synchronized
                        .as_ref()
                        .is_some_and(|material| material.incoming_keys.is_some()),
                    "own C4 has no prepared key provenance"
                );
                crate::synchronized::validate_c4_message(
                    selected,
                    self.interfold_address,
                    &data,
                    state.honest_parties.as_ref(),
                    recovery.synchronized.as_ref(),
                )
            });
            if let Err(error) = result {
                warn!(%error, "Rejecting own synchronized C4 that does not open saved material");
                return;
            }
        }
        let others = state
            .honest_parties
            .as_ref()
            .map(|h| h.iter().filter(|&&pid| pid != state.party_id).count())
            .unwrap_or(0);
        if others == 0 {
            info!(
                "No other honest parties for E3 {} — publishing KeyshareCreated directly",
                data.e3_id
            );
            if let Err(err) = self.publish_keyshare_created(ec) {
                error!("Failed to publish KeyshareCreated: {err}");
            }
        }
    }

    /// Dispatch C4 verification for all collected DecryptionKeyShared events.
    /// Shares are provided by the DecryptionKeySharedCollector.
    pub(in crate::actors::threshold_keyshare) fn dispatch_c4_verification(
        &mut self,
        collected_shares: HashMap<u64, DecryptionKeyShared>,
        ec: EventContext<Sequenced>,
        self_addr: Addr<Self>,
    ) -> Result<()> {
        let state = self.state.try_get()?;
        let e3_id = state.get_e3_id();
        let ready: ReadyForDecryption = state.clone().try_into()?;
        if self.params_profile.protocol() == e3_fhe_params::BfvDecryptionProtocol::Synchronized {
            let recovery = self.recovery.try_get()?;
            anyhow::ensure!(
                recovery
                    .synchronized
                    .as_ref()
                    .is_some_and(|saved| saved.incoming_keys.is_some()),
                "synchronized C4 collection has no complete accepted C2 provenance"
            );
            let selected = recovery
                .ciphernode_selected
                .as_ref()
                .ok_or_else(|| anyhow!("missing synchronized C4 committee"))?;
            let mut rejected = false;
            for share in collected_shares.values() {
                if let Err(error) = crate::synchronized::validate_c4_message(
                    selected,
                    self.interfold_address,
                    share,
                    state.honest_parties.as_ref(),
                    recovery.synchronized.as_ref(),
                ) {
                    warn!(party_id = share.party_id, %error, "Reopening synchronized C4 collection for a rejected slot");
                    rejected = true;
                }
            }
            if rejected {
                // Preserve valid durable shares and let the rejected owners replace their inputs.
                // A partial H batch must not authorize publication or accuse a peer.
                self.discard_unanchored_synchronized_c4(&ec)?;
                if self.effects_enabled {
                    self.replay_decryption_key_shares(&self.recovery.try_get()?, self_addr)?;
                }
                return Ok(());
            }
        }

        info!(
            "All DecryptionKeyShared collected for E3 {} ({} shares)",
            e3_id,
            collected_shares.len()
        );

        // Validate ESM proof count — each party must provide exactly
        // one C4b proof per smudging noise index.
        let expected_esm = ready.es_poly_sum.len();
        let mut c4_count_dishonest: HashSet<u64> = HashSet::new();
        let mut party_proofs: Vec<PartyShareDecryptionProofsToVerify> = collected_shares
            .iter()
            .filter_map(|(&party_id, share)| {
                if share.signed_e_sm_decryption_proofs.len() != expected_esm {
                    warn!(
                        "Party {} has wrong ESM proof count ({} vs expected {}) for E3 {} — treating as dishonest",
                        party_id,
                        share.signed_e_sm_decryption_proofs.len(),
                        expected_esm,
                        e3_id
                    );
                    c4_count_dishonest.insert(party_id);
                    None
                } else {
                    Some(PartyShareDecryptionProofsToVerify {
                        sender_party_id: party_id,
                        signed_sk_decryption_proof: share.signed_sk_decryption_proof.clone(),
                        signed_e_sm_decryption_proofs: share.signed_e_sm_decryption_proofs.clone(),
                    })
                }
            })
            .collect();

        // Evict pre-dishonest parties (wrong ESM count) from honest set
        if !c4_count_dishonest.is_empty() {
            self.state.try_mutate(&ec, |mut s| {
                if let Some(ref mut honest) = s.honest_parties {
                    honest.retain(|pid| !c4_count_dishonest.contains(pid));
                }
                Ok(s)
            })?;
        }

        if party_proofs.is_empty() {
            // Check threshold viability after removing pre-dishonest parties
            let state = self.state.try_get()?;
            let threshold = state.threshold_m;
            let honest_count = state
                .honest_parties
                .as_ref()
                .map(|h| h.len() as u64)
                .unwrap_or(0);

            if honest_count <= threshold {
                warn!(
                    "Too few honest parties after C4 pre-filtering for E3 {} ({} honest, need at least {})",
                    e3_id, honest_count, threshold + 1
                );
                self.bus.publish(
                    E3Failed {
                        e3_id: e3_id.clone(),
                        failed_at_stage: E3Stage::CommitteeFinalized,
                        reason: FailureReason::InsufficientCommitteeMembers,
                    },
                    ec,
                )?;
                return Ok(());
            }

            info!("No C4 proofs to verify — publishing KeyshareCreated directly");
            return self.publish_keyshare_created(ec);
        }

        let pre_dishonest: BTreeSet<u64> = c4_count_dishonest.into_iter().collect();

        info!(
            "Dispatching C4 share verification for E3 {} ({} parties, {} pre-dishonest)",
            e3_id,
            party_proofs.len(),
            pre_dishonest.len()
        );

        let committee_size = state.committee_size()?;
        let reserve = self.canonical_keys.uses_c4_rounds(e3_id);
        if reserve {
            // The dispatch ID must survive a new collector's HashMap iteration order.
            party_proofs.sort_unstable_by_key(|row| row.sender_party_id);
        }
        let dispatch = InterfoldEventData::from(ShareVerificationDispatched {
            e3_id: e3_id.clone(),
            kind: VerificationKind::DecryptionProofs,
            share_proofs: Vec::new(),
            decryption_proofs: party_proofs,
            pre_dishonest,
            params_profile: self.params_profile,
            committee_size,
        });
        if !reserve {
            return self.bus.publish(dispatch, ec);
        }
        let id = EventId::hash(&dispatch);
        // The snapshot cursor can already be past the verdict. Apply it under a fresh
        // event on this E3's chain, retaining the original dispatch as evidence.
        if let Some(verdict) = self.pending.replayed_c4_verdicts.get(&id) {
            let correlation_id = CorrelationId::new();
            self.bus.publish(
                e3_events::AggregationResumed {
                    e3_id: e3_id.clone(),
                    phase: AggregationPhase::DkgRoster,
                    correlation_id,
                },
                verdict.get_ctx().clone(),
            )?;
            self.pending.c4_resume = Some(correlation_id);
        } else {
            self.bus.publish(dispatch, ec)?;
        }
        self.pending.c4_dispatch = Some(id);
        Ok(())
    }

    pub(super) fn resume_c4_verification(
        &mut self,
        resume: e3_events::AggregationResumed,
        ec: EventContext<Sequenced>,
    ) -> Result<()> {
        if !self.effects_enabled
            || ec.source() != e3_events::EventSource::Local
            || self.pending.c4_resume != Some(resume.correlation_id)
            || self.state.try_get()?.e3_id != resume.e3_id
        {
            return Ok(());
        }
        let Some(dispatch) = self.pending.c4_dispatch else {
            return Ok(());
        };
        let Some(verdict) = self.pending.replayed_c4_verdicts.remove(&dispatch) else {
            return Ok(());
        };
        if self.share_verification_applies(&verdict)? {
            self.record_share_verification(&verdict, &ec)?;
            self.handle_share_verification_complete(TypedEvent::new(verdict.into_inner(), ec))?;
        }
        Ok(())
    }

    /// Publish KeyshareCreated (Exchange #4) with pk_share and, on the trBFV path, the signed C1
    /// proof.
    pub(in crate::actors::threshold_keyshare) fn publish_keyshare_created(
        &mut self,
        ec: EventContext<Sequenced>,
    ) -> Result<()> {
        let state = self.state.try_get()?;
        let e3_id = state.get_e3_id();
        let address = state.get_address().to_owned();
        let party_id = state.get_party_id();
        let Some((pk_share, signed_pk_generation_proof)) =
            Self::keyshare_created_fields(&state.state)
        else {
            warn!(
                "Deferring KeyshareCreated for party {} E3 {} — not in ReadyForDecryption/Decrypting ({})",
                party_id,
                e3_id,
                state.state.variant_name()
            );
            self.pending.keyshare_publish = true;
            return Ok(());
        };

        self.recovery.try_mutate(&ec, |mut recovery| {
            recovery.keyshare_publish_authorized = true;
            recovery.last_ec = Some(ec.clone());
            Ok(recovery)
        })?;

        if !self.lbfv_bundle_ready()? {
            warn!(
                "Deferring KeyshareCreated for party {} E3 {} until the l-BFV bundle is ready",
                party_id, e3_id
            );
            self.pending.keyshare_publish = true;
            return Ok(());
        }

        if signed_pk_generation_proof.is_none() && self.proves_c1() {
            warn!(
                "Deferring KeyshareCreated for party {} E3 {} — C1 proof not stored yet (PkGenerationProofSigned race)",
                party_id, e3_id
            );
            self.pending.keyshare_publish = true;
            return Ok(());
        }

        info!("Publishing Exchange #4 (KeyshareCreated) for E3 {}", e3_id);

        self.bus.publish(
            KeyshareCreated {
                pubkey: pk_share.clone(),
                e3_id: e3_id.clone(),
                node: address,
                party_id,
                signed_pk_generation_proof: signed_pk_generation_proof.clone(),
            },
            ec.clone(),
        )?;

        // Record that publishing was authorized and has occurred, so resume-after-crash
        // may safely re-publish (idempotent at the aggregator) without ever emitting a
        // keyshare for a state that had not yet passed C4 honest-set filtering.
        self.state.try_mutate(&ec, |mut s| {
            s.keyshare_published = true;
            Ok(s)
        })?;

        Ok(())
    }
}
