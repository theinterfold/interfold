// SPDX-License-Identifier: LGPL-3.0-only

//! Decryption-key calculation and early C4 share handling.

use super::*;

impl ThresholdKeyshare {
    /// After verification, decrypt shares from honest parties and compute the decryption key.
    /// C4 proof generation is deferred to ProofRequestActor via DecryptionShareProofsPending.
    pub(in crate::actors::threshold_keyshare) fn proceed_with_decryption_key_calculation(
        &mut self,
        dishonest_parties: Option<HashSet<u64>>,
        ec: EventContext<Sequenced>,
    ) -> Result<()> {
        self.params_profile.ensure_admission_enabled()?;
        let plan = self.decryption_key_plan(dishonest_parties)?;
        self.apply_decryption_key_plan(plan, ec)
    }

    pub(in crate::actors::threshold_keyshare) fn decryption_key_plan(
        &self,
        dishonest_parties: Option<HashSet<u64>>,
    ) -> Result<DecryptionKeyPlan> {
        let state = self.state.try_get()?;
        // Rebuild the exact verified batch from durable input after a restart.
        let current: AggregatingDecryptionKey = state.clone().try_into()?;
        let selected_party_ids = state
            .honest_parties
            .as_ref()
            .ok_or_else(|| anyhow!("DKG roster is not selected"))?;
        self.plan_for_dealers(&state, &current, selected_party_ids, dishonest_parties)
    }

    pub(super) fn plan_for_dealers(
        &self,
        state: &ThresholdKeyshareState,
        current: &AggregatingDecryptionKey,
        selected_party_ids: &BTreeSet<u64>,
        dishonest_parties: Option<HashSet<u64>>,
    ) -> Result<DecryptionKeyPlan> {
        let e3_id = state.get_e3_id();
        let trbfv_config = state.get_trbfv_config();
        let recovery = self.recovery.try_get()?;
        let verified = recovery
            .verified_dealer_ids
            .as_ref()
            .ok_or_else(|| anyhow!("missing verified DKG dealer set"))?;
        let collected = recovery
            .collected_threshold_share_ids
            .as_ref()
            .ok_or_else(|| anyhow!("missing durable DKG verification batch"))?;
        let shares = collected
            .iter()
            .filter(|&&party_id| {
                verified.contains(&party_id) && selected_party_ids.contains(&party_id)
            })
            .map(|party_id| {
                self.recovery_payloads
                    .share(*party_id)
                    .map(|event| event.share.clone())
                    .ok_or_else(|| anyhow!("verified DKG dealer has no stored share"))
            })
            .collect::<Result<Vec<_>>>()?;
        let mut c2_proofs = std::collections::BTreeMap::new();
        if self.params_profile.protocol() == e3_fhe_params::BfvDecryptionProtocol::Synchronized {
            for &dealer in selected_party_ids {
                if dealer == state.party_id {
                    continue;
                }
                let proof = self
                    .recovery_payloads
                    .share(dealer)
                    .and_then(|message| message.signed_c2a_proof.clone())
                    .ok_or_else(|| anyhow!("verified synchronized dealer has no saved C2"))?;
                c2_proofs.insert(dealer, proof);
            }
            c2_proofs.insert(
                state.party_id,
                current
                    .signed_sk_share_computation_proof
                    .clone()
                    .ok_or_else(|| anyhow!("synchronized owner has no completed C2 root"))?,
            );
        }

        build_decryption_key_plan(
            &self.cipher,
            self.params_profile,
            state.party_id,
            state.committee_size()?,
            trbfv_config,
            current,
            shares,
            dishonest_parties,
            selected_party_ids,
            e3_id,
            recovery.synchronized.as_ref(),
            &c2_proofs,
        )
    }

    pub(in crate::actors::threshold_keyshare) fn apply_decryption_key_plan(
        &mut self,
        plan: DecryptionKeyPlan,
        ec: EventContext<Sequenced>,
    ) -> Result<()> {
        let state = self.state.try_get()?;
        let e3_id = state.get_e3_id();
        match plan {
            DecryptionKeyPlan::Insufficient => {
                self.pending.shares.clear();
                self.bus.publish(
                    E3Failed {
                        e3_id: e3_id.clone(),
                        failed_at_stage: E3Stage::CommitteeFinalized,
                        reason: FailureReason::InsufficientCommitteeMembers,
                    },
                    ec,
                )?;
            }
            DecryptionKeyPlan::Proceed {
                calc_request,
                sk_request,
                esm_requests,
                honest_party_ids,
                synchronized,
            } => {
                if let Some(material) = synchronized {
                    self.recovery.try_mutate(&ec, |mut recovery| {
                        if let Some(existing) = recovery
                            .synchronized
                            .as_ref()
                            .filter(|saved| saved.incoming_keys.is_some())
                        {
                            anyhow::ensure!(
                                existing.context == material.context
                                    && existing.dealer_ids == material.dealer_ids
                                    && existing.sk_commitment == material.sk_commitment
                                    && existing.key_bundle == material.key_bundle
                                    && existing.threshold_pk_shares == material.threshold_pk_shares,
                                "synchronized C4 recovery changed its fixed keys or roster"
                            );
                        } else {
                            recovery.synchronized = Some(material);
                        }
                        recovery.last_ec = Some(ec.clone());
                        Ok(recovery)
                    })?;
                }
                // Persist the selected set before dispatch. Restart reissues the
                // calculation from the durable verification batch.
                let event = ComputeRequest::trbfv(
                    TrBFVRequest::CalculateDecryptionKey(calc_request),
                    CorrelationId::new(),
                    e3_id.clone(),
                );
                let correlation = self
                    .canonical_keys
                    .uses_c4_rounds(e3_id)
                    .then_some(event.correlation_id);
                self.state.try_mutate(&ec, |mut s| {
                    s.honest_parties = Some(honest_party_ids.clone());
                    s.dkg_roster_fixed = true;
                    Ok(s)
                })?;
                self.pending.share_decryption_data = Some((sk_request, esm_requests));
                self.bus.publish(event, ec.clone())?;
                self.pending.c4_calculation = correlation;
            }
        }

        Ok(())
    }

    /// 5a. CalculateDecryptionKeyResponse — transition to ReadyForDecryption,
    /// then publish DecryptionShareProofsPending so ProofRequestActor can
    /// generate C4 proofs, sign them, and publish DecryptionKeyShared.
    pub fn handle_calculate_decryption_key_response(
        &mut self,
        res: TypedEvent<ComputeResponse>,
        self_addr: Addr<Self>,
    ) -> Result<()> {
        let (res, ec) = res.into_components();
        let id = self.state.try_get()?.e3_id;
        if self.canonical_keys.uses_c4_rounds(&id) {
            let round = self
                .canonical_keys
                .c4_round(&id)
                .context("unconfirmed C4 calculation")?;
            anyhow::ensure!(
                res.e3_id == id
                    && ec.source() == e3_events::EventSource::Local
                    && self.pending.c4_calculation.as_ref() == Some(&res.correlation_id)
                    && self.current_c4(&round)?,
                "stale synchronized calculation"
            );
            // The matching worker has finished. A refused write must let StartC4 replan;
            // a refusal after the phase transition instead reuses the saved proof job.
            self.pending.c4_calculation = None;
        }
        let output: CalculateDecryptionKeyResponse = res
            .try_into()
            .context("Error extracting data from compute process")?;

        let (sk_poly_sum, es_poly_sum) = (output.sk_poly_sum, output.es_poly_sum);
        if let Some(material) = &self.recovery.try_get()?.synchronized {
            anyhow::ensure!(
                es_poly_sum.is_empty(),
                "synchronized aggregate returned SS smudging material"
            );
            let config = e3_zk_config::synchronized::Configs::for_profile(
                self.params_profile,
                self.state.try_get()?.committee_size()?,
            )?;
            let polynomial = e3_trbfv::helpers::try_poly_from_sensitive_bytes(
                sk_poly_sum.clone(),
                config.threshold.clone(),
                &self.cipher,
            )?;
            let normalized = e3_zk_witness::encoding::fhe_poly_to_crt_centered(
                &polynomial,
                config.threshold.moduli(),
            )?;
            let commitment = e3_zk_witness::compute_aggregated_shares_commitment(
                &normalized,
                config.aggregate_bit,
            );
            anyhow::ensure!(
                material.sk_commitment == Some(crate::synchronized::commitment_field(&commitment)?),
                "synchronized aggregate does not match its C4 anchor"
            );
        }

        // Keep C4 inputs until the recovery record and phase transition succeed.
        let (sk_request, esm_requests) = self
            .pending
            .share_decryption_data
            .clone()
            .ok_or_else(|| anyhow!("No pending share decryption data — CalculateDecryptionKey responded before proof requests were built"))?;

        self.discard_unanchored_synchronized_c4(&ec)?;
        // Keep early shares until they are handed to the collector.
        let early_shares = self
            .pending
            .c4_verification_shares
            .clone()
            .unwrap_or_default();

        // Accept the C4 proof intent before advancing the primary phase. A crash cannot then
        // leave ReadyForDecryption without the input required to recreate its proof job.
        let state = self.state.try_get()?;
        let e3_id = state.get_e3_id();
        let party_id = state.party_id;
        let node = state.address.clone();

        info!(
            "Publishing DecryptionShareProofsPending for E3 {} party {} (1 SK + {} ESM requests)",
            e3_id,
            party_id,
            esm_requests.len()
        );

        let event = DecryptionShareProofsPending {
            e3_id: e3_id.clone(),
            party_id,
            node,
            sk_request,
            esm_requests,
        };
        self.recovery.try_mutate(&ec, |mut recovery| {
            recovery.decryption_share_proofs_pending =
                Some(TypedEvent::new(event.clone(), ec.clone()));
            recovery.last_ec = Some(ec.clone());
            Ok(recovery)
        })?;

        // Transition to ReadyForDecryption only after the recovery input is accepted.
        self.state.try_mutate(&ec, |s| {
            use KeyshareState as K;
            info!("Try store decryption key");

            let current: AggregatingDecryptionKey = s.clone().try_into()?;

            let next = K::ReadyForDecryption(ReadyForDecryption {
                pk_share: current.pk_share,
                sk_poly_sum: sk_poly_sum.clone(),
                es_poly_sum: es_poly_sum.clone(),
                signed_pk_generation_proof: current.signed_pk_generation_proof,
                signed_sk_share_computation_proof: current.signed_sk_share_computation_proof,
                signed_e_sm_share_computation_proof: current.signed_e_sm_share_computation_proof,
                signed_sk_share_encryption_proofs: current.signed_sk_share_encryption_proofs,
                signed_e_sm_share_encryption_proofs: current.signed_e_sm_share_encryption_proofs,
            });

            s.new_state(next)
        })?;

        self.stop_threshold_share_collector()?;
        self.pending.parked_share_verdicts.clear();
        self.pending.c4_start_failures = 0;
        // A confirmed round may still need the exact original verification batch for reserves.
        if self.canonical_keys.c4_round(e3_id).is_none() {
            let party_count = self.state.try_get()?.threshold_n;
            self.recovery.try_mutate(&ec, |mut recovery| {
                recovery.threshold_share_refs.clear();
                recovery.collected_threshold_share_ids = None;
                recovery.share_dispatch_ids.clear();
                recovery.last_ec = Some(ec.clone());
                Ok(recovery)
            })?;
            if let Err(error) = self
                .recovery_payloads
                .write_all_share_tombstones(party_count, &ec)
            {
                warn!(%error, "Could not retire completed DKG dealer payloads");
            }
            self.recovery_payloads.forget_shares();
        }

        // Publish DecryptionShareProofsPending to ProofRequestActor.
        self.publish_synchronized_recipient_inputs(ec.clone())?;
        self.bus.publish(event, ec.clone())?;

        // Create collector and replay any early-arriving DecryptionKeyShared events
        let state = self.state.try_get()?;
        let my_party_id = state.party_id;
        let honest = state.honest_parties.as_ref().cloned().unwrap_or_default();
        let expected: HashSet<u64> = honest
            .iter()
            .filter(|&&pid| pid != my_party_id)
            .copied()
            .collect();

        if !expected.is_empty() {
            let collector = self.ensure_decryption_key_shared_collector(self_addr)?;
            for (_pid, share) in early_shares {
                collector.do_send(TypedEvent::new(share, ec.clone()));
            }
        }

        self.pending.share_decryption_data = None;
        self.pending.c4_verification_shares = None;

        Ok(())
    }

    /// Handle an external DecryptionKeyShared event while in AggregatingDecryptionKey state.
    /// Store it for later processing when we transition to ReadyForDecryption.
    pub(in crate::actors::threshold_keyshare) fn handle_early_decryption_key_share(
        &mut self,
        data: DecryptionKeyShared,
        _ec: EventContext<Sequenced>,
    ) -> Result<()> {
        let party_id = data.party_id;
        let state = self.state.try_get()?;
        if state.expelled_parties.contains(&party_id) {
            info!(
                "Dropping early DecryptionKeyShared from expelled party {}",
                party_id
            );
            return Ok(());
        }
        info!(
            "Storing early DecryptionKeyShared from party {} (state: AggregatingDecryptionKey)",
            party_id
        );
        // The first authenticated message from each party, as the recovery record and the live
        // collector keep it.
        self.pending
            .c4_verification_shares
            .get_or_insert_with(HashMap::new)
            .entry(party_id)
            .or_insert(data);
        Ok(())
    }
}
