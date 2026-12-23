// SPDX-License-Identifier: LGPL-3.0-only

//! Signed-proof state updates and compute-result routing.

use super::*;

impl ThresholdKeyshare {
    // A reserve can finish its recipient calculation while local C1/C3 events are
    // still queued. Only fill an empty slot of its original plan. C2 was required
    // to start the calculation and must never change under the fixed roster.
    fn retain_reserve_proof(
        &mut self,
        state: &ThresholdKeyshareState,
        ec: &EventContext<Sequenced>,
        signed: SignedProofPayload,
    ) -> Result<()> {
        if ec.source() != e3_events::EventSource::Local
            || self.ended
            || self.synchronized_dkg_published(&state.e3_id)
            || state
                .honest_parties
                .as_ref()
                .is_none_or(|h| h.contains(&state.party_id))
        {
            return Ok(());
        }
        let pending = self
            .recovery_payloads
            .pending()
            .context("missing reserve plan")?;
        self.state.try_mutate(ec, |mut s| {
            let (c1, c2, c3) = match &mut s.state {
                KeyshareState::AggregatingDecryptionKey(a) => (
                    &mut a.signed_pk_generation_proof,
                    &a.signed_sk_share_computation_proof,
                    &mut a.signed_sk_share_encryption_proofs,
                ),
                KeyshareState::ReadyForDecryption(r) => (
                    &mut r.signed_pk_generation_proof,
                    &r.signed_sk_share_computation_proof,
                    &mut r.signed_sk_share_encryption_proofs,
                ),
                _ => return Ok(s),
            };
            let seq = match signed.payload.proof_type {
                ProofType::C1PkGeneration if c1.is_none() => 1,
                ProofType::C3aSkShareEncryption
                    if c3.len() < pending.sk_share_encryption_requests.len()
                        && !c3.contains(&signed) =>
                {
                    // DealerPlan uses one-based slots: C1, C2, then C3 in recipient/CRT order.
                    c3.len() + 3
                }
                _ => return Ok(s),
            };
            anyhow::ensure!(
                signed.payload.e3_id == s.e3_id
                    && signed.recover_address()? == self.signer.address(),
                "wrong reserve proof signer or request"
            );
            let leaf = |seq, row: &SignedProofPayload| {
                (
                    seq,
                    e3_events::DKGInnerProofReady {
                        e3_id: s.e3_id.clone(),
                        party_id: s.party_id,
                        seq,
                        proof: row.payload.proof.clone(),
                    },
                )
            };
            let rows = [
                leaf(2, c2.as_ref().context("missing reserve C2")?),
                leaf(seq, &signed),
            ]
            .into();
            // Validate the retained C2 commitment and native recipient before consuming a slot.
            e3_zk_prover::synchronized::dealer::DealerPlan::from_pending(pending)?
                .request(&s.e3_id, &rows)?;
            if seq == 1 {
                *c1 = Some(signed);
            } else {
                c3.push(signed);
            }
            Ok(s)
        })
    }

    /// Store the signed C1 proof in workflow state.
    pub fn handle_pk_generation_proof_signed(
        &mut self,
        msg: TypedEvent<PkGenerationProofSigned>,
    ) -> Result<()> {
        let (msg, ec) = msg.into_components();
        let state = self.state.try_get()?;

        // Only accept proof for our own party
        if msg.party_id != state.party_id {
            return Ok(());
        }
        if state.dkg_roster_fixed && self.canonical_keys.uses_c4_rounds(&state.e3_id) {
            if msg.e3_id == state.e3_id
                && msg.signed_proof.payload.proof_type == ProofType::C1PkGeneration
            {
                self.retain_reserve_proof(&state, &ec, msg.signed_proof)?;
            }
            return Ok(());
        }
        if self.params_profile.protocol() == e3_fhe_params::BfvDecryptionProtocol::Synchronized {
            let recovery = self.recovery.try_get()?;
            let selected = recovery
                .ciphernode_selected
                .as_ref()
                .ok_or_else(|| anyhow!("missing synchronized selection"))?;
            let context = crate::synchronized::proof_context(selected, self.interfold_address)?;
            let config = e3_zk_config::synchronized::Configs::for_profile(
                self.params_profile,
                state.committee_size()?,
            )?;
            anyhow::ensure!(
                msg.signed_proof.recover_address()? == self.signer.address(),
                "own synchronized C1 has another signer"
            );
            crate::synchronized::decode_statement(
                &config,
                crate::synchronized::setup_binding(&context, &state.e3_id)?,
                state.party_id.try_into()?,
                ProofType::C1PkGeneration,
                &msg.signed_proof,
                &state.e3_id,
            )?;
        }

        info!(
            "Received PkGenerationProofSigned for party {} E3 {}",
            msg.party_id, msg.e3_id
        );

        self.store_signed_pk_generation_proof(&ec, msg.signed_proof)?;
        self.try_finish_deferred_keyshare_publish(ec)?;

        Ok(())
    }

    /// Handle DkgProofSigned - stores the signed proof in state based on proof type (C2a, C2b, C3a or C3b)
    pub fn handle_share_computation_proof_signed(
        &mut self,
        msg: TypedEvent<DkgProofSigned>,
    ) -> Result<()> {
        let (msg, ec) = msg.into_components();
        let state = self.state.try_get()?;

        if msg.party_id != state.party_id {
            return Ok(());
        }
        if state.dkg_roster_fixed && self.canonical_keys.uses_c4_rounds(&state.e3_id) {
            if msg.e3_id == state.e3_id
                && msg.signed_proof.payload.proof_type == ProofType::C3aSkShareEncryption
            {
                self.retain_reserve_proof(&state, &ec, msg.signed_proof)?;
            }
            return Ok(());
        }

        let proof_type = msg.signed_proof.payload.proof_type;
        if self.params_profile.protocol() == e3_fhe_params::BfvDecryptionProtocol::Synchronized {
            anyhow::ensure!(
                msg.e3_id == state.e3_id
                    && msg.signed_proof.recover_address()? == self.signer.address(),
                "own synchronized DKG proof has another request or signer"
            );
            anyhow::ensure!(
                matches!(
                    proof_type,
                    ProofType::C2aSkShareComputation | ProofType::C3aSkShareEncryption
                ),
                "synchronized DKG cannot accept an SS proof lane"
            );
            if proof_type == ProofType::C2aSkShareComputation {
                let recovery = self.recovery.try_get()?;
                let material = recovery
                    .synchronized
                    .as_ref()
                    .ok_or_else(|| anyhow!("missing saved synchronized keys"))?;
                let config = e3_zk_config::synchronized::Configs::for_profile(
                    self.params_profile,
                    state.committee_size()?,
                )?;
                crate::synchronized::decode_statement(
                    &config,
                    crate::synchronized::setup_binding(&material.context, &state.e3_id)?,
                    state.party_id.try_into()?,
                    proof_type,
                    &msg.signed_proof,
                    &state.e3_id,
                )?;
            }
        }
        // Own C2 and C3 proofs belong to share aggregation. One that arrives in another state, for
        // example during replay after the node moved on, has nothing left to update.
        if !matches!(state.state, KeyshareState::AggregatingDecryptionKey(_)) {
            debug!(
                e3_id = %msg.e3_id,
                state = state.variant_name(),
                ?proof_type,
                "Ignoring DkgProofSigned outside share aggregation"
            );
            return Ok(());
        }
        info!(
            "Received DkgProofSigned ({:?}) for party {} E3 {}",
            proof_type, msg.party_id, msg.e3_id
        );

        self.state.try_mutate(&ec, |s| {
            let current: AggregatingDecryptionKey = s.clone().try_into()?;
            let updated = match proof_type {
                ProofType::C2aSkShareComputation => AggregatingDecryptionKey {
                    signed_sk_share_computation_proof: Some(msg.signed_proof),
                    ..current
                },
                ProofType::C2bESmShareComputation => AggregatingDecryptionKey {
                    signed_e_sm_share_computation_proof: Some(msg.signed_proof),
                    ..current
                },
                ProofType::C3aSkShareEncryption => {
                    let mut updated = current;
                    if !updated
                        .signed_sk_share_encryption_proofs
                        .contains(&msg.signed_proof)
                    {
                        updated
                            .signed_sk_share_encryption_proofs
                            .push(msg.signed_proof);
                    }
                    updated
                }
                ProofType::C3bESmShareEncryption => {
                    let mut updated = current;
                    if !updated
                        .signed_e_sm_share_encryption_proofs
                        .contains(&msg.signed_proof)
                    {
                        updated
                            .signed_e_sm_share_encryption_proofs
                            .push(msg.signed_proof);
                    }
                    updated
                }
                other => {
                    warn!("Unexpected proof type {:?} in DkgProofSigned", other);
                    current
                }
            };
            s.new_state(KeyshareState::AggregatingDecryptionKey(updated))
        })?;

        self.maybe_publish_dkg_ready(ec)?;

        Ok(())
    }

    pub fn handle_compute_response(
        &mut self,
        msg: TypedEvent<ComputeResponse>,
        self_addr: Addr<Self>,
    ) -> Result<()> {
        match &msg.response {
            ComputeResponseKind::TrBFV(trbfv) => match trbfv {
                TrBFVResponse::GenEsiSss(_) => self.handle_gen_esi_sss_response(msg),
                TrBFVResponse::GenPkShareAndSkSss(_) => {
                    self.handle_gen_pk_share_and_sk_sss_response(msg)
                }
                TrBFVResponse::GenLbfvKeyShares(_) => self.handle_lbfv_generation_response(msg),
                TrBFVResponse::CalculateDecryptionKey(_) => {
                    self.handle_calculate_decryption_key_response(msg, self_addr)
                }
                TrBFVResponse::CalculateDecryptionShare(_) => {
                    self.handle_calculate_decryption_share_response(msg)
                }
                _ => Ok(()),
            },
            // ZK responses: proofs and verification are handled by
            // ProofRequestActor and ShareVerificationActor respectively.
            ComputeResponseKind::Zk(
                ZkResponse::LbfvPkGeneration(_) | ZkResponse::RlkGeneration(_),
            ) => self.handle_lbfv_proof_response(msg),
            ComputeResponseKind::Zk(_) => Ok(()),
        }
    }
}
