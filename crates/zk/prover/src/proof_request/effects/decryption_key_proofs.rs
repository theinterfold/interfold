// SPDX-License-Identifier: LGPL-3.0-only

//! Generate, correlate, sign, and publish C4 proof bundles.

use super::*;
use crate::workflow::proof_request::C4Dispatch;
use e3_events::EventContextAccessors;
use e3_zk_config::{
    synchronized::{public_signals::PublicSignals, Configs},
    CircuitName,
};

impl ProofRequestActor {
    /// Handle DecryptionShareProofsPending: dispatch C4 proof generation.
    pub(in crate::actors::proof_request) fn handle_decryption_share_proofs_pending(
        &mut self,
        msg: TypedEvent<DecryptionShareProofsPending>,
    ) {
        // Terminal cleanup ran already; a late request must not leave pending work behind.
        if self.finished_e3s.contains(&msg.e3_id) {
            return;
        }
        let profile = msg.sk_request.params_profile;
        if let Err(error) = profile
            .ensure_admission_enabled()
            .and_then(|()| profile.validate_committee(msg.sk_request.committee_size))
        {
            self.bus.with_ec(msg.get_ctx()).err(
                EType::Computation,
                anyhow!("Skipping C4 proof work for E3 {}: {error}", msg.e3_id),
            );
            return;
        }
        self.dispatch_decryption_proofs(msg);
    }

    pub(in crate::actors::proof_request) fn dispatch_decryption_proofs(
        &mut self,
        msg: TypedEvent<DecryptionShareProofsPending>,
    ) {
        let c4_round = if self.canonical_keys.uses_c4_rounds(&msg.e3_id) {
            let Some(round) = self.canonical_keys.c4_round(&msg.e3_id) else {
                return;
            };
            let Some(selection) = self.canonical_keys.synchronized_selection(&msg.e3_id) else {
                return;
            };
            let Some(sync) = &msg.sk_request.synchronized else {
                return;
            };
            if msg.get_ctx().source() != e3_events::EventSource::Local
                || self.canonical_keys.get(&msg.e3_id).is_some()
                || msg.sk_request.params_profile != selection.params_profile
                || msg.sk_request.committee_size != selection.committee_size
                || msg.node.parse::<alloy::primitives::Address>().ok()
                    != Some(self.signer.address())
                || selection.committee.get(msg.party_id as usize) != Some(&self.signer.address())
                || sync.context.party_id as u64 != msg.party_id
                || sync.context.setup.interfold_address != selection.interfold_address
                || sync.context.setup.committee_hash
                    != e3_committee_hash::hash_committee_addresses(&selection.committee)
                || !msg.esm_requests.is_empty()
                || !round.matches(&sync.dealer_ids)
            {
                return;
            }
            let Ok(config) =
                Configs::for_profile(selection.params_profile, selection.committee_size)
            else {
                return;
            };
            let Ok(binding) =
                crate::synchronized::request_binding(&config, &sync.context, &msg.e3_id)
            else {
                return;
            };
            if sync.expected_commitments.len() != sync.dealer_ids.len()
                || sync
                    .expected_commitments
                    .iter()
                    .any(|row| row.len() != config.threshold.moduli().len())
            {
                return;
            }
            // A cold restart can have every signed C0-C3 row and no process-local sequence map.
            // The synchronized layout fixes the single C4 slot without reproving a dealer.
            let Ok(seq) = crate::synchronized::recipient::leaf_sequence(
                &config,
                CircuitName::DkgShareDecryption,
            ) else {
                return;
            };
            self.node_agg_meta.insert(
                msg.e3_id.clone(),
                NodeAggregationMeta {
                    party_id: msg.party_id,
                    total_expected: seq + 1,
                    c4_proofs: 1,
                },
            );
            Some(C4Dispatch {
                digest: round.digest.0,
                binding,
                outgoing_root: sync.expected_outgoing_root,
                commitments: sync.expected_commitments.concat(),
            })
        } else {
            None
        };
        // C4 seqs follow C0-C3, whose count `ThresholdSharePending` sets; it releases this hold.
        // Without proof aggregation the seqs are unused, so the request does not wait.
        let c4_base_seq = match self.node_agg_meta.get(&msg.e3_id) {
            Some(meta) => meta.c4_base_seq(),
            None if self.proof_aggregation_enabled => {
                warn!(e3_id = %msg.e3_id, "Holding C4 proof requests until ThresholdSharePending");
                self.held_decryption_pending.insert(msg.e3_id.clone(), msg);
                return;
            }
            None => 0,
        };
        let (msg, ec) = msg.into_components();
        let e3_id = msg.e3_id.clone();
        let esm_count = msg.esm_requests.len();

        if self.pending_decryption.get(&e3_id).is_some_and(|p| {
            p.c4_round.as_ref().map(|r| r.digest) == c4_round.as_ref().map(|r| r.digest)
        }) {
            warn!(
                "Duplicate DecryptionShareProofsPending for E3 {} — ignoring",
                e3_id
            );
            return;
        }

        // The shared E3 and C4 sequence slot survive advancement; the correlation cannot.
        self.decryption_correlation
            .retain(|_, (id, _, _)| *id != e3_id);
        self.pending_decryption.insert(
            e3_id.clone(),
            PendingDecryptionProofs {
                c4_round,
                party_id: msg.party_id,
                node: msg.node,
                ec: ec.clone(),
                sk_proof: None,
                esm_proofs: HashMap::new(),
                expected_esm_count: esm_count,
            },
        );

        // C4a/C4b: dispatch share-decryption proof requests in canonical seq
        // order. The pure domain planner owns seq assignment; the actor only
        // allocates correlation ids, publishes, and rolls back on failure.
        for item in
            plan_decryption_dispatch(msg.sk_request, msg.esm_requests, msg.party_id, c4_base_seq)
        {
            let corr = CorrelationId::new();
            self.decryption_correlation
                .insert(corr, (e3_id.clone(), item.kind, item.seq));
            if let Err(err) = self.bus.publish(
                ComputeRequest::zk(item.request, corr, e3_id.clone()),
                ec.clone(),
            ) {
                error!("Failed to publish C4 proof request: {err}");
                self.decryption_correlation
                    .retain(|_, (eid, _, _)| *eid != e3_id);
                self.pending_decryption.remove(&e3_id);
                return;
            }
        }
    }

    /// Handle a C4 proof response — store and check completeness.
    pub(in crate::actors::proof_request) fn handle_decryption_proof_response(
        &mut self,
        correlation_id: &CorrelationId,
        proof: Proof,
        ec: &EventContext<Sequenced>,
    ) {
        let Some((e3_id, kind, seq)) = self.decryption_correlation.get(correlation_id).cloned()
        else {
            return;
        };

        let Some(pending) = self.pending_decryption.get_mut(&e3_id) else {
            error!(
                "No pending decryption proofs for E3 {} — orphan correlation",
                e3_id
            );
            return;
        };
        if let Some(expected) = &pending.c4_round {
            let Some(round) = self.canonical_keys.c4_round(&e3_id) else {
                return;
            };
            if round.digest.0 != expected.digest || self.canonical_keys.get(&e3_id).is_some() {
                return;
            }
            let Some(selection) = self.canonical_keys.synchronized_selection(&e3_id) else {
                return;
            };
            let Ok(config) =
                Configs::for_profile(selection.params_profile, selection.committee_size)
            else {
                return;
            };
            let Ok(public) = PublicSignals::decode(
                &config,
                CircuitName::DkgShareDecryption,
                &proof.public_signals,
            ) else {
                return;
            };
            if proof.circuit != CircuitName::DkgShareDecryption
                || public.binding() != Some(expected.binding)
                || public.outgoing_root() != Some(expected.outgoing_root)
                || public.message_commitments() != Some(expected.commitments.as_slice())
                || public.party_id().map(u64::from) != Some(pending.party_id)
                || public.dealers().is_none_or(|ids| !round.matches(&ids))
            {
                return;
            }
        }
        self.decryption_correlation.remove(correlation_id);

        let proof_for_agg = proof.clone();
        match kind {
            DecryptionProofKind::SecretKey => {
                info!("Received C4a SK decryption proof for E3 {}", e3_id);
                pending.sk_proof = Some(proof);
            }
            DecryptionProofKind::SmudgingNoise { esi_idx } => {
                info!(
                    "Received C4b ESM decryption proof [{}] for E3 {}",
                    esi_idx, e3_id
                );
                pending.esm_proofs.insert(esi_idx, proof);
            }
        }

        if let Some(meta) = self.node_agg_meta.get(&e3_id) {
            if self.proof_aggregation_enabled {
                if let Err(err) = self.bus.publish(
                    DKGInnerProofReady {
                        e3_id: e3_id.clone(),
                        party_id: meta.party_id,
                        proof: proof_for_agg,
                        seq,
                    },
                    ec.clone(),
                ) {
                    error!(
                        "Failed to publish DKGInnerProofReady for C4 seq={}: {err}",
                        seq
                    );
                }
            }
        }

        if pending.is_complete() {
            info!(
                "All C4 proofs complete for E3 {} — signing and publishing DecryptionKeyShared",
                e3_id
            );
            let pending = self.pending_decryption[&e3_id].clone();
            if self.sign_and_publish_decryption_key_shared(&e3_id, pending) {
                self.pending_decryption.remove(&e3_id);
            }
        }
    }

    /// Sign all C4 proofs and publish DecryptionKeyShared (Exchange #3).
    pub(in crate::actors::proof_request) fn sign_and_publish_decryption_key_shared(
        &mut self,
        e3_id: &E3id,
        pending: PendingDecryptionProofs,
    ) -> bool {
        // Sign C4a (SK decryption proof)
        let Some(signed_sk) = self.sign_proof(
            e3_id,
            ProofType::C4aSkShareDecryption,
            pending.sk_proof.expect("checked in is_complete"),
        ) else {
            error!("Failed to sign the local C4a proof; pending work is preserved");
            return false;
        };

        // Sign C4b (ESM decryption proofs) in esi_idx order
        let mut signed_esms = Vec::with_capacity(pending.expected_esm_count);
        for idx in 0..pending.expected_esm_count {
            let proof = pending
                .esm_proofs
                .get(&idx)
                .expect("checked in is_complete")
                .clone();
            let Some(signed) = self.sign_proof(e3_id, ProofType::C4bESmShareDecryption, proof)
            else {
                error!(
                    "Failed to sign the local C4b proof [{}]; pending work is preserved",
                    idx
                );
                return false;
            };
            signed_esms.push(signed);
        }

        info!(
            "All C4 proofs signed for E3 {} party {} (signer: {})",
            e3_id,
            pending.party_id,
            self.signer.address()
        );

        let message = DecryptionKeyShared {
            signature: ArcBytes::default(),
            e3_id: e3_id.clone(),
            party_id: pending.party_id,
            node: pending.node,
            signed_sk_decryption_proof: signed_sk,
            signed_e_sm_decryption_proofs: signed_esms,
            external: false,
        };
        let message = match message.sign(&self.signer) {
            Ok(message) => message,
            Err(err) => {
                error!("Failed to sign decryption key share: {err}");
                return false;
            }
        };
        if let Err(err) = self.bus.publish(message, pending.ec) {
            error!("Failed to publish DecryptionKeyShared: {err}");
        }

        true
    }
}
