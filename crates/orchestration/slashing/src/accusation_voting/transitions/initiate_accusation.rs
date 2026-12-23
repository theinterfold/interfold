// SPDX-License-Identifier: LGPL-3.0-only

//! Local fault/consistency inputs and accusation creation.

use super::*;

impl AccusationVoting {
    pub(super) fn can_forward_proof(proof_type: ProofType) -> bool {
        matches!(
            proof_type,
            ProofType::C3aSkShareEncryption | ProofType::C3bESmShareEncryption
        )
    }

    pub(super) fn is_self_accusation(
        &self,
        accuser: Address,
        accused: Address,
        accused_party_id: u64,
    ) -> bool {
        accuser == accused || self.committee_party_ids.get(&accuser) == Some(&accused_party_id)
    }

    /// Row-independent proof instance. A multirow proof whose row index is missing or out of
    /// range has no row to name, so it is accused under this instance.
    ///
    /// Row 0 uses the same instance, so the two accusations of one party and proof type share an
    /// accusation ID and a local `received_data` slot. A distinct instance does not exist while
    /// `SlashingEvidenceLib` accepts only the instances `0..MAX_ROWS` (`0..2 * MAX_ROWS` for RLK
    /// aggregation): on secure-16384 every one of them is a real row. A voter that holds a passing
    /// row-0 proof of the accused abstains, so the accusation still needs `H` voters that failed
    /// the same proof bytes (the vote carries the `data_hash`).
    ///
    /// The collision cannot slash an honest party: it never signs a row proof with an invalid
    /// index. On-chain evidence is consumed once per (E3, operator, proof type), so the instance
    /// does not change the penalty. Only the penalty for a malformed proof sent next to a valid
    /// row-0 proof is lost, and the DKG treats that proof as non-delivery because it names no row.
    pub(super) const ROW_INDEPENDENT_INSTANCE: u32 = 0;

    /// The identity under which a failed proof is accused. A multirow proof whose signed row index
    /// is invalid is still signed invalid data, so it falls to the row-independent instance
    /// instead of escaping accusation. `None` only when the circuit does not match the proof type.
    pub(crate) fn accusation_identity(
        &self,
        proof_type: ProofType,
        proof: &e3_events::Proof,
    ) -> Option<ProofIdentity> {
        let row_count = e3_fhe_params::lbfv_row_count(self.params_profile.threshold_preset());
        match proof_type.identity(proof, row_count) {
            Ok(identity) => Some(identity),
            Err(error) => {
                if !proof_type.circuit_names().contains(&proof.circuit) || !proof_type.is_multirow()
                {
                    return None;
                }
                warn!(%error, "Accusing {proof_type:?} proof under the row-independent instance");
                Some(ProofIdentity {
                    proof_type,
                    instance: Self::ROW_INDEPENDENT_INSTANCE,
                })
            }
        }
    }

    /// The identity of a local commitment violation. An instance outside the proof type's range
    /// cannot name a row, so the violation falls to the row-independent instance.
    fn violation_identity(&self, proof_type: ProofType, instance: u32) -> ProofIdentity {
        let row_count = e3_fhe_params::lbfv_row_count(self.params_profile.threshold_preset())
            .unwrap_or(0) as u64;
        let limit = match proof_type {
            ProofType::RlkAggregation => 2 * row_count,
            _ if proof_type.is_multirow() => row_count,
            _ => 1,
        };
        let instance = if u64::from(instance) < limit {
            instance
        } else {
            warn!("Accusing {proof_type:?} violation under the row-independent instance");
            Self::ROW_INDEPENDENT_INSTANCE
        };
        ProofIdentity {
            proof_type,
            instance,
        }
    }

    /// Called when the local node detects a proof failure.
    pub(crate) fn on_local_proof_failure(
        &mut self,
        event: ProofVerificationFailed,
        ec: &EventContext<Sequenced>,
    ) -> Vec<VoteAction> {
        let event = match self.admit_local_failure(event) {
            Ok(event) => event.into_inner(),
            Err(rejection) => {
                rejection.log();
                return Vec::new();
            }
        };
        let accused_address = event.accused_address;

        let Some(identity) =
            self.accusation_identity(event.proof_type, &event.signed_payload.payload.proof)
        else {
            warn!("Ignoring proof failure whose circuit does not match its proof type");
            return Vec::new();
        };

        // Cache the failed verification result.
        let evidence = Bytes::from(
            (
                Bytes::copy_from_slice(&event.signed_payload.payload.proof.data),
                Bytes::copy_from_slice(&event.signed_payload.payload.proof.public_signals),
            )
                .abi_encode(),
        );
        self.received_data.insert(
            (accused_address, identity),
            ReceivedProofData {
                data_hash: event.data_hash,
                verification_passed: false,
                evidence,
            },
        );

        // For C3a/C3b, include the signed payload so other nodes can re-verify
        let forwarded_payload =
            Self::can_forward_proof(event.proof_type).then(|| event.signed_payload.clone());

        self.accuse_when_effects_run(DeferredAccusation {
            accused_address,
            accused_party_id: event.accused_party_id,
            proof_type: event.proof_type,
            proof_instance: identity.instance,
            data_hash: event.data_hash,
            forwarded_payload,
            ec: ec.clone(),
        })
    }

    /// Called when the `CommitmentConsistencyChecker` detects a cross-circuit
    /// commitment mismatch for a party.
    pub(crate) fn on_consistency_violation(
        &mut self,
        data: LbfvCommitmentConsistencyViolation,
        ec: &EventContext<Sequenced>,
    ) -> Vec<VoteAction> {
        let data = match self.admit_violation(data) {
            Ok(data) => data.into_inner(),
            Err(rejection) => {
                rejection.log();
                return Vec::new();
            }
        };

        let identity = self.violation_identity(data.proof_type, data.proof_instance);
        let data = LbfvCommitmentConsistencyViolation {
            proof_instance: identity.instance,
            ..data
        };

        self.received_data.insert(
            (data.accused_address, identity),
            ReceivedProofData {
                data_hash: data.data_hash,
                verification_passed: false,
                evidence: data.evidence.clone(),
            },
        );

        self.accuse_when_effects_run(DeferredAccusation {
            accused_address: data.accused_address,
            accused_party_id: data.accused_party_id,
            proof_type: data.proof_type,
            proof_instance: data.proof_instance,
            data_hash: data.data_hash,
            forwarded_payload: None,
            ec: ec.clone(),
        })
    }

    /// Accuse now, or hold the accusation while startup replays the event log. One held
    /// accusation per proof is enough: a later one of the same proof is a duplicate.
    fn accuse_when_effects_run(&mut self, accusation: DeferredAccusation) -> Vec<VoteAction> {
        if !self.effects_enabled {
            let key = (
                accusation.accused_address,
                accusation.proof_type,
                accusation.proof_instance,
            );
            if !self
                .deferred_accusations
                .iter()
                .any(|held| (held.accused_address, held.proof_type, held.proof_instance) == key)
            {
                self.deferred_accusations.push(accusation);
            }
            return Vec::new();
        }
        let mut actions = Vec::new();
        self.initiate_accusation(
            accusation.accused_address,
            accusation.accused_party_id,
            accusation.proof_type,
            accusation.proof_instance,
            accusation.data_hash,
            accusation.forwarded_payload,
            &accusation.ec,
            &mut actions,
        );
        actions
    }

    /// Effects run: accuse the held failures. A failure whose own accusation the replayed log
    /// held is a duplicate, so this node does not sign a second accusation of it. Neither does it
    /// for a proof whose peer accusation is pending with this node's vote: that accusation goes on.
    pub(crate) fn on_effects_enabled(&mut self) -> Vec<VoteAction> {
        if self.effects_enabled {
            return Vec::new();
        }
        self.effects_enabled = true;
        let mut actions = Vec::new();
        for accusation in std::mem::take(&mut self.deferred_accusations) {
            let key = (
                accusation.accused_address,
                ProofIdentity {
                    proof_type: accusation.proof_type,
                    instance: accusation.proof_instance,
                },
            );
            // A peer accusation that still waits for this node's re-verification has no vote from
            // it yet, and the re-verification can fail or end late, so it does not count.
            if self.pending.values().any(|pending| {
                (
                    pending.accusation.accused,
                    ProofIdentity {
                        proof_type: pending.accusation.proof_type,
                        instance: pending.accusation.proof_instance,
                    },
                ) == key
                    && pending
                        .votes_for
                        .iter()
                        .any(|vote| vote.voter == self.my_address)
            }) {
                self.accused_proofs.insert(key);
                continue;
            }
            self.initiate_accusation(
                accusation.accused_address,
                accusation.accused_party_id,
                accusation.proof_type,
                accusation.proof_instance,
                accusation.data_hash,
                accusation.forwarded_payload,
                &accusation.ec,
                &mut actions,
            );
        }
        for accusation_id in std::mem::take(&mut self.restored_timeouts) {
            if self.pending.contains_key(&accusation_id) {
                actions.push(VoteAction::StartTimeout(accusation_id));
            }
        }
        actions
    }

    /// Shared accusation creation and broadcast logic.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn initiate_accusation(
        &mut self,
        accused_address: Address,
        accused_party_id: u64,
        proof_type: ProofType,
        proof_instance: u32,
        data_hash: [u8; 32],
        forwarded_payload: Option<SignedProofPayload>,
        ec: &EventContext<Sequenced>,
        actions: &mut Vec<VoteAction>,
    ) {
        if !self.committee.contains(&accused_address) {
            warn!(
                "Refusing accusation against {} — not on E3 {} committee",
                accused_address, self.e3_id
            );
            return;
        }

        let identity = ProofIdentity {
            proof_type,
            instance: proof_instance,
        };
        let key = (accused_address, identity);

        // Dedup: don't create multiple accusations for the same (accused, proof_type)
        if !self.accused_proofs.insert(key) {
            info!(
                "Already accused {:?} for {:?} — skipping duplicate",
                accused_address, proof_type
            );
            return;
        }

        // Governance-disabled validity window means no accusation voting.
        if self.vote_validity_secs == 0 {
            warn!(
                "Refusing accusation initiation for {:?} on E3 {}: vote_validity_secs is 0",
                accused_address, self.e3_id
            );
            self.accused_proofs.remove(&key);
            return;
        }

        // Pick the on-chain validity deadline once per accusation.
        let (issued_at, deadline) = self.compute_vote_window();

        // Create the accusation
        let mut accusation = LbfvProofFailureAccusation {
            e3_id: self.e3_id.clone(),
            accuser: self.my_address,
            accused: accused_address,
            accused_party_id,
            proof_type,
            proof_instance,
            data_hash,
            issued_at,
            deadline,
            signed_payload: forwarded_payload,
            signature: ArcBytes::default(),
        };
        match self.sign_accusation_digest(&accusation) {
            Ok(sig) => accusation.signature = ArcBytes::from_bytes(&sig),
            Err(err) => {
                error!("Failed to sign ProofFailureAccusation: {err}");
                self.accused_proofs.remove(&key);
                return;
            }
        }

        let accusation_id = Self::accusation_id(&accusation);
        // This node votes now from its own failure. A re-verification that a peer's accusation of
        // the same proof started is no longer needed, and its late result must not add a second
        // vote from this node.
        self.pending_reverifications
            .retain(|_, reverification| reverification.accusation_id != accusation_id);

        info!(
            "Broadcasting accusation against {} for {:?} failure",
            accused_address, proof_type
        );

        // Broadcast accusation via gossip
        actions.push(VoteAction::PublishAccusation {
            accusation: accusation.clone(),
            ec: ec.clone(),
            dedup_key: key,
        });

        // Cast our own agreement vote (we just observed the failure locally).
        let mut own_vote = AccusationVote {
            e3_id: self.e3_id.clone(),
            accusation_id,
            voter: self.my_address,
            data_hash,
            issued_at,
            deadline,
            signature: ArcBytes::default(),
        };
        match self.sign_vote_digest(&own_vote) {
            Ok(sig) => own_vote.signature = ArcBytes::from_bytes(&sig),
            Err(err) => {
                error!("Failed to sign own AccusationVote: {err}");
                self.accused_proofs.remove(&key);
                return;
            }
        }

        actions.push(VoteAction::PublishVote {
            vote: own_vote.clone(),
            ec: ec.clone(),
        });

        // Start timeout
        actions.push(VoteAction::StartTimeout(accusation_id));

        // Store pending accusation with own vote
        self.pending.insert(
            accusation_id,
            PendingAccusation {
                accusation,
                votes_for: vec![own_vote],
                ec: ec.clone(),
                timeout_at: self.timeout_from_now(),
            },
        );

        // Replay any votes that arrived before this accusation
        if let Some(buffered) = self.buffered_votes.remove(&accusation_id) {
            for vote in buffered {
                self.on_vote_received_inner(vote, ec, actions);
            }
        }

        // Check quorum immediately (defensive for a future H=1 committee).
        self.check_quorum(accusation_id, ec, actions);
    }
}
