// SPDX-License-Identifier: LGPL-3.0-only

use super::*;
use anyhow::Context;
use e3_committee_hash::decryption_domain_limbs;
use e3_events::{DecryptionStatement, EventContext, InterfoldEventData as Data, Sequenced};

#[derive(Default, Clone, Debug)]
pub(super) struct Publication {
    ready: bool,
    output: Option<(B256, [u8; 32])>,
    bytes: Option<(ArcBytes, EventContext<Sequenced>)>,
    observed_live: bool,
    reservations: std::collections::BTreeSet<(u32, u32)>,
    pub(super) attempts: Vec<DecryptionAttempt>,
    live_attempt: Option<(u32, EventContext<Sequenced>)>,
    pub(super) delivery: HashMap<u32, AttemptDelivery>,
    pub(super) waiting: HashMap<u32, actix::Recipient<delivery::DeliveryChecked>>,
    pub(super) expelled: std::collections::HashSet<Address>,
    pub(super) timing: Option<FailoverTiming>,
    pub(super) candidates: Option<(u64, u64)>,
    pub(super) contributions_through: u64,
    // Only populated after opening the exact confirmed bytes. Retiring the publication drops it.
    plan: Arc<std::sync::OnceLock<SynchronizedDecryptionPlan>>,
}

/// The confirmed registry log is the only source of new decryption attempts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
pub struct DecryptionAttempt {
    pub number: u32,
    pub designated: u64,
    pub eligible: u64,
    /// Attempt zero starts at the frozen deadline minus the frozen decryption window.
    pub activated_at: u64,
}

impl DecryptionAttempt {
    pub fn initial(size: CiphernodesCommitteeSize) -> Self {
        let shape = size.values();
        Self {
            number: 0,
            designated: (1 << (shape.threshold + 1)) - 1,
            eligible: (1 << shape.h) - 1,
            activated_at: 0,
        }
    }

    pub fn validate_successor(
        self,
        size: CiphernodesCommitteeSize,
        removed: u64,
        next: Self,
    ) -> Result<()> {
        let shape = size.values();
        ensure!(
            next.number == self.number + 1
                && (next.number as usize) < shape.h - shape.threshold
                && next.activated_at > 0
                && next.activated_at >= self.activated_at
                && removed != 0
                && removed & !self.designated == 0
                && next.eligible == self.eligible & !removed
                && next.designated & !next.eligible == 0
                && next.designated.count_ones() as usize == shape.threshold + 1,
            "invalid synchronized decryption transition"
        );
        Ok(())
    }
}

/// Read-only C6 definition derived from confirmed facts. Never deserialize a plan
/// from a peer or snapshot to authorize work: rederive it, then compare the local record.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct SynchronizedDecryptionPlan {
    e3_id: E3id,
    profile: BfvProfile,
    committee: CiphernodesCommitteeSize,
    authority: SynchronizedDkgAuthority,
    owners: Vec<Address>,
    ciphertext_hash: B256,
    ciphertext_commitment: [u8; 32],
    c0_commitment: [u8; 32],
    domain: [u128; 2],
    // Keep the original fixed-set checkpoint preimage byte-for-byte.
    #[serde(skip)]
    attempt: DecryptionAttempt,
    #[serde(skip)]
    selected: Vec<u32>,
}

impl SynchronizedDecryptionPlan {
    /// On-disk v1 binding. Changes to the serialized plan need a checkpoint migration.
    pub fn local_contribution_binding_v1(&self, owner: u32) -> Result<B256> {
        if self.designated_mask().is_some() {
            return Ok(keccak256(bincode::serialize(&(
                "interfold/synchronized/C6/local/v2",
                self,
                owner,
                self.attempt,
            ))?));
        }
        Ok(keccak256(bincode::serialize(&(
            "interfold/synchronized/C6/local/v1",
            self,
            owner,
        ))?))
    }

    pub fn e3_id(&self) -> &E3id {
        &self.e3_id
    }

    pub fn profile(&self) -> BfvProfile {
        self.profile
    }

    pub fn committee(&self) -> CiphernodesCommitteeSize {
        self.committee
    }

    pub fn designated(&self) -> &[u32] {
        &self.selected
    }

    pub fn attempt(&self) -> DecryptionAttempt {
        self.attempt
    }

    pub fn designated_mask(&self) -> Option<u64> {
        self.profile
            .supports_replacement(self.committee)
            .then_some(self.attempt.designated)
    }

    fn for_attempt(mut self, attempt: DecryptionAttempt) -> Self {
        self.attempt = attempt;
        self.selected = self
            .authority
            .party_ids
            .iter()
            .enumerate()
            .filter_map(|(i, &id)| (attempt.designated & (1 << i) != 0).then_some(id))
            .collect();
        self
    }

    pub fn roster_position(&self, party: u32) -> Result<usize> {
        self.authority
            .party_ids
            .binary_search(&party)
            .map_err(|_| anyhow::anyhow!("party is outside the confirmed roster"))
    }

    pub fn designated_position(&self, party: u32) -> Result<usize> {
        let row = self.roster_position(party)?;
        ensure!(
            self.attempt.designated & (1 << row) != 0,
            "party is not a designated decryptor"
        );
        Ok(row)
    }

    pub fn signer(&self, party: u32) -> Result<Address> {
        Ok(self.owners[self.designated_position(party)?])
    }

    pub fn roster_signer(&self, party: u32) -> Result<Address> {
        Ok(self.owners[self.roster_position(party)?])
    }

    pub fn ciphertext_hash(&self) -> B256 {
        self.ciphertext_hash
    }

    pub fn matches_setup(&self, authority: &SynchronizedDkgAuthority) -> bool {
        authority == &self.authority
    }

    pub fn authority(&self) -> &SynchronizedDkgAuthority {
        &self.authority
    }

    pub fn setup_binding(&self) -> [u128; 2] {
        let binding =
            e3_committee_hash::split_decryption_domain(self.authority.setup_binding.into());
        [binding.hi, binding.lo]
    }

    pub fn domain(&self) -> [u128; 2] {
        self.domain
    }

    pub fn ciphertext_commitment(&self) -> [u8; 32] {
        self.ciphertext_commitment
    }

    pub fn check_ciphertext(&self, bytes: &[u8]) -> Result<()> {
        ensure!(
            keccak256(bytes) == self.ciphertext_hash,
            "ciphertext differs from confirmed publication"
        );
        Ok(())
    }

    /// The original derivation checked the level, both polynomials and c0. Rechecking their
    /// exact byte hash and current chain projection does not need another polynomial opening.
    pub fn check_current(&self, keys: &CanonicalPublicKeys, ciphertext: &ArcBytes) -> Result<()> {
        let current = keys.synchronized_decryption_definition(
            &self.e3_id,
            self.profile,
            std::slice::from_ref(ciphertext),
        )?;
        ensure!(
            current.as_ref() == Some(self),
            "synchronized decryption authority is no longer current"
        );
        Ok(())
    }

    /// Previously authorized sets may still finish. This check never authorizes a new allocation.
    pub fn check_authorized(
        &self,
        keys: &CanonicalPublicKeys,
        ciphertext: &ArcBytes,
    ) -> Result<()> {
        self.check_ciphertext(ciphertext)?;
        let plan = keys.synchronized_plan_for_mask(
            &self.e3_id,
            self.profile,
            ciphertext,
            self.designated_mask(),
        )?;
        ensure!(
            plan.as_ref() == Some(self),
            "synchronized attempt is no longer authorized"
        );
        Ok(())
    }

    /// Compare a decoded C6 row with the independently selected chain facts.
    pub fn matches_c6(
        &self,
        party: u32,
        signals: &e3_zk_config::synchronized::public_signals::PublicSignals,
    ) -> bool {
        let Ok(row) = self.designated_position(party) else {
            return false;
        };
        signals.binding() == Some(self.setup_binding())
            && signals.designated_mask() == self.designated_mask()
            && signals.party_id() == Some(party)
            && signals.dealers().as_deref() == Some(&self.authority.party_ids)
            && signals.decryption_domain() == Some(self.domain)
            && signals.ciphertext_commitment() == Some(self.ciphertext_commitment)
            && signals.c0_commitment() == Some(self.c0_commitment)
            && signals.sk_commitment() == Some(self.authority.sk_agg_commits[row])
            && signals.key_bundle() == Some(self.authority.key_bundle_commits[row])
    }
}

#[cfg(test)]
mod binding_tests {
    use super::*;
    use alloy::signers::local::PrivateKeySigner;
    use e3_events::{DecryptionStatement, DeliveryPhase, SynchronizedDecryptionMessage};

    #[test]
    fn every_advance_excludes_an_owner_forever_and_consumes_one_attempt() {
        for size in CiphernodesCommitteeSize::ALL {
            let shape = size.values();
            let mut parent = DecryptionAttempt::initial(size);
            let mut seen = std::collections::BTreeSet::from([parent.designated]);
            for k in 1..=shape.h - shape.threshold {
                let removed = 1 << (k - 1);
                let next = DecryptionAttempt {
                    number: k as u32,
                    activated_at: k as u64,
                    designated: parent.designated << 1,
                    eligible: parent.eligible & !removed,
                };
                assert!(parent.validate_successor(size, 0, next).is_err());
                assert!(parent
                    .validate_successor(
                        size,
                        removed,
                        DecryptionAttempt {
                            designated: parent.designated,
                            ..next
                        }
                    )
                    .is_err());
                if k == shape.h - shape.threshold {
                    assert!(parent.validate_successor(size, removed, next).is_err());
                    break;
                }
                parent.validate_successor(size, removed, next).unwrap();
                assert!(seen.insert(next.designated));
                parent = next;
            }
            assert_eq!(seen.len(), shape.h - shape.threshold);
        }
    }

    fn fixed_plan() -> SynchronizedDecryptionPlan {
        SynchronizedDecryptionPlan {
            e3_id: E3id::new("7", 31337),
            profile: BfvProfile::SyncDecInsecure64,
            committee: CiphernodesCommitteeSize::Minimum,
            authority: SynchronizedDkgAuthority {
                version: 1,
                context: e3_events::SynchronizedDkgContext {
                    registry: Address::repeat_byte(1),
                    verifying_contract: Address::repeat_byte(2),
                    crypto_config_id: [3; 32],
                },
                setup_binding: [4; 32],
                dealer_batch: [5; 32],
                party_ids: vec![0, 2],
                threshold_pk_commits: vec![[6; 32], [7; 32]],
                sk_agg_commits: vec![[8; 32], [9; 32]],
                key_bundle_commits: vec![[10; 32], [11; 32]],
            },
            owners: vec![Address::repeat_byte(12), Address::repeat_byte(13)],
            ciphertext_hash: B256::repeat_byte(14),
            ciphertext_commitment: [15; 32],
            c0_commitment: [16; 32],
            domain: [17, 18],
            attempt: DecryptionAttempt::initial(CiphernodesCommitteeSize::Minimum),
            selected: vec![0, 2],
        }
    }

    #[test]
    fn non_prefix_owner_v1_checkpoint_binding() -> Result<()> {
        let mut plan = fixed_plan();
        let binding = plan.local_contribution_binding_v1(2)?;
        assert_eq!(
            binding,
            alloy::primitives::b256!(
                "a33af4df180d615eebbc46c965edcd07872d8d1ebc2974da896e31e7234c8d74"
            )
        );
        plan.authority.context.crypto_config_id[0] ^= 1;
        assert_ne!(plan.local_contribution_binding_v1(2)?, binding);
        Ok(())
    }

    #[test]
    fn synchronized_collectors_reconcile_selective_delivery_before_advancing() -> Result<()> {
        for size in [
            CiphernodesCommitteeSize::Small,
            CiphernodesCommitteeSize::Medium,
        ] {
            let mut plan = fixed_plan();
            plan.committee = size;
            plan.profile = BfvProfile::SyncDecX3Insecure64;
            let shape = size.values();
            let signers: Vec<_> = (0..shape.h).map(|_| PrivateKeySigner::random()).collect();
            plan.owners = signers.iter().map(|s| s.address()).collect();
            plan.authority.party_ids = (1..=shape.h as u32).collect();
            let plan = plan.for_attempt(DecryptionAttempt::initial(size));
            let timing = FailoverTiming {
                opened_at: 10,
                deadline: 1000,
                commitment_window: 20,
                proof_window: 60,
                ready_ttl: 30,
                proposer_stagger: 2,
                completion_reserve: 90,
            };
            let sign = |i: usize, statement| {
                plan.vote(plan.authority.party_ids[i], statement).sign(
                    plan.authority.context.registry,
                    plan.scope(),
                    &signers[i],
                )
            };
            let active = plan.attempt.eligible;
            let mut a = AttemptDelivery::default();
            let mut b = AttemptDelivery::default();
            let headers = (0..=shape.threshold)
                .map(|i| sign(i, DecryptionStatement::Commitment([i as u8; 32])))
                .collect::<Result<Vec<_>>>()?;
            let verify = |d: &mut AttemptDelivery, i: usize| {
                d.record_verified(&plan, plan.designated()[i], [i as u8; 32])
            };
            // A missed the last header. B saw it and verified all bundles except the first.
            let last = shape.threshold;
            for (i, header) in headers.iter().enumerate() {
                b.observe(&plan, header)?;
                if i != 0 {
                    verify(&mut b, i)?;
                }
                if i != last {
                    a.observe(&plan, header)?;
                    if i != 0 {
                        verify(&mut a, i)?;
                    }
                }
            }
            assert!(a.ready(&plan, timing, 30, active).is_none());
            assert!(b.ready(&plan, timing, 90, active).is_none());
            let missed_header = a.ready(&plan, timing, 91, active).unwrap();
            let missed_proof = b.ready(&plan, timing, 91, active).unwrap();
            assert_eq!(
                (missed_header.phase, missed_header.removed),
                (DeliveryPhase::Commitment, 1 << last)
            );
            assert_eq!(
                (missed_proof.phase, missed_proof.removed),
                (DeliveryPhase::Proof, 1)
            );
            let ready = |i, r| sign(i, DecryptionStatement::Ready(r));
            // A signer can narrow its missing set several times within one expiry
            // interval. The collector can still need that signer's first vote.
            let mut lagging = AttemptDelivery::default();
            for h in &headers[3..] {
                lagging.observe(&plan, h)?;
            }
            let vote = lagging.ready(&plan, timing, 31, active).unwrap();
            for i in 3..=last + 3 {
                lagging.observe(&plan, &ready(i, vote)?)?;
            }
            for removed in [0b110, 0b100] {
                lagging.observe(
                    &plan,
                    &ready(3, e3_events::DecryptionReady { removed, ..vote })?,
                )?;
            }
            assert!(
                lagging
                    .certificate(&plan, timing, 31, active, plan.designated()[3])
                    .is_some(),
                "dropped an unexpired matching READY after two repairs"
            );
            let early = ready(1, missed_header)?;
            b.observe(&plan, &early)?;
            assert_eq!(b.repairs(), vec![(headers[last].clone(), false)]);
            a.observe(&plan, &b.repairs()[0].0)?;
            let missing_two = a.ready(&plan, timing, 91, active).unwrap();
            assert_eq!(missing_two.removed, 1 | (1 << last));
            b.observe(&plan, &ready(1, missing_two)?)?;
            assert_eq!(b.repairs(), vec![(headers[last].clone(), true)]);
            // Only a matching verified body narrows the proof timeout.
            assert!(a
                .record_verified(&plan, plan.designated()[last], [0; 32])
                .is_err());
            verify(&mut a, last)?;
            assert_eq!(a.ready(&plan, timing, 91, active), Some(missed_proof));
            for i in 2..=last + 1 {
                let vote = ready(i, missed_proof)?;
                a.observe(&plan, &vote)?;
                b.observe(&plan, &vote)?;
            }
            let propose = |d: &AttemptDelivery, now, eligible| {
                d.certificate(&plan, timing, now, eligible, plan.designated()[1])
            };
            assert!(
                propose(&b, 91, active).is_none(),
                "mixed phases formed a certificate"
            );
            let final_vote = ready(1, missed_proof)?;
            for d in [&mut a, &mut b] {
                d.observe(&plan, &final_vote)?;
                d.observe(&plan, &early)?;
                d.observe(&plan, &final_vote)?;
                let cert = propose(d, 91, active).unwrap();
                assert_eq!(cert.designated, plan.attempt.designated << 1);
                assert_eq!(cert.signatures.len(), last + 1);
                assert!(propose(d, missed_proof.valid_until, active).is_none());
                assert!(
                    propose(d, 91, active & !4).is_none(),
                    "counted an expelled signer"
                );
                assert!(d.ready(&plan, timing, 830, active).is_none());
                // READY does not bind the proposed set: another eligible spare can replace
                // the expelled signer without collecting the other signatures again.
                d.observe(&plan, &ready(last + 2, missed_proof)?)?;
                assert_eq!(
                    propose(d, 91, active & !4).unwrap().designated,
                    (cert.designated & !4) | (1 << (last + 2))
                );
                verify(d, 0)?;
                assert!(d.complete(&plan) && propose(d, 91, active).is_none());
            }
            let mut conflict = AttemptDelivery::default();
            let other = sign(0, DecryptionStatement::Commitment([17; 32]))?;
            let forged = SynchronizedDecryptionMessage {
                signature: headers[1].signature.clone(),
                ..other.clone()
            };
            assert!(conflict.observe(&plan, &forged).is_err());
            conflict.observe(&plan, &headers[0])?;
            verify(&mut conflict, 0)?;
            assert!(conflict.observe(&plan, &other).is_err());
            assert_eq!(
                conflict.repairs(),
                vec![(headers[0].clone(), false), (other, false)]
            );
            for (i, header) in headers.iter().enumerate().skip(1) {
                conflict.observe(&plan, header)?;
                verify(&mut conflict, i)?;
            }
            assert!(
                !conflict.complete(&plan),
                "equivocation before the last verified row was ignored"
            );
        }
        Ok(())
    }
}

impl CanonicalPublicKeys {
    pub fn remember_synchronized_attempt(
        &self,
        id: &E3id,
        removed: u64,
        next: DecryptionAttempt,
        live: Option<&EventContext<Sequenced>>,
    ) -> Result<()> {
        let mut state = self.0.write().expect("canonical key lock");
        let key = state
            .authority
            .get(id)
            .context("attempt before DKG authority")?;
        let size = key.committee_size;
        ensure!(
            key.params_profile.supports_replacement(size),
            "request has no replacement route"
        );
        let publication = state
            .synchronized_outputs
            .get_mut(id)
            .filter(|p| p.ready && p.output.is_some())
            .context("attempt before ciphertext publication")?;
        ensure!(next.number > 0, "attempt zero is implicit");
        let index = next.number as usize - 1;
        ensure!(
            index <= publication.attempts.len(),
            "missing attempt predecessor"
        );
        let parent = if index == 0 {
            DecryptionAttempt::initial(size)
        } else {
            publication.attempts[index - 1]
        };
        parent.validate_successor(size, removed, next)?;
        if let Some(old) = publication.attempts.get(index) {
            ensure!(*old == next, "conflicting confirmed decryption attempt");
            return Ok(());
        }
        publication.attempts.push(next);
        publication.live_attempt = live.cloned().map(|ec| (next.number, ec));
        Ok(())
    }

    pub fn live_synchronized_attempt(&self, id: &E3id) -> Option<(u32, EventContext<Sequenced>)> {
        self.0
            .read()
            .expect("canonical key lock")
            .synchronized_outputs
            .get(id)?
            .live_attempt
            .clone()
    }

    /// Once the opening is known, a rejected signature must not move the verification
    /// barrier. Earlier rows and authenticated future attempts still need journal replay.
    pub fn is_synchronized_candidate(&self, id: &E3id, data: &Data) -> bool {
        let (plan, attempt) = {
            let state = self.0.read().expect("canonical key lock");
            let Some(p) = state.synchronized_outputs.get(id) else {
                return true;
            };
            let Some(plan) = p.plan.get() else {
                return true;
            };
            let Data::SynchronizedDecryptionMessage(message) = data else {
                return plan.designated_mask().is_none();
            };
            if plan.designated_mask().is_none() {
                return false;
            }
            if let Some(delivery) = p.delivery.get(&message.vote.attempt) {
                let Ok(position) = plan.roster_position(message.vote.party_id) else {
                    return false;
                };
                if delivery.already_observed(position, message) {
                    return false;
                }
            }
            let attempt = match message.vote.attempt {
                0 => Some(plan.attempt()),
                n => p.attempts.get(n as usize - 1).copied(),
            };
            (plan.clone(), attempt)
        };
        let Data::SynchronizedDecryptionMessage(message) = data else {
            return false;
        };
        if let Some(attempt) = attempt {
            return plan.for_attempt(attempt).authenticate_vote(message).is_ok();
        }
        plan.roster_signer(message.vote.party_id)
            .is_ok_and(|owner| {
                message
                    .recover(plan.authority().context.registry, plan.scope())
                    .is_ok_and(|signer| signer == owner)
            })
    }

    /// READY votes need scanning for repairs and certificates. They cannot change
    /// which owners have delivered a commitment or proof.
    pub fn note_synchronized_message(&self, id: &E3id, seq: u64, data: &Data) {
        if !self.is_synchronized_candidate(id, data) {
            return;
        }
        let contribution = match data {
            Data::SynchronizedDecryptionMessage(message) => {
                matches!(message.vote.statement, DecryptionStatement::Commitment(_))
            }
            _ => true,
        };
        self.extend_candidate_range(id, seq, contribution);
    }

    /// Early journal bounds have no payload classification. Check the whole range.
    pub fn note_synchronized_candidate(&self, id: &E3id, seq: u64) {
        self.extend_candidate_range(id, seq, true);
    }

    fn extend_candidate_range(&self, id: &E3id, seq: u64, contribution: bool) {
        let mut keys = self.0.write().expect("canonical key lock");
        let p = keys.synchronized_outputs.entry(id.clone()).or_default();
        let (first, last) = p.candidates.get_or_insert((seq, seq));
        *first = (*first).min(seq);
        *last = (*last).max(seq);
        if contribution {
            p.contributions_through = p.contributions_through.max(seq);
        }
    }

    pub fn synchronized_candidates(&self, id: &E3id) -> Option<(u64, u64)> {
        self.0
            .read()
            .expect("canonical key lock")
            .synchronized_outputs
            .get(id)?
            .candidates
    }

    /// Keep one opening for both actors and the writer, including when the original delivery
    /// precedes CiphertextReady or falls before the snapshot cursor. Never replace its cause.
    pub fn remember_synchronized_opening(
        &self,
        id: &E3id,
        bytes: &[ArcBytes],
        ec: &EventContext<Sequenced>,
        live: bool,
    ) -> Result<()> {
        let mut keys = self.0.write().expect("canonical key lock");
        let Some(p) = keys.synchronized_outputs.get_mut(id) else {
            return Ok(());
        };
        let Some((hash, _)) = p.output else {
            return Ok(());
        };
        let [ct] = bytes else {
            anyhow::bail!("expected one ciphertext opening")
        };
        ensure!(
            keccak256(&ct[..]) == hash,
            "opening differs from confirmed ciphertext"
        );
        if p.bytes.is_none() {
            p.bytes = Some((ct.clone(), ec.clone()));
            p.observed_live = live;
        }
        Ok(())
    }

    pub fn synchronized_opening(&self, id: &E3id) -> Option<(ArcBytes, EventContext<Sequenced>)> {
        self.0
            .read()
            .expect("canonical key lock")
            .synchronized_outputs
            .get(id)
            .filter(|p| p.ready)?
            .bytes
            .clone()
    }

    pub fn first_live_opening(&self, id: &E3id) -> Option<EventContext<Sequenced>> {
        self.0
            .read()
            .expect("canonical key lock")
            .synchronized_outputs
            .get(id)
            .filter(|p| p.observed_live)?
            .bytes
            .as_ref()
            .map(|(_, ec)| ec.clone())
    }
    /// A replacement actor in this boot must not mint another first authorization. Recovery
    /// restores the opening but never this capability, even if private storage is empty.
    pub fn take_first_reservation(&self, plan: &SynchronizedDecryptionPlan, owner: u32) -> bool {
        let mut keys = self.0.write().expect("canonical key lock");
        keys.synchronized_outputs
            .get_mut(plan.e3_id())
            .is_some_and(|p| {
                p.ready
                    && p.attempts
                        .last()
                        .copied()
                        .unwrap_or_else(|| DecryptionAttempt::initial(plan.committee))
                        == plan.attempt
                    && if plan.attempt.number == 0 {
                        p.observed_live
                    } else {
                        p.live_attempt
                            .as_ref()
                            .is_some_and(|(k, _)| *k == plan.attempt.number)
                    }
                    && plan.designated().contains(&owner)
                    && p.output == Some((plan.ciphertext_hash, plan.ciphertext_commitment))
                    && p.reservations.insert((plan.attempt.number, owner))
            })
    }
    /// Projection input only. Local DA hydration supplies bytes, never either binding.
    pub fn remember_synchronized_output(
        &self,
        id: &E3id,
        hash: B256,
        commitment: [u8; 32],
    ) -> Result<()> {
        let mut keys = self.0.write().expect("canonical key lock");
        let publication = keys.synchronized_outputs.entry(id.clone()).or_default();
        ensure!(
            publication
                .output
                .is_none_or(|old| old == (hash, commitment)),
            "confirmed synchronized ciphertext changed"
        );
        publication.output = Some((hash, commitment));
        Ok(())
    }

    pub fn remember_synchronized_ciphertext_ready(&self, id: &E3id) {
        self.0
            .write()
            .expect("canonical key lock")
            .synchronized_outputs
            .entry(id.clone())
            .or_default()
            .ready = true;
    }

    pub fn retire_synchronized_output(&self, id: &E3id) {
        self.0
            .write()
            .expect("canonical key lock")
            .synchronized_outputs
            .remove(id);
    }

    /// Below admission: this does not enable a profile, schedule effects or certify a deadline.
    /// Missing confirmed facts defer; a mismatched candidate is an error and reserves no slot.
    pub fn synchronized_decryption_definition(
        &self,
        id: &E3id,
        profile: BfvProfile,
        ciphertexts: &[ArcBytes],
    ) -> Result<Option<SynchronizedDecryptionPlan>> {
        ensure!(
            profile.protocol() == e3_fhe_params::BfvDecryptionProtocol::Synchronized,
            "no synchronized registry route for profile"
        );
        let [bytes] = ciphertexts else {
            anyhow::bail!("expected exactly one synchronized ciphertext")
        };
        let (key, (hash, commitment), cached, attempt) = {
            let keys = self.0.read().expect("canonical key lock");
            let Some(key) = keys.authority.get(id) else {
                return Ok(None);
            };
            ensure!(key.params_profile == profile, "request profile mismatch");
            let Some(publication) = keys.synchronized_outputs.get(id).filter(|p| p.ready) else {
                return Ok(None);
            };
            let Some(output) = publication.output else {
                return Ok(None);
            };
            (
                key.clone(),
                output,
                publication.plan.clone(),
                publication.attempts.last().copied(),
            )
        };
        let CanonicalDkgAnchors::Synchronized(a) = &key.dkg_anchors else {
            anyhow::bail!("expected synchronized DKG authority")
        };
        ensure!(
            keccak256(&bytes[..]) == hash,
            "ciphertext differs from confirmed publication"
        );
        if let Some(plan) = cached.get() {
            return Ok(Some(
                plan.clone().for_attempt(attempt.unwrap_or(plan.attempt)),
            ));
        }
        let params = BfvParamSet::from(profile.threshold_preset()).build_arc();
        let c0_commitment =
            e3_bfv_client::client::validate_synchronized_ciphertext(bytes, &params, commitment)?;
        let domain = decryption_domain_limbs(
            id.chain_id(),
            id.clone().try_into().context("invalid E3 id")?,
            key.domain(key.interfold_address),
            hash,
        );
        let initial = DecryptionAttempt::initial(key.committee_size);
        Ok(Some(
            cached
                .get_or_init(|| SynchronizedDecryptionPlan {
                    e3_id: id.clone(),
                    profile,
                    committee: key.committee_size,
                    authority: a.clone(),
                    owners: key.honest_committee,
                    ciphertext_hash: hash,
                    ciphertext_commitment: commitment,
                    c0_commitment,
                    domain: [domain.hi, domain.lo],
                    attempt: initial,
                    selected: a.party_ids[..=key.committee_size.values().threshold].to_vec(),
                })
                .clone()
                .for_attempt(attempt.unwrap_or(initial)),
        ))
    }

    pub fn synchronized_plans(
        &self,
        id: &E3id,
        profile: BfvProfile,
        ct: &ArcBytes,
    ) -> Result<Vec<SynchronizedDecryptionPlan>> {
        let Some(plan) =
            self.synchronized_decryption_definition(id, profile, std::slice::from_ref(ct))?
        else {
            return Ok(Vec::new());
        };
        let state = self.0.read().expect("canonical key lock");
        let Some(publication) = state.synchronized_outputs.get(id).filter(|p| {
            p.ready && p.output == Some((plan.ciphertext_hash, plan.ciphertext_commitment))
        }) else {
            return Ok(Vec::new());
        };
        Ok(std::iter::once(DecryptionAttempt::initial(plan.committee))
            .chain(publication.attempts.iter().copied())
            .map(|a| plan.clone().for_attempt(a))
            .collect())
    }

    pub fn synchronized_plan_for_mask(
        &self,
        id: &E3id,
        profile: BfvProfile,
        ct: &ArcBytes,
        mask: Option<u64>,
    ) -> Result<Option<SynchronizedDecryptionPlan>> {
        Ok(self
            .synchronized_plans(id, profile, ct)?
            .into_iter()
            .find(|p| p.designated_mask() == mask))
    }
}
