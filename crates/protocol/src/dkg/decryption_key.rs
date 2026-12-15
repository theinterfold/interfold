// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! C4: each roster member's decryption key, the sum of the roster dealers' shares for it. Every
//! member checks the roster members' C4 proofs; a roster member sends its keyshare once every
//! other roster member's C4 is checked and more than T roster members hold a valid key. From the
//! C4 cutoff on, more than T valid keys are enough: a C4 that never came, or a check that did not
//! finish, no longer holds the keyshare, which every key aggregator needs.
//! Members outside the roster only check: decryption admits roster members alone, and the key
//! aggregates roster keyshares alone. In a synchronized E3 every member makes its C4, which its
//! recipient join needs, but only roster members send theirs and check the others'.

use super::{
    aggregation::PUBLIC_KEY_BUDGET, DealerC2, DecryptionKeyMessage, Dkg, DkgFailure, DkgMessage,
    DkgSignature, DkgWork, KeyshareMessage, OwnDecryptionKey, Phase,
};
use crate::{
    node::{Effect, Noted},
    proof::{ProofType, SignedProof, ZkProof},
    E3Id, UnixSecs,
};
use alloy_primitives::{Address, Bytes};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, iter};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct DecryptionKeys {
    /// The first signed C4 proofs of each member. Before the roster is known every member's are
    /// kept; afterwards only roster members' count.
    pub(super) received: BTreeMap<Address, DecryptionKeyMessage>,
    /// Each roster member's C4 verdict.
    checked: BTreeMap<Address, bool>,
    /// The roster dealers' C2 proofs, which every C4 binds; fixed with the roster.
    c2: BTreeMap<Address, DealerC2>,
    /// The C4 cutoff passed: a keyshare waits for more than T valid keys, not for every verdict.
    pub(super) cutoff_passed: bool,
}

/// What the DKG keeps after the C4 cutoff: one key aggregator's budget, and ten minutes for the
/// keyshares' gossip and the key's publication.
const AFTER_C4_CUTOFF: UnixSecs = PUBLIC_KEY_BUDGET + 10 * 60;

impl DecryptionKeyMessage {
    /// Every proof the member signed, with the type it signed it as.
    pub(super) fn signed_proofs(&self) -> impl Iterator<Item = (ProofType, &SignedProof)> {
        iter::once((ProofType::C4aSkShareDecryption, &self.c4a)).chain(
            self.c4b
                .iter()
                .map(|proof| (ProofType::C4bESmShareDecryption, proof)),
        )
    }

    fn is_signed_by(&self, member: Address, e3: E3Id) -> bool {
        self.signed_proofs()
            .all(|(proof_type, proof)| proof.is_signed_by(member, e3, proof_type))
    }
}

impl OwnDecryptionKey {
    /// Every C4 proof, in [`DkgSignature::DecryptionKeyProofs`] order.
    fn proofs(&self) -> Vec<(ProofType, &ZkProof)> {
        iter::once((ProofType::C4aSkShareDecryption, &self.c4a))
            .chain(
                self.c4b
                    .iter()
                    .map(|proof| (ProofType::C4bESmShareDecryption, proof)),
            )
            .collect()
    }
}

impl Dkg {
    /// From this time a roster member's keyshare no longer waits for every C4 verdict.
    pub(super) fn c4_cutoff(&self) -> UnixSecs {
        self.timing.deadline.saturating_sub(AFTER_C4_CUTOFF)
    }

    pub(super) fn pass_c4_cutoff(&mut self, now: UnixSecs) -> Vec<Effect> {
        if self.decryption_keys.cutoff_passed || now < self.c4_cutoff() {
            return Vec::new();
        }
        self.decryption_keys.cutoff_passed = true;
        self.send_keyshare_if_due()
    }

    /// With the roster accepted, a roster member makes its decryption key, and every member checks
    /// the C4 proofs that roster members already sent.
    pub(super) fn start_decryption_key(&mut self) -> Vec<Effect> {
        let (Some(roster), Phase::Dealt(own, dealt)) = (self.roster_members(), &self.phase) else {
            return Vec::new();
        };
        let (secret, dealt) = (own.secret, dealt.clone());
        self.decryption_keys.c2 = roster
            .iter()
            .filter_map(|member| match *member == self.me {
                true => Some((*member, dealt.c2())),
                false => {
                    let shares = self.shares.received.get(member)?;
                    let c2 = DealerC2 {
                        c2a: shares.c2a.proof.clone(),
                        c2b: shares.c2b.as_ref().map(|c2b| c2b.proof.clone()),
                    };
                    Some((*member, c2))
                }
            })
            .collect();
        let in_roster = roster.contains(&self.me);
        let synchronized = self.synchronized.is_some();
        let shares: BTreeMap<Address, _> = roster
            .iter()
            .filter(|member| **member != self.me)
            .filter_map(|member| Some((*member, self.shares.received.get(member)?.shares)))
            .collect();
        // A synchronized member outside the roster makes its C4 only with every roster dealer's
        // shares; one without them cannot join.
        let complete = shares.len() == roster.len();
        let mut effects = Vec::new();
        if in_roster || (synchronized && complete) {
            // A synchronized member's C4 also opens the keys it dealt itself.
            let mut c2 = self.decryption_keys.c2.clone();
            c2.entry(self.me).or_insert_with(|| dealt.c2());
            effects.push(self.run(DkgWork::MakeDecryptionKey {
                member: self.me,
                committee: self.members.clone(),
                roster: roster.clone(),
                secret,
                own_share: dealt.own_share,
                shares,
                c2,
            }));
            self.phase = Phase::MakingDecryptionKey(dealt);
        } else {
            self.phase = Phase::Observing;
        }
        let me = self.me;
        self.decryption_keys
            .received
            .retain(|member, _| *member != me && roster.contains(member));
        if synchronized && !in_roster {
            return effects;
        }
        effects.extend(
            self.decryption_keys
                .received
                .iter()
                .map(|(member, message)| self.check_decryption_key(*member, message)),
        );
        effects
    }

    pub(super) fn admits_decryption_key(
        &self,
        member: Address,
        message: &DecryptionKeyMessage,
    ) -> bool {
        let in_roster = self
            .roster_members()
            .is_none_or(|roster| roster.contains(&member));
        in_roster
            && member != self.me
            && self.is_member(member)
            && !self.decryption_keys.received.contains_key(&member)
            && message.is_signed_by(member, self.e3)
    }

    pub(super) fn receive_decryption_key(
        &mut self,
        member: Address,
        message: DecryptionKeyMessage,
    ) -> Vec<Effect> {
        let checks = self
            .roster_members()
            .is_some_and(|roster| self.synchronized.is_none() || roster.contains(&self.me));
        let check = checks.then(|| self.check_decryption_key(member, &message));
        self.decryption_keys.received.insert(member, message);
        check.into_iter().collect()
    }

    pub(super) fn decryption_key_made(&mut self, made: OwnDecryptionKey) -> Vec<Effect> {
        // A repeated job's second key is never used: this node proves one decryption key.
        let Phase::MakingDecryptionKey(dealt) = &self.phase else {
            return Vec::new();
        };
        let hashes = made
            .proofs()
            .into_iter()
            .map(|(proof_type, proof)| proof.payload_signing_hash(self.e3, proof_type))
            .collect();
        self.phase = Phase::SigningDecryptionKey(dealt.clone(), Box::new(made));
        vec![self.sign(DkgSignature::DecryptionKeyProofs, hashes)]
    }

    pub(super) fn decryption_key_signed(&mut self, signatures: Vec<Bytes>) -> Vec<Effect> {
        let Phase::SigningDecryptionKey(dealt, made) = &self.phase else {
            return Vec::new();
        };
        let proofs = made.proofs();
        if signatures.len() != proofs.len() {
            return Vec::new();
        }
        let mut signed = proofs
            .into_iter()
            .zip(signatures)
            .map(|((_, proof), signature)| SignedProof {
                proof: proof.clone(),
                signature,
            });
        let Some(c4a) = signed.next() else {
            return Vec::new();
        };
        let message = DecryptionKeyMessage {
            c4a,
            c4b: signed.collect(),
        };
        let (dealt, made) = (dealt.clone(), made.clone());
        self.sealed_key = Some(made.key);
        self.own_decryption_key_proved(made.c4a.clone());
        let in_roster = self
            .roster_members()
            .is_some_and(|roster| roster.contains(&self.me));
        if !in_roster {
            self.phase = Phase::Observing;
            return Vec::new();
        }
        let fold = dealt.proofs(&made).filter(|_| self.synchronized.is_none());
        self.phase = Phase::DecryptionKeySent(dealt);
        let mut effects = vec![self.gossip(DkgMessage::DecryptionKey(message))];
        effects.extend(fold.map(|proofs| self.start_fold(proofs)));
        effects.extend(self.send_keyshare_if_due());
        effects
    }

    pub(super) fn decryption_key_checked(&mut self, member: Address, valid: bool) -> Vec<Effect> {
        if !self.decryption_keys.received.contains_key(&member)
            || self.decryption_keys.checked.contains_key(&member)
        {
            return Vec::new();
        }
        self.decryption_keys.checked.insert(member, valid);
        self.send_keyshare_if_due()
    }

    fn send_keyshare_if_due(&mut self) -> Vec<Effect> {
        let (Some(roster), Phase::DecryptionKeySent(dealt)) = (self.roster_members(), &self.phase)
        else {
            return Vec::new();
        };
        let verdict = |member: &Address| self.decryption_keys.checked.get(member).copied();
        let others = roster.iter().filter(|member| **member != self.me);
        let valid = 1 + others
            .clone()
            .filter(|member| verdict(member) == Some(true))
            .count();
        let out: Vec<Address> = others
            .filter(|member| verdict(member).is_none())
            .copied()
            .collect();
        let decided = out.is_empty() || (self.decryption_keys.cutoff_passed && valid > self.t());
        if !decided {
            return Vec::new();
        }
        if valid <= self.t() {
            let invalid: Vec<Address> = roster
                .iter()
                .filter(|member| {
                    **member != self.me && self.decryption_keys.checked.get(*member) != Some(&true)
                })
                .copied()
                .collect();
            return vec![self.fail(DkgFailure::TooFewValidDecryptionKeys, invalid)];
        }
        let message = KeyshareMessage {
            pk_share: dealt.pk_share,
            c1: dealt.c1.clone(),
        };
        self.phase = Phase::KeyshareSent;
        self.record_keyshare(self.me, message.clone());
        let mut effects = Vec::new();
        if !out.is_empty() {
            let (unfinished, missing) = out
                .into_iter()
                .partition(|member| self.decryption_keys.received.contains_key(member));
            effects.push(self.note(Noted::KeyshareAtC4Cutoff {
                missing,
                unfinished,
            }));
        }
        effects.push(self.gossip(DkgMessage::Keyshare(message)));
        effects
    }

    fn check_decryption_key(&self, member: Address, message: &DecryptionKeyMessage) -> Effect {
        self.run(DkgWork::CheckDecryptionKey {
            member,
            committee: self.members.clone(),
            roster: self.roster_members().unwrap_or_default(),
            c2: self.decryption_keys.c2.clone(),
            message: Box::new(message.clone()),
        })
    }
}
