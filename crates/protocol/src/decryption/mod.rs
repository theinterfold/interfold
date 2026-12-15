// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! Threshold decryption of an E3's ciphertext (C6, C7). Every member fetches the ciphertext's
//! bytes from where the chain says they are. The contributors decrypt with their sealed decryption
//! keys: any roster member of a secret-shared key, and exactly the designated owners S (the first
//! T+1 of the roster) of a synchronized one. Every member keeps the contributors' shares, so any
//! member can take over as the plaintext aggregator: once T+1 shares are here it checks them,
//! combines exactly T+1 valid ones into the plaintext (C7), and asks the chain writer to publish
//! it. An aggregator that has started combining finishes; the chain accepts one plaintext. No
//! decryption step follows the decryption deadline.

mod domain;
#[cfg(test)]
mod tests;

pub use domain::{committee_hash, decryption_domain, setup_binding};

use crate::{
    accusation::Verdict,
    dkg::{KeyAnchor, KeyAnchors, SynchronizedAuthority},
    failover::Failover,
    node::{
        Body, CryptoParams, DataRef, Effect, Fetch, Job, PeerMessage, Protocol, Purpose, Signing,
        Submission, Transaction, Work,
    },
    proof::{ProofType, SignedProof, ZkProof},
    BlobRef, E3Id, SealedRef, UnixSecs,
};
use alloy_primitives::{Address, Bytes, B256};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// The plaintext aggregator's budget, from when T+1 roster members' shares are here.
const PLAINTEXT_BUDGET: UnixSecs = 10 * 60;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DecryptionMessage {
    /// A roster member's decryption share of each ciphertext, each with its C6 proof.
    Shares(SharesMessage),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharesMessage {
    pub shares: Vec<BlobRef>,
    pub c6: Vec<SignedProof>,
}

impl DecryptionMessage {
    pub(crate) fn blobs(&self) -> Vec<BlobRef> {
        let Self::Shares(message) = self;
        let proofs = message.c6.iter().map(|signed| signed.proof.data);
        message.shares.iter().copied().chain(proofs).collect()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DecryptionWork {
    /// Whether the ciphertext a synchronized decryption takes is the one the chain committed to,
    /// and one C6 can decrypt: two level-zero components under `commitment`.
    CheckCiphertext {
        ciphertext: BlobRef,
        commitment: B256,
    },
    /// This node's decryption share of each ciphertext, made with its sealed decryption key, and
    /// a C6 proof of each under `plan`.
    MakeShares {
        key: SealedRef,
        ciphertext: BlobRef,
        plan: Plan,
    },
    /// Check a contributor's shares against their C6 proofs, the ciphertext, `plan`, and the
    /// member's key commitments that the chain recorded.
    CheckShares {
        member: Address,
        committee: Vec<Address>,
        ciphertext: BlobRef,
        plan: Plan,
        anchor: Option<KeyAnchor>,
        message: Box<SharesMessage>,
    },
    /// Combine exactly T+1 contributors' shares into the plaintext, with its C7 and final proofs.
    AggregatePlaintext {
        committee: Vec<Address>,
        ciphertext: BlobRef,
        plan: Plan,
        shares: BTreeMap<Address, SharesMessage>,
    },
}

impl DecryptionWork {
    pub fn plan(&self) -> Option<&Plan> {
        match self {
            Self::CheckCiphertext { .. } => None,
            Self::MakeShares { plan, .. }
            | Self::CheckShares { plan, .. }
            | Self::AggregatePlaintext { plan, .. } => Some(plan),
        }
    }
}

/// What every decryption job of an E3 works under, fixed before any share is made.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Plan {
    /// Any T+1 roster members' shares, under the decryption domain.
    SecretShared { domain: B256 },
    /// Exactly the designated owners' shares, under the confirmed authority and ciphertext.
    Synchronized(Box<SynchronizedPlan>),
}

impl Plan {
    pub fn protocol(&self) -> Protocol {
        match self {
            Self::SecretShared { .. } => Protocol::SecretShared,
            Self::Synchronized(_) => Protocol::Synchronized,
        }
    }
}

/// A synchronized decryption's plan: the key's confirmed authority, whose first T+1 roster slots
/// are the designated owners, the decryption domain, and the ciphertext's commitment and its
/// first component's.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SynchronizedPlan {
    pub authority: SynchronizedAuthority,
    pub domain: B256,
    pub ciphertext_commitment: B256,
    pub c0_commitment: B256,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DecryptionWorkResult {
    /// The first component's commitment, unless the ciphertext is not the committed one.
    CiphertextChecked {
        c0_commitment: Option<B256>,
    },
    SharesMade(OwnShares),
    SharesChecked {
        member: Address,
        verdict: Verdict,
    },
    PlaintextMade(PlaintextPublication),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnShares {
    pub shares: Vec<BlobRef>,
    pub c6: Vec<ZkProof>,
}

/// What `publishPlaintextOutput` needs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlaintextPublication {
    pub plaintext: BlobRef,
    pub proof: ZkProof,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DecryptionSignature {
    /// One C6 proof per ciphertext, in order.
    ShareProofs,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DecryptionFailure {
    /// Fewer than T+1 contributors can still give a valid share.
    TooFewShares,
    /// The decryption deadline passed.
    DeadlinePassed,
    /// The ciphertext is not one the synchronized key can decrypt under its commitment.
    InvalidCiphertext,
}

/// What decryption takes over from the DKG once the chain published the key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Handover {
    pub(crate) roster: Vec<Address>,
    /// A roster member's sealed decryption key, if the key was published as this node's DKG made
    /// it; none outside the roster.
    pub(crate) key: Option<SealedRef>,
    /// The members the chain expelled since it finalized the committee.
    pub(crate) expelled: BTreeSet<Address>,
    /// Members that H members found sending a failing proof, who aggregate no phase.
    pub(crate) convicted: BTreeSet<Address>,
}

/// The key the chain published, as the registry recorded it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PublishedKey {
    pub(crate) interfold: Address,
    /// The registry's committee, in its order.
    pub(crate) committee: Vec<Address>,
    pub(crate) commitment: B256,
    pub(crate) anchors: KeyAnchors,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Ciphertext {
    /// The bytes, once fetched.
    blob: Option<BlobRef>,
    domain: B256,
    /// The commitment the chain logged with the bytes' hash.
    commitment: B256,
    /// For a synchronized key, the first component's commitment once the bytes are checked.
    c0_commitment: Option<B256>,
    deadline: UnixSecs,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Own {
    Waiting,
    Making,
    Signing(OwnShares),
    Sent,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Aggregation {
    /// Not this node's work, or not yet.
    Idle,
    /// The members whose shares this node is checking or has checked, with each verdict so far.
    Checking {
        dispatched: BTreeSet<Address>,
        verdicts: BTreeMap<Address, bool>,
    },
    Combining,
    Submitted,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decryption {
    e3: E3Id,
    me: Address,
    members: Vec<Address>,
    params: CryptoParams,
    roster: Vec<Address>,
    key: Option<SealedRef>,
    published: PublishedKey,
    expelled: BTreeSet<Address>,
    ciphertext: Option<Ciphertext>,
    own: Own,
    /// The first signed shares of each roster member, this node's included.
    shares: BTreeMap<Address, SharesMessage>,
    failover: Failover,
    aggregation: Aggregation,
    failure: Option<DecryptionFailure>,
}

impl Decryption {
    pub(crate) fn new(
        e3: E3Id,
        me: Address,
        members: Vec<Address>,
        params: CryptoParams,
        handover: Handover,
        published: PublishedKey,
    ) -> Self {
        let mut failover = Failover::new(PLAINTEXT_BUDGET);
        for member in handover.convicted {
            failover.convict(member);
        }
        Self {
            e3,
            me,
            members,
            params,
            roster: handover.roster,
            key: handover.key,
            published,
            expelled: handover.expelled,
            ciphertext: None,
            own: Own::Waiting,
            shares: BTreeMap::new(),
            failover,
            aggregation: Aggregation::Idle,
            failure: None,
        }
    }

    pub fn failure(&self) -> Option<DecryptionFailure> {
        self.failure
    }

    pub(crate) fn running(&self) -> bool {
        self.failure.is_none()
    }

    /// The proof that `member` signed and sent this node, for an accusation of it.
    pub(crate) fn signed_proof(
        &self,
        member: Address,
        proof_type: ProofType,
        proof: &ZkProof,
    ) -> Option<SignedProof> {
        if proof_type != ProofType::C6ThresholdShareDecryption {
            return None;
        }
        let shares = self.shares_of(&member)?;
        shares
            .c6
            .iter()
            .find(|signed| signed.proof == *proof)
            .cloned()
    }

    pub fn shares_of(&self, member: &Address) -> Option<&SharesMessage> {
        self.shares.get(member)
    }

    pub(crate) fn ciphertext_ready(
        &mut self,
        data: DataRef,
        commitment: B256,
        deadline: UnixSecs,
    ) -> Vec<Effect> {
        if self.ciphertext.is_some() || self.failure.is_some() {
            return Vec::new();
        }
        let domain = decryption_domain(
            self.e3,
            self.published.interfold,
            committee_hash(&self.published.committee),
            data.hash,
            self.published.commitment,
        );
        self.ciphertext = Some(Ciphertext {
            blob: None,
            domain,
            commitment,
            c0_commitment: None,
            deadline,
        });
        vec![Effect::Fetch(Fetch { e3: self.e3, data })]
    }

    pub(crate) fn ciphertext_fetched(&mut self, now: UnixSecs, blob: BlobRef) -> Vec<Effect> {
        if self.closes(now) {
            return Vec::new();
        }
        let Some(ciphertext) = self.ciphertext.as_mut() else {
            return Vec::new();
        };
        if ciphertext.blob.is_some() {
            return Vec::new();
        }
        ciphertext.blob = Some(blob);
        let commitment = ciphertext.commitment;
        let mut effects = Vec::new();
        if self.published.anchors.protocol() == Protocol::Synchronized {
            effects.push(self.run(DecryptionWork::CheckCiphertext {
                ciphertext: blob,
                commitment,
            }));
        }
        effects.extend(self.advance(now));
        effects
    }

    pub(crate) fn receive(
        &mut self,
        now: UnixSecs,
        sender: Address,
        message: DecryptionMessage,
    ) -> Vec<Effect> {
        if self.closes(now) || !self.admits(sender, &message) {
            return Vec::new();
        }
        let DecryptionMessage::Shares(shares) = message;
        self.shares.insert(sender, shares);
        self.advance(now)
    }

    /// Whether this node takes `message` from `sender` now; it can tell before it fetches any blob
    /// the message names.
    pub(crate) fn admits(&self, sender: Address, message: &DecryptionMessage) -> bool {
        let DecryptionMessage::Shares(shares) = message;
        self.wants(sender)
            && !shares.shares.is_empty()
            && shares.shares.len() == shares.c6.len()
            && shares.c6.iter().all(|proof| {
                proof.is_signed_by(sender, self.e3, ProofType::C6ThresholdShareDecryption)
            })
    }

    /// Whether shares from `sender` still count here, whatever they carry: a contributor's first,
    /// until decryption fails or this node fixes the shares it combines. The chain expelling a
    /// contributor leaves its share good for the plaintext.
    pub(crate) fn wants(&self, sender: Address) -> bool {
        self.failure.is_none()
            && matches!(
                self.aggregation,
                Aggregation::Idle | Aggregation::Checking { .. }
            )
            && sender != self.me
            && self.contributors().contains(&sender)
            && !self.shares.contains_key(&sender)
    }

    pub(crate) fn job_done(&mut self, now: UnixSecs, result: DecryptionWorkResult) -> Vec<Effect> {
        if self.closes(now) {
            return Vec::new();
        }
        let mut effects = match result {
            DecryptionWorkResult::CiphertextChecked { c0_commitment } => {
                self.ciphertext_checked(c0_commitment);
                Vec::new()
            }
            DecryptionWorkResult::SharesMade(made) => self.shares_made(made),
            DecryptionWorkResult::SharesChecked { member, verdict } => {
                if let Aggregation::Checking { verdicts, .. } = &mut self.aggregation {
                    verdicts.entry(member).or_insert(verdict.counts());
                }
                Vec::new()
            }
            DecryptionWorkResult::PlaintextMade(publication) => self.plaintext_made(publication),
        };
        effects.extend(self.advance(now));
        effects
    }

    pub(crate) fn signed(
        &mut self,
        now: UnixSecs,
        purpose: DecryptionSignature,
        signatures: Vec<Bytes>,
    ) -> Vec<Effect> {
        let DecryptionSignature::ShareProofs = purpose;
        if self.closes(now) {
            return Vec::new();
        }
        let Own::Signing(made) = &self.own else {
            return Vec::new();
        };
        if signatures.len() != made.c6.len() {
            return Vec::new();
        }
        let message = SharesMessage {
            shares: made.shares.clone(),
            c6: made
                .c6
                .iter()
                .zip(signatures)
                .map(|(proof, signature)| SignedProof {
                    proof: proof.clone(),
                    signature,
                })
                .collect(),
        };
        self.own = Own::Sent;
        self.shares.insert(self.me, message.clone());
        let mut effects = vec![self.gossip(DecryptionMessage::Shares(message))];
        effects.extend(self.advance(now));
        effects
    }

    pub(crate) fn expel(&mut self, now: UnixSecs, member: Address) -> Vec<Effect> {
        if !self.expelled.insert(member) {
            return Vec::new();
        }
        self.pass_deadlines(now)
    }

    /// H members found `member` sending a failing proof: it aggregates the plaintext no more.
    pub(crate) fn convict(&mut self, now: UnixSecs, member: Address) -> Vec<Effect> {
        if !self.failover.convict(member) {
            return Vec::new();
        }
        self.pass_deadlines(now)
    }

    pub(crate) fn pass_deadlines(&mut self, now: UnixSecs) -> Vec<Effect> {
        if self.ciphertext.is_none() || self.closes(now) {
            return Vec::new();
        }
        if self.aggregation == Aggregation::Idle {
            self.failover
                .pass_deadlines(now, &self.members, &self.expelled);
        }
        self.advance(now)
    }

    /// When the decryption window ends: no decryption effect may leave the node from then on.
    pub(crate) fn window_end(&self) -> Option<UnixSecs> {
        self.ciphertext
            .as_ref()
            .map(|ciphertext| ciphertext.deadline)
    }

    /// The blobs of this node's shares, made or sent, each with the end of the window.
    pub(crate) fn own_share_windows(&self) -> impl Iterator<Item = (B256, UnixSecs)> + '_ {
        let made = match &self.own {
            Own::Signing(made) => Some(&made.shares),
            _ => None,
        };
        let sent = self.shares.get(&self.me).map(|message| &message.shares);
        let deadline = self.window_end();
        deadline.into_iter().flat_map(move |deadline| {
            let blobs = made.into_iter().chain(sent).flatten();
            blobs.map(move |blob| (blob.hash, deadline))
        })
    }

    pub(crate) fn next_deadline(&self) -> Option<UnixSecs> {
        let ciphertext = self
            .ciphertext
            .as_ref()
            .filter(|_| self.failure.is_none())?;
        let failover = match self.aggregation {
            Aggregation::Idle => self.failover.next_deadline(),
            _ => None,
        };
        [failover, Some(ciphertext.deadline)]
            .into_iter()
            .flatten()
            .min()
    }

    /// Whether decryption has ended here, as it does once the deadline passes: no decryption
    /// effect follows the window, whatever input comes after it.
    fn closes(&mut self, now: UnixSecs) -> bool {
        if self.failure.is_none()
            && self
                .ciphertext
                .as_ref()
                .is_some_and(|ciphertext| now >= ciphertext.deadline)
        {
            self.failure = Some(DecryptionFailure::DeadlinePassed);
        }
        self.failure.is_some()
    }

    fn ciphertext_checked(&mut self, c0_commitment: Option<B256>) {
        let Some(ciphertext) = self.ciphertext.as_mut() else {
            return;
        };
        match c0_commitment {
            Some(c0) => {
                ciphertext.c0_commitment.get_or_insert(c0);
            }
            None => self.failure = Some(DecryptionFailure::InvalidCiphertext),
        }
    }

    /// What every job works under, once it is fixed: at the ciphertext for a secret-shared key,
    /// and once its bytes are checked for a synchronized one.
    fn plan(&self) -> Option<Plan> {
        let ciphertext = self.ciphertext.as_ref()?;
        Some(match &self.published.anchors {
            KeyAnchors::SecretShared(_) => Plan::SecretShared {
                domain: ciphertext.domain,
            },
            KeyAnchors::Synchronized(authority) => Plan::Synchronized(Box::new(SynchronizedPlan {
                authority: authority.clone(),
                domain: ciphertext.domain,
                ciphertext_commitment: ciphertext.commitment,
                c0_commitment: ciphertext.c0_commitment?,
            })),
        })
    }

    /// Whose shares make the plaintext: any roster member of a secret-shared key; exactly the
    /// designated owners of a synchronized one, the first T+1 of its roster by committee slot.
    fn contributors(&self) -> Vec<Address> {
        match &self.published.anchors {
            KeyAnchors::SecretShared(_) => self.roster.clone(),
            KeyAnchors::Synchronized(authority) => authority
                .party_ids
                .iter()
                .take(self.threshold() + 1)
                .filter_map(|party| self.published.committee.get(*party as usize))
                .copied()
                .collect(),
        }
    }

    fn shares_made(&mut self, made: OwnShares) -> Vec<Effect> {
        // A repeated job's second shares are never used: this node decrypts once per E3.
        if self.own != Own::Making {
            return Vec::new();
        }
        let hashes = made
            .c6
            .iter()
            .map(|proof| proof.payload_signing_hash(self.e3, ProofType::C6ThresholdShareDecryption))
            .collect();
        self.own = Own::Signing(made);
        vec![Effect::Sign(Signing {
            e3: self.e3,
            purpose: Purpose::Decryption(DecryptionSignature::ShareProofs),
            hashes,
        })]
    }

    fn plaintext_made(&mut self, publication: PlaintextPublication) -> Vec<Effect> {
        if self.aggregation != Aggregation::Combining {
            return Vec::new();
        }
        self.aggregation = Aggregation::Submitted;
        vec![Effect::Submit(Submission {
            e3: self.e3,
            transaction: Transaction::PublishPlaintext(publication),
        })]
    }

    /// Once the plan is fixed, make this node's shares if it contributes. Start the aggregator's
    /// budget once T+1 contributors' shares are here; as the aggregator, check every share that
    /// is here, and combine the first T+1 valid ones in committee order.
    fn advance(&mut self, now: UnixSecs) -> Vec<Effect> {
        let Some((blob, plan)) = self
            .ciphertext
            .as_ref()
            .filter(|_| self.failure.is_none())
            .and_then(|ciphertext| Some((ciphertext.blob?, self.plan()?)))
        else {
            return Vec::new();
        };
        let contributors = self.contributors();
        let mut effects = Vec::new();
        if let (Own::Waiting, Some(key), true) =
            (&self.own, self.key, contributors.contains(&self.me))
        {
            self.own = Own::Making;
            effects.push(self.run(DecryptionWork::MakeShares {
                key,
                ciphertext: blob,
                plan: plan.clone(),
            }));
        }
        // A share counts whether or not the chain expelled its member since: the contract takes
        // any share that verifies. Expulsion ends only a member's turn to aggregate.
        let here: Vec<Address> = contributors
            .iter()
            .filter(|member| self.shares.contains_key(*member))
            .copied()
            .collect();
        if here.len() <= self.threshold() {
            return effects;
        }
        self.failover
            .inputs_ready(now, &self.members, &self.expelled);
        if self.aggregation == Aggregation::Idle
            && self.failover.aggregator(&self.members, &self.expelled) == Some(self.me)
        {
            self.aggregation = Aggregation::Checking {
                dispatched: BTreeSet::new(),
                verdicts: BTreeMap::new(),
            };
        }
        let Aggregation::Checking {
            dispatched,
            verdicts,
        } = &self.aggregation
        else {
            return effects;
        };
        let new: Vec<Address> = here
            .iter()
            .filter(|member| !dispatched.contains(*member))
            .copied()
            .collect();
        let valid: Vec<Address> = here
            .iter()
            .filter(|member| verdicts.get(*member) == Some(&true))
            .take(self.threshold() + 1)
            .copied()
            .collect();
        // A share still on its way counts until it is judged, also an expelled member's: one sent
        // before the expulsion can still complete the plaintext. The window's end ends the wait.
        let possible = contributors
            .iter()
            .filter(|member| verdicts.get(*member) != Some(&false))
            .count();
        if let Aggregation::Checking { dispatched, .. } = &mut self.aggregation {
            dispatched.extend(new.iter().copied());
        }
        effects.extend(new.into_iter().filter_map(|member| {
            let message = self.shares.get(&member)?.clone();
            Some(self.run(DecryptionWork::CheckShares {
                member,
                committee: self.members.clone(),
                ciphertext: blob,
                plan: plan.clone(),
                anchor: self.published.anchors.of(&member),
                message: Box::new(message),
            }))
        }));
        // A member the chain expelled while it checked combines nothing; one that started goes on.
        let leads = self.failover.aggregator(&self.members, &self.expelled) == Some(self.me);
        if valid.len() > self.threshold() && leads {
            self.aggregation = Aggregation::Combining;
            let shares = valid
                .iter()
                .filter_map(|member| Some((*member, self.shares.get(member)?.clone())))
                .collect();
            effects.push(self.run(DecryptionWork::AggregatePlaintext {
                committee: self.members.clone(),
                ciphertext: blob,
                plan,
                shares,
            }));
        } else if possible <= self.threshold() {
            self.failure = Some(DecryptionFailure::TooFewShares);
        }
        effects
    }

    fn threshold(&self) -> usize {
        self.params.committee_size.values().threshold
    }

    fn run(&self, work: DecryptionWork) -> Effect {
        Effect::Run(Job {
            e3: self.e3,
            params: self.params,
            binding: None,
            work: Work::Decryption(work),
        })
    }

    fn gossip(&self, message: DecryptionMessage) -> Effect {
        Effect::Gossip(PeerMessage {
            e3: self.e3,
            sender: self.me,
            body: Body::Decryption(message),
        })
    }
}
