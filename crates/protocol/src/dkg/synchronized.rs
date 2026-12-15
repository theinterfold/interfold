// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! The synchronized DKG's own steps. Every dealer joins its C1-C3 proofs, and every member joins
//! its C0, C2 and C4 with the roster dealers' joins, which fixes the setup the key's publication
//! repeats. Each roster member consents to that setup. The key aggregator checks the roster
//! members' keyshares, recipient joins and consents, and publishes the key with them. Every member
//! joins, so any member can aggregate. No step here accuses anyone: a sender whose input fails a
//! check leaves its own slot empty.

use super::{
    Authorization, Consent, Dkg, DkgMessage, DkgSignature, DkgWork, KeyPublication,
    KeyshareMessage, OwnSetup, Setup, SetupMessage, SetupRow, SynchronizedAuthority,
};
use crate::{
    node::{Effect, Submission, Transaction},
    proof::ZkProof,
    BlobRef,
};
use alloy_primitives::{Address, Bytes, B256};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Synchronized {
    binding: B256,
    /// What this node's recipient join takes in from its own dealing.
    own: Option<OwnDealing>,
    /// This node's C4 proof, once made.
    own_c4: Option<ZkProof>,
    own_join: OwnJoin,
    /// Each dealer's first join.
    joins: BTreeMap<Address, ZkProof>,
    checking: BTreeSet<Address>,
    /// Each roster dealer's join verdict.
    checked: BTreeMap<Address, bool>,
    recipient: Recipient,
    /// Each member's first setup. Before the roster is known every member's are kept; only roster
    /// members' count.
    setups: BTreeMap<Address, SetupMessage>,
    /// The key aggregator's verdict on each roster member's setup: its row if the join and the
    /// consent hold.
    rows: BTreeMap<Address, Option<SetupRow>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct OwnDealing {
    c0: ZkProof,
    c2: ZkProof,
    pk_share: BlobRef,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum OwnJoin {
    NotStarted,
    Proving,
    Sent(ZkProof),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Recipient {
    NotStarted,
    Proving,
    Signing(OwnSetup),
    Done(OwnSetup),
}

impl Synchronized {
    pub(super) fn new(binding: B256) -> Self {
        Self {
            binding,
            own: None,
            own_c4: None,
            own_join: OwnJoin::NotStarted,
            joins: BTreeMap::new(),
            checking: BTreeSet::new(),
            checked: BTreeMap::new(),
            recipient: Recipient::NotStarted,
            setups: BTreeMap::new(),
            rows: BTreeMap::new(),
        }
    }

    pub(super) fn binding(&self) -> B256 {
        self.binding
    }

    /// The setup this node's recipient join fixed.
    fn setup(&self) -> Option<&OwnSetup> {
        match &self.recipient {
            Recipient::Signing(own) | Recipient::Done(own) => Some(own),
            Recipient::NotStarted | Recipient::Proving => None,
        }
    }
}

impl Dkg {
    /// Having dealt, a synchronized dealer joins its C1-C3 proofs for every member.
    pub(super) fn start_dealer_join(
        &mut self,
        c0: ZkProof,
        c1: ZkProof,
        c2: ZkProof,
        c3: BTreeMap<Address, Vec<ZkProof>>,
        pk_share: BlobRef,
    ) -> Vec<Effect> {
        let Some(sync) = &mut self.synchronized else {
            return Vec::new();
        };
        if sync.own_join != OwnJoin::NotStarted {
            return Vec::new();
        }
        sync.own = Some(OwnDealing {
            c0,
            c2: c2.clone(),
            pk_share,
        });
        sync.own_join = OwnJoin::Proving;
        vec![self.run(DkgWork::JoinDealer {
            member: self.me,
            committee: self.members.clone(),
            c1,
            c2,
            c3,
        })]
    }

    pub(super) fn dealer_joined(&mut self, join: ZkProof) -> Vec<Effect> {
        // A repeated job's second join is never used: this node sends one.
        let Some(sync) = &mut self.synchronized else {
            return Vec::new();
        };
        if sync.own_join != OwnJoin::Proving {
            return Vec::new();
        }
        sync.own_join = OwnJoin::Sent(join.clone());
        vec![self.gossip(DkgMessage::Join(join))]
    }

    pub(super) fn own_decryption_key_proved(&mut self, c4: ZkProof) {
        if let Some(sync) = &mut self.synchronized {
            sync.own_c4.get_or_insert(c4);
        }
    }

    pub(super) fn admits_join(&self, dealer: Address) -> bool {
        self.synchronized
            .as_ref()
            .is_some_and(|sync| !sync.joins.contains_key(&dealer))
            && dealer != self.me
            && self.is_member(dealer)
            && self
                .roster_members()
                .is_none_or(|roster| roster.contains(&dealer))
    }

    pub(super) fn receive_join(&mut self, dealer: Address, join: ZkProof) {
        if let Some(sync) = &mut self.synchronized {
            sync.joins.entry(dealer).or_insert(join);
        }
    }

    pub(super) fn join_checked(&mut self, dealer: Address, valid: bool) {
        if let Some(sync) = &mut self.synchronized {
            if sync.checking.remove(&dealer) {
                sync.checked.insert(dealer, valid);
            }
        }
    }

    pub(super) fn recipient_joined(&mut self, own: OwnSetup) -> Vec<Effect> {
        let in_roster = self
            .roster_members()
            .is_some_and(|roster| roster.contains(&self.me));
        let Some(sync) = &mut self.synchronized else {
            return Vec::new();
        };
        if sync.recipient != Recipient::Proving {
            return Vec::new();
        }
        if !in_roster {
            sync.recipient = Recipient::Done(own);
            return Vec::new();
        }
        sync.recipient = Recipient::Signing(own.clone());
        match self.consent(self.me, &own.setup, own.setup.row) {
            Some(consent) => vec![self.sign(DkgSignature::Consent, vec![consent.signing_hash()])],
            None => Vec::new(),
        }
    }

    pub(super) fn consent_signed(&mut self, signatures: Vec<Bytes>) -> Vec<Effect> {
        let me = self.me;
        let Some(sync) = &mut self.synchronized else {
            return Vec::new();
        };
        let (Recipient::Signing(own), [signature]) = (&sync.recipient, signatures.as_slice())
        else {
            return Vec::new();
        };
        let own = own.clone();
        let message = SetupMessage {
            join: own.join.clone(),
            consent: signature.clone(),
        };
        sync.rows.insert(me, Some(own.setup.row));
        sync.setups.insert(me, message.clone());
        sync.recipient = Recipient::Done(own);
        vec![self.gossip(DkgMessage::Setup(message))]
    }

    pub(super) fn admits_setup(&self, member: Address) -> bool {
        self.synchronized
            .as_ref()
            .is_some_and(|sync| !sync.setups.contains_key(&member))
            && self.counts_for_the_key(member)
    }

    pub(super) fn receive_setup(&mut self, member: Address, message: SetupMessage) {
        if let Some(sync) = &mut self.synchronized {
            sync.setups.entry(member).or_insert(message);
        }
    }

    /// A roster member's recipient join held, with `row`: it counts if its consent is to the same
    /// publication.
    pub(super) fn setup_checked(&mut self, member: Address, row: Option<SetupRow>) {
        let consented = self.synchronized.as_ref().and_then(|sync| {
            let row = row?;
            let message = sync.setups.get(&member)?;
            let consent = self.consent(member, &sync.setup()?.setup, row)?;
            (consent.signer(&message.consent) == Some(member)).then_some(row)
        });
        if let Some(sync) = &mut self.synchronized {
            sync.rows.entry(member).or_insert(consented);
        }
    }

    /// What `member` consents to: the request's frozen context, `setup`'s shared rows, and its own
    /// `row`, under its committee slot.
    fn consent(&self, member: Address, setup: &Setup, row: SetupRow) -> Option<Consent> {
        let sync = self.synchronized.as_ref()?;
        let party_ids = self
            .roster_members()?
            .iter()
            .map(|member| u32::try_from(self.party_id(*member)?).ok())
            .collect::<Option<_>>()?;
        Some(Consent {
            e3: self.e3,
            registry: self.attestation.registry,
            verifier: self.attestation.verifier,
            config: self.params.config,
            setup_binding: sync.binding,
            party_ids,
            dealer_batch: setup.dealer_batch,
            pk_commitment: setup.pk_commitment,
            party_id: u32::try_from(self.party_id(member)?).ok()?,
            sk_commitment: row.sk_commitment,
            key_bundle: row.key_bundle,
        })
    }

    /// Checks the roster dealers' joins as they become checkable, and starts this node's recipient
    /// join once its C4 is made and every other roster dealer's join holds.
    pub(super) fn advance_joins(&mut self) -> Vec<Effect> {
        let (Some(roster), Some(sync)) = (self.roster_members(), &self.synchronized) else {
            return Vec::new();
        };
        let Some(own) = sync.own.clone() else {
            return Vec::new();
        };
        let due: Vec<(Address, ZkProof)> = roster
            .iter()
            .filter(|dealer| {
                **dealer != self.me
                    && !sync.checking.contains(*dealer)
                    && !sync.checked.contains_key(*dealer)
                    && self.shares.received.contains_key(*dealer)
            })
            .filter_map(|dealer| Some((*dealer, sync.joins.get(dealer)?.clone())))
            .collect();
        let mut effects: Vec<Effect> = due
            .iter()
            .filter_map(|(dealer, join)| {
                Some(self.run(DkgWork::CheckJoin {
                    dealer: *dealer,
                    committee: self.members.clone(),
                    own_key: own.c0.clone(),
                    shares: Box::new(self.shares.received.get(dealer)?.clone()),
                    join: join.clone(),
                }))
            })
            .collect();
        let sync = self.synchronized.as_mut().expect("checked above");
        sync.checking.extend(due.iter().map(|(dealer, _)| *dealer));
        let joins: Option<Vec<ZkProof>> = roster
            .iter()
            .map(|dealer| match *dealer == self.me {
                true => match &sync.own_join {
                    OwnJoin::Sent(join) => Some(join.clone()),
                    OwnJoin::NotStarted | OwnJoin::Proving => None,
                },
                false => sync
                    .checked
                    .get(dealer)
                    .filter(|valid| **valid)
                    .and_then(|_| sync.joins.get(dealer).cloned()),
            })
            .collect();
        let pk_shares: Option<Vec<_>> = roster
            .iter()
            .map(|dealer| match *dealer == self.me {
                true => Some(own.pk_share),
                false => self
                    .shares
                    .received
                    .get(dealer)
                    .map(|shares| shares.pk_share),
            })
            .collect();
        let (Recipient::NotStarted, Some(c4), Some(joins), Some(pk_shares)) =
            (&sync.recipient, sync.own_c4.clone(), joins, pk_shares)
        else {
            return effects;
        };
        sync.recipient = Recipient::Proving;
        effects.push(self.run(DkgWork::JoinRecipient {
            member: self.me,
            committee: self.members.clone(),
            roster,
            c0: own.c0,
            c2: own.c2,
            c4,
            joins,
            pk_shares,
        }));
        effects
    }

    /// Whether the chain's synchronized authority and key commitment are what this node's
    /// recipient join fixed: the setup binding, the dealer batch, the threshold keys, this node's
    /// own row, and the key its roster's public-key shares sum to.
    pub(crate) fn repeats_own_setup(
        &self,
        authority: &SynchronizedAuthority,
        commitment: B256,
    ) -> bool {
        let (Some(sync), Some(roster)) = (&self.synchronized, self.roster_members()) else {
            return false;
        };
        let (Some(own), Some(slot)) = (
            sync.setup(),
            roster.iter().position(|member| *member == self.me),
        ) else {
            return false;
        };
        authority.setup_binding == sync.binding
            && authority.dealer_batch == own.setup.dealer_batch
            && authority.threshold_keys == own.setup.threshold_keys
            && authority.sk_commitments.get(slot) == Some(&own.setup.row.sk_commitment)
            && authority.key_bundles.get(slot) == Some(&own.setup.row.key_bundle)
            && commitment == own.setup.pk_commitment
    }

    /// Whether every roster member's setup is here, which the key aggregator's budget waits for
    /// with the keyshares.
    pub(super) fn setups_here(&self, roster: &[Address]) -> bool {
        self.synchronized
            .as_ref()
            .is_some_and(|sync| roster.iter().all(|member| sync.setups.contains_key(member)))
    }

    /// The key aggregator's checks of every roster keyshare and every other roster member's
    /// setup, against the setup this node's recipient join fixed; none until it is fixed.
    pub(super) fn synchronized_checks(
        &self,
        roster: &[Address],
        keyshares: &[KeyshareMessage],
    ) -> Option<Vec<Effect>> {
        let sync = self.synchronized.as_ref()?;
        let own = sync.setup()?;
        let keyshares =
            roster
                .iter()
                .zip(keyshares)
                .enumerate()
                .map(|(slot, (member, keyshare))| {
                    self.run(DkgWork::CheckKeyshare {
                        member: *member,
                        committee: self.members.clone(),
                        threshold_key: own.setup.threshold_keys.get(slot).copied(),
                        keyshare: Box::new(keyshare.clone()),
                    })
                });
        let setups = roster
            .iter()
            .filter(|member| !sync.rows.contains_key(*member))
            .filter_map(|member| {
                Some(self.run(DkgWork::CheckSetup {
                    member: *member,
                    committee: self.members.clone(),
                    roster: roster.to_vec(),
                    setup: own.setup.clone(),
                    join: sync.setups.get(member)?.join.clone(),
                }))
            });
        Some(keyshares.chain(setups).collect())
    }

    /// The key's publication proof, once every roster member's setup holds.
    pub(super) fn publish_synchronized_key(
        &self,
        roster: Vec<Address>,
        keyshares: Vec<KeyshareMessage>,
    ) -> Option<Effect> {
        let sync = self.synchronized.as_ref()?;
        let own = sync.setup()?;
        let rows = roster
            .iter()
            .map(|member| sync.rows.get(member).copied().flatten())
            .collect::<Option<_>>()?;
        let joins = roster
            .iter()
            .map(|member| Some(sync.setups.get(member)?.join.clone()))
            .collect::<Option<_>>()?;
        Some(self.run(DkgWork::PublishKey {
            member: self.me,
            committee: self.members.clone(),
            roster,
            keyshares,
            joins,
            setup: own.setup.clone(),
            rows,
        }))
    }

    /// The synchronized publication of `key`: the roster's slots and batch, and each roster
    /// member's consent in roster order.
    pub(super) fn synchronized_publication(
        &self,
        roster: &[Address],
        key: super::AggregatedKey,
    ) -> Option<Effect> {
        let sync = self.synchronized.as_ref()?;
        let own = sync.setup()?;
        let party_ids = roster
            .iter()
            .map(|member| u32::try_from(self.party_id(*member)?).ok())
            .collect::<Option<_>>()?;
        let consents = roster
            .iter()
            .map(|member| Some(sync.setups.get(member)?.consent.clone()))
            .collect::<Option<_>>()?;
        Some(Effect::Submit(Submission {
            e3: self.e3,
            transaction: Transaction::PublishCommittee(KeyPublication {
                commitment: key.commitment,
                public_key: key.public_key,
                proof: key.proof,
                authorization: Authorization::Synchronized {
                    dealer_batch: own.setup.dealer_batch,
                    party_ids,
                    consents,
                },
                finalized_block: self.timing.finalized_block,
            }),
        }))
    }
}
