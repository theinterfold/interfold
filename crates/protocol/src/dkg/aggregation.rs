// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! The committee key (C5). Every member that accepted the roster checked each roster dealer's
//! public-key share and C1 with its shares, and keeps the roster members' keyshares and folds, so
//! any member can take over as the key aggregator. A keyshare is a roster member's go-ahead after
//! its C4. Once every roster member's is here, the aggregator folds the members' folds a step at
//! a time as they arrive, sums the public-key shares into the key, proves C5 with the fold of
//! them, and asks the chain writer to publish it. An aggregator that has started finishes, even
//! after another member takes over; the chain accepts one key. A synchronized aggregator checks
//! recipient joins and consents instead of folding (`synchronized`).

use super::{
    AggregatedKey, Authorization, Dkg, DkgWork, KeyPublication, KeyshareMessage, NodeFoldMessage,
    SignedAttestation,
};
use crate::{
    failover::Failover,
    node::{Effect, Submission, Transaction},
    proof::ZkProof,
    UnixSecs,
};
use alloy_primitives::Address;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// The key aggregator's budget, from when every roster keyshare is here. It also waits for every
/// roster member's fold, which can take long to prove.
pub(super) const PUBLIC_KEY_BUDGET: UnixSecs = 40 * 60;

/// Node folds that one step of the roster's fold verifies: the nodes-fold circuits'
/// `NODES_FOLD_LEAVES`.
const FOLDS_PER_STEP: usize = 3;

/// How many slots the step after the first `filled` of `slots` takes: whole steps of three, except
/// that a roster that fits in one step splits into one slot and the rest, so a fold step and not
/// the kernel ends the chain, as key aggregation requires.
pub fn roster_fold_step(filled: usize, slots: usize) -> usize {
    match filled {
        0 if slots <= FOLDS_PER_STEP => 1,
        _ => FOLDS_PER_STEP.min(slots.saturating_sub(filled)),
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Aggregation {
    /// The first keyshare of each member for this node's roster. Before the roster is known every
    /// member's first is kept; only roster members' for the roster count.
    pub(super) keyshares: BTreeMap<Address, KeyshareMessage>,
    /// The first attested fold of each member, kept the same way.
    folds: BTreeMap<Address, NodeFoldMessage>,
    failover: Failover,
    work: Work,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Work {
    /// Not this node's work, or not yet.
    Idle,
    /// This node aggregates: it folds the roster's folds, or for a synchronized E3 checks the
    /// roster's setups.
    Building(Box<Building>),
    Aggregating,
    Submitted,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Building {
    /// The fold of the roster's first `filled` slots.
    accumulator: Option<ZkProof>,
    filled: usize,
    /// The slots of the step that runs. One step runs at a time, and each needs the one before.
    folding: Option<usize>,
}

impl Default for Aggregation {
    fn default() -> Self {
        Self {
            keyshares: BTreeMap::new(),
            folds: BTreeMap::new(),
            failover: Failover::new(PUBLIC_KEY_BUDGET),
            work: Work::Idle,
        }
    }
}

impl Dkg {
    pub(super) fn wants_keyshare(&self, member: Address, message: &KeyshareMessage) -> bool {
        self.counts_for_the_key(member)
            && !self.aggregation.keyshares.contains_key(&member)
            && self
                .roster_id()
                .is_none_or(|roster| roster == message.roster)
    }

    /// Once the roster is fixed, a keyshare for another roster makes way for one for this.
    pub(super) fn keep_roster_keyshares(&mut self) {
        if let Some(roster) = self.roster_id() {
            self.aggregation
                .keyshares
                .retain(|_, keyshare| keyshare.roster == roster);
        }
    }

    pub(super) fn receive_keyshare(&mut self, member: Address, message: KeyshareMessage) {
        self.aggregation.keyshares.insert(member, message);
    }

    pub(super) fn wants_fold(&self, member: Address) -> bool {
        self.counts_for_the_key(member) && !self.aggregation.folds.contains_key(&member)
    }

    pub(super) fn receive_fold(&mut self, member: Address, message: NodeFoldMessage) {
        self.record_fold(member, message);
    }

    pub(super) fn record_keyshare(&mut self, member: Address, message: KeyshareMessage) {
        self.aggregation.keyshares.entry(member).or_insert(message);
    }

    pub(super) fn record_fold(&mut self, member: Address, message: NodeFoldMessage) {
        self.aggregation.folds.entry(member).or_insert(message);
    }

    /// A step of the roster's fold finished. A repeated job's second result changes nothing.
    pub(super) fn roster_folded(&mut self, first: u32, accumulator: ZkProof) {
        let Work::Building(building) = &mut self.aggregation.work else {
            return;
        };
        if let (Some(slots), true) = (building.folding, first as usize == building.filled) {
            building.accumulator = Some(accumulator);
            building.filled += slots;
            building.folding = None;
        }
    }

    pub(super) fn key_aggregated(&mut self, key: AggregatedKey) -> Vec<Effect> {
        let (Work::Aggregating, Some(roster)) = (&self.aggregation.work, self.roster_members())
        else {
            return Vec::new();
        };
        if self.synchronized.is_some() {
            let publication = self.synchronized_publication(&roster, key);
            if publication.is_some() {
                self.aggregation.work = Work::Submitted;
            }
            return publication.into_iter().collect();
        }
        let attestations = roster
            .iter()
            .filter_map(|member| {
                let fold = self.aggregation.folds.get(member)?;
                Some(SignedAttestation {
                    party_id: self.party_id(*member)?,
                    node: *member,
                    sk_agg_commit: fold.fold.sk_agg_commit,
                    esm_agg_commit: fold.fold.esm_agg_commit,
                    signature: fold.attestation.clone(),
                })
            })
            .collect();
        self.aggregation.work = Work::Submitted;
        vec![Effect::Submit(Submission {
            e3: self.e3,
            transaction: Transaction::PublishCommittee(KeyPublication {
                commitment: key.commitment,
                public_key: key.public_key,
                proof: key.proof,
                authorization: Authorization::Fold(attestations),
                finalized_block: self.timing.finalized_block,
            }),
        })]
    }

    /// Start the aggregator's budget once every roster keyshare is here; as the aggregator, fold
    /// the roster's folds as they arrive, and aggregate once every slot is folded.
    pub(super) fn advance_aggregation(&mut self, now: UnixSecs) -> Vec<Effect> {
        let (Some(roster), Some(pk_shares)) = (self.roster_members(), self.roster_pk_shares())
        else {
            return Vec::new();
        };
        let pk_shares = pk_shares.to_vec();
        let all_here = roster
            .iter()
            .all(|member| self.aggregation.keyshares.contains_key(member));
        if !all_here {
            return Vec::new();
        }
        let synchronized = self.synchronized.is_some();
        if synchronized && !self.setups_here(&roster) {
            return Vec::new();
        }
        self.aggregation
            .failover
            .inputs_ready(now, &self.members, &self.expelled);
        let aggregator = self
            .aggregation
            .failover
            .aggregator(&self.members, &self.expelled);
        let mut effects = Vec::new();
        if self.aggregation.work == Work::Idle && aggregator == Some(self.me) {
            let checks = match synchronized {
                // Until its own setup is fixed the node cannot check the others'.
                true => self.synchronized_checks(&roster),
                false => Some(Vec::new()),
            };
            if let Some(checks) = checks {
                self.aggregation.work = Work::Building(Box::default());
                effects.extend(checks);
            }
        }
        let Work::Building(building) = &self.aggregation.work else {
            return effects;
        };
        if synchronized {
            if let Some(publish) = self.publish_synchronized_key(roster, pk_shares) {
                self.aggregation.work = Work::Aggregating;
                effects.push(publish);
            }
            return effects;
        }
        let (filled, folding) = (building.filled, building.folding);
        if filled < roster.len() && folding.is_none() {
            let step = roster_fold_step(filled, roster.len());
            let folds: Option<Vec<ZkProof>> = roster[filled..filled + step]
                .iter()
                .map(|member| Some(self.aggregation.folds.get(member)?.fold.proof.clone()))
                .collect();
            if let Some(folds) = folds {
                let work = DkgWork::FoldRoster {
                    first: filled as u32,
                    slots: roster.len(),
                    folds,
                    accumulator: building.accumulator.clone(),
                };
                effects.push(self.run(work));
                if let Work::Building(building) = &mut self.aggregation.work {
                    building.folding = Some(step);
                }
            }
            return effects;
        }
        let (true, Some(accumulator)) = (filled == roster.len(), building.accumulator.clone())
        else {
            return effects;
        };
        let folds: Option<Vec<_>> = roster
            .iter()
            .map(|member| Some(self.aggregation.folds.get(member)?.fold.clone()))
            .collect();
        let Some(folds) = folds else {
            return effects;
        };
        self.aggregation.work = Work::Aggregating;
        effects.push(self.run(DkgWork::AggregateKey {
            committee: self.members.clone(),
            roster,
            pk_shares,
            folds,
            accumulator,
        }));
        effects
    }

    /// `member` takes no new turn to aggregate the committee key; one it started goes on.
    pub(super) fn convict_key_aggregator(&mut self, member: Address) {
        self.aggregation.failover.convict(member);
    }

    pub(super) fn pass_aggregation_deadlines(&mut self, now: UnixSecs) -> Vec<Effect> {
        if self.aggregation.work == Work::Idle {
            self.aggregation
                .failover
                .pass_deadlines(now, &self.members, &self.expelled);
        }
        self.advance_aggregation(now)
    }

    pub(super) fn aggregation_deadline(&self) -> Option<UnixSecs> {
        match self.aggregation.work {
            Work::Idle => self.aggregation.failover.next_deadline(),
            _ => None,
        }
    }

    /// A member's keyshare and fold count once the roster holds it; before the roster is known
    /// any live member's are kept.
    pub(super) fn counts_for_the_key(&self, member: Address) -> bool {
        member != self.me
            && self
                .roster_members()
                .is_none_or(|roster| roster.contains(&member))
    }
}
