// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! The H-roster: the dealers whose shares make up the decryption keys. A roster is supported when
//! the chain has expelled none of its dealers and every dealer's Ready report names all of it, so
//! members that hold the same reports and chain facts agree on it, whoever sent it. A member fixes a
//! supported roster once its own report names it too, since it then holds every dealer's checked
//! dealing. Every member sends the roster it fixed, so a member back from a stop hears any roster
//! fixed while it was away. Each member takes the supported roster sent by the lowest member not
//! later than the aggregator it counts now. The aggregator, holding none, takes the lowest
//! supported roster any member sent, or else chooses the first H mutually ready dealers its own
//! report names; holding a supported roster it cannot fix yet, it chooses no other. It does so
//! only after its waits: an aggregator after the committee's first member waits `HANDOVER` into its
//! turn, for a roster the one before it chose at the end of its own, and a node back from a stop
//! waits `LISTEN` from its catch-up. Turns follow each other from their deadlines, so a node that
//! wakes late counts the turn the others are in. Fixing a roster starts C4.

use super::{Dealer, Dkg, DkgMessage, Phase};
use crate::{
    failover::Failover,
    node::{Effect, Noted},
    resend, UnixSecs,
};
use alloy_primitives::Address;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// The roster aggregator's budget: from when this node finds H live, unconvicted members mutually
/// ready, or holds a supported roster.
const ROSTER_BUDGET: UnixSecs = 10 * 60;

/// The longest a message takes to reach every member, with how far apart members' clocks are.
/// Members fix one roster while the network keeps to it; beyond it they can fix different rosters,
/// and a key then needs one roster that all its dealers and an aggregator fixed.
const DELIVERY: UnixSecs = 30;

/// How long an aggregator after the committee's first member waits into its turn before it
/// chooses a roster: members' clocks for the turn start up to one `DELIVERY` apart, and a roster
/// the earlier aggregator chose at the end of its own turn takes up to one more to arrive.
const HANDOVER: UnixSecs = 2 * DELIVERY;

/// How long a node back from a stop listens before it chooses a roster: a member re-sends the
/// roster it fixed at most this far apart, so the node hears any roster fixed while it was away.
const LISTEN: UnixSecs = resend::MAX_INTERVAL + DELIVERY;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Rosters {
    /// The roster each member sent, which is the one it fixed; a later one replaces an unsupported
    /// one.
    proposed: BTreeMap<Address, Vec<Dealer>>,
    accepted: Option<Accepted>,
    failover: Failover,
    /// The end of the last wait a deadline pass found over; a later turn's wait is a new one.
    waited: Option<UnixSecs>,
    /// When this node last caught up with the chain: it hears its peers only from then.
    listening: Option<UnixSecs>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Accepted {
    proposer: Address,
    dealers: Vec<Dealer>,
}

impl Default for Rosters {
    fn default() -> Self {
        Self {
            proposed: BTreeMap::new(),
            accepted: None,
            failover: Failover::new(ROSTER_BUDGET),
            waited: None,
            listening: None,
        }
    }
}

impl Dkg {
    pub fn roster(&self) -> Option<&[Dealer]> {
        let accepted = self.rosters.accepted.as_ref()?;
        Some(&accepted.dealers)
    }

    pub(crate) fn roster_members(&self) -> Option<Vec<Address>> {
        let roster = self.roster()?;
        Some(roster.iter().map(|dealer| dealer.member).collect())
    }

    /// Whether to take `dealers` from `proposer`, live or expelled: a roster counts by its dealers'
    /// reports, so members that took it before the chain expelled its sender agree with one that
    /// reads the expulsion first.
    pub(super) fn admits_roster(&self, proposer: Address, dealers: &[Dealer]) -> bool {
        let well_formed = self.rosters.accepted.is_none()
            && dealers.len() == self.h()
            && dealers
                .windows(2)
                .all(|pair| pair[0].member < pair[1].member)
            && dealers
                .iter()
                .all(|dealer| self.is_member(dealer.member) && self.is_live(&dealer.member));
        let held = self.rosters.proposed.get(&proposer);
        let replaces = held.is_none_or(|held| held.as_slice() != dealers && !self.supports(held));
        well_formed && replaces
    }

    pub(super) fn receive_roster(&mut self, proposer: Address, dealers: Vec<Dealer>) {
        self.rosters.proposed.insert(proposer, dealers);
    }

    /// Start the aggregator's budget, and fix a roster if one is due. Every DKG input ends here,
    /// since any of them can change Ready reports, rosters, expulsions, or the aggregator.
    pub(super) fn advance_roster(&mut self, now: UnixSecs) -> Vec<Effect> {
        // The aggregator's budget runs from when any H members are mutually ready, whatever this
        // node reported and whether it dealt yet: its own work can finish later, and a silent
        // aggregator must not keep its turn longer for that.
        let ready = self.select_ready_roster(None).is_some();
        let supported = self
            .rosters
            .proposed
            .values()
            .any(|roster| self.supports(roster));
        if self.rosters.accepted.is_none() && (ready || supported) {
            self.rosters
                .failover
                .inputs_ready(now, &self.members, &self.expelled);
        }
        // C4 starts from this node's own dealing, so it fixes no roster before it dealt.
        if !matches!(self.phase, Phase::Dealt(..)) {
            return Vec::new();
        }
        match self.roster_to_fix() {
            Some(accepted) => self.fix_roster(accepted),
            None => Vec::new(),
        }
    }

    /// The roster this node fixes now. The members agree on the supported roster sent by the
    /// lowest member not later than the aggregator. Holding none, the aggregator takes, once its
    /// waits are over, the lowest supported roster any member sent, which some members may have
    /// fixed, or else chooses the first H mutually ready dealers its own report names. This node
    /// fixes the roster only once its own report names it too; until then it waits, and chooses no
    /// other, so it never splits the members over a roster they already agree on.
    fn roster_to_fix(&self) -> Option<Accepted> {
        if self.rosters.accepted.is_some() {
            return None;
        }
        let aggregator = self
            .rosters
            .failover
            .aggregator(&self.members, &self.expelled)?;
        let mut supported = self
            .rosters
            .proposed
            .iter()
            .filter(|(_, roster)| self.supports(roster));
        let (proposer, dealers) = match supported
            .clone()
            .find(|(proposer, _)| **proposer <= aggregator)
        {
            Some((proposer, roster)) => (*proposer, roster.clone()),
            None => {
                let waited = self
                    .choose_after()
                    .is_none_or(|until| self.rosters.waited == Some(until));
                if aggregator != self.me || !waited {
                    return None;
                }
                let dealers = match supported.next() {
                    Some((_, roster)) => roster.clone(),
                    None => self.select_ready_roster(Some(self.ready.get(&self.me)?))?,
                };
                (self.me, dealers)
            }
        };
        self.names_all(&self.me, &dealers)
            .then_some(Accepted { proposer, dealers })
    }

    /// Fixes `accepted` and starts C4. Every member sends the roster it fixed, so a member that
    /// missed the roster, being away, hears it from any of them.
    fn fix_roster(&mut self, accepted: Accepted) -> Vec<Effect> {
        let noted = self.note(Noted::RosterAccepted {
            proposer: accepted.proposer,
            dealers: accepted
                .dealers
                .iter()
                .map(|dealer| dealer.member)
                .collect(),
        });
        let sent = self.gossip(DkgMessage::Roster(accepted.dealers.clone()));
        self.rosters.proposed.clear();
        self.rosters.accepted = Some(accepted);
        let mut effects = vec![sent];
        effects.extend(self.start_decryption_key());
        effects.push(noted);
        effects
    }

    /// Until when this node, as the aggregator holding no roster to take, waits before it takes or
    /// chooses one. An aggregator after the committee's first member waits `HANDOVER` into its
    /// turn, so a roster an earlier aggregator chose by the end of its own turn reaches it first; a
    /// turn that ran its whole budget waited. A node back from a stop waits `LISTEN` from its
    /// catch-up, so it hears every roster a member fixed while it was away.
    fn choose_after(&self) -> Option<UnixSecs> {
        let failover = &self.rosters.failover;
        let aggregator = failover.aggregator(&self.members, &self.expelled);
        if aggregator != Some(self.me) || self.rosters.accepted.is_some() {
            return None;
        }
        let later = self.members.first() != Some(&self.me);
        let handover = failover
            .turn_started()
            .filter(|_| later)
            .map(|started| started.saturating_add(HANDOVER));
        let listen = self
            .rosters
            .listening
            .map(|caught_up| caught_up.saturating_add(LISTEN));
        handover.into_iter().chain(listen).max()
    }

    /// The node read the chain to its head and hears its peers again from `now`.
    pub(super) fn listen_from(&mut self, now: UnixSecs) {
        self.rosters.listening = Some(now);
    }

    /// `member` takes no roster turn from now; a supported roster it sent still counts.
    pub(super) fn convict_roster_aggregator(&mut self, member: Address) {
        self.rosters.failover.convict(member);
    }

    pub(super) fn pass_roster_deadlines(&mut self, now: UnixSecs) -> Vec<Effect> {
        if self.rosters.accepted.is_some() {
            return Vec::new();
        }
        self.rosters
            .failover
            .pass_deadlines(now, &self.members, &self.expelled);
        if let Some(until) = self.choose_after().filter(|until| now >= *until) {
            self.rosters.waited = Some(until);
        }
        self.advance_roster(now)
    }

    pub(super) fn roster_deadline(&self) -> Option<UnixSecs> {
        if self.rosters.accepted.is_some() {
            return None;
        }
        let wait = self
            .choose_after()
            .filter(|until| self.rosters.waited != Some(*until));
        self.rosters
            .failover
            .next_deadline()
            .into_iter()
            .chain(wait)
            .min()
    }

    /// A roster is supported when the chain has expelled none of its dealers and every dealer's
    /// Ready report names all of it: every dealer can then make its C4 for it. Who sent it does
    /// not count, so members holding the same reports and chain facts agree on it.
    fn supports(&self, roster: &[Dealer]) -> bool {
        roster
            .iter()
            .all(|dealer| self.is_live(&dealer.member) && self.names_all(&dealer.member, roster))
    }

    /// Whether `member`'s Ready report names every dealer of `roster`.
    fn names_all(&self, member: &Address, roster: &[Dealer]) -> bool {
        self.ready
            .get(member)
            .is_some_and(|ready| roster.iter().all(|dealer| ready.contains(dealer)))
    }

    /// The first H live reporters, in committee order, whose reports all name each other's own
    /// contributions, among the contributions `within` names if given. This node leaves out the
    /// members it found convicted. It judges a roster it receives only by chain facts: nodes that
    /// count votes at different times must not refuse each other's rosters and stop the same DKG.
    fn select_ready_roster(&self, within: Option<&Vec<Dealer>>) -> Option<Vec<Dealer>> {
        let reports: BTreeMap<Address, &[Dealer]> = self
            .ready
            .iter()
            .filter(|(reporter, _)| {
                self.is_live(reporter) && !self.rosters.failover.is_convicted(reporter)
            })
            .map(|(reporter, report)| (*reporter, report.as_slice()))
            .collect();
        let candidates: Vec<Dealer> = reports
            .iter()
            .filter_map(|(reporter, report)| {
                report
                    .iter()
                    .find(|dealer| dealer.member == *reporter)
                    .copied()
            })
            .filter(|dealer| within.is_none_or(|within| within.contains(dealer)))
            .collect();
        let mut selected = Vec::with_capacity(self.h());
        select(&reports, &candidates, self.h(), &mut selected).then_some(selected)
    }
}

fn select(
    reports: &BTreeMap<Address, &[Dealer]>,
    candidates: &[Dealer],
    h: usize,
    selected: &mut Vec<Dealer>,
) -> bool {
    if selected.len() == h {
        return true;
    }
    for (index, candidate) in candidates.iter().enumerate() {
        if selected.len() + candidates.len() - index < h {
            return false;
        }
        let mutual = selected.iter().all(|dealer| {
            reports[&candidate.member].contains(dealer)
                && reports[&dealer.member].contains(candidate)
        });
        if !mutual {
            continue;
        }
        selected.push(*candidate);
        if select(reports, &candidates[index + 1..], h, selected) {
            return true;
        }
        selected.pop();
    }
    false
}
