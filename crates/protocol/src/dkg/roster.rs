// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! The H-roster: the dealers whose shares every member sums into its decryption key. A roster is
//! usable when its dealers are live and every dealer's Ready report, and this node's own, names all
//! of it: members that hold the same reports and chain facts judge it alike, whoever proposed it.
//! The roster aggregator's turn runs from when any H members are mutually ready, so every member's
//! clock for it starts within `DELIVERY` of the others'. The aggregator proposes a usable roster
//! another member already proposed, or else the first H mutually ready dealers its own report
//! names; an aggregator after the committee's first member chooses one of its own only once its
//! turn has run `HANDOVER` and it has heard its peers that long. Each member accepts the usable
//! roster of the lowest proposer that is not later than the current aggregator. Acceptance starts
//! C4, which fixes the roster.

use super::{Dealer, Dkg, DkgMessage, Phase};
use crate::{
    failover::Failover,
    node::{Effect, Noted},
    UnixSecs,
};
use alloy_primitives::Address;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// The roster aggregator's budget: from when any H members are mutually ready, or this node holds
/// a usable roster.
const ROSTER_BUDGET: UnixSecs = 10 * 60;

/// The longest a message takes to reach every member, with how far apart members' clocks are.
/// Members agree on one roster while the network keeps to it; beyond it they can fix different
/// rosters, and the DKG fails at its deadline without a key.
const DELIVERY: UnixSecs = 30;

/// How long an aggregator after the committee's first member waits into its turn before it
/// chooses a roster of its own: members' clocks for the turn start up to one `DELIVERY` apart, and
/// a roster the earlier aggregator chose at the end of its own turn takes up to one more to arrive.
const HANDOVER: UnixSecs = 2 * DELIVERY;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Rosters {
    /// The first supported roster of each proposer; a later one replaces an unusable one.
    proposed: BTreeMap<Address, Vec<Dealer>>,
    accepted: Option<Accepted>,
    failover: Failover,
    /// The end of the last handover wait a deadline pass found over; a later turn's wait is a new
    /// one.
    waited: Option<UnixSecs>,
    /// When this node last caught up with the chain: it hears its peers only from then, so its
    /// handover wait counts from no earlier.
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
        let replaces = held.is_none_or(|held| held.as_slice() != dealers && !self.is_usable(held));
        well_formed && replaces
    }

    pub(super) fn receive_roster(&mut self, proposer: Address, dealers: Vec<Dealer>) {
        self.rosters.proposed.insert(proposer, dealers);
    }

    /// Start the aggregator's budget, propose as the aggregator, and accept the best usable
    /// roster. Every DKG input ends here, since any of them can change Ready reports, rosters,
    /// expulsions, or the aggregator.
    pub(super) fn advance_roster(&mut self, now: UnixSecs) -> Vec<Effect> {
        // The aggregator's budget runs from when any H members are mutually ready, whatever this
        // node reported and whether it dealt yet: its own work can finish later, and a silent
        // aggregator must not keep its turn longer for that.
        let ready = self.select_ready_roster(None).is_some();
        let held_usable = self
            .rosters
            .proposed
            .values()
            .any(|roster| self.is_usable(roster));
        if self.rosters.accepted.is_none() && (ready || held_usable) {
            self.rosters
                .failover
                .inputs_ready(now, &self.members, &self.expelled);
        }
        // A roster needs this node's Ready report, so it proposes and accepts none before it dealt.
        if !matches!(self.phase, Phase::Dealt(..)) {
            return Vec::new();
        }
        let mut effects = Vec::new();
        if let Some(dealers) = self.roster_to_propose() {
            self.rosters.proposed.insert(self.me, dealers.clone());
            effects.push(self.gossip(DkgMessage::Roster(dealers)));
        }
        effects.extend(self.accept_best_roster());
        effects
    }

    /// What this node proposes now as the aggregator: once, and only a roster it can accept
    /// itself. A usable roster another member proposed goes again, the lowest proposer's first:
    /// some members may have fixed it already, and another roster would leave the members with
    /// two. Otherwise it chooses the first H mutually ready dealers its own report names, once a
    /// deadline pass found its handover wait over.
    fn roster_to_propose(&self) -> Option<Vec<Dealer>> {
        if !self.proposes_roster() {
            return None;
        }
        let held = self
            .rosters
            .proposed
            .values()
            .find(|roster| self.is_usable(roster));
        if let Some(roster) = held {
            return Some(roster.clone());
        }
        let waited = self
            .handover_wait()
            .is_none_or(|until| self.rosters.waited == Some(until));
        let own = self.ready.get(&self.me).filter(|_| waited)?;
        self.select_ready_roster(Some(own))
    }

    /// Whether this node is the aggregator and has yet to propose.
    fn proposes_roster(&self) -> bool {
        let failover = &self.rosters.failover;
        failover.aggregator(&self.members, &self.expelled) == Some(self.me)
            && self.rosters.accepted.is_none()
            && !self.rosters.proposed.contains_key(&self.me)
    }

    /// Until when this node, as an aggregator after the committee's first member, waits before it
    /// chooses a roster of its own: `HANDOVER` into its turn, so a roster an earlier aggregator
    /// chose by the end of its own turn reaches it first. A turn that ran its whole budget waited.
    /// A node that was down hears that roster only once it caught up, so it waits from then too.
    fn handover_wait(&self) -> Option<UnixSecs> {
        if !self.proposes_roster() || self.members.first() == Some(&self.me) {
            return None;
        }
        let started = self.rosters.failover.turn_started()?;
        let listening = self.rosters.listening.unwrap_or_default();
        Some(started.max(listening).saturating_add(HANDOVER))
    }

    /// The node read the chain to its head and hears its peers again from `now`.
    pub(super) fn listen_from(&mut self, now: UnixSecs) {
        self.rosters.listening = Some(now);
    }

    /// `member` proposes no roster for the others any more.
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
        if let Some(until) = self.handover_wait().filter(|until| now >= *until) {
            self.rosters.waited = Some(until);
        }
        self.advance_roster(now)
    }

    pub(super) fn roster_deadline(&self) -> Option<UnixSecs> {
        if self.rosters.accepted.is_some() {
            return None;
        }
        let wait = self
            .handover_wait()
            .filter(|until| self.rosters.waited != Some(*until));
        self.rosters
            .failover
            .next_deadline()
            .into_iter()
            .chain(wait)
            .min()
    }

    fn accept_best_roster(&mut self) -> Vec<Effect> {
        let aggregator = self
            .rosters
            .failover
            .aggregator(&self.members, &self.expelled);
        let (Some(aggregator), None) = (aggregator, &self.rosters.accepted) else {
            return Vec::new();
        };
        let best = self
            .rosters
            .proposed
            .iter()
            .find(|(proposer, roster)| **proposer <= aggregator && self.is_usable(roster))
            .map(|(proposer, roster)| Accepted {
                proposer: *proposer,
                dealers: roster.clone(),
            });
        let Some(best) = best else {
            return Vec::new();
        };
        let noted = self.note(Noted::RosterAccepted {
            proposer: best.proposer,
            dealers: best.dealers.iter().map(|dealer| dealer.member).collect(),
        });
        self.rosters.proposed.clear();
        self.rosters.accepted = Some(best);
        let mut effects = self.start_decryption_key();
        effects.push(noted);
        effects
    }

    /// A roster is usable when no dealer of it is expelled, and this node's Ready report and every
    /// dealer's name all of it: every dealer can then make its C4 for it. Who proposed it does not
    /// count, so members holding the same reports and chain facts judge it alike.
    fn is_usable(&self, roster: &[Dealer]) -> bool {
        let contains = |member: &Address| {
            self.ready
                .get(member)
                .is_some_and(|ready| roster.iter().all(|dealer| ready.contains(dealer)))
        };
        contains(&self.me)
            && roster
                .iter()
                .all(|dealer| self.is_live(&dealer.member) && contains(&dealer.member))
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
