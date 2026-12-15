// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! The H-roster: the dealers whose shares make up the decryption keys. A roster is supported when
//! the chain has expelled none of its dealers and every dealer's Ready report names all of it, so
//! members that hold the same reports and chain facts agree on it, whoever sent it. A member fixes
//! a supported roster once its own report names it too, since it then holds every dealer's checked
//! dealing. Every member sends the roster it fixed, so a member back from a stop hears any roster
//! fixed while it was away. Each member takes the supported roster sent by the lowest member not
//! later than the aggregator, or by any member once every member had a turn. The aggregator,
//! holding none, takes the lowest supported roster any member sent, or else chooses the first H
//! mutually ready dealers its own report names; holding a supported roster it cannot fix yet, it
//! chooses no other. It does so only after its waits: an aggregator waits `HANDOVER` into its turn,
//! for a roster the one before it chose at the end of its own, and a node back from a stop waits
//! `LISTEN` from its catch-up. The turns run on one clock from the DKG window's start and follow
//! chain facts only, so members count the same turn whenever they woke, and they cycle until a
//! roster is fixed. Fixing a roster starts C4 and keeps the roster dealers' public-key shares,
//! which this node checked with their shares.

use super::{Dealer, Dkg, DkgMessage, Phase};
use crate::{
    node::{Effect, Noted},
    resend, BlobRef, UnixSecs,
};
use alloy_primitives::{keccak256, Address, B256};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// The length of a roster aggregator's turn.
const ROSTER_TURN: UnixSecs = 10 * 60;

/// The longest a message takes to reach every member, with how far apart members' clocks are.
/// Members fix one roster while the network keeps to it; beyond it they can fix different rosters,
/// and a key then needs one roster that all its dealers and an aggregator fixed.
const DELIVERY: UnixSecs = 30;

/// How long an aggregator waits into its turn before it chooses a roster: members' clocks, and
/// the chain facts that move a turn, reach them up to one `DELIVERY` apart, and a roster the
/// earlier aggregator chose at the end of its own turn takes up to one more to arrive.
const HANDOVER: UnixSecs = 2 * DELIVERY;

/// How long a node back from a stop listens before it chooses a roster: a member re-sends the
/// roster it fixed at most this far apart, so the node hears any roster fixed while it was away.
const LISTEN: UnixSecs = resend::MAX_INTERVAL + DELIVERY;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Rosters {
    /// The roster each member sent, which is the one it fixed; a later one replaces an unsupported
    /// one.
    proposed: BTreeMap<Address, Vec<Dealer>>,
    accepted: Option<Accepted>,
    /// The members H members found sending a failing proof: no roster this node chooses names them.
    convicted: BTreeSet<Address>,
    /// The turn this node counts.
    turn: Option<Counted>,
    /// The end of the last wait a deadline pass found over; a later turn's wait is a new one.
    waited: Option<UnixSecs>,
    /// When this node last caught up with the chain: it hears its peers only from then.
    listening: Option<UnixSecs>,
}

/// A roster turn: its number from the DKG window's start, and the member whose turn it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Turn {
    number: u64,
    holder: Address,
}

/// The turn this node counts, and when its holder's wait for an earlier roster starts: the turn's
/// start, or when this node read the expulsion that gave the turn to the holder. None for the
/// first turn's own holder, which has no turn before it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Counted {
    turn: Turn,
    since: Option<UnixSecs>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Accepted {
    proposer: Address,
    dealers: Vec<Dealer>,
    /// Each roster dealer's public-key share, in roster order.
    pk_shares: Vec<BlobRef>,
}

/// What a keyshare names: the roster's dealers and their contributions, in roster order.
pub fn roster_id(dealers: &[Dealer]) -> B256 {
    let bound: Vec<u8> = dealers
        .iter()
        .flat_map(|dealer| [dealer.member.as_slice(), dealer.contribution.as_slice()].concat())
        .collect();
    keccak256(bound)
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

    pub(super) fn roster_id(&self) -> Option<B256> {
        self.roster().map(roster_id)
    }

    /// The roster dealers' public-key shares, in roster order.
    pub(super) fn roster_pk_shares(&self) -> Option<&[BlobRef]> {
        let accepted = self.rosters.accepted.as_ref()?;
        Some(&accepted.pk_shares)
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

    /// Count the turn, and fix a roster if one is due. Every DKG input ends here, since any of
    /// them can change Ready reports, rosters, or expulsions.
    pub(super) fn advance_roster(&mut self, now: UnixSecs) -> Vec<Effect> {
        if self.rosters.accepted.is_some() {
            return Vec::new();
        }
        self.count_turn(now);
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
    /// lowest member not later than the aggregator, or by any member once every member had a turn.
    /// Holding none, the aggregator takes, once its waits are over, the lowest supported roster any
    /// member sent, which some members may have fixed, or else chooses the first H mutually ready
    /// dealers its own report names. This node fixes the roster only once its own report names it
    /// too; until then it waits, and chooses no other, so it never splits the members over a
    /// roster they already agree on. Its report then names every roster dealer, so it holds each
    /// one's checked public-key share.
    fn roster_to_fix(&self) -> Option<Accepted> {
        if self.rosters.accepted.is_some() {
            return None;
        }
        let Turn { number, holder } = self.rosters.turn?.turn;
        let cycled = number >= self.members.len() as u64;
        let mut supported = self
            .rosters
            .proposed
            .iter()
            .filter(|(_, roster)| self.supports(roster));
        let (proposer, dealers) = match supported
            .clone()
            .find(|(proposer, _)| cycled || **proposer <= holder)
        {
            Some((proposer, roster)) => (*proposer, roster.clone()),
            None => {
                let waited = self
                    .choose_after()
                    .is_none_or(|until| self.rosters.waited == Some(until));
                if holder != self.me || !waited {
                    return None;
                }
                let dealers = match supported.next() {
                    Some((_, roster)) => roster.clone(),
                    None => self.select_ready_roster(Some(self.ready.get(&self.me)?))?,
                };
                (self.me, dealers)
            }
        };
        let Phase::Dealt(_, dealt) = &self.phase else {
            return None;
        };
        if !self.names_all(&self.me, &dealers) {
            return None;
        }
        let pk_shares = dealers
            .iter()
            .map(|dealer| match dealer.member == self.me {
                true => Some(dealt.pk_share),
                false => Some(self.shares.received.get(&dealer.member)?.pk_share),
            })
            .collect::<Option<_>>()?;
        Some(Accepted {
            proposer,
            dealers,
            pk_shares,
        })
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
        self.keep_roster_keyshares();
        let mut effects = vec![sent];
        effects.extend(self.start_decryption_key());
        effects.push(noted);
        effects
    }

    /// Until when this node, as the aggregator holding no roster to take, waits before it takes or
    /// chooses one. It waits `HANDOVER` into its turn, so a roster an earlier aggregator chose by
    /// the end of its own turn reaches it first; the first turn has none before it. A node back
    /// from a stop waits `LISTEN` from its catch-up, so it hears every roster a member fixed while
    /// it was away.
    fn choose_after(&self) -> Option<UnixSecs> {
        let Counted { turn, since } = self.rosters.turn?;
        if turn.holder != self.me || self.rosters.accepted.is_some() {
            return None;
        }
        let handover = since.map(|since| since.saturating_add(HANDOVER));
        let listen = self
            .rosters
            .listening
            .map(|caught_up| caught_up.saturating_add(LISTEN));
        handover.into_iter().chain(listen).max()
    }

    /// The roster turn at `now`. Turn n starts n turns after the DKG window's start and belongs to
    /// the member at n in committee order, counted round, or to the next one after it the chain
    /// has not expelled. Only chain facts and the clock decide it, so members agree on it.
    fn turn_at(&self, now: UnixSecs) -> Option<Turn> {
        let number = now.saturating_sub(self.timing.start()) / ROSTER_TURN;
        let count = self.members.len();
        let first = usize::try_from(number % count.max(1) as u64).ok()?;
        let holder = (0..count)
            .map(|step| self.members[(first + step) % count])
            .find(|member| self.is_live(member))?;
        Some(Turn { number, holder })
    }

    fn turn_start(&self, number: u64) -> UnixSecs {
        let since_start = number.saturating_mul(ROSTER_TURN);
        self.timing.start().saturating_add(since_start)
    }

    /// Counts the turn at `now`. Its holder waits from the turn's start, also when this node
    /// counts it late, or from now when an expulsion this node just read gave it the turn.
    fn count_turn(&mut self, now: UnixSecs) {
        let Some(turn) = self.turn_at(now) else {
            self.rosters.turn = None;
            return;
        };
        let since = match self.rosters.turn {
            Some(counted) if counted.turn == turn => counted.since,
            Some(counted) if counted.turn.number == turn.number => Some(now),
            _ => (turn.number > 0).then(|| self.turn_start(turn.number)),
        };
        self.rosters.turn = Some(Counted { turn, since });
    }

    /// The node read the chain to its head and hears its peers again from `now`.
    pub(super) fn listen_from(&mut self, now: UnixSecs) {
        self.rosters.listening = Some(now);
    }

    /// No roster this node chooses names `member`. Its turn stays: members count votes at
    /// different times, and a roster it sends counts only if supported.
    pub(super) fn convict_roster_member(&mut self, member: Address) {
        self.rosters.convicted.insert(member);
    }

    pub(super) fn pass_roster_deadlines(&mut self, now: UnixSecs) -> Vec<Effect> {
        if self.rosters.accepted.is_some() {
            return Vec::new();
        }
        self.count_turn(now);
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
        // A node fixes a roster only once it dealt, so only then does a new turn concern it.
        let next_turn = self
            .rosters
            .turn
            .filter(|_| matches!(self.phase, Phase::Dealt(..)))
            .map(|counted| self.turn_start(counted.turn.number + 1));
        next_turn.into_iter().chain(wait).min()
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
                self.is_live(reporter) && !self.rosters.convicted.contains(*reporter)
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
