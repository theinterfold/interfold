// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

use super::*;
use crate::{
    accusation::{
        accusation_id, AccusationMessage, AccusationWorkResult, Fault, SignedVote, Verdict, Vote,
    },
    dkg::DkgWorkResult,
    node::{ChainFact, JobDone, Note, Noted, WorkResult},
    proof::{ProofType, SignedProof},
};
use alloy_primitives::B256;

const ROSTER_TURN: u64 = 600;
const HANDOVER: u64 = 60;
const LISTEN: u64 = 330;

/// The proposer of the roster a step accepted, as the operator reads it.
fn accepted_from(effects: &[Effect]) -> Option<Address> {
    effects.iter().find_map(|effect| match effect {
        Effect::Note(Note {
            event: Noted::RosterAccepted { proposer, .. },
            ..
        }) => Some(*proposer),
        _ => None,
    })
}

fn rosters_sent(effects: &[Effect]) -> Vec<Vec<Address>> {
    effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::Gossip(PeerMessage {
                body: Body::Dkg(DkgMessage::Roster(dealers)),
                ..
            }) => Some(dealers.iter().map(|dealer| dealer.member).collect()),
            _ => None,
        })
        .collect()
}

#[test]
fn the_aggregator_proposes_and_accepts_the_first_h_mutually_ready_dealers() {
    let [first, second, third] = ordered();
    let mut node = verified_all(first);
    let effects = node.step(NOW, ready(second, &[first, second, third], first));
    assert_eq!(rosters_sent(&effects), vec![members(&[first, second])]);
    assert_eq!(accepted(&node), Some(members(&[first, second])));
}

/// A member fixes the aggregator's roster once its dealers' reports name it, and sends it on: a
/// member that was away hears it from any member that fixed it.
#[test]
fn a_member_fixes_the_aggregator_s_roster_and_sends_it_on() {
    let [first, second, third] = ordered();
    let mut node = verified_all(second);
    node.step(NOW, roster(first, &[first, second], second));
    assert_eq!(accepted(&node), None);
    let effects = node.step(NOW, ready(first, &[first, second, third], second));
    assert_eq!(rosters_sent(&effects), vec![members(&[first, second])]);
    assert_eq!(accepted(&node), Some(members(&[first, second])));
}

/// The members agree on a roster by its dealers' reports, and each fixes it once its own report
/// names it too, as it then holds every dealer's checked dealing. A node whose check of a dealer
/// still runs waits, and on its turn chooses no other roster: that would split the members over
/// one they already agree on.
#[test]
fn a_node_waits_for_its_own_report_rather_than_choose_another_roster() {
    let [first, second, third] = ordered();
    let mut node = dealt(second);
    node.step(NOW, shares_from(e3(1), first, second));
    node.step(NOW, shares_from(e3(1), third, second));
    node.step(NOW, shares_checked(e3(1), third, true));
    node.step(SHARE_CHECKPOINT, Input::Tick);
    let start = SHARE_CHECKPOINT + 10;
    node.step(start, ready(first, &[first, third], second));
    node.step(start, ready(third, &[first, second, third], second));
    node.step(start, roster(first, &[first, third], second));
    assert_eq!(
        accepted(&node),
        None,
        "its report leaves the first dealer out"
    );
    node.step(start + 30, Input::Tick);
    node.step(start + ROSTER_TURN, Input::Tick);
    let effects = node.step(start + ROSTER_TURN + HANDOVER, Input::Tick);
    assert!(
        rosters_sent(&effects).is_empty(),
        "it chooses no other roster"
    );
    let checked = start + ROSTER_TURN + HANDOVER + 1;
    let effects = node.step(checked, shares_checked(e3(1), first, true));
    assert_eq!(accepted_from(&effects), Some(address(first)));
}

/// The aggregator proposes once, so it proposes only a roster its own Ready report names. Reports
/// of others can name a dealer this node found failing, and a roster of them would hold the DKG
/// until the next aggregator's turn.
#[test]
fn the_aggregator_proposes_only_a_roster_its_own_report_supports() {
    let [first, second, third] = ordered();
    let mut node = dealt(first);
    node.step(NOW, shares_from(e3(1), third, first));
    node.step(NOW, shares_checked(e3(1), third, false));
    node.step(NOW, shares_from(e3(1), second, first));
    let mut effects = node.step(NOW, ready(second, &[second, third], first));
    effects.extend(node.step(NOW, ready(third, &[second, third], first)));
    effects.extend(node.step(NOW, shares_checked(e3(1), second, true)));
    assert!(
        rosters_sent(&effects).is_empty(),
        "its report leaves the third dealer out"
    );
    let effects = node.step(NOW, ready(second, &[first, second, third], first));
    assert_eq!(rosters_sent(&effects), vec![members(&[first, second])]);
    assert_eq!(accepted(&node), Some(members(&[first, second])));
}

/// Turns run on one clock from the DKG window's start, whatever this node checked: the first
/// member reports and then stays silent, and the second, whose checks finish only near the end of
/// the first turn, still takes over and proposes in its own.
#[test]
fn a_silent_aggregator_s_turn_passes_on_the_shared_clock() {
    let [first, second, third] = ordered();
    let mut node = dealt(second);
    node.step(NOW, ready(first, &[first, third], second));
    node.step(NOW, ready(third, &[first, third], second));
    let late = NOW + ROSTER_TURN - 100;
    for dealer in [first, third] {
        node.step(late, shares_from(e3(1), dealer, second));
        node.step(late, shares_checked(e3(1), dealer, true));
    }
    node.step(NOW + ROSTER_TURN, Input::Tick);
    let effects = node.step(NOW + ROSTER_TURN + HANDOVER, Input::Tick);
    assert_eq!(rosters_sent(&effects), vec![members(&[first, third])]);
}

/// The first member still checks a dealer when the second member's turn comes, and the second
/// proposes. Once its report names that roster, the first fixes it and sends it on instead of
/// choosing one of its own, which the second, outside it, could never join.
#[test]
fn an_aggregator_carries_on_the_roster_a_later_member_proposed() {
    let [first, second, third] = ordered();
    let mut node = dealt(first);
    node.step(NOW, shares_from(e3(1), third, first));
    node.step(NOW, shares_checked(e3(1), third, true));
    node.step(NOW, shares_from(e3(1), second, first));
    node.step(SHARE_CHECKPOINT, Input::Tick);
    let at = SHARE_CHECKPOINT + 500;
    node.step(at, ready(second, &[first, second, third], first));
    node.step(at, ready(third, &[first, third], first));
    let mut effects = node.step(at + 100, roster(second, &[first, third], first));
    effects.extend(node.step(at + 110, shares_checked(e3(1), second, true)));
    assert_eq!(rosters_sent(&effects), vec![members(&[first, third])]);
    assert_eq!(accepted(&node), Some(members(&[first, third])));
}

/// The committee's first member has no aggregator before it, so it chooses a roster up to the
/// last second of its turn: a margin there could leave a last turn with no roster at all.
#[test]
fn the_first_aggregator_chooses_until_its_turn_ends() {
    let [first, second, third] = ordered();
    let mut node = dealt(first);
    node.step(NOW, ready(second, &[second, third], first));
    node.step(NOW, ready(third, &[second, third], first));
    let last = NOW + ROSTER_TURN - 1;
    let mut effects = Vec::new();
    for dealer in [second, third] {
        effects.extend(node.step(last, shares_from(e3(1), dealer, first)));
        effects.extend(node.step(last, shares_checked(e3(1), dealer, true)));
    }
    assert_eq!(rosters_sent(&effects), vec![members(&[second, third])]);
}

/// The first member's turn ends a moment before the roster it chose at the end of that turn
/// arrives. The second waits into its own turn before it chooses, so it carries that roster on and
/// the members hold one.
#[test]
fn a_later_aggregator_waits_for_the_roster_an_earlier_one_chose() {
    let [first, second, third] = ordered();
    let mut node = verified_all(second);
    node.step(NOW, ready(third, &[first, second, third], second));
    let effects = node.step(NOW + ROSTER_TURN, Input::Tick);
    assert!(rosters_sent(&effects).is_empty(), "its turn just started");
    let arrives = NOW + ROSTER_TURN + 1;
    node.step(arrives, ready(first, &[first, second], second));
    let effects = node.step(arrives, roster(first, &[first, second], second));
    assert_eq!(rosters_sent(&effects), vec![members(&[first, second])]);
    assert_eq!(accepted(&node), Some(members(&[first, second])));
}

/// With no roster from before, a later aggregator chooses its own once its wait is over, and the
/// node wakes for it.
#[test]
fn a_later_aggregator_chooses_its_own_roster_once_its_wait_is_over() {
    let [first, second, third] = ordered();
    let mut node = verified_all(second);
    node.step(NOW, ready(third, &[first, second, third], second));
    // A re-send at the half-minute mark, so none falls due as the wait ends.
    node.step(NOW + 30, Input::Tick);
    node.step(NOW + ROSTER_TURN, Input::Tick);
    let chooses = NOW + ROSTER_TURN + HANDOVER;
    assert_eq!(node.next_deadline(), Some(chooses));
    let effects = node.step(chooses - 1, Input::Tick);
    assert!(rosters_sent(&effects).is_empty());
    let effects = node.step(chooses, Input::Tick);
    assert_eq!(rosters_sent(&effects), vec![members(&[second, third])]);
}

/// A wait that ends while the node has no roster to choose wakes it once, not at every step after.
#[test]
fn a_wait_that_ends_without_a_roster_wakes_the_node_once() {
    let [first, second, third] = ordered();
    let mut node = dealt(second);
    node.step(NOW, ready(first, &[first, third], second));
    node.step(NOW, ready(third, &[first, third], second));
    // A re-send at the half-minute mark, so none falls due as the wait ends.
    node.step(NOW + 30, Input::Tick);
    node.step(NOW + ROSTER_TURN, Input::Tick);
    let ends = NOW + ROSTER_TURN + HANDOVER;
    assert_eq!(node.next_deadline(), Some(ends));
    let effects = node.step(ends, Input::Tick);
    assert!(
        rosters_sent(&effects).is_empty(),
        "its own report is not out"
    );
    assert!(node.next_deadline().is_some_and(|next| next > ends));
}

/// A roster's proposer gives it nothing: one from a member outside it counts without that member's
/// report, and still counts once the chain expels that member, so the members that fixed it and
/// the next aggregator agree.
#[test]
fn a_roster_counts_whoever_proposed_it() {
    let [first, second, third] = ordered();
    let mut node = verified_all(second);
    node.step(NOW, roster(first, &[second, third], second));
    let effects = node.step(NOW, ready(third, &[second, third], second));
    assert_eq!(accepted_from(&effects), Some(address(first)));

    let mut node = verified_all(second);
    node.step(NOW, roster(first, &[second, third], second));
    node.step(NOW + 10, expel(first));
    let effects = node.step(NOW + 20, ready(third, &[second, third], second));
    assert_eq!(rosters_sent(&effects), vec![members(&[second, third])]);
    assert_eq!(accepted_from(&effects), Some(address(first)));

    // The expulsion can also come first: the members that fixed the roster before it then still
    // agree with this node.
    let mut node = verified_all(second);
    node.step(NOW, expel(first));
    node.step(NOW + 10, ready(third, &[second, third], second));
    let effects = node.step(NOW + 20, announced(roster(first, &[second, third], second)));
    assert_eq!(accepted_from(&effects), Some(address(first)));
}

/// Every dealer's own report must name the roster: a roster another member proposed before one of
/// its dealers reported is neither carried on nor accepted, as that dealer may never support it.
#[test]
fn a_roster_needs_the_report_of_every_dealer_in_it() {
    let [first, second, third] = ordered();
    let mut node = verified_all(first);
    node.step(NOW, roster(third, &[second, third], first));
    let effects = node.step(NOW, ready(third, &[first, second, third], first));
    assert_eq!(rosters_sent(&effects), vec![members(&[first, third])]);
    assert_eq!(accepted(&node), Some(members(&[first, third])));
}

fn expel(member: u64) -> Input {
    let expelled = ChainFact::MemberExpelled {
        e3: e3(1),
        member: address(member),
    };
    chain(12, expelled)
}

/// A node that was down while the chain expelled a dealer reads the expulsion before the share
/// checkpoint it slept through: the dealer's verified contribution stays in its Ready, but no
/// roster it chooses names that dealer, so the expulsion does not fail its DKG.
#[test]
fn a_node_behind_reads_an_expulsion_before_the_checkpoint_it_slept_through() {
    let [first, second, third] = ordered();
    let mut node = dealt(first);
    node.step(NOW, shares_from(e3(1), second, first));
    node.step(NOW, shares_checked(e3(1), second, true));
    node.step(NOW, ready(second, &[first, second, third], first));
    node.step(NOW, Input::Behind);
    let back = SHARE_CHECKPOINT + 10;
    let mut effects = node.step(back, expel(second));
    effects.extend(node.step(back, Input::CaughtUp));
    assert!(rosters_sent(&effects).is_empty());
    assert_eq!(dkg(&node).failure(), None);
}

/// A successor that was down past the aggregator's turn reads the chain's expulsions before it
/// takes over: it carries on no roster an expulsion it has yet to read ruins.
#[test]
fn a_node_behind_reads_an_expulsion_before_the_turn_it_slept_through() {
    let [first, second, third] = ordered();
    let mut node = verified_all(second);
    node.step(NOW, ready(first, &[first, second, third], second));
    node.step(NOW, ready(third, &[first, second, third], second));
    node.step(NOW, roster(third, &[first, third], second));
    assert_eq!(accepted(&node), None);
    node.step(NOW, Input::Behind);
    let back = NOW + ROSTER_TURN + 10;
    node.step(back, expel(third));
    node.step(back, Input::CaughtUp);
    assert_eq!(dkg(&node).failure(), None);
    let effects = node.step(back + LISTEN, Input::Tick);
    assert_eq!(rosters_sent(&effects), vec![members(&[first, second])]);
}

/// A successor hears its peers only once it caught up, so its wait for an earlier aggregator's
/// roster runs from then: that roster, which may wait in its inbox, wins over one of its own.
#[test]
fn a_successor_back_from_a_stop_waits_to_hear_an_earlier_roster() {
    let [first, second, third] = ordered();
    let mut node = verified_all(second);
    node.step(NOW, ready(first, &[first, second, third], second));
    node.step(NOW + ROSTER_TURN, Input::Tick);
    node.step(NOW + ROSTER_TURN, Input::Behind);
    let back = NOW + ROSTER_TURN + HANDOVER + 100;
    let effects = node.step(back, Input::CaughtUp);
    assert!(rosters_sent(&effects).is_empty());
    let effects = node.step(back + 10, roster(first, &[first, second], second));
    assert_eq!(accepted_from(&effects), Some(address(first)));
}

/// Turns run on one clock: a successor back from a stop late in its own turn counts the turn the
/// others are in. Its wait to hear its peers outlasts that turn, so it chooses
/// nothing and fixes the roster of the member after it.
#[test]
fn a_successor_back_late_in_its_turn_chooses_nothing_and_takes_the_next_one_s_roster() {
    let [first, second, third] = ordered();
    let mut node = verified_all(second);
    node.step(NOW, ready(first, &[first, second, third], second));
    node.step(NOW, ready(third, &[first, second, third], second));
    node.step(NOW + ROSTER_TURN - 1, Input::Behind);
    let next_turn = NOW + 2 * ROSTER_TURN;
    let mut effects = node.step(next_turn - 20, Input::CaughtUp);
    for at in [next_turn - 1, next_turn, next_turn + HANDOVER] {
        effects.extend(node.step(at, Input::Tick));
    }
    assert!(
        rosters_sent(&effects).is_empty(),
        "its turn has no time left"
    );
    let effects = node.step(next_turn + 70, roster(third, &[second, third], second));
    assert_eq!(accepted_from(&effects), Some(address(third)));
}

/// The committee's first member back from a stop does not choose while it may not yet have heard
/// the roster the others fixed: that roster goes again within a re-send interval, and the first
/// member fixes it rather than one of its own.
#[test]
fn the_first_member_back_from_a_stop_listens_before_it_chooses() {
    let [first, second, third] = ordered();
    let mut node = verified_all(first);
    node.step(NOW, Input::Behind);
    let back = NOW + 100;
    node.step(back, Input::CaughtUp);
    let mut effects = node.step(back, ready(third, &[first, second, third], first));
    effects.extend(node.step(back, ready(second, &[first, second, third], first)));
    effects.extend(node.step(back + 1, roster(second, &[first, second], first)));
    effects.extend(node.step(back + LISTEN - 1, Input::Tick));
    assert!(rosters_sent(&effects).is_empty(), "it still listens");
    let effects = node.step(back + LISTEN, Input::Tick);
    assert_eq!(rosters_sent(&effects), vec![members(&[first, second])]);
}

/// A member back from a stop counts the turn the others are in, not one of its own from when the
/// reports reached it: the first member hears them during its turn, which ends before its wait to
/// hear its peers does, so it chooses nothing and fixes the second member's roster.
#[test]
fn a_member_back_from_a_stop_counts_the_turn_the_others_are_in() {
    let [first, second, third] = ordered();
    let mut node = dealt(first);
    for dealer in [second, third] {
        node.step(NOW, shares_from(e3(1), dealer, first));
        node.step(NOW, shares_checked(e3(1), dealer, true));
    }
    node.step(NOW, Input::Behind);
    node.step(NOW + 335, Input::CaughtUp);
    node.step(NOW + 450, ready(second, &[first, second, third], first));
    node.step(NOW + 450, ready(third, &[first, second, third], first));
    let effects = node.step(NOW + 335 + LISTEN, Input::Tick);
    assert!(
        rosters_sent(&effects).is_empty(),
        "the turn is the second's"
    );
    let effects = node.step(NOW + 680, roster(second, &[second, third], first));
    assert_eq!(accepted_from(&effects), Some(address(second)));
}

/// The turns cycle until a roster is fixed: the last member's turn ends too, and the first's comes
/// round again, so a member whose checks finish only after every turn passed still chooses.
#[test]
fn turns_cycle_until_a_roster_is_fixed() {
    let [first, second, third] = ordered();
    let mut node = dealt(first);
    for dealer in [second, third] {
        node.step(NOW, shares_from(e3(1), dealer, first));
        node.step(NOW, ready(dealer, &[first, second, third], first));
    }
    let round_again = NOW + 3 * ROSTER_TURN;
    for at in [NOW + ROSTER_TURN, NOW + 2 * ROSTER_TURN, round_again] {
        node.step(at, Input::Tick);
    }
    for dealer in [second, third] {
        node.step(round_again + 10, shares_checked(e3(1), dealer, true));
    }
    let effects = node.step(round_again + HANDOVER - 1, Input::Tick);
    assert!(rosters_sent(&effects).is_empty(), "it waits into its turn");
    let effects = node.step(round_again + HANDOVER, Input::Tick);
    assert_eq!(rosters_sent(&effects), vec![members(&[first, second])]);
}

/// Once every member had a turn, a roster any member sent may be one others fixed: a member takes
/// the supported roster of a member after the aggregator at once, rather than wait for its turn.
#[test]
fn after_every_turn_a_roster_from_any_member_counts() {
    let [_, second, third] = ordered();
    let mut node = verified_all(second);
    let round_again = NOW + 3 * ROSTER_TURN;
    for at in [NOW + ROSTER_TURN, NOW + 2 * ROSTER_TURN, round_again] {
        node.step(at, Input::Tick);
    }
    node.step(round_again + 10, ready(third, &[second, third], second));
    let effects = node.step(round_again + 10, roster(third, &[second, third], second));
    assert_eq!(accepted_from(&effects), Some(address(third)));
}

/// While a successor waits into its turn, a roster a later member sent out of turn does not win:
/// the earlier aggregator's, arriving within the wait, does. Once the wait is over with no earlier
/// roster, the later member's is carried on rather than a new one chosen.
#[test]
fn a_later_member_s_roster_waits_for_the_successor_s_handover() {
    let [first, second, third] = ordered();
    let mut node = verified_all(second);
    node.step(NOW, ready(third, &[first, second, third], second));
    node.step(NOW + ROSTER_TURN, Input::Tick);
    let effects = node.step(
        NOW + ROSTER_TURN + 1,
        roster(third, &[second, third], second),
    );
    assert!(rosters_sent(&effects).is_empty());
    assert_eq!(accepted(&node), None);
    let arrives = NOW + ROSTER_TURN + 10;
    node.step(arrives, ready(first, &[first, second, third], second));
    let effects = node.step(arrives, roster(first, &[first, second], second));
    assert_eq!(accepted_from(&effects), Some(address(first)));

    let mut node = verified_all(second);
    node.step(NOW, ready(third, &[first, second, third], second));
    node.step(NOW + 30, Input::Tick);
    node.step(NOW + ROSTER_TURN, Input::Tick);
    node.step(
        NOW + ROSTER_TURN + 1,
        roster(third, &[second, third], second),
    );
    let effects = node.step(NOW + ROSTER_TURN + HANDOVER, Input::Tick);
    assert_eq!(rosters_sent(&effects), vec![members(&[second, third])]);
}

#[test]
fn a_later_member_s_roster_waits_until_the_aggregator_s_budget_runs_out() {
    let [first, second, third] = ordered();
    let mut node = verified_all(third);
    node.step(NOW, ready(second, &[first, second, third], third));
    node.step(NOW, roster(second, &[second, third], third));
    assert_eq!(accepted(&node), None);
    node.step(NOW + ROSTER_TURN - 1, Input::Tick);
    assert_eq!(accepted(&node), None);
    node.step(NOW + ROSTER_TURN, Input::Tick);
    assert_eq!(accepted(&node), Some(members(&[second, third])));
}

#[test]
fn an_accepted_roster_is_fixed() {
    let [first, second, third] = ordered();
    let mut node = verified_all(third);
    node.step(NOW, ready(second, &[first, second, third], third));
    node.step(NOW, roster(second, &[second, third], third));
    node.step(NOW + ROSTER_TURN, Input::Tick);
    node.step(
        NOW + ROSTER_TURN,
        ready(first, &[first, second, third], third),
    );
    node.step(NOW + ROSTER_TURN, roster(first, &[first, third], third));
    assert_eq!(accepted(&node), Some(members(&[second, third])));
}

#[test]
fn an_expelled_aggregator_hands_over_at_once() {
    let [first, second, third] = ordered();
    let mut node = verified_all(third);
    node.step(NOW, ready(second, &[first, second, third], third));
    node.step(NOW, roster(second, &[second, third], third));
    let expelled = ChainFact::MemberExpelled {
        e3: e3(1),
        member: address(first),
    };
    node.step(NOW, chain(12, expelled));
    assert_eq!(accepted(&node), Some(members(&[second, third])));
}

/// Operator `me` after it dealt its shares, on a chain that takes accusations.
fn dealt_accusing(me: u64) -> Node {
    let mut node = Node::new(address(me));
    node.step(0, chain(2, ChainFact::SlashingManager { manager: MANAGER }));
    node.step(0, chain(3, ChainFact::VoteValidity { secs: 600 }));
    node.step(0, requested(10, e3(1)));
    node.step(NOW, finalized(11, e3(1), committee()));
    let effects = node.step(NOW, key_made(e3(1), own_key(0xee)));
    node.step(NOW, sign(me, signing(&effects)));
    for n in others(me) {
        add_valid_key(&mut node, n);
    }
    let effects = node.step(NOW, shares_made(e3(1), own_shares(&others(me))));
    node.step(NOW, sign(me, signing(&effects)));
    node
}

/// Operator `me` after it dealt and verified every other member's shares, on a chain that takes
/// accusations.
fn accusing(me: u64) -> Node {
    let mut node = dealt_accusing(me);
    for n in others(me) {
        node.step(NOW, shares_from(e3(1), n, me));
        node.step(NOW, shares_checked(e3(1), n, true));
    }
    node
}

const MANAGER: Address = Address::repeat_byte(0x5a);

/// `accuser` accuses `accused` of a failing proof, and this node, `me`, finds it failing too: H
/// members have found it, so it is convicted.
fn convict(node: &mut Node, me: u64, accused: u64, accuser: u64) {
    let proof = proof(0x51);
    let signed = SignedProof {
        signature: signature(
            accused,
            proof.payload_signing_hash(e3(1), ProofType::C0PkBfv),
        ),
        proof: proof.clone(),
    };
    let data_hash = B256::repeat_byte(0xd1);
    let vote = Vote {
        e3: e3(1),
        accusation_id: accusation_id(e3(1), address(accused), ProofType::C0PkBfv),
        voter: address(accuser),
        data_hash,
        issued_at: NOW,
        deadline: NOW + 600,
    };
    let vote = SignedVote {
        signature: signature(accuser, vote.signing_hash(MANAGER)),
        vote,
    };
    let accuse = AccusationMessage::Accuse {
        accused: address(accused),
        proof_type: ProofType::C0PkBfv,
        proof: signed,
        vote,
    };
    node.step(
        NOW,
        Input::Peer(PeerMessage {
            e3: e3(1),
            sender: address(accuser),
            body: Body::Accusation(accuse),
        }),
    );
    let verified = WorkResult::Accusation(AccusationWorkResult::Verified {
        proof_type: ProofType::C0PkBfv,
        proof,
        fails: true,
        data_hash,
    });
    let effects = node.step(
        NOW,
        Input::Job(JobDone {
            e3: e3(1),
            result: verified,
        }),
    );
    node.step(NOW, sign(me, signing(&effects)));
}

/// Members count votes at different times, so a conviction moves no roster turn: the member H
/// members found sending a failing proof keeps its turn, and the next member's comes on time.
#[test]
fn a_convicted_member_keeps_its_roster_turn() {
    let [first, second, third] = ordered();
    let mut node = accusing(third);
    node.step(NOW, ready(second, &[first, second, third], third));
    node.step(NOW, roster(second, &[second, third], third));
    convict(&mut node, third, first, second);
    assert_eq!(accepted(&node), None);
    node.step(NOW + ROSTER_TURN, Input::Tick);
    assert_eq!(accepted(&node), Some(members(&[second, third])));
}

/// A member H members found sending a failing proof takes no place in a roster this node chooses.
#[test]
fn the_roster_this_node_proposes_leaves_out_a_convicted_member() {
    let [first, second, third] = ordered();
    let mut node = accusing(first);
    convict(&mut node, first, second, third);
    let effects = node.step(NOW, ready(third, &[first, second, third], first));
    assert_eq!(rosters_sent(&effects), vec![members(&[first, third])]);
    assert_eq!(accepted(&node), Some(members(&[first, third])));
}

/// Nodes count votes at different times, so a roster is judged only by chain facts: this node
/// does not refuse one that names a member it has found convicted.
#[test]
fn a_received_roster_that_names_a_convicted_member_is_accepted() {
    let [first, second, third] = ordered();
    let mut node = accusing(second);
    convict(&mut node, second, third, first);
    node.step(NOW, ready(third, &[second, third], second));
    node.step(NOW, roster(first, &[second, third], second));
    node.step(NOW, ready(first, &[first, second, third], second));
    assert_eq!(accepted(&node), Some(members(&[second, third])));
}

#[test]
fn a_roster_with_an_expelled_member_is_never_accepted() {
    let [first, second, third] = ordered();
    let mut node = verified_all(second);
    node.step(NOW, ready(first, &[first, second, third], second));
    let expelled = ChainFact::MemberExpelled {
        e3: e3(1),
        member: address(third),
    };
    node.step(NOW, chain(12, expelled));
    node.step(NOW, roster(first, &[first, third], second));
    assert_eq!(accepted(&node), None);
}

#[test]
fn a_roster_needs_every_pair_of_its_dealers_to_name_each_other() {
    let [first, second, third] = ordered();
    let mut node = verified_all(first);
    let effects = node.step(NOW, ready(second, &[second, third], first));
    assert!(rosters_sent(&effects).is_empty());
    let effects = node.step(NOW, ready(third, &[first, second, third], first));
    assert_eq!(rosters_sent(&effects), vec![members(&[first, third])]);
}

/// A shares check still out when the node restarts stays owed after the roster formed without its
/// dealer and the key is out, until the manager stops taking slashes. Its failing verdict then
/// accuses the dealer once, with the C1 the dealer signed. The roster stays as it was.
#[test]
fn a_failing_c1_found_after_a_restart_and_the_key_accuses_once_with_the_dealer_s_proof() {
    let [first, second, third] = ordered();
    let mut node = dealt_accusing(second);
    node.step(NOW, shares_from(e3(1), first, second));
    node.step(NOW, shares_checked(e3(1), first, true));
    let shares = shares_from(e3(1), third, second);
    let Input::Peer(PeerMessage {
        body: Body::Dkg(DkgMessage::Shares(sent)),
        ..
    }) = &shares
    else {
        unreachable!("shares_from builds shares");
    };
    let c1 = sent.c1.clone();
    let check = node
        .step(NOW, shares)
        .into_iter()
        .find(|effect| matches!(effect, Effect::Run(job) if job.work.check().is_some()))
        .expect("the shares check");

    // The node and its outbox both come back from disk.
    let restart = (node, check);
    let (mut node, check): (Node, Effect) =
        bincode::deserialize(&bincode::serialize(&restart).unwrap()).unwrap();
    let check = check.owing();
    let later = SHARE_CHECKPOINT;
    node.step(later, Input::Tick);
    node.step(later, ready(first, &[first, second], second));
    node.step(later, roster(first, &[first, second], second));
    assert_eq!(accepted(&node), Some(members(&[first, second])));
    node.step(
        later,
        key_published(20, e3(1), committee(), members(&[first, second])),
    );
    assert!(node.owes(&check), "its verdict can still accuse");
    assert_eq!(node.owed_until(&check), Some(SLASH_DEADLINE + 1));

    let failed = Input::Job(JobDone {
        e3: e3(1),
        result: WorkResult::Dkg(DkgWorkResult::SharesChecked {
            dealer: address(third),
            verdict: Verdict::Fails(Fault {
                proof_type: ProofType::C1PkGeneration,
                proof: c1.proof.clone(),
                data_hash: B256::repeat_byte(0xd3),
            }),
        }),
    });
    let effects = node.step(later, failed.clone());
    let effects = node.step(later, sign(second, signing(&effects)));
    let accusations: Vec<_> = effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::Gossip(PeerMessage {
                body:
                    Body::Accusation(AccusationMessage::Accuse {
                        accused,
                        proof_type,
                        proof,
                        ..
                    }),
                ..
            }) => Some((*accused, *proof_type, proof.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(
        accusations,
        [(address(third), ProofType::C1PkGeneration, c1)]
    );
    assert_eq!(accepted(&node), Some(members(&[first, second])));
    assert!(node.step(later, failed).is_empty());
}
