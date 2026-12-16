// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

use super::*;
use crate::{
    dkg::{DkgFailure, DkgWork, KeyshareMessage},
    node::{ChainFact, Job, Note, Noted, Work},
};
use e3_committee::CiphernodesCommitteeSize;

fn decryption_key_jobs(effects: &[Effect]) -> Vec<&DkgWork> {
    effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::Run(Job {
                work: Work::Dkg(work @ DkgWork::MakeDecryptionKey { .. }),
                ..
            }) => Some(work),
            _ => None,
        })
        .collect()
}

fn checks_of_decryption_keys(effects: &[Effect]) -> Vec<Address> {
    effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::Run(Job {
                work: Work::Dkg(DkgWork::CheckDecryptionKey { member, .. }),
                ..
            }) => Some(*member),
            _ => None,
        })
        .collect()
}

fn keyshares_sent(effects: &[Effect]) -> Vec<&KeyshareMessage> {
    effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::Gossip(PeerMessage {
                body: Body::Dkg(DkgMessage::Keyshare(keyshare)),
                ..
            }) => Some(keyshare),
            _ => None,
        })
        .collect()
}

#[test]
fn a_roster_member_sums_the_other_roster_dealers_shares_and_binds_every_roster_c2() {
    let [first, second, _] = ordered();
    let (_, effects) = first_with_roster();
    let [DkgWork::MakeDecryptionKey { shares, c2, .. }] = decryption_key_jobs(&effects)[..] else {
        panic!("one decryption key job, got {effects:?}");
    };
    assert_eq!(
        shares.keys().copied().collect::<Vec<_>>(),
        members(&[second])
    );
    assert_eq!(
        c2.keys().copied().collect::<Vec<_>>(),
        members(&[first, second])
    );
}

#[test]
fn a_member_outside_the_roster_makes_no_decryption_key_but_checks_the_roster_s() {
    let [first, second, third] = ordered();
    let mut node = verified_all(third);
    node.step(NOW, ready(first, &[first, second, third], third));
    node.step(NOW, ready(second, &[first, second, third], third));
    let effects = node.step(NOW, roster(first, &[first, second], third));
    assert_eq!(accepted(&node), Some(members(&[first, second])));
    assert!(decryption_key_jobs(&effects).is_empty());
    let effects = node.step(NOW, decryption_key(e3(1), first, first));
    assert_eq!(checks_of_decryption_keys(&effects), members(&[first]));
}

#[test]
fn the_keyshare_waits_for_every_other_roster_member_s_c4_verdict() {
    let [_, second, _] = ordered();
    let mut node = first_with_decryption_key();
    assert_eq!(
        checks_of_decryption_keys(&node.step(NOW, decryption_key(e3(1), second, second))),
        members(&[second])
    );
    let effects = node.step(NOW, decryption_key_checked(e3(1), second, true));
    let own = own_shares(&[]);
    let [keyshare] = keyshares_sent(&effects)[..] else {
        panic!("one keyshare, got {effects:?}");
    };
    assert_eq!(keyshare.pk_share, own.pk_share);
    assert_eq!(keyshare.c1.proof, own.c1);
}

#[test]
fn c4_proofs_are_checked_only_when_signed_by_their_member() {
    let [first, second, _] = ordered();
    let mut node = first_with_decryption_key();
    assert!(node
        .step(NOW, decryption_key(e3(1), second, first))
        .is_empty());
}

#[test]
fn c4_proofs_sent_before_the_roster_are_checked_once_it_is_accepted() {
    let [first, second, third] = ordered();
    let mut node = verified_all(first);
    assert!(node
        .step(NOW, decryption_key(e3(1), second, second))
        .is_empty());
    let effects = node.step(NOW, ready(second, &[first, second, third], first));
    assert_eq!(checks_of_decryption_keys(&effects), members(&[second]));
}

#[test]
fn t_or_fewer_valid_decryption_keys_fail_the_dkg() {
    let [_, second, _] = ordered();
    let mut node = first_with_decryption_key();
    node.step(NOW, decryption_key(e3(1), second, second));
    let effects = node.step(NOW, decryption_key_checked(e3(1), second, false));
    assert!(keyshares_sent(&effects).is_empty());
    assert_eq!(
        dkg(&node).failure(),
        Some(DkgFailure::TooFewValidDecryptionKeys)
    );
}

#[test]
fn expelling_a_roster_member_fails_the_dkg() {
    let [_, second, _] = ordered();
    let mut node = first_with_decryption_key();
    let expelled = ChainFact::MemberExpelled {
        e3: e3(1),
        member: address(second),
    };
    node.step(NOW, chain(12, expelled));
    assert_eq!(dkg(&node).failure(), Some(DkgFailure::RosterMemberExpelled));
}

/// Operator ME in a Small committee (H = 14, T = 9) with the 18 operators of lowest address among
/// operators 1 to 100, in the roster of ME and the first 13 others in party order, after it sent
/// its C4. `sent` other roster members sent theirs, and the first `valid` of those were checked
/// valid. Returns the node and the other roster members, in party order.
fn small_roster_member(sent: usize, valid: usize) -> (Node, Vec<u64>) {
    let mut operators: Vec<u64> = (1..=100).collect();
    operators.sort_by_key(|n| address(*n));
    operators.truncate(18);
    operators.push(ME);
    operators.sort_by_key(|n| address(*n));
    let others: Vec<u64> = operators.iter().copied().filter(|n| *n != ME).collect();
    let mut node = Node::new(address(ME));
    let request = ChainFact::E3Requested {
        e3: e3(1),
        params: params(CiphernodesCommitteeSize::Small),
        interfold: INTERFOLD,
        attestation: ATTESTATION,
        request: REQUEST,
        committee_deadline: COMMITTEE_DEADLINE,
        seed: None,
        lifecycle_deadline: LIFECYCLE_DEADLINE,
    };
    node.step(0, chain(10, request));
    node.step(NOW, finalized(11, e3(1), members(&operators)));
    let effects = node.step(NOW, key_made(e3(1), own_key(0xee)));
    node.step(NOW, sign(ME, signing(&effects)));
    for n in &others {
        add_valid_key(&mut node, *n);
    }
    let effects = node.step(NOW, shares_made(e3(1), own_shares(&others)));
    node.step(NOW, sign(ME, signing(&effects)));
    for n in &others {
        node.step(NOW, shares_from(e3(1), *n, ME));
        node.step(NOW, shares_checked(e3(1), *n, true));
    }
    let roster_others = others[..13].to_vec();
    let dealers: Vec<u64> = roster_others.iter().copied().chain([ME]).collect();
    let proposer = operators[0];
    assert_ne!(proposer, ME, "another member proposes the roster");
    for n in &roster_others {
        node.step(NOW, ready(*n, &operators, ME));
    }
    node.step(NOW, roster(proposer, &dealers, ME));
    assert_eq!(accepted(&node), Some(members(&dealers)));
    let effects = node.step(NOW, decryption_key_made(e3(1), own_decryption_key(0xd4)));
    node.step(NOW, sign(ME, signing(&effects)));
    for n in &roster_others[..sent] {
        node.step(NOW, decryption_key(e3(1), *n, *n));
    }
    for n in &roster_others[..valid] {
        node.step(NOW, decryption_key_checked(e3(1), *n, true));
    }
    (node, roster_others)
}

/// A C4 that never came, or whose check does not finish, holds a roster member's keyshare only
/// until the C4 cutoff: with more than T valid keys it goes then, and the operator reads which
/// verdicts were out.
#[test]
fn from_the_c4_cutoff_more_than_t_valid_keys_send_the_keyshare() {
    let (mut node, roster) = small_roster_member(12, 10);
    let cutoff = dkg(&node).c4_cutoff();
    assert!(keyshares_sent(&node.step(cutoff - 1, Input::Tick)).is_empty());
    let effects = node.step(cutoff, Input::Tick);
    assert_eq!(keyshares_sent(&effects).len(), 1);
    let noted = effects.iter().find_map(|effect| match effect {
        Effect::Note(Note {
            event:
                Noted::KeyshareAtC4Cutoff {
                    missing,
                    unfinished,
                },
            ..
        }) => Some((missing.clone(), unfinished.clone())),
        _ => None,
    });
    assert_eq!(
        noted,
        Some((members(&roster[12..]), members(&roster[10..12])))
    );
}

/// At the cutoff T valid keys are too few to send the keyshare; the verdicts still out can bring
/// more.
#[test]
fn at_the_c4_cutoff_t_valid_keys_still_wait() {
    let (mut node, roster) = small_roster_member(13, 8);
    let cutoff = dkg(&node).c4_cutoff();
    assert!(keyshares_sent(&node.step(cutoff, Input::Tick)).is_empty());
    assert_eq!(dkg(&node).failure(), None);
    let effects = node.step(cutoff, decryption_key_checked(e3(1), roster[8], true));
    assert_eq!(keyshares_sent(&effects).len(), 1);
}

/// A node that wakes past the DKG deadline does nothing that was due before it: one tick across
/// the C4 cutoff and the deadline fails the DKG and sends no keyshare.
#[test]
fn a_wake_past_the_deadline_fails_the_dkg_without_the_keyshare_due_at_the_c4_cutoff() {
    let (mut node, _) = small_roster_member(12, 10);
    let deadline = TIMING.deadline;
    assert!(dkg(&node).c4_cutoff() < deadline);
    let effects = node.step(deadline, Input::Tick);
    assert!(keyshares_sent(&effects).is_empty(), "{effects:?}");
    assert_eq!(dkg(&node).failure(), Some(DkgFailure::DeadlinePassed));
}
