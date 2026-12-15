// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

use super::*;
use crate::{
    decryption::DecryptionWork,
    dkg::{
        Authorization, DkgProofs, DkgWork, FoldAttestation, KeyPublication, OwnShares,
        RecipientShares,
    },
    node::{ChainFact, Job, Submission, Transaction, Work},
    proof::ZkProof,
};
use alloy_primitives::B256;

const KEY_BUDGET: u64 = 40 * 60;

fn jobs(effects: &[Effect]) -> Vec<&DkgWork> {
    effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::Run(Job {
                work: Work::Dkg(work),
                ..
            }) => Some(work),
            _ => None,
        })
        .collect()
}

fn aggregations(effects: &[Effect]) -> usize {
    let aggregations = jobs(effects)
        .into_iter()
        .filter(|work| matches!(work, DkgWork::AggregateKey { .. }));
    aggregations.count()
}

/// The steps of the roster's fold in `effects`: each step's first slot, the folds going into it,
/// and the accumulator it extends.
fn fold_steps(effects: &[Effect]) -> Vec<(u32, Vec<&ZkProof>, Option<&ZkProof>)> {
    let steps = jobs(effects).into_iter().filter_map(|work| match work {
        DkgWork::FoldRoster {
            first,
            folds,
            accumulator,
            ..
        } => Some((*first, folds.iter().collect(), accumulator.as_ref())),
        _ => None,
    });
    steps.collect()
}

fn publications(effects: &[Effect]) -> Vec<&KeyPublication> {
    effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::Submit(Submission {
                transaction: Transaction::PublishCommittee(publication),
                ..
            }) => Some(publication),
            _ => None,
        })
        .collect()
}

/// The first member, the key aggregator, after it sent its keyshare: the second member's C4
/// passed.
fn first_with_keyshare() -> (Node, Vec<Effect>) {
    let [_, second, _] = ordered();
    let mut node = first_with_decryption_key();
    node.step(NOW, decryption_key(e3(1), second, second));
    let effects = node.step(NOW, decryption_key_checked(e3(1), second, true));
    (node, effects)
}

/// The first member with every roster keyshare here and its own fold sent.
fn first_with_every_keyshare() -> Node {
    let [first, second, _] = ordered();
    let (mut node, _) = first_with_keyshare();
    let roster = roster_key(&node);
    node.step(NOW, keyshare(e3(1), second, roster));
    let effects = node.step(NOW, proofs_folded(e3(1), node_fold(0xf0)));
    node.step(NOW, sign(first, signing(&effects)));
    node
}

/// The first member after it dealt `made`, verified every other member's shares, and sent its
/// C4 proofs for the full roster, with the effects of that last step.
fn first_dealing(made: OwnShares) -> (Node, Vec<Effect>) {
    let [first, second, third] = ordered();
    let mut node = with_its_key(first);
    for n in others(first) {
        add_valid_key(&mut node, n);
    }
    let effects = node.step(NOW, shares_made(e3(1), made));
    node.step(NOW, sign(first, signing(&effects)));
    for n in others(first) {
        node.step(NOW, shares_from(e3(1), n, first));
        node.step(NOW, shares_checked(e3(1), n, true));
    }
    node.step(NOW, ready(second, &[first, second, third], first));
    let effects = node.step(NOW, decryption_key_made(e3(1), own_decryption_key(0xd4)));
    let effects = node.step(NOW, sign(first, signing(&effects)));
    (node, effects)
}

fn folds(effects: &[Effect]) -> Vec<(Address, &[Address], &DkgProofs)> {
    let folds = jobs(effects).into_iter().filter_map(|work| match work {
        DkgWork::FoldProofs {
            member,
            committee,
            proofs,
        } => Some((*member, committee.as_slice(), &**proofs)),
        _ => None,
    });
    folds.collect()
}

#[test]
fn a_roster_member_folds_every_dkg_proof_it_made_and_attests_the_fold_for_its_slot() {
    let [first, ..] = ordered();
    let mut made = own_shares(&others(first));
    // A withheld slot is never sent, but its C3 proofs still go into the fold.
    let withheld = address(others(first)[0]);
    made.recipients
        .get_mut(&withheld)
        .expect("a recipient")
        .shares = None;
    let (mut node, effects) = first_dealing(made.clone());
    let c3 = |proofs: fn(&RecipientShares) -> &Vec<ZkProof>| {
        made.recipients
            .iter()
            .map(|(member, recipient)| (*member, proofs(recipient).clone()))
            .collect()
    };
    let expected = DkgProofs {
        c0: own_key(0xee).proof,
        c1: made.c1.clone(),
        c2a: made.c2a.clone(),
        c2b: made.c2b.clone().expect("a secret-shared dealer's C2b"),
        c3a: c3(|recipient| &recipient.c3a),
        c3b: c3(|recipient| &recipient.c3b),
        c4a: own_decryption_key(0xd4).c4a,
        c4b: own_decryption_key(0xd4).c4b,
    };
    assert_eq!(
        folds(&effects),
        [(address(first), members(&ordered()).as_slice(), &expected)]
    );

    let effects = node.step(NOW, proofs_folded(e3(1), node_fold(0xf0)));
    let attestation = FoldAttestation {
        e3: e3(1),
        verifier: ATTESTATION.verifier,
        registry: ATTESTATION.registry,
        party_id: 0,
        sk_agg_commit: node_fold(0xf0).sk_agg_commit,
        esm_agg_commit: node_fold(0xf0).esm_agg_commit,
    };
    assert_eq!(signing(&effects).hashes, vec![attestation.signing_hash()]);
}

#[test]
fn the_aggregator_starts_once_every_roster_member_s_keyshare_for_its_roster_is_in() {
    let [first, second, _] = ordered();
    let (mut node, _) = first_with_keyshare();
    let effects = node.step(NOW, proofs_folded(e3(1), node_fold(0xf0)));
    let effects = node.step(NOW, sign(first, signing(&effects)));
    assert!(
        fold_steps(&effects).is_empty(),
        "the second keyshare is missing"
    );
    let other_roster = keyshare(e3(1), second, B256::repeat_byte(0x07));
    assert!(node.step(NOW, other_roster).is_empty());
    let effects = node.step(NOW, keyshare(e3(1), second, roster_key(&node)));
    assert_eq!(
        fold_steps(&effects),
        [(0, vec![&node_fold(0xf0).proof], None)]
    );
}

/// A keyshare can arrive before this node accepts a roster. One for another roster then makes way
/// for the member's keyshare for the accepted roster, and only that one starts the key.
#[test]
fn an_early_keyshare_for_another_roster_makes_way_for_the_member_s_keyshare_for_this_one() {
    let [first, second, third] = ordered();
    let mut node = verified_all(first);
    node.step(NOW, keyshare(e3(1), second, B256::repeat_byte(0x07)));
    node.step(NOW, ready(second, &[first, second, third], first));
    let effects = node.step(NOW, decryption_key_made(e3(1), own_decryption_key(0xd4)));
    node.step(NOW, sign(first, signing(&effects)));
    node.step(NOW, decryption_key(e3(1), second, second));
    node.step(NOW, decryption_key_checked(e3(1), second, true));
    let effects = node.step(NOW, proofs_folded(e3(1), node_fold(0xf0)));
    let effects = node.step(NOW, sign(first, signing(&effects)));
    assert!(
        fold_steps(&effects).is_empty(),
        "the early keyshare names another roster"
    );
    let effects = node.step(NOW, keyshare(e3(1), second, roster_key(&node)));
    assert_eq!(
        fold_steps(&effects),
        [(0, vec![&node_fold(0xf0).proof], None)]
    );
}

/// Every member checked the roster dealers' public-key shares with their shares: the key sums
/// those, in roster order.
#[test]
fn the_aggregator_sums_the_public_key_shares_it_checked_once_every_slot_is_folded() {
    let [first, second, _] = ordered();
    let mut node = first_with_every_keyshare();
    assert_eq!(
        aggregations(&node.step(NOW, fold(e3(1), second, 1, second))),
        0
    );
    assert_eq!(
        aggregations(&node.step(NOW, roster_folded(e3(1), 0, 0xa0))),
        0
    );
    let effects = node.step(NOW, roster_folded(e3(1), 1, 0xa1));
    assert_eq!(aggregations(&effects), 1);
    let aggregated = jobs(&effects).into_iter().find_map(|work| match work {
        DkgWork::AggregateKey {
            pk_shares,
            accumulator,
            ..
        } => Some((pk_shares, accumulator)),
        _ => None,
    });
    let pk_share = |n: u64| {
        let Input::Peer(PeerMessage {
            body: Body::Dkg(DkgMessage::Shares(message)),
            ..
        }) = shares_from(e3(1), n, first)
        else {
            unreachable!("shares_from builds shares");
        };
        message.pk_share
    };
    let expected = vec![own_shares(&[]).pk_share, pk_share(second)];
    assert_eq!(aggregated, Some((&expected, &proof(0xa1))));
}

/// Folding starts as soon as the first slot's fold is here, and a step extends the one before it.
#[test]
fn the_roster_is_folded_a_step_at_a_time_as_its_folds_arrive() {
    let [first, second, _] = ordered();
    let (mut node, _) = first_with_keyshare();
    node.step(NOW, keyshare(e3(1), second, roster_key(&node)));
    let effects = node.step(NOW, proofs_folded(e3(1), node_fold(0xf0)));
    let effects = node.step(NOW, sign(first, signing(&effects)));
    assert_eq!(
        fold_steps(&effects),
        [(0, vec![&node_fold(0xf0).proof], None)]
    );
    let effects = node.step(NOW, fold(e3(1), second, 1, second));
    assert!(fold_steps(&effects).is_empty(), "one step at a time");
    let effects = node.step(NOW, roster_folded(e3(1), 0, 0xa0));
    let [(1, _, Some(accumulator))] = &fold_steps(&effects)[..] else {
        panic!("the next slot, got {effects:?}");
    };
    assert_eq!(*accumulator, &proof(0xa0));
}

/// The key aggregator mid-fold, with every keyshare here: the step from slot 0 is done and the
/// step from slot 1 runs. With the effects that started that step.
pub(crate) fn folding_aggregator() -> (Node, Vec<Effect>) {
    let [first, second, _] = ordered();
    let (mut node, _) = first_with_keyshare();
    node.step(NOW, keyshare(e3(1), second, roster_key(&node)));
    let effects = node.step(NOW, proofs_folded(e3(1), node_fold(0xf0)));
    node.step(NOW, sign(first, signing(&effects)));
    node.step(NOW, fold(e3(1), second, 1, second));
    let effects = node.step(NOW, roster_folded(e3(1), 0, 0xa0));
    assert_eq!(fold_steps(&effects).len(), 1, "the step from slot 1");
    (node, effects)
}

/// A step's result that comes again, as after a restart, moves the fold on once.
#[test]
fn a_fold_step_that_finishes_again_counts_once() {
    let (mut node, _) = folding_aggregator();
    let again = node.step(NOW, roster_folded(e3(1), 0, 0xa0));
    assert!(fold_steps(&again).is_empty() && aggregations(&again) == 0);
    let effects = node.step(NOW, roster_folded(e3(1), 1, 0xa1));
    assert_eq!(aggregations(&effects), 1);
    let again = node.step(NOW, roster_folded(e3(1), 1, 0xa1));
    assert!(fold_steps(&again).is_empty() && aggregations(&again) == 0);
}

/// The circuit fixes the slots' order, so a later member's fold waits for the earlier ones.
#[test]
fn a_fold_that_arrives_early_waits_for_its_slot() {
    let [first, second, _] = ordered();
    let (mut node, _) = first_with_keyshare();
    node.step(NOW, keyshare(e3(1), second, roster_key(&node)));
    let effects = node.step(NOW, fold(e3(1), second, 1, second));
    assert!(fold_steps(&effects).is_empty());
    let effects = node.step(NOW, proofs_folded(e3(1), node_fold(0xf0)));
    let effects = node.step(NOW, sign(first, signing(&effects)));
    assert_eq!(
        fold_steps(&effects),
        [(0, vec![&node_fold(0xf0).proof], None)]
    );
}

/// A step verifies three node folds; a roster that fits in one step splits, so the key's fold ends
/// on a fold step rather than the kernel.
#[test]
fn the_roster_folds_three_slots_a_step() {
    let schedule = |slots| {
        let mut steps = Vec::new();
        let mut filled = 0;
        while filled < slots {
            let step = crate::dkg::roster_fold_step(filled, slots);
            steps.push(step);
            filled += step;
        }
        steps
    };
    assert_eq!(schedule(2), [1, 1]);
    assert_eq!(schedule(3), [1, 2]);
    assert_eq!(schedule(5), [3, 2]);
    assert_eq!(schedule(14), [3, 3, 3, 3, 2]);
    assert_eq!(schedule(34), [[3; 11].as_slice(), &[1]].concat());
}

#[test]
fn a_fold_attested_for_another_slot_does_not_count() {
    let [_, second, _] = ordered();
    let mut node = first_with_every_keyshare();
    node.step(NOW, fold(e3(1), second, 2, second));
    let effects = node.step(NOW, roster_folded(e3(1), 0, 0xa0));
    assert!(fold_steps(&effects).is_empty());
}

#[test]
fn the_aggregator_asks_the_chain_writer_to_publish_the_key_with_every_attestation() {
    let [_, second, _] = ordered();
    let mut node = first_with_every_keyshare();
    node.step(NOW, fold(e3(1), second, 1, second));
    node.step(NOW, roster_folded(e3(1), 0, 0xa0));
    node.step(NOW, roster_folded(e3(1), 1, 0xa1));
    let effects = node.step(NOW, key_aggregated(e3(1), 0x5e));
    let [publication] = publications(&effects)[..] else {
        panic!("one publication, got {effects:?}");
    };
    assert_eq!(publication.commitment, B256::repeat_byte(!0x5e));
    let Authorization::Fold(attestations) = &publication.authorization else {
        panic!("fold attestations, got {:?}", publication.authorization);
    };
    let slots: Vec<u64> = attestations.iter().map(|a| a.party_id).collect();
    assert_eq!(slots, vec![0, 1]);
}

#[test]
fn the_next_member_aggregates_when_the_aggregator_s_budget_runs_out() {
    let [first, second, third] = ordered();
    let mut node = verified_all(second);
    node.step(NOW, ready(first, &[first, second, third], second));
    node.step(NOW, roster(first, &[first, second], second));
    let effects = node.step(NOW, decryption_key_made(e3(1), own_decryption_key(0xd4)));
    node.step(NOW, sign(second, signing(&effects)));
    node.step(NOW, decryption_key(e3(1), first, first));
    node.step(NOW, decryption_key_checked(e3(1), first, true));
    node.step(NOW, fold(e3(1), first, 0, first));
    let effects = node.step(NOW, keyshare(e3(1), first, roster_key(&node)));
    assert!(fold_steps(&effects).is_empty());
    assert!(fold_steps(&node.step(NOW + KEY_BUDGET - 1, Input::Tick)).is_empty());
    let effects = node.step(NOW + KEY_BUDGET, Input::Tick);
    assert_eq!(
        fold_steps(&effects),
        [(0, vec![&node_fold(first as u8).proof], None)]
    );
}

#[test]
fn a_published_key_ends_the_dkg() {
    let [first, second, _] = ordered();
    let (mut node, _) = first_with_keyshare();
    node.step(
        NOW,
        key_published(12, e3(1), committee(), members(&[first, second])),
    );
    assert!(dkg(&node).published());
    assert_eq!(dkg(&node).next_deadline(), None);
    node.step(TIMING.deadline, Input::Tick);
    assert_eq!(dkg(&node).failure(), None);
}

#[test]
fn decryption_gets_this_node_s_key_only_for_the_roster_it_summed() {
    let [first, second, third] = ordered();
    let (mut summed, _) = first_with_keyshare();
    let (mut other, _) = first_with_keyshare();
    summed.step(
        NOW,
        key_published(12, e3(1), committee(), members(&[first, second])),
    );
    other.step(
        NOW,
        key_published(12, e3(1), committee(), members(&[first, third])),
    );
    let decryption_work = |node: &mut Node| {
        node.step(NOW, ciphertext_ready(13, e3(1)));
        let effects = node.step(NOW, ciphertext_fetched(e3(1)));
        effects
            .iter()
            .filter(|effect| {
                matches!(
                    effect,
                    Effect::Run(Job {
                        work: Work::Decryption(_),
                        ..
                    })
                )
            })
            .count()
    };
    assert_eq!(decryption_work(&mut summed), 1);
    assert_eq!(decryption_work(&mut other), 0);
}

/// The chain can expel a member after this node's DKG failed here, when the deadline passed before
/// the node read the key's publication. Decryption still leaves the expelled member out of its
/// turn to aggregate, so the next member checks the shares at once.
#[test]
fn an_expulsion_read_after_the_local_deadline_still_reaches_decryption() {
    let [first, second, third] = ordered();
    let mut node = verified_all(second);
    node.step(NOW, ready(first, &[first, second, third], second));
    node.step(NOW, ready(third, &[first, second, third], second));
    node.step(NOW, roster(first, &[second, third], second));
    assert_eq!(accepted(&node), Some(members(&[second, third])));
    let effects = node.step(NOW, decryption_key_made(e3(1), own_decryption_key(0xd4)));
    node.step(NOW, sign(second, signing(&effects)));
    let late = TIMING.deadline + 1;
    node.step(late, Input::Tick);
    let expelled = ChainFact::MemberExpelled {
        e3: e3(1),
        member: address(first),
    };
    node.step(late, chain(12, expelled));
    node.step(
        late,
        key_published(13, e3(1), committee(), members(&[second, third])),
    );
    node.step(late, ciphertext_ready(14, e3(1)));
    node.step(late, ciphertext_fetched(e3(1)));
    let effects = node.step(
        late,
        decryption_shares_made(e3(1), own_decryption_shares(0x66)),
    );
    node.step(late, sign(second, signing(&effects)));
    let effects = node.step(late, decryption_shares(e3(1), third, third));
    let checked: Vec<Address> = effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::Run(Job {
                work: Work::Decryption(DecryptionWork::CheckShares { member, .. }),
                ..
            }) => Some(*member),
            _ => None,
        })
        .collect();
    assert_eq!(checked, members(&[second, third]));
}

/// The DKG deadline can pass before the node reads the key's publication: it restarted, or its
/// chain node is behind. Its local failure keeps the key it made for the chain's key over its
/// roster.
#[test]
fn a_key_read_after_the_local_deadline_still_gets_this_node_s_key() {
    let [first, second, _] = ordered();
    let (mut node, _) = first_with_keyshare();
    let late = TIMING.deadline + 1;
    node.step(late, Input::Tick);
    node.step(
        late,
        key_published(12, e3(1), committee(), members(&[first, second])),
    );
    node.step(late, ciphertext_ready(13, e3(1)));
    let effects = node.step(late, ciphertext_fetched(e3(1)));
    let makes_shares = effects.iter().any(|effect| {
        matches!(
            effect,
            Effect::Run(Job {
                work: Work::Decryption(DecryptionWork::MakeShares { .. }),
                ..
            })
        )
    });
    assert!(makes_shares);
}
