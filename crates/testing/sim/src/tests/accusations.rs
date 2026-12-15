// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

use super::*;
use alloy_primitives::{Bytes, B256};
use e3_protocol::{
    accusation::{AccusationMessage, SignedVote, Vote},
    dkg::DkgMessage,
    node::{Body, Transaction},
    proof::ProofType,
    testing::{DECRYPTION_DEADLINE, TIMING},
};

/// The chain takes a slash with H votes, the slashing manager's `thresholdM`, and not with H-1,
/// which in Micro is T; nor with the accused's vote, a voter twice, or votes on different data.
#[test]
fn the_chain_takes_a_slash_only_with_h_distinct_votes_on_one_hash() {
    let size = CiphernodesCommitteeSize::Micro;
    let mut sim = committee(size, 0);
    sim.run_until(TIMING.deadline - 1);
    let committee = sim
        .committee(&e3(1))
        .expect("a finalized committee")
        .to_vec();
    let (accused, others) = committee.split_first().unwrap();
    let vote = |voter: Address, data_hash: B256| SignedVote {
        vote: Vote {
            e3: e3(1),
            accusation_id: B256::ZERO,
            voter,
            data_hash,
            issued_at: 0,
            deadline: 0,
        },
        signature: Bytes::new(),
    };
    let votes = |voters: &[Address]| -> Vec<SignedVote> {
        voters
            .iter()
            .map(|voter| vote(*voter, B256::ZERO))
            .collect()
    };
    let request = &sim.requests[&e3(1)];
    let h = size.values().h;
    let takes = |votes: &[SignedVote]| request.takes_votes(*accused, votes);
    assert!(takes(&votes(&others[..h])));
    assert!(!takes(&votes(&others[..h - 1])));
    let mut with_accused = votes(&others[..h - 1]);
    with_accused.insert(0, vote(*accused, B256::ZERO));
    with_accused.sort_by_key(|signed| signed.vote.voter);
    assert!(!takes(&with_accused));
    let mut twice = votes(&others[..h - 1]);
    twice.push(twice[h - 2].clone());
    assert!(!takes(&twice));
    let mut split = votes(&others[..h]);
    split[h - 1].vote.data_hash = B256::repeat_byte(1);
    assert!(!takes(&split));
}

/// A dealer that signs a C1 or C2a proof that fails is left out of the roster: every recipient
/// checks both before it reports the dealer Ready. The members accuse it of that proof, with the
/// signed proof it dealt, and slash it out of the committee, which publishes its key without it
/// and decrypts.
#[test]
fn a_dealer_whose_signed_proof_fails_is_slashed_and_the_others_decrypt() {
    let size = CiphernodesCommitteeSize::Minimum;
    for proof_type in [ProofType::C1PkGeneration, ProofType::C2aSkShareComputation] {
        for seed in 0..8 {
            let mut honest = committee(size, seed);
            honest.run_until(TIMING.deadline - 1);
            let faulty = honest.committee(&e3(1)).expect("a finalized committee")[0];

            let jobs = MockJobs::with_faulty(seed, faulty, proof_type);
            let mut sim = committee_with(size, seed, jobs);
            sim.run_until(DECRYPTION_DEADLINE);
            let case = format!("{proof_type:?} seed {seed}");
            let expelled = sim.expelled(&e3(1)).expect("the request");
            assert_eq!(expelled.iter().collect::<Vec<_>>(), [&faulty], "{case}");
            assert!(sim.key_published(&e3(1)), "{case}");
            let decrypted = sim.submissions().iter().any(|submission| {
                matches!(submission.transaction, Transaction::PublishPlaintext(_))
            });
            assert!(decrypted, "{case}");

            let mut dealt = Vec::new();
            let mut accused = Vec::new();
            for message in sim.gossip() {
                match &message.body {
                    Body::Dkg(DkgMessage::Ready(dealers) | DkgMessage::Roster(dealers))
                        if message.sender != faulty =>
                    {
                        assert!(
                            dealers.iter().all(|dealer| dealer.member != faulty),
                            "{case}: an honest member named the faulty dealer"
                        );
                    }
                    Body::Dkg(DkgMessage::Shares(shares)) if message.sender == faulty => {
                        dealt.push(match proof_type {
                            ProofType::C1PkGeneration => shares.c1.clone(),
                            _ => shares.c2a.clone(),
                        });
                    }
                    Body::Accusation(AccusationMessage::Accuse {
                        accused: member,
                        proof_type: accused_type,
                        proof,
                        ..
                    }) => accused.push((*member, *accused_type, proof.clone())),
                    _ => {}
                }
            }
            assert!(!accused.is_empty(), "{case}: no accusation");
            for (member, accused_type, proof) in accused {
                assert_eq!((member, accused_type), (faulty, proof_type), "{case}");
                assert!(dealt.contains(&proof), "{case}: not the proof it dealt");
            }
            let mut slashed = false;
            for submission in sim.submissions() {
                if let Transaction::ProposeSlash {
                    accused,
                    proof_type: slashed_type,
                    proof,
                    votes,
                    ..
                } = &submission.transaction
                {
                    slashed = true;
                    assert_eq!((*accused, *slashed_type), (faulty, proof_type), "{case}");
                    assert!(
                        dealt.iter().any(|signed| signed.proof == *proof),
                        "{case}: the slash carries the proof it dealt"
                    );
                    let evidence = crate::jobs::data_hash(proof);
                    assert!(
                        votes.iter().all(|vote| vote.vote.data_hash == evidence),
                        "{case}: every vote names the slash's proof"
                    );
                }
            }
            assert!(slashed, "{case}: no slash");
        }
    }
}
