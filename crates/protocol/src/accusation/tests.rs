// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

use super::*;

fn e3() -> E3Id {
    E3Id {
        chain_id: 31337,
        number: U256::from(42),
    }
}

fn address(text: &str) -> Address {
    text.parse().unwrap()
}

#[test]
fn vote_hash_matches_the_independent_eip712_vector() {
    let accusation = accusation_id(
        e3(),
        address("0x1111111111111111111111111111111111111111"),
        ProofType::C0PkBfv,
    );
    assert_eq!(
        accusation,
        "0x4511f8ed6c3d679b420f7632b2e7603a3efc8a630e779ce7260a15e4b92dca96"
            .parse::<B256>()
            .unwrap()
    );
    let vote = Vote {
        e3: e3(),
        accusation_id: accusation,
        voter: address("0x2222222222222222222222222222222222222222"),
        data_hash: B256::repeat_byte(0xab),
        issued_at: 1_000,
        deadline: 2_800,
    };
    assert_eq!(
        vote.signing_hash(address("0x9999999999999999999999999999999999999999")),
        "0xcb216d9b5829c294d91eb7a47e64aec925818d691097005aa78e844591667545"
            .parse::<B256>()
            .unwrap()
    );
}

fn signed(voter: &str, fill: u8) -> SignedVote {
    SignedVote {
        vote: Vote {
            e3: e3(),
            accusation_id: B256::repeat_byte(0x01),
            voter: address(voter),
            data_hash: B256::repeat_byte(fill),
            issued_at: 1_000,
            deadline: 2_800,
        },
        signature: Bytes::from(vec![fill; 65]),
    }
}

#[test]
fn slash_evidence_matches_the_current_node() {
    let votes = [
        signed("0x2222222222222222222222222222222222222222", 0xaa),
        signed("0x2111111111111111111111111111111111111111", 0xbb),
    ];
    let expected = hex::decode(concat!(
        "0000000000000000000000000000000000000000000000000000000000000001",
        "00000000000000000000000000000000000000000000000000000000000000e0",
        "0000000000000000000000000000000000000000000000000000000000000140",
        "00000000000000000000000000000000000000000000000000000000000001a0",
        "00000000000000000000000000000000000000000000000000000000000003e8",
        "0000000000000000000000000000000000000000000000000000000000000af0",
        "0000000000000000000000000000000000000000000000000000000000000200",
        "0000000000000000000000000000000000000000000000000000000000000002",
        "0000000000000000000000002111111111111111111111111111111111111111",
        "0000000000000000000000002222222222222222222222222222222222222222",
        "0000000000000000000000000000000000000000000000000000000000000002",
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "0000000000000000000000000000000000000000000000000000000000000028",
        "5555555555555555555555555555555555555555555555555555555555555555",
        "5555555555555555000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000002",
        "0000000000000000000000000000000000000000000000000000000000000040",
        "00000000000000000000000000000000000000000000000000000000000000c0",
        "0000000000000000000000000000000000000000000000000000000000000041",
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "bb00000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000041",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "aa00000000000000000000000000000000000000000000000000000000000000",
    ))
    .unwrap();
    assert_eq!(
        slash_evidence(ProofType::C1PkGeneration, &votes, &[0x55; 40]).unwrap(),
        Bytes::from(expected)
    );
}

#[test]
fn slash_evidence_needs_votes_and_the_disputed_proof() {
    let votes = [signed("0x2222222222222222222222222222222222222222", 0xaa)];
    assert_eq!(
        slash_evidence(ProofType::C1PkGeneration, &[], &[0x55; 40]),
        Err(EvidenceError::NoVotes)
    );
    assert_eq!(
        slash_evidence(ProofType::C1PkGeneration, &votes, &[]),
        Err(EvidenceError::NoProofBytes)
    );
}

mod cases {
    use super::super::{AccusationMessage, AccusationWorkResult, Fault, Verdict};
    use crate::{
        accusation::{accusation_id, SignedVote, Vote},
        dkg::DkgWorkResult,
        node::{
            Body, ChainFact, Classified, Effect, Input, JobDone, Node, PeerMessage, Purpose, Stage,
            Submission, Transaction, Work, WorkResult,
        },
        proof::{ProofType, SignedProof},
        testing::*,
        Machine,
    };
    use alloy_primitives::{Address, B256};

    const MANAGER: Address = Address::repeat_byte(0x5a);
    const VALIDITY: u64 = 600;
    const NOW: u64 = 1_000;

    /// Operator `me` in the committee of operators 1, 2, and `me`, whose request snapshotted the
    /// slashing manager, with operator 1's key received.
    fn member(me: u64) -> Node {
        member_of(me, &[1, 2])
    }

    fn member_of(me: u64, others: &[u64]) -> Node {
        let mut node = Node::new(address(me));
        node.step(0, chain(2, ChainFact::SlashingManager { manager: MANAGER }));
        node.step(0, chain(3, ChainFact::VoteValidity { secs: VALIDITY }));
        node.step(0, requested(10, e3(1)));
        let mut members: Vec<Address> = others.iter().chain([&me]).map(|n| address(*n)).collect();
        members.sort();
        node.step(0, finalized(11, e3(1), members));
        node.step(NOW, key_from(e3(1), 1));
        node
    }

    fn data_hash(n: u64) -> B256 {
        B256::repeat_byte(0xd0 + n as u8)
    }

    /// Operator 1's C0 proof, signed by `signer`.
    fn key_proof(signer: u64) -> SignedProof {
        let proof = proof(1);
        let hash = proof.payload_signing_hash(e3(1), ProofType::C0PkBfv);
        SignedProof {
            signature: signature(signer, hash),
            proof,
        }
    }

    /// Operator `owner`'s own C0 proof, signed by `owner`.
    fn signed_key(owner: u64) -> SignedProof {
        let proof = proof(owner as u8);
        let hash = proof.payload_signing_hash(e3(1), ProofType::C0PkBfv);
        SignedProof {
            signature: signature(owner, hash),
            proof,
        }
    }

    fn signed_vote(voter: u64, vote: Vote) -> SignedVote {
        let signature = signature(voter, vote.signing_hash(MANAGER));
        SignedVote { vote, signature }
    }

    fn vote(voter: u64, issued_at: u64) -> SignedVote {
        let vote = Vote {
            e3: e3(1),
            accusation_id: accusation_id(e3(1), address(1), ProofType::C0PkBfv),
            voter: address(voter),
            data_hash: data_hash(1),
            issued_at,
            deadline: issued_at + VALIDITY,
        };
        let signature = signature(voter, vote.signing_hash(MANAGER));
        SignedVote { vote, signature }
    }

    fn from(sender: u64, message: AccusationMessage) -> Input {
        Input::Peer(PeerMessage {
            e3: e3(1),
            sender: address(sender),
            body: Body::Accusation(message),
        })
    }

    /// Operator `accuser`'s accusation of operator 1's key, issued at `issued_at`.
    fn accusation(accuser: u64, issued_at: u64, signer: u64) -> Input {
        from(
            accuser,
            AccusationMessage::Accuse {
                accused: address(1),
                proof_type: ProofType::C0PkBfv,
                proof: key_proof(signer),
                vote: vote(accuser, issued_at),
            },
        )
    }

    fn verified(fails: bool) -> Input {
        Input::Job(JobDone {
            e3: e3(1),
            result: WorkResult::Accusation(AccusationWorkResult::Verified {
                proof_type: ProofType::C0PkBfv,
                proof: proof(1),
                fails,
                data_hash: data_hash(1),
            }),
        })
    }

    fn gossiped(effects: &[Effect]) -> Vec<&AccusationMessage> {
        effects
            .iter()
            .filter_map(|effect| match effect {
                Effect::Gossip(PeerMessage {
                    body: Body::Accusation(message),
                    ..
                }) => Some(message),
                _ => None,
            })
            .collect()
    }

    fn slashes(effects: &[Effect]) -> Vec<(Address, usize)> {
        effects
            .iter()
            .filter_map(|effect| match effect {
                Effect::Submit(Submission {
                    transaction:
                        Transaction::ProposeSlash {
                            manager,
                            accused,
                            votes,
                            ..
                        },
                    ..
                }) => {
                    assert_eq!(*manager, MANAGER);
                    Some((*accused, votes.len()))
                }
                _ => None,
            })
            .collect()
    }

    #[test]
    fn a_member_whose_signed_proof_fails_is_accused_with_the_proof_and_the_accuser_s_vote() {
        let mut node = member(ME);
        let effects = node.step(NOW, key_failed(e3(1), 1, data_hash(1)));
        let signing = signing(&effects);
        assert_eq!(signing.hashes, [vote(ME, NOW).vote.signing_hash(MANAGER)]);
        assert!(matches!(signing.purpose, Purpose::Accusation(_)));

        let effects = node.step(NOW, sign(ME, signing));
        let [AccusationMessage::Accuse {
            accused,
            proof_type,
            proof,
            vote: signed,
        }] = gossiped(&effects)[..]
        else {
            panic!("one accusation, got {effects:?}");
        };
        assert_eq!((*accused, *proof_type), (address(1), ProofType::C0PkBfv));
        assert_eq!(*proof, key_proof(1));
        assert_eq!(*signed, vote(ME, NOW));
    }

    /// A member can sign one proof as two types. The accusation carries its signature for the
    /// type that failed, or no peer takes it.
    #[test]
    fn an_accusation_carries_the_member_s_signature_for_the_failing_type() {
        let mut node = member(ME);
        let effects = node.step(NOW, key_made(e3(1), own_key(0xee)));
        node.step(NOW, sign(ME, signing(&effects)));
        node.step(NOW, key_checked(e3(1), 1, true));
        node.step(NOW, key_from(e3(1), 2));
        node.step(NOW, key_checked(e3(1), 2, true));
        let effects = node.step(NOW, shares_made(e3(1), own_shares(&[1, 2])));
        node.step(NOW, sign(ME, signing(&effects)));
        // Operator 1 sent proof(1) as its C0 and as its C2a.
        let effects = node.step(NOW, shares_from(e3(1), 1, ME));
        assert!(effects
            .iter()
            .any(|effect| matches!(effect, Effect::Run(job) if job.work.check().is_some())));
        let fault = Fault {
            proof_type: ProofType::C2aSkShareComputation,
            proof: proof(1),
            data_hash: data_hash(1),
        };
        let failed = Input::Job(JobDone {
            e3: e3(1),
            result: WorkResult::Dkg(DkgWorkResult::SharesChecked {
                dealer: address(1),
                verdict: Verdict::Fails(fault),
            }),
        });
        let effects = node.step(NOW, failed);
        let effects = node.step(NOW, sign(ME, signing(&effects)));
        let [AccusationMessage::Accuse {
            proof_type, proof, ..
        }] = gossiped(&effects)[..]
        else {
            panic!("one accusation, got {effects:?}");
        };
        assert_eq!(*proof_type, ProofType::C2aSkShareComputation);
        assert!(proof.is_signed_by(address(1), e3(1), ProofType::C2aSkShareComputation));
    }

    #[test]
    fn a_member_votes_for_an_accusation_once_its_own_check_of_the_proof_fails() {
        let mut node = member(ME);
        let effects = node.step(NOW, accusation(2, NOW, 1));
        assert!(effects.iter().any(|effect| matches!(
            effect,
            Effect::Run(job) if matches!(job.work, Work::Accusation(_))
        )));

        let effects = node.step(NOW, verified(true));
        let effects = node.step(NOW, sign(ME, signing(&effects)));
        assert_eq!(
            gossiped(&effects),
            [&AccusationMessage::Vote(vote(ME, NOW))]
        );
    }

    /// This node's vote goes again only while it counts: the chain expelling this node takes the
    /// vote out of its window, and the node stops sending it.
    #[test]
    fn this_node_s_vote_goes_again_only_while_it_counts() {
        for expelled in [false, true] {
            let mut node = member(ME);
            node.step(NOW, accusation(2, NOW, 1));
            let effects = node.step(NOW, verified(true));
            node.step(NOW, sign(ME, signing(&effects)));
            if expelled {
                let fact = ChainFact::MemberExpelled {
                    e3: e3(1),
                    member: address(ME),
                };
                node.step(NOW + 10, chain(20, fact));
            }
            let again = gossiped(&node.step(NOW + 30, Input::Tick)).len();
            assert_eq!(again, usize::from(!expelled), "expelled: {expelled}");
        }
    }

    /// This node votes only while it is a member: once the chain expels it, a verdict of its own
    /// check or of an accusation's proof asks for no signature, a signature still on its way is
    /// owed no more and counts for nothing when it comes, and a re-send that falls due in the step
    /// that expels it is owed no more either, so the runtime drops it.
    #[test]
    fn this_node_votes_only_while_it_is_a_member() {
        let expel = || {
            let fact = ChainFact::MemberExpelled {
                e3: e3(1),
                member: address(ME),
            };
            chain(20, fact)
        };
        let signs = |effects: &[Effect]| {
            effects
                .iter()
                .any(|effect| matches!(effect, Effect::Sign(_)))
        };

        let mut node = member(ME);
        node.step(NOW, expel());
        assert!(!signs(&node.step(NOW, key_failed(e3(1), 1, data_hash(1)))));
        assert!(!accuses(&node), "it opens no window of its own");

        let mut node = member(ME);
        let effects = node.step(NOW, accusation(2, NOW, 1));
        assert!(effects.iter().any(|effect| matches!(
            effect,
            Effect::Run(job) if matches!(job.work, Work::Accusation(_))
        )));
        node.step(NOW, expel());
        assert!(
            !signs(&node.step(NOW, verified(true))),
            "an accusation's proof"
        );

        let mut node = member(ME);
        node.step(NOW, accusation(2, NOW, 1));
        let effects = node.step(NOW, verified(true));
        let request = signing(&effects).clone();
        assert!(node.owes(&Effect::Sign(request.clone()).owing()));
        node.step(NOW, expel());
        assert!(!node.owes(&Effect::Sign(request.clone()).owing()));
        assert!(node.step(NOW, sign(ME, &request)).is_empty());

        let mut node = member(ME);
        node.step(NOW, accusation(2, NOW, 1));
        let effects = node.step(NOW, verified(true));
        node.step(NOW, sign(ME, signing(&effects)));
        let effects = node.step(NOW + 30, expel());
        let again: Vec<&Effect> = effects
            .iter()
            .filter(|effect| matches!(effect, Effect::Gossip(_)))
            .collect();
        assert!(
            !again.is_empty(),
            "the re-send fell due before the expulsion"
        );
        assert!(again.iter().all(|effect| !node.owes(&effect.owing())));
    }

    /// A check answers once: a second verdict on it, as from a job that ran twice, neither counts
    /// nor accuses.
    #[test]
    fn a_check_answers_once() {
        let mut node = member(ME);
        node.step(NOW, key_checked(e3(1), 1, true));
        assert!(node
            .step(NOW, key_failed(e3(1), 1, data_hash(1)))
            .is_empty());
    }

    #[test]
    fn a_proof_that_verifies_gets_no_vote() {
        let mut node = member(ME);
        node.step(NOW, accusation(2, NOW, 1));
        assert!(node.step(NOW, verified(false)).is_empty());
    }

    #[test]
    fn an_accusation_counts_only_with_the_accused_s_signature_on_the_proof() {
        let mut node = member(ME);
        assert!(node.step(NOW, accusation(2, NOW, 2)).is_empty());
    }

    #[test]
    fn h_votes_in_one_window_go_to_the_slashing_manager_from_the_first_voters_in_turn() {
        // H is two for the Minimum committee: the accuser's vote and this node's.
        let mut node = member(ME);
        node.step(NOW, accusation(2, NOW, 1));
        let effects = node.step(NOW, verified(true));
        let effects = node.step(NOW, sign(ME, signing(&effects)));
        let first = address(2).min(address(ME)) == address(ME);
        match first {
            true => assert_eq!(slashes(&effects), [(address(1), 2)]),
            false => {
                assert!(slashes(&effects).is_empty());
                let later = node.step(NOW + 30, Input::Tick);
                assert_eq!(slashes(&later), [(address(1), 2)]);
            }
        }
    }

    #[test]
    fn a_vote_that_comes_before_its_accusation_counts_once_the_accusation_arrives() {
        let mut node = member_of(ME, &[1, 2, 3]);
        node.step(NOW, from(3, AccusationMessage::Vote(vote(3, NOW))));
        node.step(NOW, accusation(2, NOW, 1));
        let effects = node.step(NOW, verified(true));
        let effects = node.step(NOW, sign(ME, signing(&effects)));
        let later = node.step(NOW + 60, Input::Tick);
        let slashes: Vec<_> = slashes(&effects)
            .into_iter()
            .chain(slashes(&later))
            .collect();
        assert_eq!(slashes, [(address(1), 3)]);
    }

    #[test]
    fn a_completed_e3_stays_until_its_accusations_close() {
        let mut node = member(ME);
        let effects = node.step(NOW, key_failed(e3(1), 1, data_hash(1)));
        node.step(NOW, sign(ME, signing(&effects)));
        node.step(
            NOW,
            chain(
                20,
                ChainFact::StageChanged {
                    e3: e3(1),
                    stage: Stage::Complete,
                },
            ),
        );
        assert!(node.e3(&e3(1)).is_some());
        node.step(NOW + VALIDITY + 1, Input::Tick);
        assert!(node.e3(&e3(1)).is_none());
    }

    /// An accuser that pairs an honest member's valid proof with the evidence hash of a proof this
    /// node found failing gets no vote: the node checks the accused proof itself.
    #[test]
    fn a_failure_found_in_one_proof_gives_no_vote_against_another() {
        let mut node = member_of(ME, &[1, 2, 3]);
        node.step(NOW, key_failed(e3(1), 1, data_hash(1)));
        let vote = Vote {
            e3: e3(1),
            accusation_id: accusation_id(e3(1), address(3), ProofType::C0PkBfv),
            voter: address(2),
            data_hash: data_hash(1),
            issued_at: NOW,
            deadline: NOW + VALIDITY,
        };
        let effects = node.step(
            NOW,
            from(
                2,
                AccusationMessage::Accuse {
                    accused: address(3),
                    proof_type: ProofType::C0PkBfv,
                    proof: signed_key(3),
                    vote: signed_vote(2, vote),
                },
            ),
        );
        assert!(effects.iter().any(|effect| matches!(
            effect,
            Effect::Run(job) if matches!(job.work, Work::Accusation(_))
        )));
        assert!(!effects
            .iter()
            .any(|effect| matches!(effect, Effect::Sign(_))));
    }

    /// A vote whose window starts later than the chain's time plus the contract's clock skew is
    /// not taken, so it cannot hold a window open to the end of time.
    #[test]
    fn a_vote_from_the_far_future_is_not_taken() {
        let mut node = member_of(ME, &[1, 2, 3]);
        let before = node.next_deadline();
        let vote = Vote {
            e3: e3(1),
            accusation_id: accusation_id(e3(1), address(1), ProofType::C0PkBfv),
            voter: address(3),
            data_hash: data_hash(1),
            issued_at: u64::MAX - VALIDITY,
            deadline: u64::MAX,
        };
        node.step(NOW, from(3, AccusationMessage::Vote(signed_vote(3, vote))));
        assert_eq!(node.next_deadline(), before);
    }

    /// The operator reads who signed the proof that failed, and which circuit it was.
    #[test]
    fn a_failing_proof_is_noted_with_its_member_and_type() {
        use crate::node::{Note, Noted};
        let mut node = member(ME);
        let effects = node.step(NOW, key_failed(e3(1), 1, data_hash(1)));
        assert!(effects.iter().any(|effect| matches!(
            effect,
            Effect::Note(Note {
                event: Noted::ProofFailed { member, proof_type: ProofType::C0PkBfv },
                ..
            }) if *member == address(1)
        )));
    }

    /// Two members that find the same proof failing in the same second open the same window. Each
    /// counts the other's vote, so a committee where H is two still reaches its quorum.
    #[test]
    fn members_that_accuse_in_the_same_second_count_each_other_s_votes() {
        let mut node = member(ME);
        let effects = node.step(NOW, key_failed(e3(1), 1, data_hash(1)));
        let effects = node.step(NOW, sign(ME, signing(&effects)));
        assert!(matches!(
            gossiped(&effects)[..],
            [AccusationMessage::Accuse { .. }]
        ));
        let effects = node.step(NOW, accusation(2, NOW, 1));
        let later = node.step(NOW + 30, Input::Tick);
        let slashes: Vec<_> = slashes(&effects)
            .into_iter()
            .chain(slashes(&later))
            .collect();
        assert_eq!(slashes, [(address(1), 2)]);
    }

    /// Another member can open the window before this node's own check fails in the same second.
    /// This node's accusation joins that window and keeps the votes it has.
    #[test]
    fn an_accusation_into_a_window_already_open_keeps_its_votes() {
        let mut node = member(ME);
        node.step(NOW, accusation(2, NOW, 1));
        let effects = node.step(NOW, key_failed(e3(1), 1, data_hash(1)));
        let effects = node.step(NOW, sign(ME, signing(&effects)));
        let later = node.step(NOW + 30, Input::Tick);
        let slashes: Vec<_> = slashes(&effects)
            .into_iter()
            .chain(slashes(&later))
            .collect();
        assert_eq!(slashes, [(address(1), 2)]);
    }

    /// A vote already counted costs nothing: copies of it are not taken again.
    #[test]
    fn a_vote_or_accusation_already_counted_is_not_taken_again() {
        let mut node = member_of(ME, &[1, 2, 3]);
        let accuse = peer_message(accusation(2, NOW, 1));
        let vote = peer_message(from(3, AccusationMessage::Vote(vote(3, NOW))));
        assert_eq!(node.classify(NOW, &vote), Classified::Deliver);
        node.step(NOW, Input::Peer(vote.clone()));
        assert_eq!(node.classify(NOW, &vote), Classified::Drop, "an early vote");
        node.step(NOW, Input::Peer(accuse.clone()));
        assert_eq!(
            node.classify(NOW, &vote),
            Classified::Drop,
            "a counted vote"
        );
        assert_eq!(node.classify(NOW, &accuse), Classified::Drop);
    }

    fn peer_message(input: Input) -> PeerMessage {
        match input {
            Input::Peer(message) => message,
            other => panic!("not a peer message: {other:?}"),
        }
    }

    /// The contract checks one evidence hash for all votes, so a vote for another does not join.
    #[test]
    fn an_accusation_for_other_evidence_does_not_join_an_open_window() {
        let mut node = member(ME);
        let effects = node.step(NOW, key_failed(e3(1), 1, data_hash(1)));
        node.step(NOW, sign(ME, signing(&effects)));
        let mut other = vote(2, NOW).vote;
        other.data_hash = data_hash(2);
        let accusation = from(
            2,
            AccusationMessage::Accuse {
                accused: address(1),
                proof_type: ProofType::C0PkBfv,
                proof: key_proof(1),
                vote: signed_vote(2, other),
            },
        );
        let effects = node.step(NOW, accusation);
        assert!(slashes(&effects).is_empty());
        assert!(slashes(&node.step(NOW + 60, Input::Tick)).is_empty());
    }

    /// With no validity on chain, a member cannot open a window that lasts no time at all.
    #[test]
    fn a_chain_without_a_vote_validity_takes_no_accusation() {
        let mut node = Node::new(address(ME));
        node.step(0, chain(2, ChainFact::SlashingManager { manager: MANAGER }));
        node.step(0, requested(10, e3(1)));
        let mut members = vec![address(1), address(2), address(ME)];
        members.sort();
        node.step(0, finalized(11, e3(1), members));
        let mut instant = vote(2, NOW).vote;
        instant.deadline = NOW;
        let accusation = from(
            2,
            AccusationMessage::Accuse {
                accused: address(1),
                proof_type: ProofType::C0PkBfv,
                proof: key_proof(1),
                vote: signed_vote(2, instant),
            },
        );
        assert!(node.step(NOW, accusation).is_empty());
    }

    /// A member has one window open for an accusation at a time, so it cannot make the others
    /// keep windows without end, one after another.
    #[test]
    fn a_member_opens_one_window_for_an_accusation() {
        let mut node = member(ME);
        let opens = |effects: Vec<Effect>| {
            effects.iter().any(|effect| {
                matches!(
                    effect,
                    Effect::Run(job) if matches!(job.work, Work::Accusation(_))
                )
            })
        };
        assert!(opens(node.step(NOW, accusation(2, NOW, 1))));
        assert!(!opens(node.step(NOW + 1, accusation(2, NOW + 1, 1))));
        let after = NOW + VALIDITY + 1;
        node.step(after, Input::Tick);
        assert!(!opens(node.step(after, accusation(2, after, 1))));
    }

    fn accuses(node: &Node) -> bool {
        node.e3(&e3(1)).unwrap().accuses()
    }

    fn checked(proof: crate::proof::ZkProof, fails: bool, hash: B256) -> Input {
        Input::Job(JobDone {
            e3: e3(1),
            result: WorkResult::Accusation(AccusationWorkResult::Verified {
                proof_type: ProofType::C0PkBfv,
                proof,
                fails,
                data_hash: hash,
            }),
        })
    }

    /// Operator 3's copy of operator 2's ballot, carrying another proof of the accused's.
    fn copied_ballot(other: &crate::proof::ZkProof) -> Input {
        let hash = other.payload_signing_hash(e3(1), ProofType::C0PkBfv);
        from(
            3,
            AccusationMessage::Accuse {
                accused: address(1),
                proof_type: ProofType::C0PkBfv,
                proof: SignedProof {
                    signature: signature(1, hash),
                    proof: other.clone(),
                },
                vote: vote(3, NOW),
            },
        )
    }

    fn signs(effects: &[Effect]) -> bool {
        effects
            .iter()
            .any(|effect| matches!(effect, Effect::Sign(_)))
    }

    /// Nothing can come of a window on a proof that holds, and windows keep a completed E3 and its
    /// blobs: it ends with this node's check, and the same proof opens no other.
    #[test]
    fn a_window_on_a_proof_that_holds_ends_and_no_other_opens() {
        let mut node = member_of(ME, &[1, 2, 3]);
        node.step(NOW, accusation(2, NOW, 1));
        assert!(accuses(&node));
        node.step(NOW, verified(false));
        assert!(!accuses(&node));
        let again = peer_message(accusation(3, NOW + 1, 1));
        assert_eq!(node.classify(NOW + 1, &again), Classified::Drop);
    }

    /// The first copy of a ballot can carry another proof of the accused's, one that holds or one
    /// that fails with other bytes. It is one candidate: the real evidence, brought later, stays
    /// to be checked, and the node votes on it.
    #[test]
    fn a_copied_ballot_does_not_take_the_place_of_the_real_evidence() {
        let cases = [(false, data_hash(1)), (true, data_hash(2))];
        for (fails, hash) in cases {
            let mut node = member_of(ME, &[1, 2, 3]);
            let other = proof(9);
            node.step(NOW, copied_ballot(&other));
            node.step(NOW, accusation(2, NOW, 1));
            assert!(!signs(&node.step(NOW, checked(other, fails, hash))));
            assert!(accuses(&node));
            assert!(signs(&node.step(NOW, verified(true))));
        }
    }

    /// With nothing left to check, a copied ballot is over, and the real one can open it.
    #[test]
    fn a_ballot_with_nothing_left_to_check_ends_and_the_real_one_can_open_it() {
        let mut node = member_of(ME, &[1, 2, 3]);
        let other = proof(9);
        node.step(NOW, copied_ballot(&other));
        node.step(NOW, checked(other, true, data_hash(2)));
        assert!(!accuses(&node));

        node.step(NOW + 30, accusation(2, NOW, 1));
        assert!(accuses(&node));
        assert!(signs(&node.step(NOW + 30, verified(true))));
    }

    /// One check answers every window that waits for it.
    #[test]
    fn a_proof_brought_twice_is_checked_once() {
        let mut node = member_of(ME, &[1, 2, 3]);
        let checks = |effects: &[Effect]| {
            effects
                .iter()
                .filter(|effect| {
                    matches!(effect, Effect::Run(job) if matches!(job.work, Work::Accusation(_)))
                })
                .count()
        };
        assert_eq!(checks(&node.step(NOW, accusation(2, NOW, 1))), 1);
        assert_eq!(checks(&node.step(NOW + 1, accusation(3, NOW + 1, 1))), 0);
    }

    /// A check of an accused proof lives until the last ballot that waits for it closes, also one
    /// that joins while it runs, through the ballot's last second.
    #[test]
    fn a_recheck_lives_until_its_latest_ballot_closes() {
        let mut node = member_of(ME, &[1, 2, 3]);
        let effects = node.step(NOW, accusation(2, NOW, 1));
        let check = effects
            .iter()
            .find(|effect| matches!(effect, Effect::Run(job) if matches!(job.work, Work::Accusation(_))))
            .expect("a check of the accused proof")
            .owing();
        assert_eq!(node.owed_until(&check), Some(NOW + VALIDITY + 1));
        node.step(NOW + 1, accusation(3, NOW + 1, 1));
        let last = NOW + 1 + VALIDITY;
        assert_eq!(node.owed_until(&check), Some(last + 1));
        node.step(last, Input::Tick);
        assert!(node.owes(&check));
        node.step(last + 1, Input::Tick);
        assert!(!node.owes(&check));
    }

    /// A recheck does the same work for every ballot on its proof, so the answer of a run whose
    /// ballot closed unanswered counts for a later accuser's ballot.
    #[test]
    fn a_late_recheck_answer_counts_for_a_later_ballot_on_the_proof() {
        let mut node = member_of(ME, &[1, 2, 3]);
        let recheck = |effects: Vec<Effect>| {
            effects.into_iter().find_map(|effect| match &effect {
                Effect::Run(job) if matches!(job.work, Work::Accusation(_)) => Some(effect.owing()),
                _ => None,
            })
        };
        let first = recheck(node.step(NOW, accusation(2, NOW, 1))).expect("a recheck");
        let closed = NOW + VALIDITY + 1;
        node.step(closed, Input::Tick);
        assert!(!node.owes(&first));

        let later = recheck(node.step(closed, accusation(3, closed, 1))).expect("a recheck");
        assert_eq!(later, first, "one check of the proof");
        let effects = node.step(closed, verified(true));
        let effects = node.step(closed, sign(ME, signing(&effects)));
        assert_eq!(
            gossiped(&effects),
            [&AccusationMessage::Vote(vote(ME, closed))]
        );
    }

    /// The manager takes no slash past its deadline for the E3, so a window that would outlast it
    /// closes then: a submitter whose turn comes later sends nothing, a completed E3 goes, and no
    /// effect of the window leaves the node from then on.
    #[test]
    fn a_window_closes_with_the_manager_s_deadline() {
        let start = SLASH_DEADLINE - 10;
        // This node's turn comes second: its accuser's address is lower.
        let (me, accuser) = (2..10)
            .flat_map(|me| (2..10).map(move |accuser| (me, accuser)))
            .find(|(me, accuser)| address(*accuser) < address(*me))
            .expect("two operators in address order");
        let other = (2..10)
            .find(|n| ![me, accuser].contains(n))
            .expect("a third voter");
        let late_vote = peer_message(from(other, AccusationMessage::Vote(vote(other, start))));
        let complete = chain(
            20,
            ChainFact::StageChanged {
                e3: e3(1),
                stage: Stage::Complete,
            },
        );
        for completed in [false, true] {
            let mut node = member_of(me, &[1, accuser, other]);
            let effects = node.step(start, accusation(accuser, start, 1));
            let recheck = effects
                .iter()
                .find(|effect| matches!(effect, Effect::Run(_)))
                .expect("a check of the accused proof");
            assert_eq!(node.owed_until(&recheck.owing()), Some(SLASH_DEADLINE + 1));
            if completed {
                node.step(start, complete.clone());
            }
            let effects = node.step(start, verified(true));
            let vote_signing = effects
                .iter()
                .find(|effect| matches!(effect, Effect::Sign(_)))
                .expect("this node votes");
            assert_eq!(
                node.owed_until(&vote_signing.owing()),
                Some(SLASH_DEADLINE + 1)
            );
            let effects = node.step(start, sign(me, signing(&effects)));
            let gossip = effects
                .iter()
                .find(|effect| matches!(effect, Effect::Gossip(_)))
                .expect("the vote goes out");
            assert_eq!(node.owed_until(&gossip.owing()), Some(SLASH_DEADLINE + 1));
            let proposal = Effect::Submit(Submission {
                e3: e3(1),
                transaction: Transaction::ProposeSlash {
                    manager: MANAGER,
                    accused: address(1),
                    proof_type: ProofType::C0PkBfv,
                    proof: proof(1),
                    votes: vec![vote(accuser, start)],
                },
            });
            assert_eq!(node.owed_until(&proposal.owing()), Some(SLASH_DEADLINE + 1));
            assert!(
                slashes(&effects).is_empty(),
                "this node's turn comes second"
            );

            node.step(SLASH_DEADLINE, Input::Tick);
            assert!(node.e3(&e3(1)).is_some());
            assert_eq!(
                node.classify(SLASH_DEADLINE, &late_vote),
                Classified::Deliver
            );
            assert_eq!(
                node.classify(SLASH_DEADLINE + 1, &late_vote),
                Classified::Drop
            );
            if completed {
                node.step(SLASH_DEADLINE + 1, Input::Tick);
                assert!(node.e3(&e3(1)).is_none());
            } else {
                // The node wakes past the window's close, at its turn.
                let effects = node.step(start + 30, Input::Tick);
                assert!(
                    slashes(&effects).is_empty(),
                    "the window closed before the turn"
                );
                assert!(!accuses(&node));
            }
        }
    }

    /// A vote for an accusation that never comes must not keep the E3.
    #[test]
    fn votes_waiting_for_an_accusation_keep_nothing() {
        let mut node = member_of(ME, &[1, 2, 3]);
        node.step(NOW, from(3, AccusationMessage::Vote(vote(3, NOW))));
        assert!(!accuses(&node));
    }

    /// What this node would only throw away is refused before it costs a journal entry.
    #[test]
    fn a_vote_past_the_early_limit_is_not_taken() {
        let mut node = member_of(ME, &[1, 2, 3]);
        for earlier in 1..=super::super::cases::EARLY_VOTES_PER_MEMBER as u64 {
            node.step(
                NOW,
                from(3, AccusationMessage::Vote(vote(3, NOW - earlier))),
            );
        }
        let past_the_limit = peer_message(from(3, AccusationMessage::Vote(vote(3, NOW))));
        assert_eq!(node.classify(NOW, &past_the_limit), Classified::Drop);
    }

    /// An early vote whose window closed holds no room, even before the step that drops it: the
    /// voter's next vote is taken in that second, before the tick and after it.
    #[test]
    fn an_early_vote_past_its_window_holds_no_room() {
        let mut node = member_of(ME, &[1, 2, 3]);
        let limit = super::super::cases::EARLY_VOTES_PER_MEMBER as u64;
        for earlier in 1..=limit {
            node.step(
                NOW,
                from(3, AccusationMessage::Vote(vote(3, NOW - earlier))),
            );
        }
        let oldest_closes = NOW - limit + VALIDITY + 1;
        let fresh = |at: u64| peer_message(from(3, AccusationMessage::Vote(vote(3, at))));
        let open = oldest_closes - 1;
        assert_eq!(node.classify(open, &fresh(open)), Classified::Drop);
        assert_eq!(
            node.classify(oldest_closes, &fresh(oldest_closes)),
            Classified::Deliver
        );
        node.step(oldest_closes, Input::Tick);
        assert_eq!(
            node.classify(oldest_closes, &fresh(oldest_closes)),
            Classified::Deliver
        );
    }

    /// This node is not asked to check a proof that accuses it, so that case is no check under
    /// way for a window that accuses another member with the same proof.
    #[test]
    fn a_proof_that_accuses_this_node_is_still_checked_for_another_member() {
        let mut node = member_of(ME, &[1, 2, 3]);
        let mut accuse = |accused: u64| {
            let vote = Vote {
                e3: e3(1),
                accusation_id: accusation_id(e3(1), address(accused), ProofType::C0PkBfv),
                voter: address(2),
                data_hash: data_hash(1),
                issued_at: NOW,
                deadline: NOW + VALIDITY,
            };
            node.step(
                NOW,
                from(
                    2,
                    AccusationMessage::Accuse {
                        accused: address(accused),
                        proof_type: ProofType::C0PkBfv,
                        proof: key_proof(accused),
                        vote: signed_vote(2, vote),
                    },
                ),
            )
        };
        let checks = |effects: Vec<Effect>| {
            effects.iter().any(|effect| {
                matches!(effect, Effect::Run(job) if matches!(job.work, Work::Accusation(_)))
            })
        };
        assert!(!checks(accuse(ME)));
        assert!(checks(accuse(3)));
    }

    /// An accusation on its way here can still be real evidence, until its window closes.
    #[test]
    fn an_accusation_being_fetched_keeps_a_completed_e3_while_its_window_is_open() {
        let mut node = member(ME);
        node.step(NOW, key_checked(e3(1), 1, true));
        let announced = peer_message(accusation(2, NOW, 1));
        node.step(NOW, Input::Announced(announced));
        let complete = chain(
            20,
            ChainFact::StageChanged {
                e3: e3(1),
                stage: Stage::Complete,
            },
        );
        node.step(NOW + 1, complete);
        assert!(node.e3(&e3(1)).is_some());
        node.step(NOW + VALIDITY, Input::Tick);
        assert!(node.e3(&e3(1)).is_some());
        node.step(NOW + VALIDITY + 1, Input::Tick);
        assert!(node.e3(&e3(1)).is_none());
    }

    /// A fetch that failed waits for the sender's re-send, so the evidence is still on its way
    /// while its window is open.
    #[test]
    fn a_failed_fetch_of_an_accusation_keeps_a_completed_e3_for_its_re_send() {
        let mut node = member(ME);
        node.step(NOW, key_checked(e3(1), 1, true));
        let announced = peer_message(accusation(2, NOW, 1));
        node.step(NOW, Input::Announced(announced.clone()));
        let complete = chain(
            20,
            ChainFact::StageChanged {
                e3: e3(1),
                stage: Stage::Complete,
            },
        );
        node.step(NOW + 1, complete);
        let failed = crate::node::FetchFailed {
            e3: e3(1),
            sender: announced.sender,
            kind: announced.body.kind(),
            id: announced.id(),
            attempt: 0,
        };
        node.step(NOW + 2, Input::FetchFailed(failed));
        node.step(NOW + 3, Input::Tick);
        assert!(node.e3(&e3(1)).is_some(), "its re-send can still bring it");

        let effects = node.step(NOW + VALIDITY, Input::Announced(announced));
        assert!(effects
            .iter()
            .any(|effect| matches!(effect, Effect::FetchBlobs(_))));
        node.step(NOW + VALIDITY + 1, Input::Tick);
        assert!(node.e3(&e3(1)).is_none());
    }

    /// A completion that comes as the last window closes lets the E3 go in its own step: the
    /// fetch that window ends is no evidence any more.
    #[test]
    fn a_completion_as_the_last_window_closes_ends_the_e3_in_its_step() {
        let mut node = member(ME);
        node.step(NOW, key_checked(e3(1), 1, true));
        node.step(NOW, Input::Announced(peer_message(accusation(2, NOW, 1))));
        let complete = chain(
            20,
            ChainFact::StageChanged {
                e3: e3(1),
                stage: Stage::Complete,
            },
        );
        node.step(NOW + VALIDITY + 1, complete);
        assert!(node.e3(&e3(1)).is_none());
    }

    /// A fetch whose window closed frees its slot: the sender's accusation in a later window is
    /// fetched, and the old fetch's late answer counts for nothing.
    #[test]
    fn a_failed_fetch_frees_its_slot_when_its_window_closes() {
        let mut node = member_of(ME, &[1, 2, 3]);
        let first = peer_message(accusation(2, NOW, 1));
        node.step(NOW, Input::Announced(first.clone()));
        let failed = crate::node::FetchFailed {
            e3: e3(1),
            sender: first.sender,
            kind: first.body.kind(),
            id: first.id(),
            attempt: 0,
        };
        node.step(NOW, Input::FetchFailed(failed));
        assert_eq!(node.next_deadline(), Some(NOW + VALIDITY + 1));
        let next = |at: u64| peer_message(accusation(2, at, 1));
        let open = NOW + VALIDITY;
        assert_eq!(node.classify(open, &next(open)), Classified::Drop);
        assert_eq!(node.classify(open, &first), Classified::Fetch);

        let closed = open + 1;
        assert_eq!(node.classify(closed, &next(closed)), Classified::Fetch);
        node.step(closed, Input::Tick);
        assert!(
            node.next_deadline() > Some(closed),
            "the closed fetch is gone"
        );
        node.step(closed, Input::Announced(next(closed)));
        assert!(node.step(closed, Input::Peer(first)).is_empty());
        assert!(!accuses(&node));
    }

    /// Operator `accuser`'s accusation of operator `accused`'s key, with the accused's own proof.
    fn accuse(accuser: u64, accused: u64) -> PeerMessage {
        accuse_of(accuser, accused, ProofType::C0PkBfv)
    }

    /// `accuser`'s accusation of `accused`'s signed proof of `proof_type`.
    fn accuse_of(accuser: u64, accused: u64, proof_type: ProofType) -> PeerMessage {
        let vote = Vote {
            e3: e3(1),
            accusation_id: accusation_id(e3(1), address(accused), proof_type),
            voter: address(accuser),
            data_hash: data_hash(accused),
            issued_at: NOW,
            deadline: NOW + VALIDITY,
        };
        let proof = proof(accused as u8);
        let hash = proof.payload_signing_hash(e3(1), proof_type);
        let proof = SignedProof {
            signature: signature(accused, hash),
            proof,
        };
        peer_message(from(
            accuser,
            AccusationMessage::Accuse {
                accused: address(accused),
                proof_type,
                proof,
                vote: signed_vote(accuser, vote),
            },
        ))
    }

    /// Starts the fetch of `message`'s proof, and what the fetch is owed for.
    fn fetch(node: &mut Node, message: &PeerMessage) -> crate::node::Owing {
        let effects = node.step(NOW, Input::Announced(message.clone()));
        effects
            .into_iter()
            .find(|effect| matches!(effect, Effect::FetchBlobs(_)))
            .expect("the accusation is fetched")
            .owing()
    }

    fn fetch_failed(message: &PeerMessage) -> Input {
        Input::FetchFailed(crate::node::FetchFailed {
            e3: e3(1),
            sender: message.sender,
            kind: message.body.kind(),
            id: message.id(),
            attempt: 0,
        })
    }

    fn completed(block: u64) -> Input {
        let complete = ChainFact::StageChanged {
            e3: e3(1),
            stage: Stage::Complete,
        };
        chain(block, complete)
    }

    /// The chain's expulsion of an accuser frees the slots of its accusations at once, and drops
    /// its next ones. The expulsion of the member an accusation names frees nothing: the contract
    /// still takes a slash about it.
    #[test]
    fn an_expulsion_frees_the_fetch_slots_of_the_accuser_s_accusations() {
        let expel = |block: u64, member: u64| {
            chain(
                block,
                ChainFact::MemberExpelled {
                    e3: e3(1),
                    member: address(member),
                },
            )
        };
        let mut node = member_of(ME, &[1, 2, 3, 4]);
        node.step(NOW, key_checked(e3(1), 1, true));
        let first = fetch(&mut node, &accuse(2, 1));
        let failed = accuse(3, 1);
        let failing = fetch(&mut node, &failed);
        node.step(NOW, fetch_failed(&failed));
        let sender = fetch(&mut node, &accuse(4, 2));
        assert!(node.owes(&first) && node.owes(&failing) && node.owes(&sender));

        node.step(NOW + 1, expel(20, 1));
        assert!(node.owes(&first) && node.owes(&failing));
        node.step(NOW + 1, expel(21, 4));
        assert!(!node.owes(&sender));
        assert_eq!(node.classify(NOW + 1, &accuse(4, 3)), Classified::Drop);
    }

    /// Each of a sender's accusations has a slot of its own: a failed fetch of one, which waits
    /// for its re-send, holds up none of the sender's others, as an accusation of another member,
    /// or of the same member's proof of another type.
    #[test]
    fn a_failed_fetch_of_an_accusation_holds_up_none_of_its_sender_s_others() {
        let mut node = member_of(ME, &[1, 2, 3, 4]);
        let failed = accuse(3, 1);
        fetch(&mut node, &failed);
        node.step(NOW, fetch_failed(&failed));
        let other = fetch(&mut node, &accuse(3, 2));
        assert!(node.owes(&other));
        let other_type = fetch(&mut node, &accuse_of(3, 1, ProofType::C1PkGeneration));
        assert!(node.owes(&other_type));
        assert_eq!(
            node.classify(NOW, &failed),
            Classified::Fetch,
            "its re-send"
        );
    }

    /// The chain expelling a member for one proof leaves the windows that accuse it of another:
    /// the contract takes one slash per proof type about any member of the committee, and only its
    /// voters must be live.
    #[test]
    fn an_expelled_member_s_other_accusations_still_slash() {
        // Operator 33 sorts before this node, so it submits first and this node waits its turn.
        assert!(address(33) < address(ME));
        let mut node = member_of(ME, &[1, 2, 33]);
        node.step(NOW, accusation(33, NOW, 1));
        let effects = node.step(NOW, verified(true));
        assert!(slashes(&node.step(NOW, sign(ME, signing(&effects)))).is_empty());
        let expelled = ChainFact::MemberExpelled {
            e3: e3(1),
            member: address(1),
        };
        node.step(NOW + 10, chain(20, expelled.clone()));
        assert_eq!(
            slashes(&node.step(NOW + 30, Input::Tick)),
            [(address(1), 2)]
        );

        let mut node = member(ME);
        node.step(NOW, chain(20, expelled));
        let effects = node.step(NOW, key_failed(e3(1), 1, data_hash(1)));
        assert!(
            effects
                .iter()
                .any(|effect| matches!(effect, Effect::Sign(_))),
            "this node's own check still accuses it"
        );
    }

    /// A proof this node's check found to hold is no evidence: once the window it was for closes,
    /// an accusation that carries it counts for nothing, so the slot of a failed fetch of one
    /// frees, and keeps no completed E3.
    #[test]
    fn a_ruled_out_accusation_holds_no_fetch_slot() {
        let mut node = member_of(ME, &[1, 2, 3, 4]);
        node.step(NOW, key_checked(e3(1), 1, true));
        let failed = accuse(3, 1);
        let failing = fetch(&mut node, &failed);
        node.step(NOW, fetch_failed(&failed));
        let brought = accuse(2, 1);
        fetch(&mut node, &brought);
        node.step(NOW, Input::Peer(brought));
        assert!(node.owes(&failing), "the window is open");

        node.step(NOW, checked(proof(1), false, data_hash(1)));
        assert!(!node.owes(&failing));
        assert_eq!(node.classify(NOW, &failed), Classified::Drop);
        node.step(NOW + 1, completed(22));
        assert!(
            node.e3(&e3(1)).is_none(),
            "the dead fetch keeps it no moment"
        );
    }

    /// A check still running can end in an accusation, so a completion waits for it: until the
    /// manager stops taking slashes about the E3 at most.
    #[test]
    fn a_check_still_running_keeps_a_completed_e3_while_the_manager_takes_slashes() {
        let complete = |at: u64| {
            chain(
                at,
                ChainFact::StageChanged {
                    e3: e3(1),
                    stage: Stage::Complete,
                },
            )
        };
        let mut node = member(ME);
        node.step(NOW + 1, complete(20));
        assert!(node.e3(&e3(1)).is_some());
        let effects = node.step(NOW + 2, key_failed(e3(1), 1, data_hash(1)));
        assert!(signs(&effects));
        assert!(accuses(&node));

        let mut node = member(ME);
        node.step(NOW + 1, complete(20));
        node.step(SLASH_DEADLINE, Input::Tick);
        assert!(node.e3(&e3(1)).is_some());
        node.step(SLASH_DEADLINE + 1, Input::Tick);
        assert!(node.e3(&e3(1)).is_none());
    }

    /// A member's votes that come before their accusations wait in a bounded number; one past it
    /// does not count when its accusation arrives.
    #[test]
    fn a_member_s_votes_that_come_before_their_accusations_wait_in_a_bounded_number() {
        let mut node = member_of(ME, &[1, 2, 3]);
        for earlier in 1..=super::super::cases::EARLY_VOTES_PER_MEMBER as u64 {
            node.step(
                NOW,
                from(3, AccusationMessage::Vote(vote(3, NOW - earlier))),
            );
        }
        node.step(NOW, from(3, AccusationMessage::Vote(vote(3, NOW))));
        node.step(NOW, accusation(2, NOW, 1));
        let effects = node.step(NOW, verified(true));
        let effects = node.step(NOW, sign(ME, signing(&effects)));
        let later = node.step(NOW + 60, Input::Tick);
        let slashes: Vec<_> = slashes(&effects)
            .into_iter()
            .chain(slashes(&later))
            .collect();
        assert_eq!(slashes, [(address(1), 2)]);
    }

    /// An expulsion that leaves a window short of H votes stops this node's turn to submit it, so
    /// it never sends a slash the contract rejects; a new vote brings the window back to H.
    #[test]
    fn a_window_that_loses_a_vote_to_an_expulsion_waits_for_another_vote() {
        // Operator 33 sorts before this node, so it submits first and this node waits its turn.
        assert!(address(33) < address(ME) && address(ME) < address(2));
        let mut node = member_of(ME, &[1, 2, 33]);
        node.step(NOW, accusation(33, NOW, 1));
        let effects = node.step(NOW, verified(true));
        let effects = node.step(NOW, sign(ME, signing(&effects)));
        assert!(slashes(&effects).is_empty());
        let expelled = ChainFact::MemberExpelled {
            e3: e3(1),
            member: address(33),
        };
        node.step(NOW + 10, chain(20, expelled));
        assert!(slashes(&node.step(NOW + 30, Input::Tick)).is_empty());
        let effects = node.step(NOW + 40, from(2, AccusationMessage::Vote(vote(2, NOW))));
        assert_eq!(slashes(&effects), [(address(1), 2)]);
    }

    /// A slash this node already sent can wait for the chain while a voter in it is expelled; the
    /// contract rejects it then, so the window goes again with the votes left once H voted.
    #[test]
    fn a_sent_slash_that_loses_a_vote_to_an_expulsion_goes_again() {
        let mut node = member_of(ME, &[1, 2, 33]);
        node.step(NOW, accusation(33, NOW, 1));
        let effects = node.step(NOW, verified(true));
        node.step(NOW, sign(ME, signing(&effects)));
        let effects = node.step(NOW + 30, Input::Tick);
        assert_eq!(slashes(&effects), [(address(1), 2)]);
        let sent = effects
            .iter()
            .find(|effect| matches!(effect, Effect::Submit(_)))
            .unwrap()
            .owing();
        assert!(node.owes(&sent));
        let expelled = ChainFact::MemberExpelled {
            e3: e3(1),
            member: address(33),
        };
        node.step(NOW + 35, chain(20, expelled));
        assert!(!node.owes(&sent), "the sent slash names an expelled voter");
        assert!(slashes(&node.step(NOW + 60, Input::Tick)).is_empty());
        let effects = node.step(NOW + 70, from(2, AccusationMessage::Vote(vote(2, NOW))));
        assert_eq!(slashes(&effects), [(address(1), 2)]);
    }
}
