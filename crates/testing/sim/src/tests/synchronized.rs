// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! A synchronized E3: dealer and recipient joins and consents in place of folds and fold
//! attestations, and no accusations. The simulated registry takes a key only with every roster
//! member's valid consent to its own row; the plaintext comes from exactly the designated owners,
//! the first T+1 of the roster.

use super::{committee_for, synchronized_params};
use crate::{Jobs, MockJobs, RealJobs, Sim};
use alloy_primitives::{keccak256, Address, B256};
use e3_committee::CiphernodesCommitteeSize;
use e3_protocol::{
    decryption::{DecryptionMessage, DecryptionWork, Plan},
    dkg::{Authorization, DkgMessage, KeyAnchors, SynchronizedAuthority},
    node::{Body, ChainFact, CryptoParams, Duty, Job, Transaction, Work, WorkResult},
    proof::ProofType,
    testing::{e3, DECRYPTION_DEADLINE, TIMING},
    BlobRef, E3Id,
};
use std::collections::{BTreeMap, BTreeSet};

/// Each synchronized publication the nodes submitted: its roster's committee slots and consents.
fn publications<J: Jobs>(sim: &Sim<J>) -> Vec<(Vec<u32>, usize)> {
    sim.submissions()
        .iter()
        .filter_map(|submission| match &submission.transaction {
            Transaction::PublishCommittee(publication) => Some(&publication.authorization),
            _ => None,
        })
        .map(|authorization| match authorization {
            Authorization::Synchronized {
                party_ids,
                consents,
                ..
            } => (party_ids.clone(), consents.len()),
            Authorization::Fold(_) => panic!("a synchronized E3 published with fold attestations"),
        })
        .collect()
}

/// The designated owners of the published key: the first T+1 of its roster, by committee slot.
fn designated<J: Jobs>(sim: &Sim<J>, size: CiphernodesCommitteeSize) -> Vec<Address> {
    let committee = sim.committee(&e3(1)).expect("a finalized committee");
    let (party_ids, _) = publications(sim)
        .into_iter()
        .next()
        .expect("a published key");
    party_ids
        .iter()
        .take(size.values().threshold + 1)
        .map(|party| committee[*party as usize])
        .collect()
}

/// The plaintexts the nodes submitted.
fn plaintexts<J: Jobs>(sim: &Sim<J>) -> Vec<BlobRef> {
    sim.submissions()
        .iter()
        .filter_map(|submission| match &submission.transaction {
            Transaction::PublishPlaintext(publication) => Some(publication.plaintext),
            _ => None,
        })
        .collect()
}

/// Each member that gossiped decryption shares, with the share and C6 counts of each message.
fn share_senders<J: Jobs>(sim: &Sim<J>) -> BTreeMap<Address, BTreeSet<(usize, usize)>> {
    let mut senders: BTreeMap<Address, BTreeSet<(usize, usize)>> = BTreeMap::new();
    for message in sim.gossip() {
        if let Body::Decryption(DecryptionMessage::Shares(shares)) = &message.body {
            senders
                .entry(message.sender)
                .or_default()
                .insert((shares.shares.len(), shares.c6.len()));
        }
    }
    senders
}

fn accused<J: Jobs>(sim: &Sim<J>) -> bool {
    sim.gossip()
        .iter()
        .any(|message| matches!(message.body, Body::Accusation(_)))
}

#[test]
fn a_synchronized_committee_publishes_its_key_with_every_roster_member_s_consent() {
    for size in [
        CiphernodesCommitteeSize::Minimum,
        CiphernodesCommitteeSize::Micro,
    ] {
        for seed in 0..8 {
            let mut sim = committee_for(synchronized_params(size), seed, MockJobs::new(seed));
            sim.run_until(TIMING.deadline - 1);
            let case = format!("{size:?} seed {seed}");
            assert!(sim.key_published(&e3(1)), "{case}");
            let h = size.values().h;
            for (party_ids, consents) in publications(&sim) {
                assert_eq!((party_ids.len(), consents), (h, h), "{case}");
            }
            // A member sends one join and one setup at most, and no one folds or accuses.
            let mut joins: BTreeMap<Address, BTreeSet<B256>> = BTreeMap::new();
            let mut setups: BTreeMap<Address, BTreeSet<B256>> = BTreeMap::new();
            for message in sim.gossip() {
                match &message.body {
                    Body::Dkg(DkgMessage::Join(join)) => {
                        joins
                            .entry(message.sender)
                            .or_default()
                            .insert(join.data.hash);
                    }
                    Body::Dkg(DkgMessage::Setup(setup)) => {
                        let sent = setups.entry(message.sender).or_default();
                        sent.insert(setup.join.data.hash);
                    }
                    Body::Dkg(DkgMessage::NodeFold(_)) | Body::Accusation(_) => {
                        panic!("{case}: a synchronized member folded or accused")
                    }
                    _ => {}
                }
            }
            assert!(joins.values().all(|sent| sent.len() == 1), "{case}");
            assert!(setups.values().all(|sent| sent.len() == 1), "{case}");
            assert!(
                setups.len() >= h,
                "{case}: every roster member sent its setup"
            );
            for (index, node) in sim.nodes().iter().enumerate() {
                assert_eq!(node.node(), node.shadow(), "{case} node {index}");
            }
        }
    }
}

/// A dealer whose C2 fails leaves its own slot empty: no one accuses it, and the others publish
/// the key without it.
#[test]
fn a_synchronized_dealer_whose_proof_fails_is_left_out_and_not_accused() {
    let size = CiphernodesCommitteeSize::Minimum;
    for seed in 0..8 {
        let params = synchronized_params(size);
        let mut honest = committee_for(params, seed, MockJobs::new(seed));
        honest.run_until(TIMING.deadline - 1);
        let committee = honest.committee(&e3(1)).expect("a finalized committee");
        let faulty = committee[0];

        let mut sim = committee_for(
            params,
            seed,
            MockJobs::with_faulty(seed, faulty, ProofType::C2aSkShareComputation),
        );
        sim.run_until(TIMING.deadline - 1);
        let case = format!("seed {seed}");
        assert!(!accused(&sim), "{case}");
        assert!(
            sim.expelled(&e3(1)).expect("the request").is_empty(),
            "{case}"
        );
        assert!(sim.key_published(&e3(1)), "{case}");
        for (party_ids, _) in publications(&sim) {
            assert!(
                !party_ids.contains(&0),
                "{case}: the faulty dealer is in the roster"
            );
        }
    }
}

/// The same run with the real job runners and placeholder proofs: the dealers pack their directed
/// keys into real threshold-BFV shares, and the roster's real key is what the registry takes.
#[test]
fn with_real_threshold_bfv_a_synchronized_committee_publishes_its_key() {
    let size = CiphernodesCommitteeSize::Minimum;
    for seed in 0..2 {
        let jobs = RealJobs::new(size.values().n + 1, vec![1]);
        let mut sim = committee_for(synchronized_params(size), seed, jobs);
        sim.run_until(TIMING.deadline - 1);
        assert!(sim.key_published(&e3(1)), "seed {seed}");
        assert!(!publications(&sim).is_empty(), "seed {seed}");
    }
}

/// The designated owners alone give shares, one share with one C6 each, and the committee
/// publishes one plaintext; every node ends the E3 as its shadow does.
#[test]
fn a_synchronized_committee_decrypts_from_exactly_its_designated_owners() {
    for size in [
        CiphernodesCommitteeSize::Minimum,
        CiphernodesCommitteeSize::Micro,
    ] {
        for seed in 0..8 {
            let mut sim = committee_for(synchronized_params(size), seed, MockJobs::new(seed));
            sim.run_until(DECRYPTION_DEADLINE);
            let case = format!("{size:?} seed {seed}");
            let plaintexts: BTreeSet<_> = plaintexts(&sim).into_iter().collect();
            assert_eq!(plaintexts.len(), 1, "{case}: one plaintext");
            let designated: BTreeSet<_> = designated(&sim, size).into_iter().collect();
            let senders = share_senders(&sim);
            assert!(
                senders.keys().all(|sender| designated.contains(sender)),
                "{case}: only designated owners give shares"
            );
            assert!(
                senders
                    .values()
                    .all(|counts| *counts == BTreeSet::from([(1, 1)])),
                "{case}: one share with one C6"
            );
            assert!(!accused(&sim), "{case}");
            for (index, node) in sim.nodes().iter().enumerate() {
                assert_eq!(node.node(), node.shadow(), "{case} node {index}");
                assert!(
                    node.node().e3(&e3(1)).is_none(),
                    "{case} node {index}: ended"
                );
            }
        }
    }
}

/// The first committee member deals a failing C2, so the roster is not a prefix of the committee
/// and the first member, which may aggregate, holds no decryption key; the others still decrypt.
#[test]
fn a_synchronized_committee_decrypts_without_a_dealer_left_out_of_its_roster() {
    let size = CiphernodesCommitteeSize::Minimum;
    for seed in 0..8 {
        let params = synchronized_params(size);
        let mut honest = committee_for(params, seed, MockJobs::new(seed));
        honest.run_until(TIMING.deadline - 1);
        let faulty = honest.committee(&e3(1)).expect("a finalized committee")[0];

        let mut sim = committee_for(
            params,
            seed,
            MockJobs::with_faulty(seed, faulty, ProofType::C2aSkShareComputation),
        );
        sim.run_until(DECRYPTION_DEADLINE);
        let case = format!("seed {seed}");
        assert_eq!(plaintexts(&sim).len(), 1, "{case}: one plaintext");
        assert!(!share_senders(&sim).contains_key(&faulty), "{case}");
    }
}

/// A designated owner whose C6 fails is left out and not accused. No other member can stand in
/// for it, so the decryption fails and the E3 is marked failed after its deadline.
#[test]
fn a_designated_owner_whose_share_fails_leaves_the_decryption_to_fail_without_accusation() {
    let size = CiphernodesCommitteeSize::Minimum;
    for seed in 0..8 {
        let params = synchronized_params(size);
        let mut honest = committee_for(params, seed, MockJobs::new(seed));
        honest.run_until(DECRYPTION_DEADLINE);
        let owner = designated(&honest, size)[0];
        let node = honest
            .nodes()
            .iter()
            .position(|node| node.address() == owner)
            .expect("the owner's node");

        let mut sim = committee_for(params, seed, MockJobs::with_failing_shares(seed, node));
        // The simulated chain closes decryption 100 000 s after the ciphertext.
        sim.run_until(TIMING.deadline + 500 + 2 * 100_000);
        let case = format!("seed {seed}");
        assert!(plaintexts(&sim).is_empty(), "{case}: no plaintext");
        assert!(!accused(&sim), "{case}");
        let submitted = |wanted: Duty| {
            sim.submissions().iter().any(|submission| {
                submission
                    .transaction
                    .duty()
                    .is_some_and(|(duty, _)| duty == wanted)
            })
        };
        assert!(submitted(Duty::MarkFailed), "{case}: marked failed");
        assert!(submitted(Duty::Settle), "{case}: settled");
        for (index, node) in sim.nodes().iter().enumerate() {
            assert_eq!(node.node(), node.shadow(), "{case} node {index}");
        }
    }
}

/// The same decryption with the real job runners and placeholder proofs: the designated owners'
/// weighted shares reconstruct the requester's message.
#[test]
fn with_real_threshold_bfv_a_synchronized_committee_decrypts_the_requester_s_message() {
    let size = CiphernodesCommitteeSize::Minimum;
    let message = vec![3, 1, 4, 1, 5];
    for seed in 0..2 {
        let jobs = RealJobs::new(size.values().n + 1, message.clone());
        let mut sim = committee_for(synchronized_params(size), seed, jobs);
        sim.run_until(DECRYPTION_DEADLINE);
        let plaintexts = plaintexts(&sim);
        let first = plaintexts.first().expect("a published plaintext");
        // The contract takes 50 little-endian `u64` coefficients, 400 bytes: the message, then
        // zeros.
        let mut expected = message.clone();
        expected.resize(50, 0);
        assert_eq!(first.len, 400, "seed {seed}");
        assert_eq!(sim.jobs().values(e3(1), first), expected, "seed {seed}");
    }
}

/// Real jobs that run each designated owner's share job again as a restarted node would, and once
/// more under another plan.
struct Repeating {
    jobs: RealJobs,
    repeated: usize,
}

impl Jobs for Repeating {
    fn run(&mut self, node: usize, job: &Job) -> WorkResult {
        let result = self.jobs.run(node, job);
        if let Work::Decryption(DecryptionWork::MakeShares {
            key,
            ciphertext,
            plan,
        }) = &job.work
        {
            let again = self.jobs.try_run(node, job);
            assert_eq!(again.as_ref().ok(), Some(&result), "the same share again");
            let Plan::Synchronized(plan) = plan else {
                panic!("a synchronized plan");
            };
            let mut other = plan.clone();
            other.domain = keccak256(other.domain);
            let elsewhere = Job {
                work: Work::Decryption(DecryptionWork::MakeShares {
                    key: *key,
                    ciphertext: *ciphertext,
                    plan: Plan::Synchronized(other),
                }),
                ..job.clone()
            };
            assert!(
                self.jobs.try_run(node, &elsewhere).is_err(),
                "no second share"
            );
            self.repeated += 1;
        }
        result
    }

    fn ciphertext(
        &mut self,
        e3: E3Id,
        params: &CryptoParams,
        public_key: BlobRef,
    ) -> (BlobRef, B256) {
        self.jobs.ciphertext(e3, params, public_key)
    }
}

/// A designated owner gives one share of the ciphertext, ever: its job run again makes the same
/// share, and a job under another plan makes none, so the plaintext is still the message.
#[test]
fn with_real_threshold_bfv_a_designated_owner_makes_one_share_however_often_it_runs() {
    let size = CiphernodesCommitteeSize::Minimum;
    let message = vec![2, 7, 1, 8];
    let jobs = Repeating {
        jobs: RealJobs::new(size.values().n + 1, message.clone()),
        repeated: 0,
    };
    let mut sim = committee_for(synchronized_params(size), 0, jobs);
    sim.run_until(DECRYPTION_DEADLINE);
    assert!(sim.jobs().repeated > size.values().threshold);
    let plaintexts = plaintexts(&sim);
    let first = plaintexts.first().expect("a published plaintext");
    let values = sim.jobs().jobs.values(e3(1), first);
    assert_eq!(values[..message.len()], message[..]);
}

/// The synchronized authority and key commitment of a published key.
fn published(fact: &mut ChainFact) -> (&mut SynchronizedAuthority, &mut B256) {
    match fact {
        ChainFact::KeyPublished {
            anchors: KeyAnchors::Synchronized(authority),
            commitment,
            ..
        } => (authority, commitment),
        other => panic!("not a synchronized key: {other:?}"),
    }
}

/// A member holds its decryption key only if the chain's authority repeats the setup it consented
/// to, anchor by anchor, and the key commitment the one it aggregated: under any other, its share
/// could open its key to whoever chose the authority, so no member makes one.
#[test]
fn a_key_published_under_another_setup_than_the_members_consented_to_gets_no_share() {
    type Forge = fn(&mut ChainFact);
    let forges: [(&str, Forge); 6] = [
        ("setup binding", |fact| {
            published(fact).0.setup_binding = forged()
        }),
        ("dealer batch", |fact| {
            published(fact).0.dealer_batch = forged()
        }),
        ("threshold keys", |fact| {
            published(fact).0.threshold_keys[0] = forged()
        }),
        ("sk commitments", |fact| {
            published(fact).0.sk_commitments.fill(forged())
        }),
        ("key bundles", |fact| {
            published(fact).0.key_bundles.fill(forged())
        }),
        ("key commitment", |fact| *published(fact).1 = forged()),
    ];
    for (anchor, forge) in forges {
        let mut sim = committee_for(
            synchronized_params(CiphernodesCommitteeSize::Minimum),
            0,
            MockJobs::new(0),
        );
        sim.forge_published_key(forge);
        sim.run_until(DECRYPTION_DEADLINE);
        assert!(sim.key_published(&e3(1)), "{anchor}");
        assert!(share_senders(&sim).is_empty(), "{anchor}: no share");
        assert!(plaintexts(&sim).is_empty(), "{anchor}: no plaintext");
    }
}

/// An anchor no member made.
fn forged() -> B256 {
    B256::repeat_byte(0xf0)
}
