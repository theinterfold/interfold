// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! A synchronized E3's DKG: dealer and recipient joins and consents in place of folds and fold
//! attestations, and no accusations. The simulated registry takes a key only with every roster
//! member's valid consent to its own row.

use super::{committee_for, synchronized_params};
use crate::{Jobs, MockJobs, RealJobs, Sim};
use alloy_primitives::{Address, B256};
use e3_committee::CiphernodesCommitteeSize;
use e3_protocol::{
    dkg::{Authorization, DkgMessage},
    node::{Body, Transaction},
    testing::{e3, TIMING},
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

        let mut sim = committee_for(params, seed, MockJobs::with_faulty(seed, faulty));
        sim.run_until(TIMING.deadline - 1);
        let case = format!("seed {seed}");
        let accused = sim
            .gossip()
            .iter()
            .any(|message| matches!(message.body, Body::Accusation(_)));
        assert!(!accused, "{case}");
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
