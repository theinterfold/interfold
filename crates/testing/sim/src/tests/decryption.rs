// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

use super::{committee, committee_with};
use crate::RealJobs;
use e3_committee::CiphernodesCommitteeSize;
use e3_protocol::{
    node::{Duty, Transaction},
    testing::{e3, COMPUTE_DEADLINE, DECRYPTION_DEADLINE, SLASH_DEADLINE},
};
use std::collections::BTreeSet;

/// The ciphertext comes too late: after the compute deadline a member marks the E3 failed, a
/// member settles it, and every node lets it go once the slashing manager stops taking slashes
/// about it.
#[test]
fn a_stalled_e3_is_failed_and_settled_and_every_node_lets_it_go() {
    for seed in 0..8 {
        let mut sim = committee(CiphernodesCommitteeSize::Minimum, seed);
        sim.set_ciphertext_at(COMPUTE_DEADLINE * 10);
        sim.run_until(SLASH_DEADLINE + 1);
        let submitted = |wanted: Duty| {
            let calls = sim.submissions().iter();
            calls
                .filter(|submission| {
                    submission
                        .transaction
                        .duty()
                        .is_some_and(|(duty, _)| duty == wanted)
                })
                .count()
        };
        assert!(submitted(Duty::MarkFailed) > 0, "seed {seed}: marked");
        assert!(submitted(Duty::Settle) > 0, "seed {seed}: settled");
        for (index, node) in sim.nodes().iter().enumerate() {
            assert_eq!(node.node(), node.shadow(), "seed {seed} node {index}");
            let ended = node.node().e3(&e3(1)).is_none();
            assert!(ended, "seed {seed} node {index}: ended");
        }
    }
}

/// Each committee publishes one plaintext over `seeds` runs, and every node ends the E3 as its
/// shadow does.
fn decrypts_once(size: CiphernodesCommitteeSize, seeds: u64) {
    for seed in 0..seeds {
        let mut sim = committee(size, seed);
        sim.run_until(DECRYPTION_DEADLINE);
        let case = format!("{size:?} seed {seed}");
        let plaintexts: BTreeSet<_> = sim
            .submissions()
            .iter()
            .filter_map(|submission| match &submission.transaction {
                Transaction::PublishPlaintext(publication) => Some(publication.plaintext),
                _ => None,
            })
            .collect();
        assert_eq!(plaintexts.len(), 1, "{case}: one plaintext");
        for (index, node) in sim.nodes().iter().enumerate() {
            assert_eq!(node.node(), node.shadow(), "{case} node {index}");
            assert!(
                node.node().e3(&e3(1)).is_none(),
                "{case} node {index}: ended"
            );
        }
    }
}

#[test]
fn the_committee_decrypts_one_plaintext_and_every_node_sees_the_e3_complete() {
    decrypts_once(CiphernodesCommitteeSize::Minimum, 16);
    decrypts_once(CiphernodesCommitteeSize::Micro, 16);
    decrypts_once(CiphernodesCommitteeSize::Small, 4);
}

/// A Medium committee of 45 takes minutes to simulate in a debug build.
#[test]
#[ignore = "slow: run with --ignored"]
fn a_medium_committee_decrypts_one_plaintext() {
    decrypts_once(CiphernodesCommitteeSize::Medium, 2);
}

/// The same run with the real job runners: the committee's key, shares, and decryption are real
/// threshold BFV, so the published plaintext must be the requester's message.
#[test]
fn with_real_threshold_bfv_the_committee_decrypts_the_requester_s_message() {
    let size = CiphernodesCommitteeSize::Minimum;
    let message = vec![3, 1, 4, 1, 5];
    for seed in 0..2 {
        let jobs = RealJobs::new(size.values().n + 1, message.clone());
        let mut sim = committee_with(size, seed, jobs);
        sim.run_until(DECRYPTION_DEADLINE);
        let plaintexts: Vec<_> = sim
            .submissions()
            .iter()
            .filter_map(|submission| match &submission.transaction {
                Transaction::PublishPlaintext(publication) => Some(publication.plaintext),
                _ => None,
            })
            .collect();
        let first = plaintexts.first().expect("a published plaintext");
        let values = sim.jobs().values(e3(1), first);
        assert_eq!(values[..message.len()], message[..], "seed {seed}");
    }
}

/// A member's own decryption shares stay readable, by the admission it gives the network, under the
/// E3's one decryption window while it holds the E3, and nothing stays readable once the E3 ends.
#[test]
fn a_member_s_shares_are_readable_only_under_the_decryption_window() {
    use alloy_primitives::{Address, B256};
    use e3_protocol::{decryption::DecryptionMessage, node::Body, testing::address, UnixSecs};
    use std::collections::BTreeMap;
    let mut sim = committee(CiphernodesCommitteeSize::Minimum, 0);
    let mut readable: BTreeMap<Address, BTreeMap<B256, UnixSecs>> = BTreeMap::new();
    while let Some((&(at, _), _)) = sim.queue.first_key_value() {
        if at > DECRYPTION_DEADLINE {
            break;
        }
        sim.run_until(at);
        // What each member's network may serve the last time it still held the E3.
        for node in sim
            .nodes()
            .iter()
            .filter(|node| node.node().e3(&e3(1)).is_some())
        {
            let windows = node.node().admission().read_until.into_iter();
            let windows = windows.map(|((held, hash), until)| {
                assert_eq!(held, e3(1));
                (hash, until)
            });
            readable.insert(address(node.operator), windows.collect());
        }
    }
    let mut sent = 0;
    for message in sim.gossip() {
        let Body::Decryption(DecryptionMessage::Shares(shares)) = &message.body else {
            continue;
        };
        for share in &shares.shares {
            let windows = readable.get(&message.sender);
            assert!(windows.is_some_and(|windows| windows.contains_key(&share.hash)));
            sent += 1;
        }
    }
    assert!(sent > 0, "the members sent their shares");
    let windows: BTreeSet<_> = readable.values().flat_map(|w| w.values()).collect();
    assert_eq!(windows.len(), 1, "one decryption window: {windows:?}");
    for node in sim.nodes() {
        assert!(node.node().e3(&e3(1)).is_none(), "the E3 ended");
        assert!(node.node().admission().read_until.is_empty());
    }
}
