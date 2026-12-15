// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! Properties of v2 nodes under crashes, lag, and network faults. They live in the library so that
//! the repository's `--lib` test runs include them.

mod accusations;
mod crashes;
mod decryption;
mod dkg;
mod synchronized;

use crate::{Faults, Jobs, MockJobs, Sim};
use alloy_primitives::{Address, U256};
use e3_committee::CiphernodesCommitteeSize;
use e3_fhe_params::BfvProfile;
use e3_protocol::{
    node::CryptoParams,
    node::{ChainFact, CommitteeSeed},
    testing::{
        address, e3, ATTESTATION, COMMITTEE_DEADLINE, INTERFOLD, LIFECYCLE_DEADLINE, REQUEST,
        TIMING,
    },
};

const FAULTS: Faults = Faults {
    crash: 0.1,
    max_delay: 5,
    duplicate: 0.2,
    drop: 0.1,
};

/// One operator more than the committee needs, each active with ten tickets and its own bond
/// owner; the first reads the chain 30 seconds late. The chain requests the E3 and readies its
/// seed, and publishes the ciphertext after the key, once the DKG window has passed; the operators
/// select and finalize the committee themselves.
fn committee(size: CiphernodesCommitteeSize, seed: u64) -> Sim {
    committee_with(size, seed, MockJobs::new(seed))
}

fn committee_with<J: Jobs>(size: CiphernodesCommitteeSize, seed: u64, jobs: J) -> Sim<J> {
    committee_for(params(size), seed, jobs)
}

/// The same committee for a request with `params`.
fn committee_for<J: Jobs>(params: CryptoParams, seed: u64, jobs: J) -> Sim<J> {
    let size = params.committee_size;
    let operators: Vec<u64> = (1..=size.values().n as u64 + 1).collect();
    let mut sim = Sim::with_jobs(seed, &operators, FAULTS, jobs);
    sim.set_chain_lag(0, 30);
    // A request snapshots the slashing manager and the vote validity, which accusations use.
    let manager = Address::repeat_byte(0x5a);
    sim.chain(0, ChainFact::SlashingManager { manager });
    sim.chain(0, ChainFact::VoteValidity { secs: 3_600 });
    for operator in operators.iter().map(|operator| address(*operator)) {
        sim.chain(
            0,
            ChainFact::OperatorActive {
                operator,
                active: true,
            },
        );
        let balance = U256::from(10);
        sim.chain(0, ChainFact::TicketBalance { operator, balance });
        sim.chain(
            0,
            ChainFact::BondOwner {
                operator,
                owner: operator,
            },
        );
        sim.chain(
            0,
            ChainFact::OperatorEnabled {
                operator,
                enabled: true,
            },
        );
    }
    sim.chain(
        1,
        ChainFact::E3Requested {
            e3: e3(1),
            params,
            interfold: INTERFOLD,
            attestation: ATTESTATION,
            request: REQUEST,
            committee_deadline: COMMITTEE_DEADLINE,
            seed: None,
            lifecycle_deadline: LIFECYCLE_DEADLINE,
        },
    );
    sim.chain(
        5,
        ChainFact::SeedReady {
            e3: e3(1),
            seed: CommitteeSeed {
                seed: U256::from(seed),
                deadline: COMMITTEE_DEADLINE,
            },
        },
    );
    sim.set_ciphertext_at(TIMING.deadline + 500);
    sim
}

/// A request's parameters for the fast insecure profile, whose configuration real jobs need to
/// find their BFV parameters.
fn params(size: CiphernodesCommitteeSize) -> CryptoParams {
    let profile = BfvProfile::SsInsecure64;
    CryptoParams {
        param_set: profile.param_set(),
        config: profile
            .crypto_config_id(size)
            .expect("the profile supports the committee"),
        ..e3_protocol::testing::params(size)
    }
}

/// A synchronized request's parameters for the fast insecure profile, which no release admits.
fn synchronized_params(size: CiphernodesCommitteeSize) -> CryptoParams {
    let profile = BfvProfile::SyncDecX3Insecure64;
    CryptoParams {
        param_set: profile.param_set(),
        config: profile
            .crypto_config_id(size)
            .expect("the profile supports the committee"),
        protocol: e3_protocol::node::Protocol::Synchronized,
        ..e3_protocol::testing::params(size)
    }
}
