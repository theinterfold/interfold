// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

use super::*;
use crate::testing::{contracts, e3_requested, CONFIG, RANDOMNESS};

/// `event` as the contract at `address` logs it in block 10, in transaction `transaction`.
fn log(address: Address, event: &impl SolEvent, transaction: u8, index: u64) -> RawLog {
    crate::testing::log(address, event, 10, transaction, index)
}

/// The facts in `logs`, decoded as one batch.
fn facts(logs: &[RawLog]) -> Vec<ChainFact> {
    decode(&contracts(), logs)
        .unwrap()
        .into_iter()
        .filter_map(|decoded| match decoded {
            Decoded::Fact(event) => Some(event.fact),
            Decoded::Read(_) => None,
        })
        .collect()
}

/// The logs of one request transaction: the registry's parts, then `E3Requested`.
fn request(config: B256) -> Vec<RawLog> {
    let c = contracts();
    let attestation = ICiphernodeRegistry::DkgFoldAttestationContextEstablished {
        e3Id: U256::from(7),
        registry: c.registry,
        dkgFoldAttestationVerifier: Address::repeat_byte(0x5f),
    };
    let cap = ICiphernodeRegistry::CommitteeBondOwnerCapEnabled {
        e3Id: U256::from(7),
    };
    vec![
        log(c.registry, &attestation, 1, 0),
        log(c.registry, &cap, 1, 1),
        log(c.interfold, &e3_requested(config), 1, 2),
    ]
}

#[test]
fn a_request_is_read_with_the_parts_its_transaction_logged_first() {
    let decoded = decode(&contracts(), &request(CONFIG)).unwrap();
    let [Decoded::Read(PendingRead::Request {
        time,
        params,
        interfold,
        attestation,
        owner_cap,
        ..
    })] = decoded.as_slice()
    else {
        panic!("a request read, got {decoded:?}");
    };
    let expected = CryptoParams {
        param_set: 1,
        committee_size: CiphernodesCommitteeSize::Minimum,
        seed: B256::from(U256::from(42)),
        config: CONFIG,
        protocol: Protocol::SecretShared,
    };
    assert_eq!(*params, expected);
    assert_eq!(*time, request(CONFIG)[2].time);
    assert_eq!(*interfold, contracts().interfold);
    assert_eq!(attestation.verifier, Address::repeat_byte(0x5f));
    assert!(*owner_cap);
}

/// The decoder reads every committee size the committee crate defines, so a new size such as
/// Medium needs no second table here.
#[test]
fn a_request_for_any_supported_committee_size_is_read() {
    for size in CiphernodesCommitteeSize::ALL {
        let mut contracts = contracts();
        contracts.crypto_configs = CryptoConfigs::new([(1, size, CONFIG, Protocol::SecretShared)]);
        let mut logs = request(CONFIG);
        let mut requested = e3_requested(CONFIG);
        requested.e3.committeeSize = size as u8;
        logs[2] = log(contracts.interfold, &requested, 1, 2);
        let decoded = decode(&contracts, &logs).unwrap();
        let [Decoded::Read(PendingRead::Request { params, .. })] = decoded.as_slice() else {
            panic!("a {size} request read, got {decoded:?}");
        };
        assert_eq!(params.committee_size, size);
    }
}

#[test]
fn a_request_for_another_crypto_configuration_is_skipped() {
    let other = request(B256::repeat_byte(0xdd));
    assert!(decode(&contracts(), &other).unwrap().is_empty());
}

const SYNC_CONFIG: B256 = B256::repeat_byte(0x5c);

/// The node also takes part in a synchronized configuration.
fn with_synchronized() -> Contracts {
    let mut contracts = contracts();
    contracts.crypto_configs = CryptoConfigs::new([
        (
            1,
            CiphernodesCommitteeSize::Minimum,
            CONFIG,
            Protocol::SecretShared,
        ),
        (
            1,
            CiphernodesCommitteeSize::Minimum,
            SYNC_CONFIG,
            Protocol::Synchronized,
        ),
    ]);
    contracts
}

/// The key verifier a synchronized request names, and its consents' verifying contract.
const KEY_VERIFIER: Address = Address::repeat_byte(0x6e);

/// A request transaction whose registry froze a synchronized context for `frozen`.
fn synchronized_request(frozen: B256, requested: B256) -> Vec<RawLog> {
    let c = contracts();
    synchronized_context(
        ISynchronizedDkgPublication::SynchronizedDkgContextEstablished {
            e3Id: U256::from(7),
            registry: c.registry,
            verifier: KEY_VERIFIER,
            cryptoConfigId: frozen,
        },
        requested,
    )
}

fn synchronized_context(
    context: ISynchronizedDkgPublication::SynchronizedDkgContextEstablished,
    requested: B256,
) -> Vec<RawLog> {
    let c = contracts();
    let mut request = e3_requested(requested);
    request.e3.pkVerifier = KEY_VERIFIER;
    vec![
        log(c.registry, &context, 1, 0),
        log(c.interfold, &request, 1, 1),
    ]
}

#[test]
fn a_synchronized_request_is_read_with_its_synchronized_context() {
    let decoded = decode(
        &with_synchronized(),
        &synchronized_request(SYNC_CONFIG, SYNC_CONFIG),
    )
    .unwrap();
    let [Decoded::Read(PendingRead::Request {
        params,
        attestation,
        ..
    })] = decoded.as_slice()
    else {
        panic!("a request read, got {decoded:?}");
    };
    assert_eq!(params.protocol, Protocol::Synchronized);
    assert_eq!(attestation.verifier, KEY_VERIFIER);
}

/// A request signs under the context of its own protocol, frozen for its own configuration, or
/// the node does not take part.
#[test]
fn a_request_with_a_context_of_the_wrong_kind_or_configuration_is_skipped() {
    let contracts = with_synchronized();
    for logs in [
        synchronized_request(CONFIG, CONFIG),
        synchronized_request(CONFIG, SYNC_CONFIG),
        request(SYNC_CONFIG),
    ] {
        assert!(decode(&contracts, &logs).unwrap().is_empty());
    }
}

/// A context must name the registry that logged it and, for a synchronized request, the request's
/// own key verifier: consents name it as their verifying contract.
#[test]
fn a_request_whose_context_names_another_registry_or_verifier_is_skipped() {
    let contracts = with_synchronized();
    let frozen = ISynchronizedDkgPublication::SynchronizedDkgContextEstablished {
        e3Id: U256::from(7),
        registry: contracts.registry,
        verifier: KEY_VERIFIER,
        cryptoConfigId: SYNC_CONFIG,
    };
    let other_registry = ISynchronizedDkgPublication::SynchronizedDkgContextEstablished {
        registry: Address::repeat_byte(0xee),
        ..frozen.clone()
    };
    let other_verifier = ISynchronizedDkgPublication::SynchronizedDkgContextEstablished {
        verifier: Address::repeat_byte(0xee),
        ..frozen
    };
    for context in [other_registry, other_verifier] {
        let logs = synchronized_context(context, SYNC_CONFIG);
        assert!(decode(&contracts, &logs).unwrap().is_empty());
    }
    let mut fold = request(CONFIG);
    let other = ICiphernodeRegistry::DkgFoldAttestationContextEstablished {
        e3Id: U256::from(7),
        registry: Address::repeat_byte(0xee),
        dkgFoldAttestationVerifier: Address::repeat_byte(0x5f),
    };
    fold[0] = log(contracts.registry, &other, 1, 0);
    assert!(decode(&contracts, &fold).unwrap().is_empty());
}

/// `finalizeCommittee` calls the Interfold, which logs `CommitteeFinalized`, before the registry
/// logs the committee.
#[test]
fn a_finalized_committee_reads_its_dkg_timing() {
    let c = contracts();
    let members = vec![Address::repeat_byte(1), Address::repeat_byte(2)];
    let sortition = ICiphernodeRegistry::SortitionCommitteeFinalized {
        e3Id: U256::from(7),
        committee: members.clone(),
        scores: vec![U256::from(1), U256::from(2)],
    };
    let finalized = IInterfold::CommitteeFinalized {
        e3Id: U256::from(7),
    };
    let logs = [
        log(c.interfold, &finalized, 2, 0),
        log(c.registry, &sortition, 2, 1),
    ];
    let decoded = decode(&c, &logs).unwrap();
    let [Decoded::Read(PendingRead::DkgTiming { members: read, .. })] = decoded.as_slice() else {
        panic!("a DKG timing read, got {decoded:?}");
    };
    assert_eq!(*read, members);
}

/// A restarted reader has not seen the request; the proof alone names the roster.
#[test]
fn the_key_proof_names_the_roster_by_committee_slot() {
    let c = contracts();
    let committee: Vec<Address> = (1..=3).map(Address::repeat_byte).collect();
    let commitment = B256::repeat_byte(0x99);
    let h = 2;
    let mut inputs = vec![B256::ZERO; 6 + 3 * h];
    inputs[2] = B256::from(U256::from(0));
    inputs[3] = B256::from(U256::from(2));
    *inputs.last_mut().unwrap() = commitment;
    let proof = (Bytes::from(vec![1, 2, 3]), inputs).abi_encode_params();
    let published = ICiphernodeRegistry::CommitteeProofPublished {
        e3Id: U256::from(7),
        nodes: committee.clone(),
        pkCommitment: commitment,
        proof: proof.into(),
    };
    let decoded = decode(&c, &[log(c.registry, &published, 3, 0)]).unwrap();
    let [Decoded::Read(PendingRead::Key { roster, .. })] = decoded.as_slice() else {
        panic!("a published key, got {decoded:?}");
    };
    assert_eq!(*roster, vec![committee[0], committee[2]]);
}

/// A synchronized authority for a roster of committee slots 0, 2 and 3, and the public inputs of
/// the proof that carries it.
fn synchronized_authority() -> (ISynchronizedDkgPublication::Authority, Vec<B256>) {
    let authority = ISynchronizedDkgPublication::Authority {
        version: 1,
        verifier: Address::repeat_byte(0x6e),
        cryptoConfigId: SYNC_CONFIG,
        setupBinding: B256::repeat_byte(0xb1),
        dealerBatch: B256::repeat_byte(0xdb),
        pkCommitment: B256::repeat_byte(0x99),
        partyIds: [0, 2, 3].map(U256::from).to_vec(),
        thresholdPkCommits: (1..=3).map(B256::repeat_byte).collect(),
        skAggCommits: (4..=6).map(B256::repeat_byte).collect(),
        keyBundleCommits: (7..=9).map(B256::repeat_byte).collect(),
    };
    let half = B256::left_padding_from(&[0xb1; 16]);
    let inputs = [B256::repeat_byte(0x7e), B256::repeat_byte(0xc5), half, half]
        .into_iter()
        .chain(authority.partyIds.iter().map(|id| B256::from(*id)))
        .chain([authority.dealerBatch])
        .chain(authority.thresholdPkCommits.iter().copied())
        .chain(authority.skAggCommits.iter().copied())
        .chain(authority.keyBundleCommits.iter().copied())
        .chain([authority.pkCommitment])
        .collect();
    (authority, inputs)
}

/// A synchronized publication's transaction: the registry logs the authority, then the proof.
fn synchronized_publication(
    authority: &ISynchronizedDkgPublication::Authority,
    inputs: Vec<B256>,
) -> Result<Vec<Decoded>, DecodeError> {
    published_with(authority, authority.pkCommitment, inputs)
}

/// As `synchronized_publication`, with `commitment` as the proof log's key commitment.
fn published_with(
    authority: &ISynchronizedDkgPublication::Authority,
    commitment: B256,
    inputs: Vec<B256>,
) -> Result<Vec<Decoded>, DecodeError> {
    let c = contracts();
    let logged = ISynchronizedDkgPublication::SynchronizedDkgAuthorityPublished {
        e3Id: U256::from(7),
        authority: authority.clone(),
    };
    let published = ICiphernodeRegistry::CommitteeProofPublished {
        e3Id: U256::from(7),
        nodes: (1..=4).map(Address::repeat_byte).collect(),
        pkCommitment: commitment,
        proof: (Bytes::from(vec![1, 2, 3]), inputs)
            .abi_encode_params()
            .into(),
    };
    decode(
        &c,
        &[
            log(c.registry, &logged, 3, 0),
            log(c.registry, &published, 3, 1),
        ],
    )
}

/// The synchronized proof's `6 + 4H` inputs would not name a roster in the secret-shared layout;
/// the authority its transaction logged first names it.
#[test]
fn a_synchronized_key_is_read_with_the_authority_its_transaction_logged() {
    let (authority, inputs) = synchronized_authority();
    let decoded = synchronized_publication(&authority, inputs).unwrap();
    let [Decoded::Read(PendingRead::Key {
        roster, anchors, ..
    })] = decoded.as_slice()
    else {
        panic!("a published key, got {decoded:?}");
    };
    assert_eq!(*roster, [1, 3, 4].map(Address::repeat_byte).to_vec());
    let KeyAnchors::Synchronized(read) = anchors else {
        panic!("a synchronized authority, got {anchors:?}");
    };
    assert_eq!(read.party_ids, vec![0, 2, 3]);
    assert_eq!(read.key_bundles, authority.keyBundleCommits);
    assert_eq!(read.setup_binding, authority.setupBinding);
}

/// The contracts store the authority the proof verified: anything else means they changed. The
/// key commitment appears three times, in the authority, the proof log and the proof's last input,
/// and any one differing stops decoding.
#[test]
fn a_synchronized_key_whose_proof_or_version_differs_from_its_authority_stops_decoding() {
    let (authority, inputs) = synchronized_authority();
    let mut changed = inputs.clone();
    changed[5] = B256::from(U256::from(1));
    assert!(matches!(
        synchronized_publication(&authority, changed),
        Err(DecodeError::Authority)
    ));
    let other = B256::repeat_byte(0x98);
    let mut last = inputs.clone();
    *last.last_mut().unwrap() = other;
    let differing = [
        published_with(&authority, other, inputs.clone()),
        published_with(&authority, authority.pkCommitment, last),
        published_with(
            &ISynchronizedDkgPublication::Authority {
                pkCommitment: other,
                ..authority.clone()
            },
            authority.pkCommitment,
            inputs.clone(),
        ),
    ];
    for decoded in differing {
        assert!(
            matches!(decoded, Err(DecodeError::Authority)),
            "{decoded:?}"
        );
    }
    let later = ISynchronizedDkgPublication::Authority {
        version: 2,
        ..authority
    };
    assert!(matches!(
        synchronized_publication(&later, inputs),
        Err(DecodeError::UnknownEnum { .. })
    ));
}

#[test]
fn only_the_slashing_manager_releases_an_e3() {
    let c = contracts();
    let released = ISlashingManager::E3DependenciesReleased {
        e3Id: U256::from(7),
    };
    let e3 = E3Id {
        chain_id: 1,
        number: U256::from(7),
    };
    let manager = *c.slashing.first().unwrap();
    let from_manager = facts(&[log(manager, &released, 8, 0)]);
    assert_eq!(from_manager, vec![ChainFact::DependenciesReleased { e3 }]);
    assert!(facts(&[log(c.interfold, &released, 8, 0)]).is_empty());
}

#[test]
fn an_unknown_stage_stops_ingestion() {
    let c = contracts();
    let changed = IInterfold::E3StageChanged {
        e3Id: U256::from(7),
        previousStage: 1,
        newStage: 9,
    };
    assert!(matches!(
        decode(&c, &[log(c.interfold, &changed, 4, 0)]),
        Err(DecodeError::UnknownEnum {
            kind: "stage",
            value: 9
        })
    ));
}

#[test]
fn only_eligibility_parameters_reset_activity() {
    let c = contracts();
    let updated = |name: &str| IBondingRegistry::ConfigurationUpdated {
        parameter: B256::right_padding_from(name.as_bytes()),
        oldValue: U256::ZERO,
        newValue: U256::from(1),
    };
    let reset = facts(&[log(c.bonding, &updated("ticketPrice"), 5, 0)]);
    assert_eq!(reset, vec![ChainFact::EligibilityReset]);
    assert!(facts(&[log(c.bonding, &updated("exitDelay"), 5, 1)]).is_empty());
}

#[test]
fn only_a_known_randomness_provider_readies_a_seed() {
    let c = contracts();
    let fulfilled = IRandomnessProvider::RandomnessFulfilled {
        requestId: U256::from(1),
        e3Id: U256::from(7),
        randomWord: U256::from(3),
        fulfilledAt: U256::from(1_000),
    };
    let known = decode(&c, &[log(RANDOMNESS, &fulfilled, 6, 0)]).unwrap();
    assert!(matches!(
        known.as_slice(),
        [Decoded::Read(PendingRead::Seed { .. })]
    ));
    let unknown = decode(&c, &[log(Address::repeat_byte(0x6b), &fulfilled, 6, 1)]).unwrap();
    assert!(unknown.is_empty());
}

#[test]
fn a_ciphertext_reference_reads_its_decryption_deadline() {
    let c = contracts();
    let published = IInterfold::CiphertextOutputReferencePublished {
        e3Id: U256::from(7),
        contentHash: B256::repeat_byte(0xc7),
        ciphertextCommitment: B256::repeat_byte(0xcc),
        availabilityBlock: 70,
        availabilityLeafIndex: 3,
    };
    let decoded = decode(&c, &[log(c.interfold, &published, 7, 0)]).unwrap();
    let [Decoded::Read(PendingRead::Ciphertext { ciphertext, .. })] = decoded.as_slice() else {
        panic!("a ciphertext read, got {decoded:?}");
    };
    let expected = DataRef {
        hash: B256::repeat_byte(0xc7),
        locator: AvailLocator {
            block_number: 70,
            leaf_index: 3,
        }
        .encode()
        .into(),
    };
    assert_eq!(*ciphertext, expected);
}

#[test]
fn the_registry_s_add_and_remove_logs_say_whether_an_operator_is_enabled() {
    let node = Address::repeat_byte(0x71);
    let (index, count) = (U256::from(1), U256::from(2));
    let c = contracts();
    let added = ICiphernodeRegistry::CiphernodeAdded {
        node,
        index,
        numNodes: count,
        size: count,
    };
    let removed = ICiphernodeRegistry::CiphernodeRemoved {
        node,
        index,
        numNodes: count,
        size: count,
    };
    let logs = [
        log(c.registry, &added, 5, 0),
        log(c.registry, &removed, 6, 0),
    ];
    let enabled: Vec<bool> = decode(&c, &logs)
        .unwrap()
        .into_iter()
        .map(|decoded| match decoded {
            Decoded::Fact(ChainEvent {
                fact: ChainFact::OperatorEnabled { operator, enabled },
                ..
            }) if operator == node => enabled,
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(enabled, [true, false]);
}

/// A stage field the node does not use still says the contracts changed under it.
#[test]
fn an_unknown_value_in_an_unused_stage_field_stops_ingestion() {
    let c = contracts();
    let changed = IInterfold::E3StageChanged {
        e3Id: U256::from(7),
        previousStage: 9,
        newStage: 2,
    };
    let failed = IInterfold::E3Failed {
        e3Id: U256::from(7),
        failedAtStage: 9,
        reason: 3,
    };
    for logs in [
        [log(c.interfold, &changed, 5, 0)],
        [log(c.interfold, &failed, 5, 0)],
    ] {
        assert!(matches!(
            decode(&c, &logs),
            Err(DecodeError::UnknownEnum {
                kind: "stage",
                value: 9
            })
        ));
    }
}
