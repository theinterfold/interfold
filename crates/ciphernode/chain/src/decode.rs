// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

use alloy_primitives::{Address, Bytes, B256, U256};
use alloy_sol_types::{SolEvent, SolValue};
use e3_committee::CiphernodesCommitteeSize;
use e3_data_availability::AvailLocator;
use e3_evm_contracts::{
    IBondingRegistry, ICiphernodeRegistry, IInterfold, IRandomnessProvider, ISlashingManager,
    ISynchronizedDkgPublication,
};
use e3_protocol::{
    dkg::{AttestationContext, KeyAnchor, KeyAnchors, SynchronizedAuthority},
    node::{
        ChainEvent, ChainFact, CryptoConfigs, CryptoParams, DataRef, FailureReason, LogPosition,
        Protocol, Stage,
    },
    E3Id, UnixSecs,
};
use std::collections::{BTreeMap, BTreeSet};

/// The contracts of one chain whose logs the node reads.
#[derive(Clone, Debug)]
pub struct Contracts {
    pub chain_id: u64,
    pub interfold: Address,
    pub registry: Address,
    pub bonding: Address,
    /// The slashing managers, whose release of an E3 ends accusations about it: the Interfold's
    /// at start, then each one it sets.
    pub slashing: BTreeSet<Address>,
    /// The randomness providers whose fulfillments the node reads: the registry's at start, then
    /// each one a request names or governance sets.
    pub randomness: BTreeSet<Address>,
    /// The crypto configurations the node takes part in; a request for another is skipped.
    pub crypto_configs: CryptoConfigs,
}

impl Contracts {
    /// The contracts whose logs the node reads.
    pub fn addresses(&self) -> Vec<Address> {
        [self.interfold, self.registry, self.bonding]
            .into_iter()
            .chain(self.randomness.iter().copied())
            .chain(self.slashing.iter().copied())
            .collect()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawLog {
    pub address: Address,
    pub topics: Vec<B256>,
    pub data: Bytes,
    pub at: LogPosition,
    /// The block's timestamp.
    pub time: UnixSecs,
    pub transaction: B256,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Decoded {
    Fact(ChainEvent),
    Read(PendingRead),
}

/// A fact that needs contract state before the node can take it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PendingRead {
    /// `E3Requested`, with the parts its transaction logged: the ticket price the registry froze,
    /// the lifecycle deadline the Interfold fixed, and the committee seed if the registry already
    /// accepted it. `CommitteeRequested`, which would carry the price, is declared but never
    /// emitted.
    Request {
        at: LogPosition,
        time: UnixSecs,
        e3: E3Id,
        params: CryptoParams,
        interfold: Address,
        attestation: AttestationContext,
        owner_cap: bool,
    },
    /// `SortitionCommitteeFinalized`, which the registry logs only for a finalized committee,
    /// with its members: their DKG deadline from `getDeadlines` and window from
    /// `getE3TimeoutConfig`.
    DkgTiming {
        at: LogPosition,
        time: UnixSecs,
        e3: E3Id,
        members: Vec<Address>,
    },
    /// `RandomnessFulfilled`: the committee seed and deadline the registry accepted.
    Seed {
        at: LogPosition,
        time: UnixSecs,
        e3: E3Id,
    },
    /// `CommitteeProofPublished`, with the roster its proof names, or for a synchronized key the
    /// authority its transaction logged first: the ciphertext's deadline from `getDeadlines`.
    Key {
        at: LogPosition,
        time: UnixSecs,
        e3: E3Id,
        committee: Vec<Address>,
        roster: Vec<Address>,
        commitment: B256,
        anchors: KeyAnchors,
    },
    /// `CiphertextOutputReferencePublished`: its decryption deadline from `getDeadlines`.
    Ciphertext {
        at: LogPosition,
        time: UnixSecs,
        e3: E3Id,
        ciphertext: DataRef,
        commitment: B256,
    },
}

/// A log the node cannot read safely; ingestion stops rather than guess.
#[derive(Debug, thiserror::Error)]
pub enum DecodeError {
    #[error("malformed {event} log: {source}")]
    Malformed {
        event: &'static str,
        source: alloy_sol_types::Error,
    },
    #[error("unknown {kind} value {value}")]
    UnknownEnum { kind: &'static str, value: u8 },
    #[error("the key proof does not name an ordered roster of committee slots")]
    Roster,
    #[error("the key proof does not carry its synchronized authority's rows")]
    Authority,
}

/// The parts of a request that its transaction logs before `E3Requested`.
#[derive(Default)]
struct RequestParts {
    context: Option<SigningContext>,
    owner_cap: bool,
}

/// The signing context a request's transaction froze, by the protocol it serves: the registry logs
/// one of the two before `E3Requested`.
enum SigningContext {
    /// `DkgFoldAttestationContextEstablished`, for a secret-shared committee's fold attestations.
    Fold(AttestationContext),
    /// `SynchronizedDkgContextEstablished`, for a synchronized committee's consents, with the
    /// crypto configuration the registry froze it for.
    Synchronized {
        context: AttestationContext,
        config: B256,
    },
}

impl SigningContext {
    /// The context, if it is the kind the request's protocol signs under and names the registry
    /// that logged it; a synchronized one must also be frozen for the request's configuration and
    /// key verifier, which its consents name as their verifying contract.
    fn for_request(
        self,
        params: &CryptoParams,
        registry: Address,
        key_verifier: Address,
    ) -> Option<AttestationContext> {
        let context = match (self, params.protocol) {
            (Self::Fold(context), Protocol::SecretShared) => context,
            (Self::Synchronized { context, config }, Protocol::Synchronized)
                if config == params.config && context.verifier == key_verifier =>
            {
                context
            }
            _ => return None,
        };
        (context.registry == registry).then_some(context)
    }
}

/// Decodes `logs`, whole blocks in chain order. A request pairs logs of one transaction, and a
/// transaction never spans blocks, so nothing carries over between calls.
pub(crate) fn decode(contracts: &Contracts, logs: &[RawLog]) -> Result<Vec<Decoded>, DecodeError> {
    let mut decoder = Decoder {
        contracts,
        requests: BTreeMap::new(),
        authorities: BTreeMap::new(),
    };
    let mut decoded = Vec::new();
    for log in logs {
        decoded.extend(decoder.decode(log)?);
    }
    Ok(decoded)
}

struct Decoder<'a> {
    contracts: &'a Contracts,
    /// Request parts per transaction and E3, until its `E3Requested`.
    requests: BTreeMap<(B256, U256), RequestParts>,
    /// Synchronized authorities and their key commitments per transaction and E3, until its
    /// `CommitteeProofPublished`.
    authorities: BTreeMap<(B256, U256), (SynchronizedAuthority, B256)>,
}

impl Decoder<'_> {
    fn decode(&mut self, log: &RawLog) -> Result<Option<Decoded>, DecodeError> {
        let Some(&topic) = log.topics.first() else {
            return Ok(None);
        };
        let c = self.contracts;
        if log.address == c.interfold {
            self.interfold(log, topic)
        } else if log.address == c.registry {
            self.registry(log, topic)
        } else if log.address == c.bonding {
            self.bonding(log, topic)
        } else if c.slashing.contains(&log.address)
            && topic == ISlashingManager::E3DependenciesReleased::SIGNATURE_HASH
        {
            let event: ISlashingManager::E3DependenciesReleased =
                decode_event(log, "E3DependenciesReleased")?;
            let e3 = self.e3(event.e3Id);
            Ok(Some(self.fact(log, ChainFact::DependenciesReleased { e3 })))
        } else if c.randomness.contains(&log.address)
            && topic == IRandomnessProvider::RandomnessFulfilled::SIGNATURE_HASH
        {
            let event: IRandomnessProvider::RandomnessFulfilled =
                decode_event(log, "RandomnessFulfilled")?;
            Ok(Some(Decoded::Read(PendingRead::Seed {
                at: log.at,
                time: log.time,
                e3: self.e3(event.e3Id),
            })))
        } else {
            Ok(None)
        }
    }

    fn interfold(&mut self, log: &RawLog, topic: B256) -> Result<Option<Decoded>, DecodeError> {
        use IInterfold as I;
        let fact = match topic {
            I::E3Requested::SIGNATURE_HASH => {
                let event: I::E3Requested = decode_event(log, "E3Requested")?;
                return Ok(self.requested(log, event));
            }
            I::CiphertextOutputReferencePublished::SIGNATURE_HASH => {
                let event: I::CiphertextOutputReferencePublished =
                    decode_event(log, "CiphertextOutputReferencePublished")?;
                return Ok(Some(Decoded::Read(PendingRead::Ciphertext {
                    at: log.at,
                    time: log.time,
                    e3: self.e3(event.e3Id),
                    // The contract names the bytes by Avail's block and leaf.
                    ciphertext: DataRef {
                        hash: event.contentHash,
                        locator: AvailLocator {
                            block_number: event.availabilityBlock,
                            leaf_index: event.availabilityLeafIndex,
                        }
                        .encode()
                        .into(),
                    },
                    commitment: event.ciphertextCommitment,
                })));
            }
            I::E3StageChanged::SIGNATURE_HASH => {
                let event: I::E3StageChanged = decode_event(log, "E3StageChanged")?;
                any_stage(event.previousStage)?;
                ChainFact::StageChanged {
                    e3: self.e3(event.e3Id),
                    stage: stage(event.newStage)?,
                }
            }
            I::E3Failed::SIGNATURE_HASH => {
                let event: I::E3Failed = decode_event(log, "E3Failed")?;
                any_stage(event.failedAtStage)?;
                ChainFact::Failed {
                    e3: self.e3(event.e3Id),
                    reason: failure(event.reason)?,
                }
            }
            I::SlashingManagerSet::SIGNATURE_HASH => {
                let event: I::SlashingManagerSet = decode_event(log, "SlashingManagerSet")?;
                ChainFact::SlashingManager {
                    manager: event.slashingManager,
                }
            }
            I::E3FailureProcessed::SIGNATURE_HASH => {
                let event: I::E3FailureProcessed = decode_event(log, "E3FailureProcessed")?;
                ChainFact::FailureSettled {
                    e3: self.e3(event.e3Id),
                }
            }
            _ => return Ok(None),
        };
        Ok(Some(self.fact(log, fact)))
    }

    fn registry(&mut self, log: &RawLog, topic: B256) -> Result<Option<Decoded>, DecodeError> {
        use ICiphernodeRegistry as R;
        let fact = match topic {
            R::DkgFoldAttestationContextEstablished::SIGNATURE_HASH => {
                let event: R::DkgFoldAttestationContextEstablished =
                    decode_event(log, "DkgFoldAttestationContextEstablished")?;
                self.parts(log.transaction, event.e3Id).context =
                    Some(SigningContext::Fold(AttestationContext {
                        registry: event.registry,
                        verifier: event.dkgFoldAttestationVerifier,
                    }));
                return Ok(None);
            }
            ISynchronizedDkgPublication::SynchronizedDkgAuthorityPublished::SIGNATURE_HASH => {
                let event: ISynchronizedDkgPublication::SynchronizedDkgAuthorityPublished =
                    decode_event(log, "SynchronizedDkgAuthorityPublished")?;
                let authority = synchronized_authority(event.authority)?;
                self.authorities
                    .insert((log.transaction, event.e3Id), authority);
                return Ok(None);
            }
            ISynchronizedDkgPublication::SynchronizedDkgContextEstablished::SIGNATURE_HASH => {
                let event: ISynchronizedDkgPublication::SynchronizedDkgContextEstablished =
                    decode_event(log, "SynchronizedDkgContextEstablished")?;
                self.parts(log.transaction, event.e3Id).context =
                    Some(SigningContext::Synchronized {
                        context: AttestationContext {
                            registry: event.registry,
                            verifier: event.verifier,
                        },
                        config: event.cryptoConfigId,
                    });
                return Ok(None);
            }
            R::CommitteeBondOwnerCapEnabled::SIGNATURE_HASH => {
                let event: R::CommitteeBondOwnerCapEnabled =
                    decode_event(log, "CommitteeBondOwnerCapEnabled")?;
                self.parts(log.transaction, event.e3Id).owner_cap = true;
                return Ok(None);
            }
            R::SortitionCommitteeFinalized::SIGNATURE_HASH => {
                let event: R::SortitionCommitteeFinalized =
                    decode_event(log, "SortitionCommitteeFinalized")?;
                return Ok(Some(Decoded::Read(PendingRead::DkgTiming {
                    at: log.at,
                    time: log.time,
                    e3: self.e3(event.e3Id),
                    members: event.committee,
                })));
            }
            R::CommitteeProofPublished::SIGNATURE_HASH => {
                let event: R::CommitteeProofPublished =
                    decode_event(log, "CommitteeProofPublished")?;
                let (proof, commitment) = (&event.proof, event.pkCommitment);
                let (roster, anchors) =
                    match self.authorities.remove(&(log.transaction, event.e3Id)) {
                        Some((authority, logged)) if logged == commitment => {
                            synchronized_roster(&event.nodes, proof, commitment, authority)?
                        }
                        Some(_) => return Err(DecodeError::Authority),
                        None => roster(&event.nodes, proof, commitment)?,
                    };
                return Ok(Some(Decoded::Read(PendingRead::Key {
                    at: log.at,
                    time: log.time,
                    e3: self.e3(event.e3Id),
                    committee: event.nodes,
                    roster,
                    commitment: event.pkCommitment,
                    anchors,
                })));
            }
            R::CommitteeRandomnessRequested::SIGNATURE_HASH => {
                let event: R::CommitteeRandomnessRequested =
                    decode_event(log, "CommitteeRandomnessRequested")?;
                ChainFact::RandomnessProvider {
                    provider: event.provider,
                }
            }
            R::RandomnessProviderSet::SIGNATURE_HASH => {
                let event: R::RandomnessProviderSet = decode_event(log, "RandomnessProviderSet")?;
                ChainFact::RandomnessProvider {
                    provider: event.randomnessProvider,
                }
            }
            R::CommitteeMemberExpelled::SIGNATURE_HASH => {
                let event: R::CommitteeMemberExpelled =
                    decode_event(log, "CommitteeMemberExpelled")?;
                ChainFact::MemberExpelled {
                    e3: self.e3(event.e3Id),
                    member: event.node,
                }
            }
            R::CiphernodeAdded::SIGNATURE_HASH => {
                let event: R::CiphernodeAdded = decode_event(log, "CiphernodeAdded")?;
                ChainFact::OperatorEnabled {
                    operator: event.node,
                    enabled: true,
                }
            }
            R::CiphernodeRemoved::SIGNATURE_HASH => {
                let event: R::CiphernodeRemoved = decode_event(log, "CiphernodeRemoved")?;
                ChainFact::OperatorEnabled {
                    operator: event.node,
                    enabled: false,
                }
            }
            R::AccusationVoteValiditySet::SIGNATURE_HASH => {
                let event: R::AccusationVoteValiditySet =
                    decode_event(log, "AccusationVoteValiditySet")?;
                ChainFact::VoteValidity {
                    secs: u64::try_from(event.accusationVoteValidity).unwrap_or(u64::MAX),
                }
            }
            _ => return Ok(None),
        };
        Ok(Some(self.fact(log, fact)))
    }

    fn bonding(&mut self, log: &RawLog, topic: B256) -> Result<Option<Decoded>, DecodeError> {
        use IBondingRegistry as B;
        let fact = match topic {
            B::OperatorActivationChanged::SIGNATURE_HASH => {
                let event: B::OperatorActivationChanged =
                    decode_event(log, "OperatorActivationChanged")?;
                ChainFact::OperatorActive {
                    operator: event.operator,
                    active: event.active,
                }
            }
            B::TicketBalanceUpdated::SIGNATURE_HASH => {
                let event: B::TicketBalanceUpdated = decode_event(log, "TicketBalanceUpdated")?;
                ChainFact::TicketBalance {
                    operator: event.operator,
                    balance: event.newBalance,
                }
            }
            B::BondOwnerSet::SIGNATURE_HASH => {
                let event: B::BondOwnerSet = decode_event(log, "BondOwnerSet")?;
                ChainFact::BondOwner {
                    operator: event.operator,
                    owner: event.bondOwner,
                }
            }
            B::EligibilityConfigurationVersionUpdated::SIGNATURE_HASH => {
                ChainFact::EligibilityReset
            }
            B::ConfigurationUpdated::SIGNATURE_HASH => {
                let event: B::ConfigurationUpdated = decode_event(log, "ConfigurationUpdated")?;
                if !affects_eligibility(event.parameter) {
                    return Ok(None);
                }
                ChainFact::EligibilityReset
            }
            _ => return Ok(None),
        };
        Ok(Some(self.fact(log, fact)))
    }

    /// A request with the parts its transaction logged before it. Its time is its block's: the
    /// registry records the request's `block.timestamp`. A request is skipped if the node does not
    /// take part in its crypto configuration or committee size, or if its transaction froze no
    /// signing context of the kind its protocol signs under.
    fn requested(&mut self, log: &RawLog, event: IInterfold::E3Requested) -> Option<Decoded> {
        let parts = self.requests.remove(&(log.transaction, event.e3Id))?;
        let size = CiphernodesCommitteeSize::try_from(event.e3.committeeSize).ok()?;
        let params = self.contracts.crypto_configs.params(
            event.e3.paramSet,
            size,
            event.cryptoConfigId,
            B256::from(event.e3.seed),
        )?;
        let attestation =
            parts
                .context?
                .for_request(&params, self.contracts.registry, event.e3.pkVerifier)?;
        Some(Decoded::Read(PendingRead::Request {
            at: log.at,
            time: log.time,
            e3: self.e3(event.e3Id),
            params,
            interfold: log.address,
            attestation,
            owner_cap: parts.owner_cap,
        }))
    }

    fn parts(&mut self, transaction: B256, e3: U256) -> &mut RequestParts {
        self.requests.entry((transaction, e3)).or_default()
    }

    fn fact(&self, log: &RawLog, fact: ChainFact) -> Decoded {
        Decoded::Fact(ChainEvent {
            at: log.at,
            time: log.time,
            fact,
        })
    }

    fn e3(&self, number: U256) -> E3Id {
        E3Id {
            chain_id: self.contracts.chain_id,
            number,
        }
    }
}

fn decode_event<E: SolEvent>(log: &RawLog, event: &'static str) -> Result<E, DecodeError> {
    E::decode_raw_log(log.topics.iter().copied(), &log.data)
        .map_err(|source| DecodeError::Malformed { event, source })
}

/// The roster from the key proof's public inputs, laid out as the deployed key verifier reads
/// them: `abi.encode(bytes proof, bytes32[] inputs)` with `6 + 3H` inputs for a roster of H (the
/// verifier picks its circuit by that count), the roster's committee slots at `[2, 2 + H)` in
/// ascending order, and the key commitment last. Each member's key commitments sit at
/// `5 + H + k` and `5 + 2H + k`, where `DkgFoldAttestationVerifier` reads the anchors the
/// registry stores.
fn roster(
    committee: &[Address],
    proof: &[u8],
    commitment: B256,
) -> Result<(Vec<Address>, KeyAnchors), DecodeError> {
    let inputs = public_inputs(proof)?;
    let h = inputs.len().saturating_sub(6) / 3;
    if h == 0 || inputs.len() != 6 + 3 * h || inputs.last() != Some(&commitment) {
        return Err(DecodeError::Roster);
    }
    let slots: Vec<usize> = inputs[2..2 + h]
        .iter()
        .map(|slot| usize::try_from(U256::from_be_bytes(slot.0)).unwrap_or(usize::MAX))
        .collect();
    let ordered = slots.windows(2).all(|pair| pair[0] < pair[1])
        && slots.iter().all(|slot| *slot < committee.len());
    if !ordered {
        return Err(DecodeError::Roster);
    }
    let roster: Vec<Address> = slots.into_iter().map(|slot| committee[slot]).collect();
    let anchors = roster.iter().enumerate().map(|(k, member)| {
        let anchor = KeyAnchor {
            sk_agg_commit: inputs[5 + h + k],
            esm_agg_commit: inputs[5 + 2 * h + k],
        };
        (*member, anchor)
    });
    Ok((roster.clone(), KeyAnchors::SecretShared(anchors.collect())))
}

/// A synchronized key's roster: the committee slots its authority names. The proof's public
/// inputs, `6 + 4H` of them as the synchronized key verifier reads them, repeat the authority: the
/// setup binding as two 128-bit fields at `[2, 4)`, the slots at `[4, 4 + H)`, the dealer batch,
/// the threshold-key, secret-key and key-bundle commitments, and the key commitment last.
fn synchronized_roster(
    committee: &[Address],
    proof: &[u8],
    commitment: B256,
    authority: SynchronizedAuthority,
) -> Result<(Vec<Address>, KeyAnchors), DecodeError> {
    let inputs = public_inputs(proof)?;
    let h = authority.party_ids.len();
    let slots: Vec<usize> = authority.party_ids.iter().map(|id| *id as usize).collect();
    let ordered = h > 0
        && slots.windows(2).all(|pair| pair[0] < pair[1])
        && slots.iter().all(|slot| *slot < committee.len());
    let binding = authority.setup_binding;
    let half = |bytes: &[u8]| B256::left_padding_from(bytes);
    let expected: Vec<B256> = [half(&binding[..16]), half(&binding[16..])]
        .into_iter()
        .chain(
            authority
                .party_ids
                .iter()
                .map(|id| B256::from(U256::from(*id))),
        )
        .chain([authority.dealer_batch])
        .chain(authority.threshold_keys.iter().copied())
        .chain(authority.sk_commitments.iter().copied())
        .chain(authority.key_bundles.iter().copied())
        .chain([commitment])
        .collect();
    if !ordered || inputs.len() != 6 + 4 * h || inputs[2..] != expected[..] {
        return Err(DecodeError::Authority);
    }
    let roster = slots.into_iter().map(|slot| committee[slot]).collect();
    Ok((roster, KeyAnchors::Synchronized(authority)))
}

/// The public inputs of a key proof, `abi.encode(bytes proof, bytes32[] inputs)`.
fn public_inputs(proof: &[u8]) -> Result<Vec<B256>, DecodeError> {
    let (_, inputs) = <(Bytes, Vec<B256>)>::abi_decode_params(proof).map_err(|source| {
        DecodeError::Malformed {
            event: "CommitteeProofPublished",
            source,
        }
    })?;
    Ok(inputs)
}

/// The authority a synchronized publication logs, in the only layout this node reads (version 1):
/// one row per roster member in each column, and the key commitment. Another version means the
/// contracts changed.
fn synchronized_authority(
    authority: ISynchronizedDkgPublication::Authority,
) -> Result<(SynchronizedAuthority, B256), DecodeError> {
    if authority.version != 1 {
        return Err(DecodeError::UnknownEnum {
            kind: "synchronized authority version",
            value: authority.version,
        });
    }
    let h = authority.partyIds.len();
    let party_ids = authority
        .partyIds
        .iter()
        .map(|id| u32::try_from(*id).map_err(|_| DecodeError::Authority))
        .collect::<Result<_, _>>()?;
    let columns = [
        &authority.thresholdPkCommits,
        &authority.skAggCommits,
        &authority.keyBundleCommits,
    ];
    if columns.iter().any(|column| column.len() != h) {
        return Err(DecodeError::Authority);
    }
    let rows = SynchronizedAuthority {
        verifier: authority.verifier,
        config: authority.cryptoConfigId,
        setup_binding: authority.setupBinding,
        dealer_batch: authority.dealerBatch,
        party_ids,
        threshold_keys: authority.thresholdPkCommits,
        sk_commitments: authority.skAggCommits,
        key_bundles: authority.keyBundleCommits,
    };
    Ok((rows, authority.pkCommitment))
}

/// `BondingRegistry` names its parameters as left-aligned ASCII in a `bytes32`.
fn affects_eligibility(parameter: B256) -> bool {
    [
        "ticketPrice",
        "requiredCiphernodeBond",
        "ciphernodeBondActiveBps",
        "minTicketBalance",
    ]
    .iter()
    .any(|name| parameter == B256::right_padding_from(name.as_bytes()))
}

/// Checks a stage the node does not use: a value it does not know means the contracts changed.
fn any_stage(value: u8) -> Result<(), DecodeError> {
    match value {
        0 => Ok(()),
        value => stage(value).map(|_| ()),
    }
}

fn stage(value: u8) -> Result<Stage, DecodeError> {
    Ok(match value {
        1 => Stage::Requested,
        2 => Stage::CommitteeFinalized,
        3 => Stage::KeyPublished,
        4 => Stage::CiphertextReady,
        5 => Stage::Complete,
        6 => Stage::Failed,
        _ => {
            return Err(DecodeError::UnknownEnum {
                kind: "stage",
                value,
            })
        }
    })
}

fn failure(value: u8) -> Result<FailureReason, DecodeError> {
    use FailureReason::*;
    let reasons = [
        None,
        CommitteeFormationTimeout,
        InsufficientCommitteeMembers,
        DkgTimeout,
        DkgInvalidShares,
        NoInputsReceived,
        ComputeTimeout,
        ComputeProviderExpired,
        ComputeProviderFailed,
        RequesterCancelled,
        DecryptionTimeout,
        DecryptionInvalidShares,
        VerificationFailed,
    ];
    reasons
        .get(usize::from(value))
        .copied()
        .ok_or(DecodeError::UnknownEnum {
            kind: "failure reason",
            value,
        })
}

#[cfg(test)]
mod tests;
