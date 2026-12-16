// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

mod reverts;

use crate::{Contracts, RpcError};
use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use alloy_sol_types::{SolCall, SolValue};
use e3_blobs::{BlobError, BlobStore, Blobs};
use e3_data_availability::public_key::ChunkLayout;
use e3_evm::error_decoder::decode_error;
use e3_evm_contracts::{
    IBondingRegistry, ICiphernodeRegistry as Registry, IInterfold, ISlashingManager,
    ISynchronizedDkgPublication,
};
use e3_protocol::{
    accusation::{disputed_proof, slash_evidence, EvidenceError},
    dkg::{Authorization, SignedAttestation},
    node::{Submission, Transaction},
    proof::{verifier_calldata, ZkProof},
};
use reverts::{Reading, Verdict};
use std::{
    fmt::Display,
    future::Future,
    iter,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tracing::{debug, info, warn};

/// What the shared bindings do not carry.
mod extra {
    alloy_sol_types::sol! {
        /// `DkgFoldAttestationLib.Attestation`.
        struct Attestation {
            uint256 partyId;
            bytes32 skAggCommit;
            bytes32 esmAggCommit;
            bytes signature;
        }

        /// `NodeReleaseRegistry`: an acknowledgement of a release that names no version.
        error InvalidNodeRelease();

        /// `DkgFoldAttestationLib.PartySlotBinding`.
        struct PartySlotBinding {
            uint256 partyId;
            address node;
        }
    }
}

/// The wait after a call's first failed attempt; each later wait doubles, up to ten minutes. The
/// errors a call waits out come from a chain node that is behind or down, or a block time behind
/// the node's clock.
const FIRST_RETRY: Duration = Duration::from_secs(30);
const LONGEST_RETRY: Duration = Duration::from_secs(600);

/// The longest one refresh may take, from its estimate through broadcast and receipt. The cycle
/// must go on to its next refresh, which a stuck one would block.
const REFRESH_LIMIT: Duration = Duration::from_secs(30 * 60);

/// What a call touches can change between its estimate and its inclusion, as an insert into a tree
/// that others write, and a sub-call then runs out of gas. So every call may use this much more
/// than its estimate, in percent of it. Unused gas is refunded.
const GAS_HEADROOM: u64 = 25;

/// Tickets estimated at the same time land one after another, and a later insertion into the top
/// N can cost as much again as its estimate.
const TICKET_HEADROOM: u64 = 100;

/// A refresh writes the registries' checkpoints at `block.timestamp`, which can cost as much again
/// as at the block it was estimated in. A release acknowledgement refreshes too.
pub(crate) const REFRESH_HEADROOM: u64 = 100;

/// The most gas one transaction may use (EIP-7825, active on Ethereum and Sepolia).
const MAX_TRANSACTION_GAS: u64 = 1 << 24;

/// One contract call for the operator to send.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Call {
    /// The function, for logs.
    pub label: &'static str,
    pub to: Address,
    pub data: Bytes,
    /// The gas it may use above its estimate, in percent of the estimate.
    pub headroom: u64,
    /// The end of the call's window, in Unix seconds: it does not go out from then on.
    pub until: Option<u64>,
}

/// Why the chain would refuse a call at its estimate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum GasError {
    #[error("the call needs {0} gas, over the {MAX_TRANSACTION_GAS} one transaction may use")]
    OverCap(u64),
    #[error("the call needs {needed} gas, and the account's balance pays for {affordable}")]
    Unaffordable { needed: u64, affordable: u64 },
}

impl Call {
    /// Whether the call's window has ended.
    pub fn is_late(&self) -> bool {
        self.until
            .is_some_and(|until| SystemTime::now() >= UNIX_EPOCH + Duration::from_secs(until))
    }

    /// The gas limit for the call at `estimate`: the estimate and its headroom, but no more than one
    /// transaction may use or the account can pay for (`affordable`). A call whose estimate alone
    /// passes either is not sent, as the chain would refuse it.
    pub fn gas_limit(&self, estimate: u64, affordable: u64) -> Result<u64, GasError> {
        if estimate > MAX_TRANSACTION_GAS {
            return Err(GasError::OverCap(estimate));
        }
        if estimate > affordable {
            return Err(GasError::Unaffordable {
                needed: estimate,
                affordable,
            });
        }
        let headroom = estimate.saturating_mul(self.headroom) / 100;
        Ok(estimate
            .saturating_add(headroom)
            .min(MAX_TRANSACTION_GAS)
            .min(affordable))
    }
}

/// One call of a submission and how the chain shows that it is finished.
struct Step {
    call: Call,
    reverts: Reading,
    /// A call that only writes a log never reverts for having been made, so its log says.
    chunk: Option<KeyChunk>,
}

/// What the chain says about a call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Estimate {
    /// The confirmed state takes the call, and the call takes this gas at the newest block.
    Gas(u64),
    /// The confirmed state refuses the call.
    Reverts(Bytes),
    /// The confirmed state takes the call and the newest blocks refuse it. They can still be
    /// replaced, so what they show counts once they are confirmed.
    NotYet(Bytes),
}

/// One chunk of a committee's public key, which a member publishes as a log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyChunk {
    pub registry: Address,
    pub e3: U256,
    pub candidate: B256,
    pub index: u16,
    /// No chunk of the key is older than this block.
    pub since: u64,
}

/// Where the chain holds a log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OnChain {
    Absent,
    /// In a block that can still be replaced.
    Unconfirmed,
    Confirmed,
}

/// What the writer needs from the chain: the operator's account.
pub trait Account {
    /// Whether the confirmed state takes `call` from the operator, and the gas it takes where it
    /// will run: the two can differ for as long as the newest blocks are unconfirmed.
    fn estimate(&self, call: &Call) -> impl Future<Output = Result<Estimate, RpcError>> + Send;

    /// Sends `call` with its gas limit for `estimate` (see [`Call::gas_limit`]) and waits for its
    /// receipt: whether it succeeded.
    fn send(
        &self,
        call: &Call,
        estimate: u64,
    ) -> impl Future<Output = Result<bool, RpcError>> + Send;

    /// Where the chain holds the operator's copy of `chunk`.
    fn key_chunk(&self, chunk: &KeyChunk)
        -> impl Future<Output = Result<OnChain, RpcError>> + Send;

    /// Counts `call` as driven, by a sender that still sends it, for as long as the result lives.
    fn drive(&self, call: &Call) -> impl Send + '_;

    /// Frees the nonces whose transactions carry calls no one drives any more.
    fn free_abandoned(&self) -> impl Future<Output = Result<(), RpcError>> + Send;
}

#[derive(Debug, thiserror::Error)]
pub enum WriteError {
    #[error(transparent)]
    Blob(#[from] BlobError),
    #[error(transparent)]
    Evidence(#[from] EvidenceError),
    #[error("the committee public key has {0} bytes")]
    KeySize(usize),
}

/// Sends the node's submissions from the operator's account.
pub struct Writer<A, B> {
    account: A,
    blobs: B,
    contracts: Contracts,
}

/// How a delivered step ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Delivered {
    /// The chain has what the call asks for.
    Done,
    /// The chain can no longer take it, nor what follows it.
    Obsolete,
}

impl<A: Account, B: BlobStore> Writer<A, B> {
    pub fn new(account: A, blobs: B, contracts: Contracts) -> Self {
        Self {
            account,
            blobs,
            contracts,
        }
    }

    /// Sends `submission`'s calls in order, each until the chain says it is finished; a call the
    /// chain can no longer take ends the submission, as does `until`, the end of its window. The
    /// node stops the calls of an E3 it no longer owes.
    pub async fn submit(
        &self,
        submission: &Submission,
        until: Option<u64>,
    ) -> Result<(), WriteError> {
        let blobs = self.blobs.of(submission.e3);
        for mut step in calls(&self.contracts, &blobs, submission)? {
            step.call.until = until;
            if deliver(&self.account, &submission.e3, &step).await == Delivered::Obsolete {
                break;
            }
        }
        Ok(())
    }

    /// Refreshes `operator`'s activity and owner capacity. Under a required identity policy an
    /// owner's capacity reads zero from the start of each 30-day window until its operators
    /// refresh. A refresh that does not finish in time is left to the next one.
    pub async fn refresh_operator(&self, operator: Address) {
        let data = IBondingRegistry::refreshOperatorStatusCall { operator };
        let step = Step {
            call: Call {
                label: "refreshOperatorStatus",
                to: self.contracts.bonding,
                data: data.abi_encode().into(),
                headroom: REFRESH_HEADROOM,
                until: None,
            },
            reverts: reverts::refresh,
            chunk: None,
        };
        let refresh = deliver(&self.account, &operator, &step);
        if tokio::time::timeout(REFRESH_LIMIT, refresh).await.is_err() {
            warn!(%operator, "the refresh did not finish in time; the next one tries again");
        }
    }

    /// Frees the account's nonces whose calls no one sends any more.
    pub async fn free_abandoned(&self) -> Result<(), RpcError> {
        self.account.free_abandoned().await
    }
}

/// Sends the operator's acknowledgement of this node's release until the chain has it: whether
/// the chain can take it at all.
pub async fn acknowledge<A: Account>(account: &A, call: &Call) -> bool {
    let step = Step {
        call: call.clone(),
        reverts: reverts::acknowledge,
        chunk: None,
    };
    deliver(account, &"the node's release", &step).await == Delivered::Done
}

/// `of` names what the call is for, in logs.
async fn deliver<A: Account>(account: &A, of: &(dyn Display + Sync), step: &Step) -> Delivered {
    let (label, mut wait) = (step.call.label, FIRST_RETRY);
    // Driven through the waits between attempts too, so the account frees no nonce of a call that
    // still goes out.
    let _driving = account.drive(&step.call);
    loop {
        if step.call.is_late() {
            warn!(%of, call = label, "the call's window ended before it landed");
            return Delivered::Obsolete;
        }
        match attempt(account, of, step).await {
            Ok(Some(delivered)) => return delivered,
            Ok(None) => {}
            Err(error) => warn!(%of, call = label, %error, "the attempt failed"),
        }
        // A window that ended during the attempt ends the call now, not after the wait.
        if !step.call.is_late() {
            tokio::time::sleep(wait).await;
            wait = (wait * 2).min(LONGEST_RETRY);
        }
    }
}

/// One try at `step`: how it ended, or `None` when it goes again.
async fn attempt<A: Account>(
    account: &A,
    of: &(dyn Display + Sync),
    step: &Step,
) -> Result<Option<Delivered>, RpcError> {
    let call = &step.call;
    if let Some(chunk) = &step.chunk {
        match account.key_chunk(chunk).await {
            Ok(OnChain::Confirmed) => {
                info!(
                    %of, call = call.label, index = chunk.index,
                    "nothing to send: the chain has it already"
                );
                return Ok(Some(Delivered::Done));
            }
            Ok(OnChain::Unconfirmed) => return Ok(None),
            Ok(OnChain::Absent) => {}
            // Finding out must not hold up the key: a repeated chunk costs only gas.
            Err(error) => warn!(
                %of, call = call.label, %error,
                "the chain's chunks could not be read; sending"
            ),
        }
    }
    let gas = match account.estimate(call).await? {
        Estimate::Gas(gas) => gas,
        Estimate::Reverts(revert) => return Ok(read_revert(of, step, &revert)),
        Estimate::NotYet(revert) => {
            let error = decode_error(&revert).unwrap_or_else(|| revert.to_string());
            debug!(%of, call = call.label, %error, "the newest blocks refuse the call; not yet");
            return Ok(None);
        }
    };
    if !account.send(call, gas).await? {
        warn!(%of, call = call.label, "the transaction reverted on chain; checking it again");
        return Ok(None);
    }
    info!(%of, call = call.label, "landed");
    Ok(Some(Delivered::Done))
}

/// What `step`'s `revert` means, in the log and for the delivery.
fn read_revert(of: &(dyn Display + Sync), step: &Step, revert: &Bytes) -> Option<Delivered> {
    let call = step.call.label;
    let error = decode_error(revert).unwrap_or_else(|| revert.to_string());
    match (step.reverts)(revert) {
        Some(Verdict::Retry) => {
            debug!(%of, call, %error, "not yet");
            None
        }
        Some(Verdict::Applied) => {
            info!(%of, call, %error, "nothing to send: the chain has it already");
            Some(Delivered::Done)
        }
        Some(Verdict::Obsolete) => {
            warn!(%of, call, %error, "the chain can no longer take this call");
            Some(Delivered::Obsolete)
        }
        None => {
            warn!(%of, call, %error, "the call reverts for a reason the node cannot place; trying again");
            None
        }
    }
}

/// The calls that carry out `submission`, in order.
fn calls(
    contracts: &Contracts,
    blobs: &impl Blobs,
    submission: &Submission,
) -> Result<Vec<Step>, WriteError> {
    let e3 = submission.e3.number;
    let step = |to, label, data: Vec<u8>, reverts: Reading| Step {
        call: Call {
            label,
            to,
            data: data.into(),
            headroom: GAS_HEADROOM,
            until: None,
        },
        reverts,
        chunk: None,
    };
    let registry = |label, data, reverts| step(contracts.registry, label, data, reverts);
    let interfold = |label, data, reverts| step(contracts.interfold, label, data, reverts);
    Ok(match &submission.transaction {
        Transaction::SubmitTicket { ticket } => {
            let data = Registry::submitTicketCall {
                e3Id: e3,
                ticketNumber: U256::from(*ticket),
            };
            let mut ticket = registry("submitTicket", data.abi_encode(), reverts::ticket);
            ticket.call.headroom = TICKET_HEADROOM;
            vec![ticket]
        }
        Transaction::FinalizeCommittee(_) => {
            let data = Registry::finalizeCommitteeCall { e3Id: e3 };
            vec![registry(
                "finalizeCommittee",
                data.abi_encode(),
                reverts::finalize_committee,
            )]
        }
        // The key's chunks are only logs, from which readers assemble any complete copy that
        // matches the commitment. So they go out even when another aggregator's publication
        // landed first and this one reverts.
        Transaction::PublishCommittee(publication) => {
            let key = blobs.get(&publication.public_key)?;
            let layout = ChunkLayout::new(key.len()).map_err(|_| WriteError::KeySize(key.len()))?;
            let proof = proof_calldata(blobs, &publication.proof)?;
            let publish = match &publication.authorization {
                Authorization::Fold(attestations) => {
                    let data = Registry::publishCommitteeCall {
                        e3Id: e3,
                        pkCommitment: publication.commitment,
                        proof,
                        dkgAttestationBundle: attestation_bundle(attestations),
                    };
                    registry(
                        "publishCommittee",
                        data.abi_encode(),
                        reverts::publish_committee,
                    )
                }
                Authorization::Synchronized {
                    dealer_batch,
                    party_ids,
                    consents,
                } => {
                    let data = ISynchronizedDkgPublication::publishSynchronizedCommitteeCall {
                        e3Id: e3,
                        publication: ISynchronizedDkgPublication::Publication {
                            pkCommitment: publication.commitment,
                            dealerBatch: *dealer_batch,
                            partyIds: party_ids.iter().map(|id| U256::from(*id)).collect(),
                            proof,
                            signatures: consents.clone(),
                        },
                    };
                    registry(
                        "publishSynchronizedCommittee",
                        data.abi_encode(),
                        reverts::publish_synchronized_committee,
                    )
                }
            };
            let candidate = keccak256(&key);
            let chunks = (0..layout.chunk_count()).map(|index| {
                let range = layout.range(index).expect("an index below the count");
                let chunk = Registry::publishCommitteePublicKeyCall {
                    e3Id: e3,
                    candidateHash: candidate,
                    chunkIndex: index,
                    chunkCount: layout.chunk_count(),
                    totalLength: layout.total_length(),
                    chunk: Bytes::copy_from_slice(&key[range]),
                };
                let mut step = registry(
                    "publishCommitteePublicKey",
                    chunk.abi_encode(),
                    reverts::key_chunk,
                );
                step.chunk = Some(KeyChunk {
                    registry: contracts.registry,
                    e3,
                    candidate,
                    index,
                    since: publication.finalized_block,
                });
                step
            });
            iter::once(publish).chain(chunks).collect()
        }
        Transaction::PublishPlaintext(publication) => {
            let data = IInterfold::publishPlaintextOutputCall {
                e3Id: e3,
                plaintextOutput: blobs.get(&publication.plaintext)?.into(),
                proof: proof_calldata(blobs, &publication.proof)?,
            };
            vec![interfold(
                "publishPlaintextOutput",
                data.abi_encode(),
                reverts::plaintext,
            )]
        }
        // Before its grace period ends, the contract takes the call only from committee members.
        Transaction::MarkFailed(_) => {
            let data = IInterfold::markE3FailedCall { e3Id: e3 };
            vec![interfold(
                "markE3Failed",
                data.abi_encode(),
                reverts::mark_failed,
            )]
        }
        // With a committee, settlement opens a day after the E3's lifecycle deadline, once no
        // accusation is open.
        Transaction::SettleFailure(_) => {
            let data = IInterfold::processE3FailureCall { e3Id: e3 };
            vec![interfold(
                "processE3Failure",
                data.abi_encode(),
                reverts::settle_failure,
            )]
        }
        // Each of the first voters can send it in turn; the contract takes one proposal for the
        // proof. A window that starts further past the newest block's time than the clock skew
        // waits for the chain to catch up.
        Transaction::ProposeSlash {
            manager,
            accused,
            proof_type,
            proof,
            votes,
        } => {
            let disputed = disputed_proof(&blobs.get(&proof.data)?, &proof.public_inputs);
            let data = ISlashingManager::proposeSlashCall {
                e3Id: e3,
                operator: *accused,
                proof: slash_evidence(*proof_type, votes, &disputed)?,
            };
            vec![step(
                *manager,
                "proposeSlash",
                data.abi_encode(),
                reverts::propose_slash,
            )]
        }
    })
}

fn proof_calldata(blobs: &impl Blobs, proof: &ZkProof) -> Result<Bytes, BlobError> {
    Ok(verifier_calldata(
        &blobs.get(&proof.data)?,
        &proof.public_inputs,
    ))
}

/// The bundle `DkgFoldAttestationVerifier` decodes: `abi.encode(Attestation[], PartySlotBinding[])`,
/// each ascending by party ID, as the publication lists them.
fn attestation_bundle(attestations: &[SignedAttestation]) -> Bytes {
    let signed: Vec<extra::Attestation> = attestations
        .iter()
        .map(|attestation| extra::Attestation {
            partyId: U256::from(attestation.party_id),
            skAggCommit: attestation.sk_agg_commit,
            esmAggCommit: attestation.esm_agg_commit,
            signature: attestation.signature.clone(),
        })
        .collect();
    let bindings: Vec<extra::PartySlotBinding> = attestations
        .iter()
        .map(|attestation| extra::PartySlotBinding {
            partyId: U256::from(attestation.party_id),
            node: attestation.node,
        })
        .collect();
    (signed, bindings).abi_encode_params().into()
}

#[cfg(test)]
mod tests;
