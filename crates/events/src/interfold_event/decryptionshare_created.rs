// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

use crate::{E3id, SignedProofPayload};
use actix::Message;
use alloy::{
    primitives::{keccak256, Address, Signature, B256, U256},
    signers::{local::PrivateKeySigner, SignerSync},
    sol_types::SolValue,
};
use anyhow::{ensure, Result};
use e3_utils::utility_types::ArcBytes;
use serde::{Deserialize, Serialize};
use std::fmt::{self, Display};

#[derive(Message, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[rtype(result = "()")]
pub struct DecryptionshareCreated {
    pub party_id: u64,
    pub decryption_share: Vec<ArcBytes>, // per index depending on what is required for the
    // ciphertext
    pub e3_id: E3id,
    pub node: String,
    /// C6 raw proofs (signed): one per ciphertext index, used for ShareVerification.
    pub signed_decryption_proofs: Vec<SignedProofPayload>,
}

impl Display for DecryptionshareCreated {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DeliveryPhase {
    Commitment,
    Proof,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DecryptionReady {
    pub phase: DeliveryPhase,
    pub removed: u64,
    pub valid_until: u64,
}

/// The commitment and READY signatures are separate from the signed C6 proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DecryptionStatement {
    Commitment([u8; 32]),
    Ready(DecryptionReady),
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DecryptionVote {
    pub e3_id: E3id,
    pub attempt: u32,
    pub designated: u64,
    pub party_id: u32,
    pub statement: DecryptionStatement,
}

/// Scope and registry are rederived from the confirmed setup and ciphertext on every node.
impl DecryptionVote {
    pub fn digest(&self, registry: Address, scope: B256) -> Result<B256> {
        let domain = keccak256((
            keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
            keccak256("InterfoldSynchronizedDecryption"), keccak256("1"),
            U256::from(self.e3_id.chain_id()), registry,
        ).abi_encode());
        let id: U256 = self.e3_id.clone().try_into()?;
        let party = U256::from(self.party_id);
        let statement = match self.statement {
            DecryptionStatement::Commitment(commitment) => keccak256((
                keccak256(concat!(
                    "DecryptionShare(uint256 e3Id,bytes32 scope,uint32 ciphertextIndex,uint32 attempt,",
                    "uint64 designatedMask,uint256 partyId,bytes32 shareCommitment)"
                )),
                id, scope, 0u32, self.attempt, self.designated, party, B256::from(commitment)
            ).abi_encode()),
            DecryptionStatement::Ready(r) => keccak256((
                keccak256(concat!(
                    "DecryptionReady(uint256 e3Id,bytes32 scope,uint32 parentAttempt,uint64 designatedMask,",
                    "uint8 phase,uint64 removedMask,uint64 validUntil,uint256 partyId)"
                )),
                id, scope, self.attempt, self.designated, U256::from(r.phase as u8), r.removed, r.valid_until, party
            ).abi_encode()),
        };
        Ok(keccak256(
            [&[0x19, 0x01][..], domain.as_slice(), statement.as_slice()].concat(),
        ))
    }

    pub fn sign(
        self,
        registry: Address,
        scope: B256,
        signer: &PrivateKeySigner,
    ) -> Result<SynchronizedDecryptionMessage> {
        let signature = signer.sign_hash_sync(&self.digest(registry, scope)?)?;
        Ok(SynchronizedDecryptionMessage {
            vote: self,
            signature: ArcBytes::from_bytes(&signature.as_bytes()),
            bundle: None,
        })
    }
}

/// A bundle repeats its signed commitment so delivery in either order is self-contained.
#[derive(Message, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[rtype(result = "()")]
pub struct SynchronizedDecryptionMessage {
    pub vote: DecryptionVote,
    pub signature: ArcBytes,
    pub bundle: Option<Box<DecryptionshareCreated>>,
}

impl SynchronizedDecryptionMessage {
    pub fn recover(&self, registry: Address, scope: B256) -> Result<Address> {
        ensure!(
            self.signature.len() == 65,
            "invalid decryption signature length"
        );
        let signature = Signature::try_from(&self.signature[..])?;
        ensure!(
            signature.normalize_s().is_none() && self.signature[..] == signature.as_bytes()[..],
            "noncanonical decryption signature"
        );
        Ok(signature.recover_address_from_prehash(&self.vote.digest(registry, scope)?)?)
    }
}

impl fmt::Display for SynchronizedDecryptionMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "e3_id: {}, attempt: {}, party: {}",
            self.vote.e3_id, self.vote.attempt, self.vote.party_id
        )
    }
}

/// Local repair request. Only the original owner's authenticated message goes on the wire.
#[derive(Message, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[rtype(result = "()")]
pub struct SynchronizedDecryptionRelay(pub SynchronizedDecryptionMessage);

impl fmt::Display for SynchronizedDecryptionRelay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Local writer intent. Only the confirmed registry event can authorize this set.
#[derive(Message, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[rtype(result = "()")]
pub struct SynchronizedAdvanceReady {
    pub e3_id: E3id,
    pub parent: u32,
    pub designated: u64,
    pub ready: DecryptionReady,
    pub signatures: Vec<ArcBytes>,
}

impl fmt::Display for SynchronizedAdvanceReady {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "e3_id: {}, parent: {}", self.e3_id, self.parent)
    }
}
