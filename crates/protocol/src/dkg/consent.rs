// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! A synchronized roster member's consent to the key publication, which
//! `SynchronizedDkgAttestationLib` checks: every roster member must sign the exact rows the
//! publication carries.

use crate::{contract_domain, E3Id};
use alloy_primitives::{keccak256, Address, Signature, B256, U256};
use alloy_sol_types::{SolStruct, SolValue};
use serde::{Deserialize, Serialize};

mod typed {
    alloy_sol_types::sol! {
        struct SynchronizedDkgAttestation {
            address registry;
            uint256 e3Id;
            bytes32 cryptoConfigId;
            bytes32 setupBinding;
            bytes32 rosterHash;
            bytes32 dealerBatch;
            bytes32 pkCommitment;
            uint256 partyId;
            bytes32 skAggCommit;
            bytes32 keyBundleCommit;
        }
    }
}

/// What one roster member consents to: the request's frozen context, the setup, the roster, the
/// key, and its own row.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Consent {
    pub e3: E3Id,
    pub registry: Address,
    pub verifier: Address,
    pub config: B256,
    pub setup_binding: B256,
    /// The roster members' committee slots, ascending.
    pub party_ids: Vec<u32>,
    pub dealer_batch: B256,
    pub pk_commitment: B256,
    pub party_id: u32,
    pub sk_commitment: B256,
    pub key_bundle: B256,
}

impl Consent {
    /// The EIP-712 hash the verifier checks, under its "InterfoldSynchronizedDkgAttestation"
    /// domain. Its roster hash is `keccak256(abi.encode(uint256[] partyIds))`, unsorted and not
    /// packed.
    pub fn signing_hash(&self) -> B256 {
        let party_ids: Vec<U256> = self.party_ids.iter().copied().map(U256::from).collect();
        typed::SynchronizedDkgAttestation {
            registry: self.registry,
            e3Id: self.e3.number,
            cryptoConfigId: self.config,
            setupBinding: self.setup_binding,
            rosterHash: keccak256(party_ids.abi_encode()),
            dealerBatch: self.dealer_batch,
            pkCommitment: self.pk_commitment,
            partyId: U256::from(self.party_id),
            skAggCommit: self.sk_commitment,
            keyBundleCommit: self.key_bundle,
        }
        .eip712_signing_hash(&contract_domain(
            "InterfoldSynchronizedDkgAttestation",
            self.e3.chain_id,
            self.verifier,
        ))
    }

    /// The signer of `signature` over this consent, if the signature is in the only form the
    /// contract's `ECDSA.recover` accepts: 65 bytes, low S, parity 27 or 28.
    pub fn signer(&self, signature: &[u8]) -> Option<Address> {
        let parsed = Signature::try_from(signature).ok()?;
        let canonical = signature.len() == 65
            && parsed.normalize_s().is_none()
            && signature == parsed.as_bytes().as_slice();
        canonical
            .then(|| {
                parsed
                    .recover_address_from_prehash(&self.signing_hash())
                    .ok()
            })
            .flatten()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::b256;
    use alloy_signer::SignerSync;
    use alloy_signer_local::PrivateKeySigner;

    /// Main's vector, calculated independently with ethers' typed-data encoder.
    fn consent() -> Consent {
        let field = |value: u64| B256::from(U256::from(value));
        Consent {
            e3: E3Id {
                chain_id: 31337,
                number: "1606938044258990275541962092341162602522202993782792835301385"
                    .parse()
                    .unwrap(),
            },
            registry: Address::repeat_byte(0x22),
            verifier: Address::repeat_byte(0x11),
            config: field(1),
            setup_binding: field(2),
            party_ids: vec![0, 2],
            dealer_batch: field(3),
            pk_commitment: field(4),
            party_id: 2,
            sk_commitment: field(5),
            key_bundle: field(6),
        }
    }

    #[test]
    fn the_consent_hash_is_the_typed_data_vector() {
        assert_eq!(
            consent().signing_hash(),
            b256!("b8780046efe73c2f8045c89c86b0b245737062d217d3a5615b0dfd734df53e61")
        );
        let reordered = Consent {
            party_ids: vec![2, 0],
            ..consent()
        };
        assert_ne!(reordered.signing_hash(), consent().signing_hash());
    }

    #[test]
    fn only_a_canonical_signature_has_a_signer() {
        let signer: PrivateKeySigner =
            "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
                .parse()
                .unwrap();
        let consent = consent();
        let signed = signer
            .sign_hash_sync(&consent.signing_hash())
            .unwrap()
            .as_bytes();
        assert_eq!(
            alloy_primitives::hex::encode(signed),
            "77b852605272d58757dc1b210b05d0952e60bd351fff5c0d950318d1f71e8e7b7341bc3b2fb9f3f064c8f506010ea983ed7bd218f77146189f6762be224f36b41b"
        );
        assert_eq!(consent.signer(&signed), Some(signer.address()));
        let mut parity = signed;
        parity[64] -= 27;
        assert_eq!(consent.signer(&parity), None);
        assert_eq!(consent.signer(&signed[..64]), None);
        let order = U256::from_be_bytes(alloy_primitives::hex!(
            "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141"
        ));
        let mut high_s = signed;
        let s = U256::from_be_slice(&high_s[32..64]);
        high_s[32..64].copy_from_slice(&(order - s).to_be_bytes::<32>());
        high_s[64] = 27 + 1 - (high_s[64] - 27);
        assert_eq!(consent.signer(&high_s), None);
    }
}
