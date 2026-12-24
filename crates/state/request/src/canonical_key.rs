// SPDX-License-Identifier: LGPL-3.0-only

//! Chain authority shared by key admission, proof dispatch and plaintext aggregation.

use alloy::primitives::{keccak256, Address, B256};
use anyhow::{ensure, Result};
use e3_committee::CiphernodesCommitteeSize;
use e3_events::{E3id, PublicKeyAggregated, ThresholdShareDecryptionProofRequest};
use e3_fhe_params::{BfvParamSet, BfvProfile};
use e3_utils::ArcBytes;
use std::{
    collections::HashMap,
    sync::{Arc, RwLock},
};

mod c4;
pub use c4::{C4Progress, C4Proposal, C4Round, C4Window};
mod synchronized;
pub use synchronized::{SynchronizedDkgAuthority, SynchronizedDkgSelection};
mod synchronized_output;
pub use e3_zk_config::synchronized::verifier::SynchronizedChildPins;
pub use synchronized_output::SynchronizedDecryptionPlan;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CanonicalDkgAnchors {
    SecretShared {
        sk_agg_commits: Vec<[u8; 32]>,
        esm_agg_commits: Vec<[u8; 32]>,
    },
    Synchronized(SynchronizedDkgAuthority),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanonicalPublicKey {
    pub pk_commitment: [u8; 32],
    pub committee: Vec<Address>,
    pub honest_committee: Vec<Address>,
    pub params_profile: BfvProfile,
    pub committee_size: CiphernodesCommitteeSize,
    pub interfold_address: Address,
    pub dkg_anchors: CanonicalDkgAnchors,
}

impl CanonicalPublicKey {
    pub fn validate_key(&self, bytes: &[u8]) -> Result<()> {
        self.params_profile.ensure_admission_enabled()?;
        self.validate_dkg_key(bytes)
    }

    /// Byte/commitment validation for dormant setup authority; this does not admit runtime work.
    pub fn validate_dkg_key(&self, bytes: &[u8]) -> Result<()> {
        self.params_profile
            .validate_committee(self.committee_size)?;
        let params = BfvParamSet::from(self.params_profile.threshold_preset());
        e3_bfv_client::validate_pk_commitment(
            bytes,
            self.pk_commitment,
            params.degree,
            params.plaintext_modulus,
            params.moduli.to_vec(),
        )
    }

    pub fn accepts(&self, data: &PublicKeyAggregated) -> bool {
        data.pk_commitment == self.pk_commitment
            && data.committee_addresses == self.committee
            && data.honest_committee_addresses == self.honest_committee
            && self.validate_key(&data.pubkey).is_ok()
    }

    pub fn domain(&self, interfold_address: Address) -> e3_committee_hash::DecryptionDomainContext {
        e3_committee_hash::DecryptionDomainContext {
            interfold_address,
            committee_hash: e3_committee_hash::hash_committee_addresses(&self.committee),
            committee_public_key: self.pk_commitment.into(),
        }
    }
}

#[derive(Clone, Debug, Default)]
struct CanonicalKeyState {
    authority: HashMap<E3id, CanonicalPublicKey>,
    bytes: HashMap<E3id, ArcBytes>,
    ciphertext_hashes: HashMap<E3id, Vec<B256>>,
    synchronized_contexts: HashMap<E3id, e3_events::SynchronizedDkgContext>,
    synchronized_selections: HashMap<E3id, SynchronizedDkgSelection>,
    c4_wrappers: std::collections::HashSet<(u64, Address)>,
    c4: HashMap<E3id, Vec<C4Round>>,
    c4_progress: HashMap<E3id, C4Progress>,
    synchronized_outputs: HashMap<E3id, synchronized_output::Publication>,
}

#[derive(Clone, Debug, Default)]
pub struct CanonicalPublicKeys(Arc<RwLock<CanonicalKeyState>>);

impl CanonicalPublicKeys {
    pub fn get(&self, id: &E3id) -> Option<CanonicalPublicKey> {
        self.0
            .read()
            .expect("canonical key lock")
            .authority
            .get(id)
            .cloned()
    }

    pub fn insert(&self, id: E3id, key: CanonicalPublicKey) -> Result<()> {
        key.params_profile.ensure_admission_enabled()?;
        key.params_profile.validate_committee(key.committee_size)?;
        ensure!(
            matches!(key.dkg_anchors, CanonicalDkgAnchors::SecretShared { .. }),
            "SS key authority cannot contain synchronized anchors"
        );
        self.insert_authority(id, key)
    }

    /// Called by the confirmed-history projection. Dormant DKG facts do not authorize C6/effects.
    pub fn insert_synchronized_dkg_authority(
        &self,
        id: E3id,
        key: CanonicalPublicKey,
    ) -> Result<()> {
        let CanonicalDkgAnchors::Synchronized(authority) = &key.dkg_anchors else {
            anyhow::bail!("synchronized authority requires distinct setup anchors");
        };
        ensure!(
            self.synchronized_context(&id) == Some(authority.context),
            "synchronized authority has no matching frozen chain context"
        );
        authority.validate(&id, &key)?;
        self.insert_authority(id, key)
    }

    fn insert_authority(&self, id: E3id, key: CanonicalPublicKey) -> Result<()> {
        let mut keys = self.0.write().expect("canonical key lock");
        if keys.uses_c4_rounds(&id) {
            let Some(round) = keys.c4.get(&id).and_then(|history| history.last()) else {
                anyhow::bail!("missing confirmed C4 history at publication");
            };
            ensure!(
                matches!(&key.dkg_anchors, CanonicalDkgAnchors::Synchronized(authority)
                    if round.matches(&authority.party_ids))
                    && keys
                        .synchronized_selections
                        .get(&id)
                        .is_some_and(|s| s.committee == key.committee),
                "publication differs from confirmed C4 roster"
            );
        }
        if let Some(existing) = keys.authority.get(&id) {
            ensure!(
                existing == &key,
                "chain public-key context changed for E3 {id}"
            );
        } else {
            keys.authority.insert(id, key);
        }
        Ok(())
    }

    pub fn remove(&self, id: &E3id) {
        let mut keys = self.0.write().expect("canonical key lock");
        keys.authority.remove(id);
        keys.bytes.remove(id);
        keys.ciphertext_hashes.remove(id);
        keys.synchronized_contexts.remove(id);
        keys.synchronized_selections.remove(id);
        keys.c4.remove(id);
        keys.c4_progress.remove(id);
        keys.synchronized_outputs.remove(id);
    }

    /// Retain ciphertext bindings from the confirmed output ingestion path.
    pub fn remember_ciphertexts(&self, id: &E3id, ciphertexts: &[ArcBytes]) -> Result<()> {
        let hashes = ciphertexts
            .iter()
            .map(|bytes| keccak256(&bytes[..]))
            .collect();
        let mut keys = self.0.write().expect("canonical key lock");
        if let Some(existing) = keys.ciphertext_hashes.get(id) {
            ensure!(existing == &hashes, "chain ciphertext changed for E3 {id}");
        } else {
            keys.ciphertext_hashes.insert(id.clone(), hashes);
        }
        Ok(())
    }

    pub fn decryption_domains(
        &self,
        id: &E3id,
    ) -> Option<Vec<e3_committee_hash::DecryptionDomainLimbs>> {
        let keys = self.0.read().expect("canonical key lock");
        let key = keys.authority.get(id)?;
        key.params_profile.ensure_admission_enabled().ok()?;
        let hashes = keys.ciphertext_hashes.get(id)?;
        let e3_id = id.clone().try_into().ok()?;
        Some(
            hashes
                .iter()
                .map(|hash| {
                    e3_committee_hash::decryption_domain_limbs(
                        id.chain_id(),
                        e3_id,
                        key.domain(key.interfold_address),
                        *hash,
                    )
                })
                .collect(),
        )
    }

    pub fn forget_bytes(&self, id: &E3id) {
        self.0.write().expect("canonical key lock").bytes.remove(id);
    }

    pub fn public_key(&self, id: &E3id) -> Option<ArcBytes> {
        self.0
            .read()
            .expect("canonical key lock")
            .bytes
            .get(id)
            .cloned()
    }

    pub fn remember_key(&self, id: &E3id, bytes: ArcBytes) -> Result<()> {
        self.get(id)
            .ok_or_else(|| anyhow::anyhow!("chain public-key context is unavailable"))?
            .params_profile
            .ensure_admission_enabled()?;
        self.remember_dkg_key(id, bytes)
    }

    pub fn remember_dkg_key(&self, id: &E3id, bytes: ArcBytes) -> Result<()> {
        self.get(id)
            .ok_or_else(|| anyhow::anyhow!("chain public-key context is unavailable"))?
            .validate_dkg_key(&bytes)?;
        self.0
            .write()
            .expect("canonical key lock")
            .bytes
            .entry(id.clone())
            .or_insert(bytes);
        Ok(())
    }

    /// Repair public inputs only within the saved profile; retain secret and ciphertext witnesses.
    pub fn repair_request(
        &self,
        id: &E3id,
        request: &mut ThresholdShareDecryptionProofRequest,
    ) -> Result<()> {
        let key = self
            .get(id)
            .ok_or_else(|| anyhow::anyhow!("chain public-key context is unavailable"))?;
        ensure!(
            request.params_profile == key.params_profile,
            "C6 request profile does not match chain public-key context"
        );
        let bytes = self
            .public_key(id)
            .unwrap_or_else(|| request.aggregated_pk_bytes.clone());
        key.validate_key(&bytes)?;
        request.aggregated_pk_bytes = bytes;
        request.decryption_domain = key.domain(key.interfold_address);
        request.committee_size = key.committee_size;
        Ok(())
    }

    pub fn accepts_request(
        &self,
        id: &E3id,
        request: &ThresholdShareDecryptionProofRequest,
    ) -> bool {
        self.get(id).is_some_and(|key| {
            request.decryption_domain == key.domain(key.interfold_address)
                && request.params_profile == key.params_profile
                && request.committee_size == key.committee_size
                && key.validate_key(&request.aggregated_pk_bytes).is_ok()
        })
    }
}
