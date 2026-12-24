// SPDX-License-Identifier: LGPL-3.0-only

//! Private, write-once checkpoints. Only a known first authorization may create an allocation.

use super::ConfirmedSynchronizedDkgSetup;
use crate::ThresholdKeyshareRepositoryFactory;
use alloy::primitives::{keccak256, Address, B256};
use anyhow::{ensure, Context, Result};
use e3_committee::CiphernodesCommitteeSize;
use e3_crypto::{Cipher, SensitiveBytes};
use e3_data::{DataStore, Repositories};
use e3_events::{DecryptionStatement, DecryptionshareCreated, SynchronizedDecryptionMessage};
use e3_fhe_params::BfvProfile;
use e3_request::canonical_key::SynchronizedDecryptionPlan;
use e3_utils::ArcBytes;
use e3_zk_config::synchronized::Configs;
use e3_zk_prover::synchronized::fixed_set;
use rand::RngCore;
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

mod worker;
pub use worker::{ContributionWorker, LocalContribution};

fn new_seed() -> Zeroizing<[u8; 32]> {
    let mut seed = Zeroizing::new([0; 32]);
    rand::rng().fill_bytes(seed.as_mut());
    seed
}

/// Owned by the live keyshare actor, never serialized. Ambiguous writes retry the same seed.
struct PendingSeed {
    binding: B256,
    seed: Zeroizing<[u8; 32]>,
}

#[derive(Clone, Default)]
pub(crate) struct LiveReservation(Arc<Mutex<std::collections::BTreeMap<u32, PendingSeed>>>);

impl LiveReservation {
    pub(crate) async fn reserve_if_authorized(
        &self,
        store: &ContributionStore,
        keys: &e3_request::canonical_key::CanonicalPublicKeys,
        observed: bool,
    ) -> Result<()> {
        let attempt = store.plan.attempt().number;
        let seed = {
            let mut reservations = self.0.lock().expect("local reservation lock");
            let mut pending = reservations.get(&attempt);
            if pending.is_none()
                && observed
                && keys.take_first_reservation(&store.plan, store.owner)
            {
                reservations.insert(
                    attempt,
                    PendingSeed {
                        binding: store.binding,
                        seed: new_seed(),
                    },
                );
                pending = reservations.get(&attempt);
            }
            if let Some(proposal) = pending.as_ref() {
                ensure!(
                    proposal.binding == store.binding,
                    "pending reservation belongs to a different plan or owner"
                );
            }
            pending.as_ref().map(|p| p.seed.clone())
        };
        if let Some(seed) = seed {
            store.allocation(Some(&seed)).await?;
            self.0
                .lock()
                .expect("local reservation lock")
                .remove(&attempt);
        }
        Ok(())
    }
}

/// Replaying the v1 sampler starts the same private stream at offset zero.
pub struct NoiseAllocation {
    seed: Zeroizing<[u8; 32]>,
    profile: BfvProfile,
    committee: CiphernodesCommitteeSize,
}

impl NoiseAllocation {
    pub fn coefficients(&self) -> Result<Vec<num_bigint::BigInt>> {
        e3_trbfv::synchronized::contribution_noise_v1(self.profile, self.committee, &self.seed)
    }
}

pub enum ContributionProgress {
    Reserved(NoiseAllocation),
    /// The masked share is durable, but its signed commitment still needs to be flushed.
    AwaitingCommitment,
    Generated {
        noise: NoiseAllocation,
        share: ArcBytes,
    },
    Signed(DecryptionshareCreated),
}

pub struct ContributionStore {
    store: DataStore,
    cipher: Arc<Cipher>,
    outgoing: e3_trbfv::synchronized::SealedPrfKeys,
    incoming: e3_trbfv::synchronized::SealedPrfKeys,
    plan: SynchronizedDecryptionPlan,
    owner: u32,
    binding: B256,
}

impl ContributionStore {
    const SCOPE: &'static str = "synchronized-contribution-v1";
    const MASKED: &'static str = "synchronized-contribution-v2";

    pub(crate) async fn retire(repos: &Repositories, id: &e3_events::E3id) -> Result<()> {
        let store = repos
            .threshold_keyshare_recovery_payloads(id)
            .scope(Self::SCOPE);
        for slot in ["signed", "share", "allocation"] {
            store.scope(slot).remove_sync().await?;
        }
        let masked = repos
            .threshold_keyshare_recovery_payloads(id)
            .scope(Self::MASKED);
        for key in masked
            .keys_with_prefix(masked.scope("").scope_bytes().to_vec())
            .await?
        {
            masked.base(key).remove_sync().await?;
        }
        Ok(())
    }
    /// Below-admission definition; the live caller must rederive the plan and `confirmed_setup`
    /// and check effects/terminal state before releasing work.
    pub fn for_definition(
        repos: &Repositories,
        plan: SynchronizedDecryptionPlan,
        setup: &ConfirmedSynchronizedDkgSetup<'_>,
        local_signer: Address,
        cipher: &Arc<Cipher>,
    ) -> Result<Self> {
        let owner = setup.recipient();
        ensure!(
            plan.profile() == setup.profile()
                && plan.committee() == setup.committee()
                && plan.matches_setup(setup.authority())
                && plan.signer(owner)? == local_signer,
            "local setup or signer differs from designated request"
        );
        // A fork changing the mask, ciphertext or owner at the same k hits the same lock.
        let root = repos.threshold_keyshare_recovery_payloads(plan.e3_id());
        let store = if plan.designated_mask().is_some() {
            root.scope(Self::MASKED)
                .scope(plan.attempt().number.to_string())
        } else {
            root.scope(Self::SCOPE)
        };
        let binding = plan.local_contribution_binding_v1(owner)?;
        Ok(Self {
            store,
            cipher: cipher.clone(),
            outgoing: setup.outgoing_keys().clone(),
            incoming: setup.incoming_keys().clone(),
            plan,
            owner,
            binding,
        })
    }

    fn header(&self, slot: &str, parent: B256) -> B256 {
        keccak256([self.binding.as_slice(), slot.as_bytes(), parent.as_slice()].concat())
    }

    /// Read-check-flush even on redrive. An inserted value can be visible after its first
    /// flush failed. The digest of the exact sealed predecessor binds adjacent checkpoints.
    async fn slot(
        &self,
        name: &str,
        parent: B256,
        proposed: Option<&[u8]>,
    ) -> Result<Option<(Zeroizing<Vec<u8>>, B256)>> {
        let store = self.store.scope(name);
        let header = self.header(name, parent);
        let (value, flushed): (SensitiveBytes, bool) = match store.read_checked().await? {
            Some(saved) => (saved, false),
            None => {
                let Some(bytes) = proposed else {
                    return Ok(None);
                };
                let sealed =
                    SensitiveBytes::new([header.as_slice(), bytes].concat(), &self.cipher)?;
                if store.write_if_absent_sync(&sealed).await? {
                    (sealed, true)
                } else {
                    (
                        store
                            .read_checked()
                            .await?
                            .context("concurrent contribution checkpoint disappeared")?,
                        false,
                    )
                }
            }
        };
        let mut plain = value.access(&self.cipher)?;
        ensure!(
            plain.starts_with(header.as_slice()),
            "contribution belongs to another context or predecessor"
        );
        plain.drain(..32);
        if !flushed {
            store.flush_sync().await?;
        }
        Ok(Some((plain, keccak256(bincode::serialize(&value)?))))
    }

    async fn allocation(&self, proposed: Option<&[u8; 32]>) -> Result<(NoiseAllocation, B256)> {
        let existing = self.slot("allocation", B256::ZERO, None).await?;
        let (bytes, parent) = if let Some(value) = existing {
            value
        } else {
            let seed = proposed.context("missing noise allocation")?;
            for slot in ["share", "commitment", "signed"] {
                ensure!(
                    self.store
                        .scope(slot)
                        .read_checked::<SensitiveBytes>()
                        .await?
                        .is_none(),
                    "missing allocation for existing contribution"
                );
            }
            self.slot("allocation", B256::ZERO, Some(seed.as_slice()))
                .await?
                .context("missing recorded allocation")?
        };
        ensure!(bytes.len() == 32, "invalid C6 noise allocation");
        Ok((
            NoiseAllocation {
                seed: Zeroizing::new(bytes.as_slice().try_into()?),
                profile: self.plan.profile(),
                committee: self.plan.committee(),
            },
            parent,
        ))
    }

    #[cfg(test)]
    pub async fn reserve(&self) -> Result<ContributionProgress> {
        self.allocation(Some(&new_seed())).await?;
        self.resume().await
    }

    /// After restart or an ambiguous dispatch, absence is not evidence of a first authorization.
    pub async fn resume(&self) -> Result<ContributionProgress> {
        let (noise, parent) = self.allocation(None).await?;
        let Some((share, parent)) = self.slot("share", parent, None).await? else {
            for name in ["commitment", "signed"] {
                ensure!(
                    self.store
                        .scope(name)
                        .read_checked::<SensitiveBytes>()
                        .await?
                        .is_none(),
                    "signed contribution is missing its share"
                );
            }
            return Ok(ContributionProgress::Reserved(noise));
        };
        let share = ArcBytes::from_bytes(&share);
        let Some(parent) = self.bundle_parent(parent, &share).await? else {
            return Ok(ContributionProgress::AwaitingCommitment);
        };
        let Some((bytes, _)) = self.slot("signed", parent, None).await? else {
            return Ok(ContributionProgress::Generated { noise, share });
        };
        let bundle = e3_utils::deserialize_exact(&bytes)?;
        self.validate_bundle(&bundle, &share)?;
        Ok(ContributionProgress::Signed(bundle))
    }

    #[cfg(test)]
    pub(crate) async fn record_generated(&self, share: &ArcBytes) -> Result<()> {
        let (_, parent) = self.allocation(None).await?;
        self.record_generated_at(share, parent).await
    }

    async fn record_generated_at(&self, share: &ArcBytes, parent: B256) -> Result<()> {
        if self
            .store
            .scope("signed")
            .read_checked::<SensitiveBytes>()
            .await?
            .is_some()
        {
            ensure!(
                self.slot("share", parent, None).await?.is_some(),
                "signed contribution is missing its share"
            );
        }
        let cfg = Configs::for_profile(self.plan.profile(), self.plan.committee())?;
        e3_trbfv::helpers::try_poly_pb_from_bytes(share, &cfg.threshold)?;
        let (saved, _) = self
            .slot("share", parent, Some(share))
            .await?
            .context("missing generated share")?;
        ensure!(
            saved.as_slice() == &share[..],
            "different native share already recorded"
        );
        Ok(())
    }

    pub(crate) async fn has_allocation(&self) -> Result<bool> {
        Ok(self.slot("allocation", B256::ZERO, None).await?.is_some())
    }

    pub(crate) async fn signed_commitment(
        &self,
        signer: &alloy::signers::local::PrivateKeySigner,
    ) -> Result<SynchronizedDecryptionMessage> {
        let (_, parent) = self.allocation(None).await?;
        let (bytes, parent) = self
            .slot("share", parent, None)
            .await?
            .context("missing generated share")?;
        let (message, _) = self
            .commitment(parent, &ArcBytes::from_bytes(&bytes), Some(signer))
            .await?
            .context("missing signed commitment")?;
        Ok(message)
    }

    // The v1 bundle binds the sealed share directly. In v2 it binds the exact signed
    // commitment, which in turn binds that share.
    async fn bundle_parent(&self, parent: B256, share: &ArcBytes) -> Result<Option<B256>> {
        if self.plan.designated_mask().is_none() {
            return Ok(Some(parent));
        }
        Ok(self
            .commitment(parent, share, None)
            .await?
            .map(|(_, digest)| digest))
    }

    async fn commitment(
        &self,
        parent: B256,
        share: &ArcBytes,
        signer: Option<&alloy::signers::local::PrivateKeySigner>,
    ) -> Result<Option<(SynchronizedDecryptionMessage, B256)>> {
        let cfg = Configs::for_profile(self.plan.profile(), self.plan.committee())?;
        let hash = fixed_set::share_commitment(&cfg, share)?;
        let vote = self
            .plan
            .vote(self.owner, DecryptionStatement::Commitment(hash));
        let (bytes, digest) = match self.slot("commitment", parent, None).await? {
            Some(record) => record,
            None => {
                ensure!(
                    self.store
                        .scope("signed")
                        .read_checked::<SensitiveBytes>()
                        .await?
                        .is_none(),
                    "signed contribution is missing its commitment"
                );
                let Some(signer) = signer else {
                    return Ok(None);
                };
                let message = vote.clone().sign(
                    self.plan.authority().context.registry,
                    self.plan.scope(),
                    signer,
                )?;
                self.plan.authenticate_vote(&message)?;
                self.slot("commitment", parent, Some(&bincode::serialize(&message)?))
                    .await?
                    .context("missing signed commitment")?
            }
        };
        let message: SynchronizedDecryptionMessage = e3_utils::deserialize_exact(&bytes)?;
        ensure!(
            message.vote == vote && message.bundle.is_none(),
            "saved commitment differs from share"
        );
        self.plan.authenticate_vote(&message)?;
        Ok(Some((message, digest)))
    }

    pub async fn record_signed(&self, bundle: &DecryptionshareCreated) -> Result<()> {
        let (_, parent) = self.allocation(None).await?;
        let (share, parent) = self
            .slot("share", parent, None)
            .await?
            .context("missing native share")?;
        let share = ArcBytes::from_bytes(&share);
        let parent = self
            .bundle_parent(parent, &share)
            .await?
            .context("missing signed commitment")?;
        self.validate_bundle(bundle, &share)?;
        let bytes = bincode::serialize(bundle)?;
        let (saved, _) = self
            .slot("signed", parent, Some(&bytes))
            .await?
            .context("missing signed bundle")?;
        ensure!(
            saved.as_slice() == bytes,
            "different signed contribution already recorded"
        );
        Ok(())
    }

    fn validate_bundle(&self, bundle: &DecryptionshareCreated, share: &ArcBytes) -> Result<()> {
        ensure!(
            bundle.party_id == u64::from(self.owner)
                && bundle.decryption_share.as_slice() == std::slice::from_ref(share),
            "signed contribution differs from local owner, phase, or native share"
        );
        fixed_set::authenticate(&self.plan, bundle)
    }

    fn validate_proof_row(&self, proof: &e3_events::Proof, share: &ArcBytes) -> Result<()> {
        fixed_set::validate_row(&self.plan, self.owner, proof, share)
    }
}
