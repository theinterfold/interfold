// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! A synchronized decryption's jobs: the check of the ciphertext, a designated owner's one share
//! with its C6, the check of an owner's share, and the plaintext from exactly the designated
//! owners' shares with C7 and the outer proof. No check here accuses.
//!
//! An owner's share hides its key share behind noise sized for one sample, so the owner gives at
//! most one share of the E3's ciphertext, ever. A write-once record fixes it before it leaves the
//! job: a job that runs again makes the same share from the recorded seed, and a record of another
//! plan or share fails the job rather than make a second one.

use super::{slot, Statement, SynchronizedDecryptionKey};
use crate::{placeholder, proofs, trbfv, Blobs, JobError, Jobs};
use alloy_primitives::{keccak256, Address, B256};
use e3_bfv_client::client::validate_synchronized_ciphertext;
use e3_protocol::{
    accusation::Verdict,
    decryption::{OwnShares, PlaintextPublication, SharesMessage, SynchronizedPlan},
    node::CryptoParams,
    proof::ProofType,
    BlobRef, SealedRef,
};
use e3_trbfv::{
    helpers::try_poly_pb_from_bytes,
    synchronized::{contribution_noise_v1, reconstruct_from_openings, weighted_share},
};
use e3_zk_config::{
    synchronized::{public_signals::Field, Configs},
    CircuitName, MAX_MSG_NON_ZERO_COEFFS,
};
use e3_zk_prover::synchronized::decryption::{self, DecryptionPlan, Opened, OwnShare};
use fhe::bfv::{Ciphertext, Encoding};
use fhe_traits::{DeserializeParametrized, FheDecoder, Serialize as _};
use rand_core::{OsRng, TryRngCore};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

/// What fixes an owner's one share of the E3's ciphertext: the digest of the plan it was made
/// under, the sealed seed of its noise, and the share's hash.
#[derive(Serialize, Deserialize)]
struct ShareRecord {
    plan: B256,
    seed: Vec<u8>,
    share: B256,
}

/// An owner's one share record of the E3. The store keeps one space per E3, and a node is one
/// owner in it; naming the owner keeps nodes that share a store, as in tests, apart.
fn record_key(owner: u32) -> B256 {
    keccak256(
        [
            b"interfold/synchronized/C6/share/v1".as_slice(),
            &owner.to_be_bytes(),
        ]
        .concat(),
    )
}

/// The plan an owner's share is made under, as its record and a stand-in proof name it.
fn plan_digest(plan: &SynchronizedPlan, owner: u32) -> Result<B256, JobError> {
    let encoded = bincode::serialize(&("interfold/synchronized/C6/plan/v1", plan, owner))
        .map_err(JobError::crypto)?;
    Ok(keccak256(encoded))
}

/// A synchronized plan with the request's statement, as the circuits name it.
struct Planned<'a> {
    statement: Statement,
    plan: &'a SynchronizedPlan,
    sk_commitments: Vec<Field>,
    key_bundles: Vec<Field>,
}

impl<'a> Planned<'a> {
    fn new(params: &CryptoParams, plan: &'a SynchronizedPlan) -> Result<Self, JobError> {
        let authority = &plan.authority;
        Ok(Self {
            statement: Statement::new(params, Some(authority.setup_binding))?,
            plan,
            sk_commitments: authority
                .sk_commitments
                .iter()
                .map(|field| field.0)
                .collect(),
            key_bundles: authority.key_bundles.iter().map(|field| field.0).collect(),
        })
    }

    fn config(&self) -> &Configs {
        &self.statement.config
    }

    fn view(&self) -> DecryptionPlan<'_> {
        let domain = self.plan.domain;
        let limb = |half: &[u8]| u128::from_be_bytes(half.try_into().expect("16-byte limb"));
        DecryptionPlan {
            binding: self.statement.halves(),
            domain: [limb(&domain[..16]), limb(&domain[16..])],
            roster: &self.plan.authority.party_ids,
            sk_commitments: &self.sk_commitments,
            key_bundles: &self.key_bundles,
            ciphertext_commitment: self.plan.ciphertext_commitment.0,
            c0_commitment: self.plan.c0_commitment.0,
        }
    }

    /// The designated owners S, the first T+1 of the roster.
    fn designated(&self) -> Result<&[u32], JobError> {
        let threshold = self.config().committee.values().threshold;
        self.plan
            .authority
            .party_ids
            .get(..=threshold)
            .ok_or_else(|| JobError::crypto("the authority's roster is shorter than T+1"))
    }
}

impl<B: Blobs> Jobs<'_, B> {
    /// The commitment of the ciphertext's first component, if the bytes are one ciphertext of
    /// two level-zero components under `commitment`.
    pub(crate) fn check_ciphertext(
        &self,
        params: &CryptoParams,
        ciphertext: &BlobRef,
        commitment: B256,
    ) -> Result<Option<B256>, JobError> {
        let config = Configs::for_profile(trbfv::profile(params)?, params.committee_size)
            .map_err(JobError::crypto)?;
        let bytes = self.blobs.get(ciphertext)?;
        Ok(
            validate_synchronized_ciphertext(&bytes, &config.threshold, commitment.0)
                .ok()
                .map(B256::from),
        )
    }

    /// This owner's one share of the ciphertext under `plan`, with its C6.
    pub(crate) fn synchronized_share(
        &self,
        params: &CryptoParams,
        key: &SealedRef,
        ciphertext: &BlobRef,
        plan: &SynchronizedPlan,
    ) -> Result<OwnShares, JobError> {
        let planned = Planned::new(params, plan)?;
        let (config, statement) = (planned.config(), &planned.statement);
        let key: SynchronizedDecryptionKey =
            bincode::deserialize(&self.unseal(key)?).map_err(JobError::crypto)?;
        let owner = key.owner;
        let designated = planned.designated()?;
        if designated.binary_search(&owner).is_err() {
            return Err(JobError::crypto("this node is not a designated owner"));
        }
        let bytes = self.blobs.get(ciphertext)?;
        let c0 = validate_synchronized_ciphertext(
            &bytes,
            &config.threshold,
            plan.ciphertext_commitment.0,
        )
        .map_err(JobError::crypto)?;
        if c0 != plan.c0_commitment.0 {
            return Err(JobError::crypto("the ciphertext is not the plan's"));
        }
        let ct = Ciphertext::from_bytes(&bytes, &config.threshold).map_err(JobError::crypto)?;
        let values = config.committee.values();
        let outgoing = super::bytes(&statement.keys(&key.outgoing, owner, values.n, self)?);
        let roster = &plan.authority.party_ids;
        let incoming = super::bytes(&statement.keys(&key.incoming, owner, roster.len(), self)?);
        let sk = Zeroizing::new(
            try_poly_pb_from_bytes(&key.sk_poly_sum, &config.threshold)
                .map_err(JobError::crypto)?,
        );
        let digest = plan_digest(plan, owner)?;
        let recorded = match self.blobs.recorded(&record_key(owner))? {
            Some(record) => {
                let record: ShareRecord =
                    bincode::deserialize(&record).map_err(JobError::crypto)?;
                if record.plan != digest {
                    return Err(JobError::crypto(
                        "this E3's share was made under another plan; no second share is made",
                    ));
                }
                Some(record)
            }
            None => None,
        };
        let seed: Zeroizing<[u8; 32]> = match &recorded {
            Some(record) => {
                let opened = Zeroizing::new(self.opened(&record.seed)?);
                Zeroizing::new(
                    opened
                        .as_slice()
                        .try_into()
                        .map_err(|_| JobError::crypto("the recorded seed is not 32 bytes"))?,
                )
            }
            None => {
                let mut seed = Zeroizing::new([0u8; 32]);
                OsRng.try_fill_bytes(&mut *seed).map_err(JobError::crypto)?;
                seed
            }
        };
        let noise = contribution_noise_v1(statement.profile, config.committee, &seed)
            .map_err(JobError::crypto)?;
        let share = weighted_share(
            statement.profile,
            config.committee,
            owner,
            roster,
            designated,
            &outgoing,
            &incoming,
            &sk,
            &ct,
            &noise,
        )
        .map_err(JobError::crypto)?;
        let (poly, coordinate, set) = share.into_parts();
        let share_bytes = poly.to_bytes();
        let hash = keccak256(&share_bytes);
        match recorded {
            Some(record) if record.share != hash => {
                return Err(JobError::crypto(
                    "the recorded seed no longer makes the recorded share; no second share is made",
                ))
            }
            Some(_) => {}
            None => {
                let record = ShareRecord {
                    plan: digest,
                    seed: self.sealed(seed.as_slice())?,
                    share: hash,
                };
                let ours = bincode::serialize(&record).map_err(JobError::crypto)?;
                if self.blobs.record(&record_key(owner), &ours)? != ours {
                    return Err(JobError::crypto(
                        "another run recorded this E3's share first; the next attempt makes it",
                    ));
                }
            }
        }
        let shares = vec![self.blobs.put(&share_bytes)?];
        let c6 = match self.prover() {
            Some(prover) => {
                let own = OwnShare {
                    owner,
                    ciphertext: &ct,
                    sk: &sk,
                    outgoing: &outgoing,
                    incoming: &incoming,
                    noise: &noise,
                    share: (&poly, coordinate, &set),
                };
                let view = planned.view();
                // Named by its share, so a proof kept for another share never goes with this one.
                self.prove_with(
                    prover,
                    params,
                    CircuitName::ThresholdShareDecryption,
                    &format!("c6-{hash}"),
                    |zk, job| decryption::prove_share(zk, config, &view, &own, job),
                )?
            }
            None => placeholder::proof(
                &self.blobs,
                ProofType::C6ThresholdShareDecryption,
                &[share_bytes.as_slice(), digest.as_slice()].concat(),
            )?,
        };
        Ok(OwnShares {
            shares,
            c6: vec![c6],
        })
    }

    /// An owner's share counts when it is one share with one C6 of this owner's row under the
    /// plan, whose share commitment is the share's, and which verifies against the pinned key.
    pub(crate) fn check_synchronized_share(
        &self,
        params: &CryptoParams,
        committee: &[Address],
        member: Address,
        plan: &SynchronizedPlan,
        message: &SharesMessage,
    ) -> Result<Verdict, JobError> {
        let planned = Planned::new(params, plan)?;
        let owner = slot(committee, member)?;
        let ([share], [c6]) = (message.shares.as_slice(), message.c6.as_slice()) else {
            return Ok(Verdict::Invalid);
        };
        if planned.designated()?.binary_search(&owner).is_err() {
            return Ok(Verdict::Invalid);
        }
        let share = self.blobs.get(share)?;
        let Some(prover) = self.prover() else {
            let bound = [share.as_slice(), plan_digest(plan, owner)?.as_slice()].concat();
            return Ok(placeholder::verdict(placeholder::commits_to(
                &c6.proof, &bound,
            )));
        };
        let config = planned.config();
        let Ok(share) = try_poly_pb_from_bytes(&share, &config.threshold) else {
            return Ok(Verdict::Invalid);
        };
        let proof = proofs::load(
            &self.blobs,
            &c6.proof,
            CircuitName::ThresholdShareDecryption,
        )?;
        let view = planned.view();
        let holds = prover.checking(|zk| {
            decryption::verify_share(
                zk,
                config,
                &view,
                owner,
                &proof,
                &share,
                &self.work("verify"),
            )
        })?;
        Ok(placeholder::verdict(holds))
    }

    /// The plaintext from exactly the designated owners' shares, in their order, with C7 and the
    /// outer proof the decryption verifier takes.
    pub(crate) fn synchronized_plaintext(
        &self,
        params: &CryptoParams,
        committee: &[Address],
        ciphertext: &BlobRef,
        plan: &SynchronizedPlan,
        shares: &BTreeMap<Address, SharesMessage>,
    ) -> Result<PlaintextPublication, JobError> {
        let planned = Planned::new(params, plan)?;
        let config = planned.config();
        let designated = planned.designated()?;
        let missing = || JobError::crypto("a designated owner's share is missing");
        let ordered = designated
            .iter()
            .map(|owner| {
                let member = committee.get(*owner as usize).ok_or_else(missing)?;
                match shares.get(member).ok_or_else(missing)? {
                    SharesMessage { shares, c6 } if shares.len() == 1 && c6.len() == 1 => {
                        Ok((shares[0], &c6[0]))
                    }
                    _ => Err(JobError::crypto(
                        "a designated owner sent other than one share",
                    )),
                }
            })
            .collect::<Result<Vec<_>, JobError>>()?;
        let ct = Ciphertext::from_bytes(&self.blobs.get(ciphertext)?, &config.threshold)
            .map_err(JobError::crypto)?;
        let polynomials = ordered
            .iter()
            .map(|(share, _)| {
                try_poly_pb_from_bytes(&self.blobs.get(share)?, &config.threshold)
                    .map_err(JobError::crypto)
            })
            .collect::<Result<Vec<_>, JobError>>()?;
        let profile = planned.statement.profile;
        let (plaintext, openings) =
            reconstruct_from_openings(profile, config.committee, &ct, designated, polynomials)
                .map_err(JobError::crypto)?;
        let decoded =
            Vec::<u64>::try_decode(&plaintext, Encoding::poly()).map_err(JobError::crypto)?;
        let (message, rest) = decoded
            .split_at_checked(MAX_MSG_NON_ZERO_COEFFS)
            .ok_or_else(|| JobError::crypto("the plaintext is shorter than C7's message"))?;
        if rest.iter().any(|coefficient| *coefficient != 0) {
            return Err(JobError::crypto("the plaintext is wider than C7's message"));
        }
        let bytes: Vec<u8> = message
            .iter()
            .flat_map(|value| value.to_le_bytes())
            .collect();
        let proof = match self.prover() {
            Some(prover) => {
                let c6 = ordered
                    .iter()
                    .map(|(_, signed)| {
                        proofs::load(
                            &self.blobs,
                            &signed.proof,
                            CircuitName::ThresholdShareDecryption,
                        )
                    })
                    .collect::<Result<Vec<_>, JobError>>()?;
                let opened: Vec<Opened<'_>> = c6
                    .iter()
                    .zip(&openings)
                    .map(|(c6, share)| Opened { c6, share })
                    .collect();
                let view = planned.view();
                self.prove_with(
                    prover,
                    params,
                    CircuitName::DecryptionAggregator,
                    "decryption",
                    |zk, job| {
                        decryption::prove_plaintext(zk, config, &view, &ct, &opened, message, job)
                    },
                )?
            }
            None => {
                placeholder::proof(&self.blobs, ProofType::C7DecryptedSharesAggregation, &bytes)?
            }
        };
        Ok(PlaintextPublication {
            plaintext: self.blobs.put(&bytes)?,
            proof,
        })
    }
}
