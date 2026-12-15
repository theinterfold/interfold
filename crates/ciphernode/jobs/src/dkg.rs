// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! The DKG's jobs: BFV keys (C0), threshold shares (C1-C3), the decryption key (C4), the node
//! fold, and the committee key (C5 and the DKG aggregation), with the same library calls as the
//! current node.

use crate::{
    placeholder, proofs, proofs::Prover, trbfv, Blobs, JobError, Jobs, OwnShareRows,
    RecipientCiphertexts, SealedDecryptionKey,
};
use alloy_primitives::{keccak256, Address, B256};
use e3_crypto::SensitiveBytes;
use e3_polynomial::{CrtPolynomial, Polynomial};
use e3_polynomial_fhe::FromFhePolynomial as _;
use e3_protocol::{
    accusation::Verdict,
    dkg::{
        AggregatedKey, DealerC2, DecryptionKeyMessage, DkgProofs, DkgWork, DkgWorkResult, NodeFold,
        OwnDecryptionKey, OwnKey, OwnShares, RecipientShares, SharesMessage,
    },
    node::{CryptoParams, Protocol},
    proof::{ProofType, SignedProof, ZkProof},
    BlobRef, SealedRef,
};
use e3_trbfv::{
    calculate_decryption_key::{calculate_decryption_key, CalculateDecryptionKeyRequest},
    gen_esi_sss::{gen_esi_sss, GenEsiSssRequest},
    gen_pk_share_and_sk_sss::{
        gen_pk_share_and_sk_sss, GenPkShareAndSkSssRequest, GenPkShareAndSkSssResponse,
    },
    helpers::{
        deserialize_secret_key, serialize_secret_key, try_poly_ntt_from_bytes,
        try_poly_pb_from_bytes,
    },
    shares::{
        BfvEncryptedShare, BfvEncryptedShares, BfvEncryptionWitness, Encrypted, ShamirShare,
        SharedSecret,
    },
};
use e3_zk_config::{CircuitName, DkgInputType};
use e3_zk_prover::{
    extract_node_fold_agg_commits, generate_nodes_fold_step, nodes_fold_step_len,
    prove_dkg_aggregation, prove_node_dkg_fold, DkgAggregationInput, DkgShareDecryptionCircuit,
    NodeDkgFoldInput, PkAggregationCircuit, PkCircuit, PkGenerationCircuit, Provable,
    ShareComputationCircuit, ShareEncryptionCircuit,
};
use e3_zk_witness::{
    compute_dkg_pk_commitment_from_public_key_bytes, compute_pk_commitment_from_keyshare_bytes,
    compute_share_encryption_commitment_from_message,
    dkg::{
        share_computation::ShareComputationCircuitData,
        share_decryption::ShareDecryptionCircuitData, share_encryption::ShareEncryptionCircuitData,
    },
    threshold::{pk_aggregation::PkAggregationCircuitData, pk_generation::PkGenerationCircuitData},
};
use fhe::{
    bfv::{BfvParameters, Ciphertext, Encoding, Plaintext, PublicKey, SecretKey},
    mbfv::{AggregateIter, PublicKeyShare},
};
use fhe_traits::{DeserializeParametrized, FheEncoder, Serialize};
use ndarray::Array2;
use num_bigint::BigInt;
use rayon::prelude::*;
use std::{collections::BTreeMap, sync::Arc};

/// A C3 statement: what it proves, the recipient's slot, the share row, and its encryption.
type C3Statement<'a> = (ProofType, usize, usize, &'a BfvEncryptionWitness);

impl<B: Blobs> Jobs<'_, B> {
    /// Runs a DKG job. Both protocols share the C0 keys; everything after them is the E3's
    /// protocol's, a synchronized one's under its setup `binding`.
    pub(crate) fn run_dkg(
        &self,
        params: &CryptoParams,
        binding: Option<B256>,
        work: &DkgWork,
    ) -> Result<DkgWorkResult, JobError> {
        Ok(match work {
            DkgWork::MakeEncryptionKey => {
                DkgWorkResult::EncryptionKeyMade(self.make_encryption_key(params)?)
            }
            DkgWork::CheckEncryptionKey { sender, key, proof } => {
                DkgWorkResult::EncryptionKeyChecked {
                    sender: *sender,
                    verdict: self.check_encryption_key(params, key, proof)?,
                }
            }
            work if params.protocol == Protocol::Synchronized => {
                self.run_synchronized_dkg(params, binding, work)?
            }
            DkgWork::JoinDealer { .. }
            | DkgWork::CheckJoin { .. }
            | DkgWork::JoinRecipient { .. }
            | DkgWork::CheckSetup { .. }
            | DkgWork::PublishKey { .. } => {
                return Err(JobError::crypto(
                    "a secret-shared E3 has no synchronized work",
                ))
            }
            DkgWork::MakeShares {
                dealer,
                committee,
                own_key,
                keys,
            } => DkgWorkResult::SharesMade(
                self.make_shares(params, *dealer, committee, own_key, keys)?,
            ),
            DkgWork::CheckShares {
                dealer,
                committee,
                secret,
                own_key,
                message,
            } => DkgWorkResult::SharesChecked {
                dealer: *dealer,
                verdict: self.check_shares(params, committee, secret, own_key, message)?,
            },
            DkgWork::MakeDecryptionKey {
                member,
                secret,
                own_share,
                shares,
                ..
            } => DkgWorkResult::DecryptionKeyMade(
                self.make_decryption_key(params, *member, secret, own_share, shares)?,
            ),
            DkgWork::CheckDecryptionKey {
                member,
                committee,
                c2,
                message,
                ..
            } => DkgWorkResult::DecryptionKeyChecked {
                member: *member,
                verdict: self.check_decryption_key(params, *member, committee, c2, message)?,
            },
            DkgWork::FoldProofs {
                member,
                committee,
                proofs,
            } => DkgWorkResult::ProofsFolded(self.fold_proofs(params, *member, committee, proofs)?),
            DkgWork::FoldRoster {
                first,
                slots,
                folds,
                accumulator,
            } => DkgWorkResult::RosterFolded {
                first: *first,
                accumulator: self.fold_roster(
                    params,
                    *first,
                    *slots,
                    folds,
                    accumulator.as_ref(),
                )?,
            },
            DkgWork::AggregateKey {
                committee,
                roster,
                pk_shares,
                folds,
                accumulator,
            } => DkgWorkResult::KeyAggregated(self.aggregate_key(
                params,
                committee,
                roster,
                pk_shares,
                folds,
                accumulator,
            )?),
        })
    }

    pub(crate) fn make_encryption_key(&self, params: &CryptoParams) -> Result<OwnKey, JobError> {
        let bfv = trbfv::dkg_params(params)?;
        let mut rng = self.rng("encryption key")?;
        let secret = SecretKey::random(&bfv, &mut rng);
        let public = PublicKey::new(&secret, &mut rng);
        let proof = self.prove_encryption_key(params, &public)?;
        let secret = serialize_secret_key(&secret).map_err(JobError::crypto)?;
        Ok(OwnKey {
            public: self.blobs.put(&public.to_bytes())?,
            secret: self.seal(&secret)?,
            proof,
        })
    }

    /// C0: the key is a BFV public key under the request's DKG parameters.
    fn prove_encryption_key(
        &self,
        params: &CryptoParams,
        public: &PublicKey,
    ) -> Result<ZkProof, JobError> {
        let Some(prover) = self.prover() else {
            return placeholder::proof(&self.blobs, ProofType::C0PkBfv, &public.to_bytes());
        };
        let config = trbfv::c0_config(params)?;
        self.prove(prover, params, PkCircuit, &config, public, "c0")
    }

    /// A key counts when its C0 proof holds, and the key decodes under the request's DKG
    /// parameters and is the one the proof commits to.
    pub(crate) fn check_encryption_key(
        &self,
        params: &CryptoParams,
        key: &BlobRef,
        proof: &ZkProof,
    ) -> Result<Verdict, JobError> {
        let bfv = trbfv::dkg_params(params)?;
        let bytes = self.blobs.get(key)?;
        let decodes = PublicKey::from_bytes(&bytes, &bfv).is_ok();
        let Some(prover) = self.prover() else {
            let committed = decodes && placeholder::commits_to(proof, &bytes);
            return Ok(placeholder::verdict(committed));
        };
        self.checked(prover, params, [(ProofType::C0PkBfv, proof)], || {
            let commitment =
                compute_dkg_pk_commitment_from_public_key_bytes(&bytes, &trbfv::c0_config(params)?)
                    .ok()
                    .map(B256::from);
            Ok(decodes
                && commitment.is_some()
                && proofs::field(proof, CircuitName::PkBfv, "pk_commitment") == commitment)
        })
    }

    /// Generate this dealer's public-key share and its secret-key and smudging-noise shares, and
    /// encrypt each member's shares to that member's C0 key. A member without a key keeps a slot
    /// encrypted under this dealer's own key, which it never receives; the dealer's own slot stays
    /// in plaintext, sealed, for its decryption key.
    fn make_shares(
        &self,
        params: &CryptoParams,
        dealer: Address,
        committee: &[Address],
        own_key: &BlobRef,
        keys: &BTreeMap<Address, BlobRef>,
    ) -> Result<OwnShares, JobError> {
        let party = trbfv::party(committee, dealer)?;
        let config = trbfv::config(params)?;
        let dkg = trbfv::dkg_params(params)?;
        let mut rng = self.rng("shares")?;
        let generated = gen_pk_share_and_sk_sss(
            &mut rng,
            self.cipher,
            GenPkShareAndSkSssRequest {
                trbfv_config: config.clone(),
                crp: trbfv::crp(params)?,
                lambda: trbfv::lambda(params)?,
                num_ciphertexts: trbfv::ciphertexts(params)?,
                synchronized: None,
            },
        )
        .map_err(JobError::crypto)?;
        let smudging = gen_esi_sss(
            &mut rng,
            self.cipher,
            GenEsiSssRequest {
                trbfv_config: config,
                e_sm_raw: smudging_noise(&generated)?.clone(),
            },
        )
        .map_err(JobError::crypto)?;
        let sk_sss = generated
            .sk_sss
            .clone()
            .decrypt(self.cipher)
            .map_err(JobError::crypto)?;
        let esi_sss: Vec<_> = smudging
            .esi_sss
            .into_iter()
            .map(|shares| shares.decrypt(self.cipher))
            .collect::<Result<_, _>>()
            .map_err(JobError::crypto)?;

        let own_public =
            PublicKey::from_bytes(&self.blobs.get(own_key)?, &dkg).map_err(JobError::crypto)?;
        let recipient_keys = committee
            .iter()
            .map(|member| match keys.get(member) {
                Some(key) => {
                    PublicKey::from_bytes(&self.blobs.get(key)?, &dkg).map_err(JobError::crypto)
                }
                None => Ok(own_public.clone()),
            })
            .collect::<Result<Vec<_>, JobError>>()?;
        let slots: Vec<usize> = (0..committee.len()).collect();
        let encrypt = |purpose: String, secret| {
            BfvEncryptedShares::encrypt_all_extended_for_share_indices(
                secret,
                &recipient_keys,
                &slots,
                &dkg,
                &mut self.rng(&purpose)?,
                Some(party),
            )
            .map_err(JobError::crypto)
        };
        let (sk_encrypted, sk_witnesses) = encrypt("sk encryption".into(), &sk_sss)?;
        let (esi_encrypted, esi_witnesses): (Vec<_>, Vec<_>) = esi_sss
            .iter()
            .enumerate()
            .map(|(index, shares)| encrypt(format!("esi encryption {index}"), shares))
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .unzip();

        let c3_config =
            e3_zk_config::dkg::share_encryption::Configs::new(&dkg).map_err(JobError::crypto)?;
        let recipients = || {
            // Each other member's ciphertexts, and its share rows' C3 statements: each row's
            // ciphertext encrypts that row under the member's key.
            let prepared = committee
                .par_iter()
                .enumerate()
                .filter(|(_, member)| **member != dealer)
                .map(|(slot, member)| {
                    let ciphertexts = RecipientCiphertexts {
                        sk: sk_encrypted
                            .clone_share(slot)
                            .ok_or(JobError::crypto("no share for a slot"))?,
                        esi: esi_encrypted
                            .iter()
                            .map(|shares| {
                                shares
                                    .clone_share(slot)
                                    .ok_or(JobError::crypto("no share for a slot"))
                            })
                            .collect::<Result<_, _>>()?,
                    };
                    let bytes = bincode::serialize(&ciphertexts).map_err(JobError::crypto)?;
                    let shares = match keys.contains_key(member) {
                        true => Some(self.blobs.put(&bytes)?),
                        false => None,
                    };
                    Ok((*member, slot, bytes, shares))
                })
                .collect::<Result<Vec<_>, JobError>>()?;
            let statements: Vec<C3Statement> = prepared
                .iter()
                .flat_map(|(_, slot, ..)| {
                    let c3a = sk_witnesses[*slot]
                        .iter()
                        .enumerate()
                        .map(|(row, witness)| {
                            (ProofType::C3aSkShareEncryption, *slot, row, witness)
                        });
                    let esi = esi_witnesses.iter().flat_map(|esi| &esi[*slot]);
                    let c3b = esi.enumerate().map(|(row, witness)| {
                        (ProofType::C3bESmShareEncryption, *slot, row, witness)
                    });
                    c3a.chain(c3b)
                })
                .collect();
            let recipient = |slot: usize| prepared.iter().find(|(_, s, ..)| *s == slot);
            let proofs = match self.prover() {
                Some(prover) => self.prove_small(
                    prover,
                    params,
                    ShareEncryptionCircuit,
                    &c3_config,
                    &statements,
                    |(proof_type, slot, row, _)| format!("{proof_type:?}-{slot}-{row}"),
                    |(_, slot, _, witness)| {
                        Ok(ShareEncryptionCircuitData {
                            plaintext: Plaintext::try_encode(
                                &witness.share_row,
                                Encoding::poly(),
                                &dkg,
                            )
                            .map_err(JobError::crypto)?,
                            ciphertext: witness.ciphertext.clone(),
                            public_key: recipient_keys[*slot].clone(),
                            u_rns: witness.u_rns.clone(),
                            e0_rns: witness.e0_rns.clone(),
                            e1_rns: witness.e1_rns.clone(),
                        })
                    },
                )?,
                None => statements
                    .iter()
                    .map(|(proof_type, slot, ..)| {
                        let (_, _, bytes, _) = recipient(*slot).expect("a statement's recipient");
                        placeholder::proof(&self.blobs, *proof_type, bytes)
                    })
                    .collect::<Result<_, _>>()?,
            };
            // The proofs come in the statements' order: each recipient's C3a rows, then its C3b.
            let mut proofs = proofs.into_iter();
            let recipients = prepared.iter().map(|(member, slot, _, shares)| {
                let c3a = sk_witnesses[*slot].len();
                let c3b = esi_witnesses.iter().map(|esi| esi[*slot].len()).sum();
                let shares = RecipientShares {
                    shares: *shares,
                    c3a: proofs.by_ref().take(c3a).collect(),
                    c3b: proofs.by_ref().take(c3b).collect(),
                };
                (*member, shares)
            });
            Ok::<_, JobError>(recipients.collect::<BTreeMap<_, _>>())
        };
        let dealing = || match self.prover() {
            Some(prover) => self.prove_dealing(prover, params, &generated, &sk_sss, &esi_sss),
            None => {
                let bound =
                    |proof_type| placeholder::proof(&self.blobs, proof_type, &generated.pk_share);
                Ok((
                    bound(ProofType::C1PkGeneration)?,
                    bound(ProofType::C2aSkShareComputation)?,
                    bound(ProofType::C2bESmShareComputation)?,
                ))
            }
        };
        let (recipients, dealing) = rayon::join(recipients, dealing);
        let (recipients, (c1, c2a, c2b)) = (recipients?, dealing?);
        // Recipients judge the dealing as this does: a dealer that would fail every recipient's
        // check stops here, before it signs.
        if self.prover().is_some() && !dealing_holds(params, &generated.pk_share, &c1, &c2a, &c2b)?
        {
            return Err(JobError::crypto(
                "this node's C1 does not prove its public-key share or its C2 secrets",
            ));
        }
        let pk_share = self.blobs.put(&generated.pk_share)?;
        let own = OwnShareRows {
            sk: sk_sss
                .extract_party_share(party)
                .map_err(JobError::crypto)?,
            esi: esi_sss
                .iter()
                .map(|shares| shares.extract_party_share(party))
                .collect::<Result<_, _>>()
                .map_err(JobError::crypto)?,
        };
        let own = bincode::serialize(&own).map_err(JobError::crypto)?;
        Ok(OwnShares {
            pk_share,
            own_share: self.seal(&own)?,
            c1,
            c2a,
            c2b: Some(c2b),
            recipients,
        })
    }

    /// C1: the public-key share comes from the secret key, its key error, and the smudging
    /// noise. C2a and C2b: the Shamir shares of the secret key and of the smudging noise share
    /// them.
    fn prove_dealing(
        &self,
        prover: &Prover<'_>,
        params: &CryptoParams,
        generated: &GenPkShareAndSkSssResponse,
        sk_sss: &SharedSecret,
        esi_sss: &[SharedSecret],
    ) -> Result<(ZkProof, ZkProof, ZkProof), JobError> {
        let preset = trbfv::threshold_preset(params)?;
        let threshold = trbfv::threshold_params(params)?;
        let raw = |bytes: &SensitiveBytes| bytes.access_raw(self.cipher).map_err(JobError::crypto);
        let sk = try_poly_pb_from_bytes(&raw(&generated.sk_raw)?, &threshold)
            .map_err(JobError::crypto)?;
        let eek = try_poly_ntt_from_bytes(&raw(&generated.eek_raw)?, &threshold)
            .map_err(JobError::crypto)?;
        let e_sm = try_poly_pb_from_bytes(&raw(smudging_noise(generated)?)?, &threshold)
            .map_err(JobError::crypto)?;
        let pk0_share = try_poly_ntt_from_bytes(&generated.pk0_share_raw, &threshold)
            .map_err(JobError::crypto)?;
        let [esi_sss] = esi_sss else {
            return Err(JobError::crypto("C2b proves one smudging-noise sharing"));
        };

        let c1 = PkGenerationCircuitData {
            pk0_share: CrtPolynomial::from_fhe_polynomial(&pk0_share),
            eek: CrtPolynomial::from_fhe_polynomial(&eek),
            e_sm: CrtPolynomial::from_fhe_polynomial(&e_sm),
            e_sm_lifted: Polynomial::from_fhe_polynomial(&e_sm),
            sk: CrtPolynomial::from_fhe_polynomial(&sk),
        };
        let mut centered_sk = CrtPolynomial::from_fhe_polynomial(&sk);
        centered_sk
            .center(threshold.moduli())
            .map_err(JobError::crypto)?;
        let shares = |secret: &SharedSecret| -> Vec<Array2<BigInt>> {
            let moduli = secret.moduli_data();
            moduli.iter().map(|rows| rows.mapv(BigInt::from)).collect()
        };
        let c2a = ShareComputationCircuitData {
            dkg_input_type: DkgInputType::SecretKey,
            secret: centered_sk,
            secret_sss: shares(sk_sss),
        };
        let c2b = ShareComputationCircuitData {
            dkg_input_type: DkgInputType::SmudgingNoise,
            secret: CrtPolynomial::from_fhe_polynomial(&e_sm),
            secret_sss: shares(esi_sss),
        };
        let committee = params.committee_size;
        let c1_config =
            e3_zk_config::threshold::pk_generation::Configs::new(preset, &threshold, committee)
                .map_err(JobError::crypto)?;
        let c2_config =
            e3_zk_config::dkg::share_computation::Configs::new(preset, &threshold, committee)
                .map_err(JobError::crypto)?;
        let (c1, (c2a, c2b)) = rayon::join(
            || self.prove(prover, params, PkGenerationCircuit, &c1_config, &c1, "c1"),
            || {
                rayon::join(
                    || {
                        self.prove(
                            prover,
                            params,
                            ShareComputationCircuit,
                            &c2_config,
                            &c2a,
                            "c2a",
                        )
                    },
                    || {
                        self.prove(
                            prover,
                            params,
                            ShareComputationCircuit,
                            &c2_config,
                            &c2b,
                            "c2b",
                        )
                    },
                )
            },
        );
        Ok((c1?, c2a?, c2b?))
    }

    /// Shares count when their C1, C2 and C3 proofs hold, the C1 proves the public-key share and
    /// the secrets C2 shares, the shares decrypt under this node's C0 secret to the rows the
    /// dealer's C2 proofs commit to for this node's slot, and each C3 encrypts such a row to this
    /// node's key.
    fn check_shares(
        &self,
        params: &CryptoParams,
        committee: &[Address],
        secret: &SealedRef,
        own_key: &ZkProof,
        message: &SharesMessage,
    ) -> Result<Verdict, JobError> {
        let bytes = self.blobs.get(&message.shares)?;
        let pk_share = self.blobs.get(&message.pk_share)?;
        let dkg = trbfv::dkg_params(params)?;
        let key = self.secret_key(&dkg, secret)?;
        let decrypted = || {
            let ciphertexts = bincode::deserialize::<RecipientCiphertexts>(&bytes).ok()?;
            decrypt_shares(&key, &dkg, &ciphertexts).ok()
        };
        let c3 = message
            .c3a
            .iter()
            .map(|c3| (ProofType::C3aSkShareEncryption, &c3.proof))
            .chain(
                message
                    .c3b
                    .iter()
                    .map(|c3| (ProofType::C3bESmShareEncryption, &c3.proof)),
            );
        let c1 = &message.c1.proof;
        let Some(prover) = self.prover() else {
            let committed = decrypted().is_some()
                && message.c2b.is_some()
                && trbfv::canonical_pk_share(params, &pk_share)?
                && placeholder::commits_to(c1, &pk_share)
                && c3
                    .into_iter()
                    .all(|(_, proof)| placeholder::commits_to(proof, &bytes));
            return Ok(placeholder::verdict(committed));
        };
        // Every proof the dealer signed is judged first: a failing one accuses, whatever else the
        // message lacks. A secret-shared dealing without C2b proves no smudging noise.
        let c2b = message.c2b.as_ref();
        let proofs = [
            (ProofType::C1PkGeneration, c1),
            (ProofType::C2aSkShareComputation, &message.c2a.proof),
        ]
        .into_iter()
        .chain(c2b.map(|c2b| (ProofType::C2bESmShareComputation, &c2b.proof)));
        self.checked(prover, params, proofs.chain(c3), || {
            let (Some(c2b), Some(shares)) = (c2b, decrypted()) else {
                return Ok(false);
            };
            let party = trbfv::party(committee, message.recipient)?;
            let rows = trbfv::threshold_params(params)?.moduli().len();
            Ok(
                dealing_holds(params, &pk_share, c1, &message.c2a.proof, &c2b.proof)?
                    && self.dealt_as_committed(params, party, &shares, message)?
                    && c3_names_this_node(own_key, party, rows, message),
            )
        })
    }

    /// Whether the shares this node decrypted are the ones the dealer's C2 proofs commit to for
    /// this node's slot, committed as this node's C4 will commit them. BFV decryption under
    /// another key yields noise, not an error, so this is what shows that the dealer encrypted
    /// the right shares to this node's key.
    fn dealt_as_committed(
        &self,
        params: &CryptoParams,
        party: usize,
        shares: &OwnShareRows,
        message: &SharesMessage,
    ) -> Result<bool, JobError> {
        let threshold = trbfv::threshold_params(params)?;
        let dkg = trbfv::dkg_params(params)?;
        let msg_bit = e3_zk_config::dkg::share_decryption::Configs::new(&threshold, &dkg)
            .map_err(JobError::crypto)?
            .bits
            .msg_bit;
        let rows = threshold.moduli().len();
        // C2's public inputs: the secret's commitment, then each party's row commitments.
        let committed = |share: &ShamirShare, c2: &ZkProof| {
            share.nrows() == rows
                && share
                    .rows()
                    .into_iter()
                    .enumerate()
                    .all(|(row, coefficients)| {
                        let reversed = coefficients.iter().rev().map(|c| BigInt::from(*c));
                        let commitment = compute_share_encryption_commitment_from_message(
                            &Polynomial::new(reversed.collect()),
                            msg_bit,
                        );
                        let commitment = proofs::word(&commitment);
                        commitment.is_some()
                            && c2.public_inputs.get(1 + party * rows + row) == commitment.as_ref()
                    })
        };
        let ([esi], Some(c2b)) = (shares.esi.as_slice(), &message.c2b) else {
            return Ok(false);
        };
        Ok(committed(&shares.sk, &message.c2a.proof) && committed(esi, &c2b.proof))
    }

    /// Sum the roster dealers' shares for this node, its own included, into its decryption key.
    fn make_decryption_key(
        &self,
        params: &CryptoParams,
        member: Address,
        secret: &SealedRef,
        own_share: &SealedRef,
        shares: &BTreeMap<Address, BlobRef>,
    ) -> Result<OwnDecryptionKey, JobError> {
        let own: OwnShareRows =
            bincode::deserialize(&self.unseal(own_share)?).map_err(JobError::crypto)?;
        let dkg = trbfv::dkg_params(params)?;
        let secret = self.secret_key(&dkg, secret)?;
        let dealt = shares
            .iter()
            .map(|(dealer, blob)| Ok((*dealer, self.recipient_ciphertexts(blob)?)))
            .collect::<Result<BTreeMap<_, _>, JobError>>()?;
        let mut sk_collected = vec![own.sk.clone()];
        let mut esi_collected: Vec<Vec<ShamirShare>> =
            own.esi.iter().map(|esi| vec![esi.clone()]).collect();
        for ciphertexts in dealt.values() {
            let shares = decrypt_shares(&secret, &dkg, ciphertexts)?;
            sk_collected.push(shares.sk);
            for (collected, esi) in esi_collected.iter_mut().zip(shares.esi) {
                collected.push(esi);
            }
        }
        let encrypt = |shares: Vec<ShamirShare>| {
            shares
                .into_iter()
                .map(|share| Encrypted::new(share, self.cipher))
                .collect::<Result<Vec<_>, _>>()
                .map_err(JobError::crypto)
        };
        let key = calculate_decryption_key(
            self.cipher,
            CalculateDecryptionKeyRequest {
                trbfv_config: trbfv::config(params)?,
                sk_sss_collected: encrypt(sk_collected)?,
                esi_sss_collected: esi_collected
                    .into_iter()
                    .map(encrypt)
                    .collect::<Result<_, _>>()?,
            },
        )
        .map_err(JobError::crypto)?;
        let sealed = SealedDecryptionKey {
            sk_poly_sum: key
                .sk_poly_sum
                .access_raw(self.cipher)
                .map_err(JobError::crypto)?,
            es_poly_sum: key
                .es_poly_sum
                .iter()
                .map(|sum| sum.access_raw(self.cipher))
                .collect::<Result<_, _>>()
                .map_err(JobError::crypto)?,
        };
        let sealed = bincode::serialize(&sealed).map_err(JobError::crypto)?;
        let key = self.seal(&sealed)?;
        let (c4a, c4b) = match self.prover() {
            Some(prover) => {
                self.prove_decryption_key(prover, params, &dkg, member, &secret, &own, &dealt)?
            }
            None => (
                placeholder::proof(
                    &self.blobs,
                    ProofType::C4aSkShareDecryption,
                    key.hash.as_slice(),
                )?,
                vec![placeholder::proof(
                    &self.blobs,
                    ProofType::C4bESmShareDecryption,
                    key.hash.as_slice(),
                )?],
            ),
        };
        Ok(OwnDecryptionKey { key, c4a, c4b })
    }

    /// C4a and C4b: this node decrypted the roster dealers' shares for it with its C0 key. Each
    /// proof takes the roster in party order, with this node's own share in plaintext. `dkg` is
    /// the parameters `secret` was read with: decryption needs the ciphertexts to share them.
    #[allow(clippy::too_many_arguments)]
    fn prove_decryption_key(
        &self,
        prover: &Prover<'_>,
        params: &CryptoParams,
        dkg: &Arc<BfvParameters>,
        member: Address,
        secret: &SecretKey,
        own: &OwnShareRows,
        dealt: &BTreeMap<Address, RecipientCiphertexts>,
    ) -> Result<(ZkProof, Vec<ZkProof>), JobError> {
        let threshold = trbfv::threshold_params(params)?;
        let config = e3_zk_config::dkg::share_decryption::Configs::new(&threshold, dkg)
            .map_err(JobError::crypto)?;
        let mut roster: Vec<Address> = dealt.keys().copied().chain([member]).collect();
        roster.sort();
        let data = |share: fn(&RecipientCiphertexts) -> &BfvEncryptedShare, own: &ShamirShare| {
            let honest_ciphertexts = roster
                .iter()
                .map(|dealer| {
                    let Some(dealt) = dealt.get(dealer) else {
                        return Ok(None);
                    };
                    let ciphertexts = share(dealt).ciphertext_bytes().iter();
                    ciphertexts
                        .map(|bytes| Ciphertext::from_bytes(bytes, dkg).map_err(JobError::crypto))
                        .collect::<Result<_, _>>()
                        .map(Some)
                })
                .collect::<Result<_, JobError>>()?;
            Ok::<_, JobError>(ShareDecryptionCircuitData {
                secret_key: secret.clone(),
                honest_ciphertexts,
                own_plaintext_share: own.rows().into_iter().map(|row| row.to_vec()).collect(),
            })
        };
        let [own_esi] = own.esi.as_slice() else {
            return Err(JobError::crypto("C4b proves one smudging-noise sharing"));
        };
        let c4a = data(|dealt| &dealt.sk, &own.sk)?;
        let c4b = data(
            |dealt| {
                dealt
                    .esi
                    .first()
                    .expect("a dealer's shares hold one smudging sharing")
            },
            own_esi,
        )?;
        let (c4a, c4b) = rayon::join(
            || {
                self.prove(
                    prover,
                    params,
                    DkgShareDecryptionCircuit,
                    &config,
                    &c4a,
                    "c4a",
                )
            },
            || {
                self.prove(
                    prover,
                    params,
                    DkgShareDecryptionCircuit,
                    &config,
                    &c4b,
                    "c4b",
                )
            },
        );
        Ok((c4a?, vec![c4b?]))
    }

    /// One recursive proof of this member's C0-C4 proofs. Its last public inputs commit to the
    /// member's secret-key and smudging-noise shares, which the member attests for its slot.
    fn fold_proofs(
        &self,
        params: &CryptoParams,
        member: Address,
        committee: &[Address],
        proofs: &DkgProofs,
    ) -> Result<NodeFold, JobError> {
        let Some(prover) = self.prover() else {
            let statements = placeholder::statements(proofs);
            return Ok(NodeFold {
                proof: placeholder::proof(&self.blobs, ProofType::C5PkAggregation, &[])?,
                sk_agg_commit: keccak256(&statements),
                esm_agg_commit: keccak256(statements.repeat(2)),
            });
        };
        let size = params.committee_size.values();
        let rows = trbfv::threshold_params(params)?.moduli().len();
        let load = |proof: &ZkProof, proof_type| {
            proofs::load(&self.blobs, proof, proofs::circuit(proof_type))
        };
        // A C3 proof's slot is its recipient's party ID times the share rows, plus its row.
        let c3 = |c3: &BTreeMap<Address, Vec<ZkProof>>, proof_type| {
            let mut folded = (Vec::new(), Vec::new());
            for (recipient, row_proofs) in c3 {
                let party = trbfv::party(committee, *recipient)?;
                for (row, proof) in row_proofs.iter().enumerate() {
                    folded.0.push(load(proof, proof_type)?);
                    folded
                        .1
                        .push(u32::try_from(party * rows + row).map_err(JobError::crypto)?);
                }
            }
            Ok::<_, JobError>(folded)
        };
        let (c3a, slots_a) = c3(&proofs.c3a, ProofType::C3aSkShareEncryption)?;
        let (c3b, slots_b) = c3(&proofs.c3b, ProofType::C3bESmShareEncryption)?;
        let [c4b] = proofs.c4b.as_slice() else {
            return Err(JobError::crypto("the fold takes one smudging-noise C4"));
        };
        let input = NodeDkgFoldInput {
            c0_proof: &load(&proofs.c0, ProofType::C0PkBfv)?,
            c1_proof: &load(&proofs.c1, ProofType::C1PkGeneration)?,
            c2a_proof: &load(&proofs.c2a, ProofType::C2aSkShareComputation)?,
            c2b_proof: &load(&proofs.c2b, ProofType::C2bESmShareComputation)?,
            c3a_inner_proofs: &c3a,
            c3b_inner_proofs: &c3b,
            c3_slot_indices_a: &slots_a,
            c3_slot_indices_b: &slots_b,
            c3_total_slots: size.n * rows,
            c4a_proof: &load(&proofs.c4a, ProofType::C4aSkShareDecryption)?,
            c4b_proof: &load(c4b, ProofType::C4bESmShareDecryption)?,
            party_id: trbfv::party(committee, member)? as u64,
        };
        let (work, artifacts) = (self.work("fold"), self.artifacts(params)?);
        let fold = prover
            .proving(params, CircuitName::NodeFold, |zk| {
                prove_node_dkg_fold(zk, &input, &work, &artifacts)
            })?
            .proof;
        let (_, commits) =
            extract_node_fold_agg_commits(&fold, size.n, size.h, rows).map_err(JobError::crypto)?;
        Ok(NodeFold {
            proof: proofs::store(&self.blobs, &fold)?,
            sk_agg_commit: B256::from(commits.sk_agg_commit),
            esm_agg_commit: B256::from(commits.esm_agg_commit),
        })
    }

    /// A roster member's decryption key counts when its C4 proofs hold and take the roster
    /// dealers' shares.
    fn check_decryption_key(
        &self,
        params: &CryptoParams,
        member: Address,
        committee: &[Address],
        c2: &BTreeMap<Address, DealerC2>,
        message: &DecryptionKeyMessage,
    ) -> Result<Verdict, JobError> {
        let Some(prover) = self.prover() else {
            return Ok(Verdict::Valid);
        };
        let c4b = message
            .c4b
            .iter()
            .map(|c4b| (ProofType::C4bESmShareDecryption, &c4b.proof));
        let c4a = (ProofType::C4aSkShareDecryption, &message.c4a.proof);
        self.checked(prover, params, std::iter::once(c4a).chain(c4b), || {
            self.sums_committed_shares(params, member, committee, c2, message)
        })
    }

    /// Whether a member's C4 proofs take, for each roster dealer, the share commitments that
    /// dealer's C2 proofs made for the member's slot.
    fn sums_committed_shares(
        &self,
        params: &CryptoParams,
        member: Address,
        committee: &[Address],
        c2: &BTreeMap<Address, DealerC2>,
        message: &DecryptionKeyMessage,
    ) -> Result<bool, JobError> {
        let [c4b] = message.c4b.as_slice() else {
            return Ok(false);
        };
        let rows = trbfv::threshold_params(params)?.moduli().len();
        let party = trbfv::party(committee, member)?;
        // C4's public inputs: each roster dealer's row commitments, in roster order.
        let takes = |c4: &ZkProof, dealt: fn(&DealerC2) -> Option<&ZkProof>| {
            c2.values().enumerate().all(|(dealer, proofs)| {
                (0..rows).all(|row| {
                    let committed =
                        dealt(proofs).and_then(|c2| c2.public_inputs.get(1 + party * rows + row));
                    committed.is_some() && c4.public_inputs.get(dealer * rows + row) == committed
                })
            })
        };
        Ok(takes(&message.c4a.proof, |proofs| Some(&proofs.c2a))
            && takes(&c4b.proof, |proofs| proofs.c2b.as_ref()))
    }

    /// One step of the roster's fold: `folds` go into the slots from `first` of the accumulator.
    fn fold_roster(
        &self,
        params: &CryptoParams,
        first: u32,
        slots: usize,
        folds: &[ZkProof],
        accumulator: Option<&ZkProof>,
    ) -> Result<ZkProof, JobError> {
        let Some(prover) = self.prover() else {
            return placeholder::proof(
                &self.blobs,
                ProofType::C5PkAggregation,
                &first.to_be_bytes(),
            );
        };
        let folds = folds
            .iter()
            .map(|fold| proofs::load(&self.blobs, fold, CircuitName::NodeFold))
            .collect::<Result<Vec<_>, _>>()?;
        let indices: Vec<u32> = (first..).take(folds.len()).collect();
        // The first step is the kernel's, so the step after it extends a kernel proof, which it
        // verifies with the kernel's key. Every later step extends a fold step's proof.
        let previous = match first as usize == nodes_fold_step_len(0, slots) {
            true => CircuitName::NodesFoldKernel,
            false => CircuitName::NodesFold,
        };
        let accumulator = accumulator
            .map(|proof| proofs::load(&self.blobs, proof, previous))
            .transpose()?;
        let (work, artifacts) = (
            self.work(&format!("roster-fold-{first}")),
            self.artifacts(params)?,
        );
        let folded = prover.proving(params, CircuitName::NodesFold, |zk| {
            generate_nodes_fold_step(
                zk,
                &folds,
                &indices,
                accumulator.as_ref(),
                slots,
                &work,
                &artifacts,
            )
        })?;
        proofs::store(&self.blobs, &folded)
    }

    /// Sum the roster's public-key shares into the committee key. Its proof, which
    /// `publishCommittee` verifies, folds C5 with the roster members' node folds, and its last
    /// public input is the key commitment.
    fn aggregate_key(
        &self,
        params: &CryptoParams,
        committee: &[Address],
        roster: &[Address],
        pk_shares: &[BlobRef],
        folds: &[NodeFold],
        accumulator: &ZkProof,
    ) -> Result<AggregatedKey, JobError> {
        let bfv = trbfv::threshold_params(params)?;
        let crp = trbfv::crp_poly(params)?;
        let shares = pk_shares
            .iter()
            .map(|pk_share| {
                let bytes = self.blobs.get(pk_share)?;
                PublicKeyShare::deserialize(&bytes, &bfv, crp.clone()).map_err(JobError::crypto)
            })
            .collect::<Result<Vec<_>, JobError>>()?;
        let pk0_shares = shares
            .iter()
            .map(|share| CrtPolynomial::from_fhe_polynomial(&share.p0_share()))
            .collect();
        let key: PublicKey = shares.into_iter().aggregate().map_err(JobError::crypto)?;
        let bytes = key.to_bytes();
        let public_key = self.blobs.put(&bytes)?;
        let Some(prover) = self.prover() else {
            let commitment = keccak256(&bytes);
            return Ok(AggregatedKey {
                public_key,
                commitment,
                proof: placeholder::key_aggregation(&self.blobs, committee, roster, commitment)?,
            });
        };
        let artifacts = self.artifacts(params)?;
        let c5_config =
            e3_zk_config::threshold::pk_aggregation::Configs::new(&bfv, params.committee_size)
                .map_err(JobError::crypto)?;
        let c5 = PkAggregationCircuitData {
            public_key: key,
            pk0_shares,
        };
        let (work, circuit) = (self.work("c5"), CircuitName::PkAggregation);
        let c5 = prover.proving(params, circuit, |zk| {
            let variant = proofs::variant(circuit);
            PkAggregationCircuit.prove_with_variant(zk, &c5_config, &c5, &work, variant, &artifacts)
        })?;
        let folds = folds
            .iter()
            .map(|fold| proofs::load(&self.blobs, &fold.proof, CircuitName::NodeFold))
            .collect::<Result<Vec<_>, _>>()?;
        let accumulator = proofs::load(&self.blobs, accumulator, CircuitName::NodesFold)?;
        let party_ids = roster
            .iter()
            .map(|member| Ok(trbfv::party(committee, *member)? as u64))
            .collect::<Result<Vec<_>, JobError>>()?;
        let input = DkgAggregationInput {
            node_fold_proofs: &folds,
            nodes_fold_proof: Some(&accumulator),
            c5_proof: &c5,
            party_ids: &party_ids,
            committee_addresses: committee,
        };
        let (work, artifacts) = (self.work("dkg"), self.artifacts(params)?);
        let proof = prover.proving(params, CircuitName::DkgAggregator, |zk| {
            prove_dkg_aggregation(zk, &input, &work, &artifacts, params.committee_size)
        })?;
        let proof = proofs::store(&self.blobs, &proof)?;
        let commitment = *proof.public_inputs.last().ok_or(JobError::crypto(
            "the DKG aggregation proof has no public inputs",
        ))?;
        Ok(AggregatedKey {
            public_key,
            commitment,
            proof,
        })
    }

    fn recipient_ciphertexts(&self, blob: &BlobRef) -> Result<RecipientCiphertexts, JobError> {
        bincode::deserialize(&self.blobs.get(blob)?).map_err(JobError::crypto)
    }

    /// This node's C0 secret key, unsealed.
    fn secret_key(
        &self,
        dkg: &Arc<BfvParameters>,
        secret: &SealedRef,
    ) -> Result<SecretKey, JobError> {
        deserialize_secret_key(&self.unseal(secret)?, dkg).map_err(JobError::crypto)
    }
}

/// A dealer's shares for this node, decrypted with its C0 secret key.
fn decrypt_shares(
    key: &SecretKey,
    dkg: &Arc<BfvParameters>,
    ciphertexts: &RecipientCiphertexts,
) -> Result<OwnShareRows, JobError> {
    let degree = dkg.degree();
    let decrypt = |share: &BfvEncryptedShare| {
        share
            .clone()
            .decrypt(key, dkg, degree)
            .map_err(JobError::crypto)
    };
    Ok(OwnShareRows {
        sk: decrypt(&ciphertexts.sk)?,
        esi: ciphertexts
            .esi
            .iter()
            .map(decrypt)
            .collect::<Result<_, _>>()?,
    })
}

/// Whether the dealer's C3 proofs are the ones this node's fold can use: one per share row, each
/// encrypting to this node's key (as its C0 proof commits to it) the row that the dealer's C2
/// commits to for this node's slot. C4 binds those same row commitments, so a C3 made for
/// another slot or row would not count.
pub(crate) fn c3_names_this_node(
    own_key: &ZkProof,
    party: usize,
    rows: usize,
    message: &SharesMessage,
) -> bool {
    let Some(key) = proofs::field(own_key, CircuitName::PkBfv, "pk_commitment") else {
        return false;
    };
    let names = |c3s: &[SignedProof], c2: &ZkProof| {
        c3s.len() == rows
            && c3s.iter().enumerate().all(|(row, c3)| {
                let field = |name| proofs::field(&c3.proof, CircuitName::ShareEncryption, name);
                field("expected_pk_commitment") == Some(key)
                    && field("expected_message_commitment")
                        == c2.public_inputs.get(1 + party * rows + row).copied()
            })
    };
    let Some(c2b) = &message.c2b else {
        return false;
    };
    names(&message.c3a, &message.c2a.proof) && names(&message.c3b, &c2b.proof)
}

/// Whether a dealer's C1 proves `pk_share`, which must be canonical, from the secret key and
/// smudging noise its C2a and C2b share: the node fold requires C1's secret commitments to be
/// C2's.
fn dealing_holds(
    params: &CryptoParams,
    pk_share: &[u8],
    c1: &ZkProof,
    c2a: &ZkProof,
    c2b: &ZkProof,
) -> Result<bool, JobError> {
    let bfv = trbfv::threshold_params(params)?;
    let crp = trbfv::crp_poly(params)?;
    let commitment = compute_pk_commitment_from_keyshare_bytes(pk_share, &bfv, &crp)
        .ok()
        .map(B256::from);
    let field = |name| proofs::field(c1, CircuitName::PkGeneration, name);
    // C2's first public input is the commitment of the secret it shares.
    let shares = |name, c2: &ZkProof| {
        field(name).is_some() && field(name) == c2.public_inputs.first().copied()
    };
    Ok(trbfv::canonical_pk_share(params, pk_share)?
        && commitment.is_some()
        && field("pk_commitment") == commitment
        && shares("sk_commitment", c2a)
        && shares("e_sm_commitment", c2b))
}

/// Secret-shared key generation always draws the smudging noise that C1 and C2b prove.
fn smudging_noise(generated: &GenPkShareAndSkSssResponse) -> Result<&SensitiveBytes, JobError> {
    generated
        .e_sm_raw
        .as_ref()
        .ok_or_else(|| JobError::crypto("secret-shared key generation returned no smudging noise"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trbfv::testing::{params, pk_share, reencoded};
    use e3_fhe_params::BfvProfile;
    use e3_zk_config::PK_GENERATION_OUTPUTS;

    fn commitment(params: &CryptoParams, pk_share: &[u8]) -> B256 {
        let bfv = trbfv::threshold_params(params).unwrap();
        let crp = trbfv::crp_poly(params).unwrap();
        compute_pk_commitment_from_keyshare_bytes(pk_share, &bfv, &crp)
            .unwrap()
            .into()
    }

    fn proof(public_inputs: Vec<B256>) -> ZkProof {
        ZkProof {
            data: BlobRef::of(&[]),
            public_inputs,
        }
    }

    /// The public parts of a secret-shared dealing: C1's outputs by name, and the commitment each
    /// C2 opens with.
    #[derive(Clone)]
    struct Dealing {
        pk_share: Vec<u8>,
        c1: BTreeMap<&'static str, B256>,
        c2a: B256,
        c2b: B256,
    }

    impl Dealing {
        fn honest(params: &CryptoParams) -> Self {
            let pk_share = pk_share(params, 1);
            let (sk, e_sm) = (B256::with_last_byte(1), B256::with_last_byte(2));
            Self {
                c1: BTreeMap::from([
                    ("pk_commitment", commitment(params, &pk_share)),
                    ("sk_commitment", sk),
                    ("e_sm_commitment", e_sm),
                ]),
                pk_share,
                c2a: sk,
                c2b: e_sm,
            }
        }

        fn holds(&self, params: &CryptoParams) -> bool {
            // C1's outputs follow its inputs.
            let c1 = std::iter::once(B256::ZERO)
                .chain(
                    PK_GENERATION_OUTPUTS
                        .iter()
                        .map(|field| self.c1[field.name]),
                )
                .collect();
            dealing_holds(
                params,
                &self.pk_share,
                &proof(c1),
                &proof(vec![self.c2a, B256::ZERO]),
                &proof(vec![self.c2b, B256::ZERO]),
            )
            .unwrap()
        }
    }

    #[test]
    fn a_dealing_holds_only_if_c1_proves_its_share_from_the_secrets_c2_shares() {
        let params = params(BfvProfile::SsInsecure64);
        let honest = Dealing::honest(&params);
        assert!(honest.holds(&params));
        let changed = |change: &dyn Fn(&mut Dealing)| {
            let mut dealing = honest.clone();
            change(&mut dealing);
            dealing.holds(&params)
        };
        let other = B256::repeat_byte(9);
        for name in ["pk_commitment", "sk_commitment", "e_sm_commitment"] {
            assert!(!changed(&|d| _ = d.c1.insert(name, other)), "C1's {name}");
        }
        assert!(!changed(&|d| d.c2a = other), "C2a's secret");
        assert!(!changed(&|d| d.c2b = other), "C2b's noise");
        assert!(
            !changed(&|d| d.pk_share = pk_share(&params, 2)),
            "another share"
        );
        // The second encoding commits as the first does: only its encoding fails it.
        let second = reencoded(&honest.pk_share);
        assert_eq!(
            commitment(&params, &second),
            commitment(&params, &honest.pk_share)
        );
        assert!(
            !changed(&|d| d.pk_share = second.clone()),
            "another encoding"
        );
    }
}
