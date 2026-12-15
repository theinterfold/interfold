// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! The synchronized DKG's jobs: shares that carry each recipient's directed PRF key, C1, C2 and C4
//! under the synchronized statement, the dealer and recipient joins, and the key's publication.
//! Every statement names the E3's setup binding. No check here accuses: a sender whose input
//! fails leaves its own slot empty.

mod decryption;

use crate::{
    placeholder, proofs, proofs::Prover, trbfv, Blobs, JobError, Jobs, RecipientCiphertexts,
};
use alloy_primitives::{Address, B256};
use e3_crypto::SensitiveBytes;
use e3_fhe_params::BfvProfile;
use e3_polynomial::CrtPolynomial;
use e3_polynomial_fhe::FromFhePolynomial as _;
use e3_protocol::{
    accusation::Verdict,
    dkg::{
        AggregatedKey, DealerC2, DecryptionKeyMessage, DkgWork, DkgWorkResult, OwnDecryptionKey,
        OwnSetup, OwnShares, RecipientShares, Setup, SetupRow, SharesMessage,
    },
    node::CryptoParams,
    proof::{ProofType, ZkProof},
    BlobRef, SealedRef,
};
use e3_trbfv::{
    calculate_decryption_key::{calculate_decryption_key, CalculateDecryptionKeyRequest},
    gen_pk_share_and_sk_sss::{
        gen_pk_share_and_sk_sss, GenPkShareAndSkSssRequest, GenPkShareAndSkSssResponse,
        SynchronizedDkgGeneration,
    },
    helpers::{deserialize_secret_key, try_poly_ntt_from_bytes, try_poly_pb_from_bytes},
    shares::{BfvEncryptedShare, BfvEncryptionWitness, Encrypted, ShamirShare, SharedSecret},
    synchronized::{pack_key, unpack_key, PrfKey, SealedPrfKeys},
};
use e3_zk_config::{
    field::get_zkp_modulus,
    synchronized::{
        public_signals::{Field, PublicSignals},
        Configs,
    },
    CircuitName,
};
use e3_zk_prover::{
    synchronized::{
        provenance::{self, DealerJoin, ExpectedDealer, ExpectedSetup, RecipientJoin},
        publication::{self, ExpectedPublication, PublicationJoin},
        PkGenerationCircuit, ProofContext, ShareComputationCircuit, ShareDecryptionCircuit,
    },
    Proof, ShareEncryptionCircuit,
};
use e3_zk_witness::{
    compute_ciphertext_commitment, compute_pk_commitment_from_keyshare_bytes,
    dkg::share_encryption::ShareEncryptionCircuitData,
    encoding::fhe_poly_to_crt_centered,
    synchronized::{
        pk_generation, provenance::dealer_batch, provenance::Child, share_computation,
        share_decryption,
    },
    threshold::{
        pk_aggregation::PkAggregationCircuitData,
        user_data_encryption::compute_public_key_commitment,
    },
};
use fhe::{
    bfv::{Ciphertext, Encoding, Plaintext, PublicKey},
    mbfv::{AggregateIter, PublicKeyShare},
};
use fhe_traits::{DeserializeParametrized, FheEncoder, Serialize as _};
use num_bigint::{BigInt, Sign};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

/// A synchronized dealer's own share, kept sealed for its C4: its own packed row, as it dealt it,
/// and the directed keys it dealt, one per member.
#[derive(Serialize, Deserialize)]
struct OwnShare {
    packed: ShamirShare,
    outgoing: SealedPrfKeys,
}

/// A synchronized member's decryption key, sealed: its committee slot, its summed secret-key
/// shares, and the directed keys its C4 opens, which its decryption shares take.
#[derive(Serialize, Deserialize)]
pub(crate) struct SynchronizedDecryptionKey {
    pub(crate) owner: u32,
    pub(crate) sk_poly_sum: Vec<u8>,
    /// One per member, which this member dealt.
    pub(crate) outgoing: SealedPrfKeys,
    /// One per roster dealer, which this member received.
    pub(crate) incoming: SealedPrfKeys,
}

/// What every synchronized statement of an E3 shares: its profile and setup binding.
struct Statement {
    profile: BfvProfile,
    config: Configs,
    binding: B256,
}

impl Statement {
    fn new(params: &CryptoParams, binding: Option<B256>) -> Result<Self, JobError> {
        let binding =
            binding.ok_or_else(|| JobError::crypto("a synchronized job has no setup binding"))?;
        let profile = trbfv::profile(params)?;
        let config =
            Configs::for_profile(profile, params.committee_size).map_err(JobError::crypto)?;
        Ok(Self {
            profile,
            config,
            binding,
        })
    }

    /// Proofs made or checked for `party`'s committee slot.
    fn context(&self, party: u32) -> ProofContext {
        ProofContext::new(self.binding, party)
    }

    /// The binding as statements carry it, two 128-bit halves.
    fn halves(&self) -> [u128; 2] {
        self.context(0).binding
    }

    fn rows(&self) -> usize {
        self.config.threshold.moduli().len()
    }

    fn decode(&self, circuit: CircuitName, proof: &ZkProof) -> Option<PublicSignals> {
        PublicSignals::decode(&self.config, circuit, &signals(proof)).ok()
    }

    /// A member's statement of `circuit` for its slot under this setup.
    fn decode_own(
        &self,
        circuit: CircuitName,
        proof: &ZkProof,
        party: u32,
    ) -> Option<PublicSignals> {
        self.decode(circuit, proof).filter(|public| {
            public.binding() == Some(self.halves()) && public.party_id() == Some(party)
        })
    }

    fn keys(
        &self,
        sealed: &SealedPrfKeys,
        party: u32,
        count: usize,
        jobs: &Jobs<'_, impl Blobs>,
    ) -> Result<Vec<PrfKey>, JobError> {
        sealed
            .open(self.profile, self.halves(), party, count, jobs.cipher)
            .map_err(JobError::crypto)
    }
}

fn signals(proof: &ZkProof) -> Vec<u8> {
    proof
        .public_inputs
        .iter()
        .flat_map(|input| input.0)
        .collect()
}

/// Whether a dealer's C1, for its slot `party` under this setup, proves `pk_share`, which must
/// decode canonically, from the secret its C2 shares, as the dealer join requires.
fn dealing_holds(
    params: &CryptoParams,
    statement: &Statement,
    party: u32,
    pk_share: &[u8],
    c1: &ZkProof,
    c2: &ZkProof,
) -> Result<bool, JobError> {
    let crp = trbfv::crp_poly(params)?;
    let commitment =
        compute_pk_commitment_from_keyshare_bytes(pk_share, &statement.config.threshold, &crp).ok();
    let c1 = statement.decode_own(CircuitName::PkGeneration, c1, party);
    let c2 = statement.decode_own(CircuitName::SkShareComputation, c2, party);
    let (Some(c1), Some(c2), Some(_)) = (c1, c2, commitment) else {
        return Ok(false);
    };
    Ok(trbfv::canonical_pk_share(params, pk_share)?
        && c1.pk_commitment() == commitment
        && c1.sk_commitment().is_some()
        && c1.sk_commitment() == c2.sk_commitment())
}

fn slot(committee: &[Address], member: Address) -> Result<u32, JobError> {
    u32::try_from(trbfv::party(committee, member)?).map_err(JobError::crypto)
}

fn slots(committee: &[Address], members: &[Address]) -> Result<Vec<u32>, JobError> {
    members
        .iter()
        .map(|member| slot(committee, *member))
        .collect()
}

fn bytes(keys: &[PrfKey]) -> Zeroizing<Vec<[u8; 32]>> {
    Zeroizing::new(keys.iter().map(|key| *key.as_bytes()).collect())
}

fn big(field: &Field) -> BigInt {
    BigInt::from_bytes_be(Sign::Plus, field)
}

/// A commitment as a public field: 32 big-endian bytes of a value below the field modulus.
fn field_of(value: &BigInt) -> Option<Field> {
    if value.sign() == Sign::Minus || value >= &get_zkp_modulus() {
        return None;
    }
    Some(B256::left_padding_from(&value.to_bytes_be().1).0)
}

/// The commitment C3 states of one row of a transport ciphertext.
fn ciphertext_commitment(config: &Configs, share: &BfvEncryptedShare, row: usize) -> Option<Field> {
    let ciphertext =
        Ciphertext::from_bytes(share.ciphertext_bytes().get(row)?, &config.transport).ok()?;
    if ciphertext.len() != 2 {
        return None;
    }
    let moduli = config.transport.moduli();
    let ct0 = fhe_poly_to_crt_centered(&ciphertext[0], moduli).ok()?;
    let ct1 = fhe_poly_to_crt_centered(&ciphertext[1], moduli).ok()?;
    field_of(&compute_ciphertext_commitment(
        &ct0,
        &ct1,
        config.share_encryption.bits.ct_bit,
    ))
}

fn child(proof: &Proof) -> Child<'_> {
    Child {
        circuit: proof.circuit,
        proof: proof.data.as_ref(),
        public_signals: proof.public_signals.as_ref(),
    }
}

/// A check's verdict without an accusation: a failing proof leaves the slot empty, as bad data
/// does.
fn unaccused(verdict: Verdict) -> Verdict {
    match verdict {
        Verdict::Fails(_) => Verdict::Invalid,
        verdict => verdict,
    }
}

/// One member's transport slot as its dealer prepares it.
struct Transport {
    member: Address,
    slot: usize,
    key: PublicKey,
    witnesses: Vec<BfvEncryptionWitness>,
    bytes: Vec<u8>,
    shares: Option<BlobRef>,
}

impl<B: Blobs> Jobs<'_, B> {
    pub(crate) fn run_synchronized_dkg(
        &self,
        params: &CryptoParams,
        binding: Option<B256>,
        work: &DkgWork,
    ) -> Result<DkgWorkResult, JobError> {
        let statement = Statement::new(params, binding)?;
        let statement = &statement;
        Ok(match work {
            DkgWork::MakeShares {
                dealer,
                committee,
                own_key,
                keys,
            } => DkgWorkResult::SharesMade(
                self.make_shares_with_keys(params, statement, *dealer, committee, own_key, keys)?,
            ),
            DkgWork::CheckShares {
                dealer,
                committee,
                secret,
                own_key,
                message,
            } => DkgWorkResult::SharesChecked {
                dealer: *dealer,
                verdict: self.check_packed_shares(
                    params, statement, *dealer, committee, secret, own_key, message,
                )?,
            },
            DkgWork::MakeDecryptionKey {
                member,
                committee,
                roster,
                secret,
                own_share,
                shares,
                c2,
            } => DkgWorkResult::DecryptionKeyMade(self.open_directed_shares(
                params, statement, *member, committee, roster, secret, own_share, shares, c2,
            )?),
            DkgWork::CheckDecryptionKey {
                member,
                committee,
                roster,
                c2,
                message,
            } => DkgWorkResult::DecryptionKeyChecked {
                member: *member,
                verdict: self
                    .check_opening(params, statement, *member, committee, roster, c2, message)?,
            },
            DkgWork::JoinDealer {
                member,
                committee,
                c1,
                c2,
                c3,
            } => DkgWorkResult::DealerJoined(
                self.join_dealer(params, statement, *member, committee, c1, c2, c3)?,
            ),
            DkgWork::CheckJoin {
                dealer,
                committee,
                own_key,
                shares,
                join,
            } => DkgWorkResult::JoinChecked {
                dealer: *dealer,
                verdict: self
                    .check_join(params, statement, *dealer, committee, own_key, shares, join)?,
            },
            DkgWork::JoinRecipient {
                member,
                committee,
                roster,
                c0,
                c2,
                c4,
                joins,
                pk_shares,
            } => DkgWorkResult::RecipientJoined(self.join_recipient(
                params, statement, *member, committee, roster, c0, c2, c4, joins, pk_shares,
            )?),
            DkgWork::CheckSetup {
                member,
                committee,
                roster,
                setup,
                join,
            } => DkgWorkResult::SetupChecked {
                member: *member,
                row: self
                    .check_setup(params, statement, *member, committee, roster, setup, join)?,
            },
            DkgWork::PublishKey {
                member,
                committee,
                roster,
                pk_shares,
                joins,
                setup,
                rows,
            } => DkgWorkResult::KeyAggregated(self.publish_key(
                params, statement, *member, committee, roster, pk_shares, joins, setup, rows,
            )?),
            DkgWork::MakeEncryptionKey
            | DkgWork::CheckEncryptionKey { .. }
            | DkgWork::FoldProofs { .. }
            | DkgWork::FoldRoster { .. }
            | DkgWork::AggregateKey { .. } => {
                return Err(JobError::crypto("not a synchronized DKG job"))
            }
        })
    }

    /// Generate this dealer's public-key share, secret-key shares and directed keys, pack each
    /// member's key into its share row, and encrypt each row to that member's C0 key. A member
    /// without a key keeps a slot under this dealer's own key, which it never receives; the
    /// dealer's own row stays sealed, for its C4.
    fn make_shares_with_keys(
        &self,
        params: &CryptoParams,
        statement: &Statement,
        dealer: Address,
        committee: &[Address],
        own_key: &BlobRef,
        keys: &BTreeMap<Address, BlobRef>,
    ) -> Result<OwnShares, JobError> {
        let party = slot(committee, dealer)?;
        let (profile, config) = (statement.profile, &statement.config);
        let generated = gen_pk_share_and_sk_sss(
            &mut self.rng("shares")?,
            self.cipher,
            GenPkShareAndSkSssRequest {
                trbfv_config: trbfv::config(params)?,
                crp: trbfv::crp(params)?,
                lambda: trbfv::lambda(params)?,
                num_ciphertexts: 1,
                synchronized: Some(SynchronizedDkgGeneration {
                    profile,
                    committee: params.committee_size,
                    owner: party,
                    setup_binding: statement.halves(),
                }),
            },
        )
        .map_err(JobError::crypto)?;
        let sealed = generated
            .outgoing_keys
            .clone()
            .ok_or_else(|| JobError::crypto("synchronized generation returned no directed keys"))?;
        let outgoing = statement.keys(&sealed, party, committee.len(), self)?;
        let sk_sss = generated
            .sk_sss
            .clone()
            .decrypt(self.cipher)
            .map_err(JobError::crypto)?;
        let packed = |slot: usize| {
            let share = sk_sss.extract_party_share(slot).map_err(JobError::crypto)?;
            pack_key(profile, &share, &outgoing[slot]).map_err(JobError::crypto)
        };
        let transport = &config.transport;
        let public = |blob: &BlobRef| {
            PublicKey::from_bytes(&self.blobs.get(blob)?, transport).map_err(JobError::crypto)
        };
        let own_public = public(own_key)?;
        let slots = committee
            .iter()
            .enumerate()
            .filter(|(_, member)| **member != dealer)
            .map(|(slot, member)| {
                let key = match keys.get(member) {
                    Some(blob) => public(blob)?,
                    None => own_public.clone(),
                };
                let (encrypted, witnesses) = BfvEncryptedShare::encrypt_extended(
                    &packed(slot)?,
                    &key,
                    transport,
                    &mut self.rng(&format!("transport {slot}"))?,
                )
                .map_err(JobError::crypto)?;
                let ciphertexts = RecipientCiphertexts {
                    sk: encrypted,
                    esi: Vec::new(),
                };
                let bytes = bincode::serialize(&ciphertexts).map_err(JobError::crypto)?;
                let shares = match keys.contains_key(member) {
                    true => Some(self.blobs.put(&bytes)?),
                    false => None,
                };
                Ok(Transport {
                    member: *member,
                    slot,
                    key,
                    witnesses,
                    bytes,
                    shares,
                })
            })
            .collect::<Result<Vec<_>, JobError>>()?;

        // C3 rows in canonical order: recipients ascending, then threshold CRT rows.
        let rows: Vec<(&Transport, usize)> = slots
            .iter()
            .flat_map(|sent| (0..sent.witnesses.len()).map(move |row| (sent, row)))
            .collect();
        let c3 = || match self.prover() {
            Some(prover) => self.prove_small(
                prover,
                params,
                ShareEncryptionCircuit,
                &config.share_encryption,
                &rows,
                |(sent, row)| format!("c3-{}-{row}", sent.slot),
                |(sent, row)| {
                    let witness = &sent.witnesses[*row];
                    Ok(ShareEncryptionCircuitData {
                        plaintext: Plaintext::try_encode(
                            &witness.share_row,
                            Encoding::poly(),
                            transport,
                        )
                        .map_err(JobError::crypto)?,
                        ciphertext: witness.ciphertext.clone(),
                        public_key: sent.key.clone(),
                        u_rns: witness.u_rns.clone(),
                        e0_rns: witness.e0_rns.clone(),
                        e1_rns: witness.e1_rns.clone(),
                    })
                },
            ),
            None => rows
                .iter()
                .map(|(sent, _)| {
                    placeholder::proof(&self.blobs, ProofType::C3aSkShareEncryption, &sent.bytes)
                })
                .collect(),
        };
        let dealing = || match self.prover() {
            Some(prover) => self.prove_dealing_with_keys(
                prover, params, statement, party, &generated, &sk_sss, &outgoing,
            ),
            None => {
                let bound =
                    |proof_type| placeholder::proof(&self.blobs, proof_type, &generated.pk_share);
                Ok((
                    bound(ProofType::C1PkGeneration)?,
                    bound(ProofType::C2aSkShareComputation)?,
                ))
            }
        };
        let (c3, dealing) = rayon::join(c3, dealing);
        let (c3, (c1, c2)) = (c3?, dealing?);
        // Recipients judge the dealing as this does: a dealer that would fail every recipient's
        // check stops here, before it signs.
        if self.prover().is_some()
            && !dealing_holds(params, statement, party, &generated.pk_share, &c1, &c2)?
        {
            return Err(JobError::crypto(
                "this node's C1 does not prove its public-key share or its C2 secret",
            ));
        }
        let mut c3 = c3.into_iter();
        let recipients = slots
            .iter()
            .map(|sent| {
                let shares = RecipientShares {
                    shares: sent.shares,
                    c3a: c3.by_ref().take(sent.witnesses.len()).collect(),
                    c3b: Vec::new(),
                };
                (sent.member, shares)
            })
            .collect();
        let own = OwnShare {
            packed: packed(party as usize)?,
            outgoing: sealed,
        };
        let own = bincode::serialize(&own).map_err(JobError::crypto)?;
        Ok(OwnShares {
            pk_share: self.blobs.put(&generated.pk_share)?,
            own_share: self.seal(&own)?,
            c1,
            c2a: c2,
            c2b: None,
            recipients,
        })
    }

    /// C1: the public-key share comes from the secret key and its key error. C2: the Shamir
    /// shares share that secret key, and the dealt directed keys open the C2's outgoing root.
    #[allow(clippy::too_many_arguments)]
    fn prove_dealing_with_keys(
        &self,
        prover: &Prover<'_>,
        params: &CryptoParams,
        statement: &Statement,
        party: u32,
        generated: &GenPkShareAndSkSssResponse,
        sk_sss: &SharedSecret,
        outgoing: &[PrfKey],
    ) -> Result<(ZkProof, ZkProof), JobError> {
        let config = &statement.config;
        let threshold = &config.threshold;
        let raw = |bytes: &SensitiveBytes| bytes.access_raw(self.cipher).map_err(JobError::crypto);
        let sk = try_poly_pb_from_bytes(&raw(&generated.sk_raw)?, threshold)
            .map_err(JobError::crypto)?;
        let eek = try_poly_ntt_from_bytes(&raw(&generated.eek_raw)?, threshold)
            .map_err(JobError::crypto)?;
        let pk0 = try_poly_ntt_from_bytes(&generated.pk0_share_raw, threshold)
            .map_err(JobError::crypto)?;
        let c1 = pk_generation::Inputs::compute(
            config,
            statement.halves(),
            party,
            &pk_generation::Data {
                pk0_share: CrtPolynomial::from_fhe_polynomial(&pk0),
                eek: CrtPolynomial::from_fhe_polynomial(&eek),
                sk: CrtPolynomial::from_fhe_polynomial(&sk),
            },
        )
        .map_err(JobError::crypto)?;
        let mut secret = CrtPolynomial::from_fhe_polynomial(&sk);
        secret
            .center(threshold.moduli())
            .map_err(JobError::crypto)?;
        let c2 = share_computation::Inputs::compute(
            config,
            statement.halves(),
            party,
            share_computation::Data {
                secret,
                secret_sss: sk_sss
                    .moduli_data()
                    .iter()
                    .map(|rows| rows.mapv(BigInt::from))
                    .collect(),
                outgoing_keys: bytes(outgoing),
            },
        )
        .map_err(JobError::crypto)?;
        let (c1, c2) = rayon::join(
            || self.prove(prover, params, PkGenerationCircuit, config, &c1, "c1"),
            || self.prove(prover, params, ShareComputationCircuit, config, &c2, "c2"),
        );
        Ok((c1?, c2?))
    }

    /// A dealer's shares count when its C2 states this setup and its slot, each C3 encrypts to
    /// this node's C0 key the row its C2 commits to for this node, as the ciphertext it sent,
    /// the proofs hold, and the shares decrypt to a packed row with a directed key.
    #[allow(clippy::too_many_arguments)]
    fn check_packed_shares(
        &self,
        params: &CryptoParams,
        statement: &Statement,
        dealer: Address,
        committee: &[Address],
        secret: &SealedRef,
        own_key: &ZkProof,
        message: &SharesMessage,
    ) -> Result<Verdict, JobError> {
        let config = &statement.config;
        let rows = statement.rows();
        let bytes = self.blobs.get(&message.shares)?;
        let pk_share = self.blobs.get(&message.pk_share)?;
        let ciphertexts = bincode::deserialize::<RecipientCiphertexts>(&bytes)
            .ok()
            .filter(|ciphertexts| {
                ciphertexts.esi.is_empty() && ciphertexts.sk.num_moduli() == rows
            });
        let Some(ciphertexts) = ciphertexts.filter(|_| {
            message.c2b.is_none() && message.c3b.is_empty() && message.c3a.len() == rows
        }) else {
            return Ok(Verdict::Invalid);
        };
        let key = deserialize_secret_key(&self.unseal(secret)?, &config.transport)
            .map_err(JobError::crypto)?;
        let opens = || {
            ciphertexts
                .sk
                .clone()
                .decrypt(&key, &config.transport, config.threshold.degree())
                .is_ok_and(|packed| unpack_key(statement.profile, &packed).is_ok())
        };
        let c3 = message
            .c3a
            .iter()
            .map(|c3| (ProofType::C3aSkShareEncryption, &c3.proof));
        let Some(prover) = self.prover() else {
            let committed = trbfv::canonical_pk_share(params, &pk_share)?
                && placeholder::commits_to(&message.c1.proof, &pk_share)
                && c3
                    .clone()
                    .all(|(_, proof)| placeholder::commits_to(proof, &bytes));
            return Ok(placeholder::verdict(committed && opens()));
        };
        let dealing = [
            (ProofType::C1PkGeneration, &message.c1.proof),
            (ProofType::C2aSkShareComputation, &message.c2a.proof),
        ];
        let verdict = self.checked(prover, params, dealing.into_iter().chain(c3), || {
            let party = slot(committee, dealer)?;
            if !dealing_holds(
                params,
                statement,
                party,
                &pk_share,
                &message.c1.proof,
                &message.c2a.proof,
            )? {
                return Ok(false);
            }
            let me = trbfv::party(committee, message.recipient)?;
            let own = statement
                .decode(CircuitName::PkBfv, own_key)
                .and_then(|public| public.pk_commitment());
            let Some(c2) = statement.decode_own(
                CircuitName::SkShareComputation,
                &message.c2a.proof,
                slot(committee, dealer)?,
            ) else {
                return Ok(false);
            };
            let messages = c2.message_commitments().unwrap_or_default();
            let encrypts = message.c3a.iter().enumerate().all(|(row, c3)| {
                statement
                    .decode(CircuitName::ShareEncryption, &c3.proof)
                    .is_some_and(|public| {
                        public.message_commitments().and_then(|m| m.first())
                            == messages.get(me * rows + row)
                            && public.ciphertext_commitment()
                                == ciphertext_commitment(config, &ciphertexts.sk, row)
                            && own.is_some()
                            && public.pk_commitment() == own
                    })
            });
            Ok(encrypts && opens())
        })?;
        Ok(unaccused(verdict))
    }

    /// Sum the roster dealers' packed rows for this member, its own as it dealt it, into its
    /// decryption key, and prove C4: the rows decrypt and unpack to the shares and directed keys
    /// the dealers' C2 statements commit to for this member, and its own directed keys open its
    /// C2's outgoing root.
    #[allow(clippy::too_many_arguments)]
    fn open_directed_shares(
        &self,
        params: &CryptoParams,
        statement: &Statement,
        member: Address,
        committee: &[Address],
        roster: &[Address],
        secret: &SealedRef,
        own_share: &SealedRef,
        shares: &BTreeMap<Address, BlobRef>,
        c2: &BTreeMap<Address, DealerC2>,
    ) -> Result<OwnDecryptionKey, JobError> {
        let config = &statement.config;
        let party = slot(committee, member)?;
        let own: OwnShare =
            bincode::deserialize(&self.unseal(own_share)?).map_err(JobError::crypto)?;
        let outgoing = statement.keys(&own.outgoing, party, committee.len(), self)?;
        let key = deserialize_secret_key(&self.unseal(secret)?, &config.transport)
            .map_err(JobError::crypto)?;
        let packed = roster
            .iter()
            .map(|dealer| match *dealer == member {
                true => Ok(own.packed.clone()),
                false => {
                    let blob = shares
                        .get(dealer)
                        .ok_or_else(|| JobError::crypto("a roster dealer's shares are missing"))?;
                    let ciphertexts: RecipientCiphertexts =
                        bincode::deserialize(&self.blobs.get(blob)?).map_err(JobError::crypto)?;
                    ciphertexts
                        .sk
                        .decrypt(&key, &config.transport, config.threshold.degree())
                        .map_err(JobError::crypto)
                }
            })
            .collect::<Result<Vec<_>, JobError>>()?;
        let (residues, incoming): (Vec<ShamirShare>, Vec<PrfKey>) = packed
            .iter()
            .map(|row| unpack_key(statement.profile, row).map_err(JobError::crypto))
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .unzip();
        let residues = residues
            .into_iter()
            .map(|share| Encrypted::new(share, self.cipher))
            .collect::<Result<Vec<_>, _>>()
            .map_err(JobError::crypto)?;
        let sum = calculate_decryption_key(
            self.cipher,
            CalculateDecryptionKeyRequest {
                trbfv_config: trbfv::config(params)?,
                sk_sss_collected: residues,
                esi_sss_collected: Vec::new(),
            },
        )
        .map_err(JobError::crypto)?;
        let sealed = SynchronizedDecryptionKey {
            owner: party,
            sk_poly_sum: sum
                .sk_poly_sum
                .access_raw(self.cipher)
                .map_err(JobError::crypto)?,
            outgoing: own.outgoing.clone(),
            incoming: SealedPrfKeys::seal(
                statement.profile,
                statement.halves(),
                party,
                &incoming,
                self.cipher,
            )
            .map_err(JobError::crypto)?,
        };
        let sealed = self.seal(&bincode::serialize(&sealed).map_err(JobError::crypto)?)?;
        let Some(prover) = self.prover() else {
            return Ok(OwnDecryptionKey {
                key: sealed,
                c4a: placeholder::proof(
                    &self.blobs,
                    ProofType::C4aSkShareDecryption,
                    sealed.hash.as_slice(),
                )?,
                c4b: Vec::new(),
            });
        };
        let rows = statement.rows();
        let dealt = |dealer: &Address| {
            let c2 = c2.get(dealer)?;
            statement.decode_own(
                CircuitName::SkShareComputation,
                &c2.c2a,
                slot(committee, *dealer).ok()?,
            )
        };
        let missing = || JobError::crypto("a roster dealer's C2 statement is missing");
        let root = dealt(&member)
            .and_then(|own| own.outgoing_root())
            .ok_or_else(missing)?;
        let expected_commitments = roster
            .iter()
            .map(|dealer| {
                let messages = dealt(dealer)?.message_commitments()?.to_vec();
                let mine = messages.get(party as usize * rows..(party as usize + 1) * rows)?;
                Some(mine.iter().map(big).collect())
            })
            .collect::<Option<Vec<Vec<BigInt>>>>()
            .ok_or_else(missing)?;
        let input = share_decryption::Inputs::compute(
            config,
            statement.halves(),
            share_decryption::Data {
                recipient_id: party,
                dealer_ids: slots(committee, roster)?,
                expected_outgoing_root: big(&root),
                expected_commitments,
                packed_shares: Zeroizing::new(
                    packed
                        .iter()
                        .map(|row| row.rows().into_iter().map(|limb| limb.to_vec()).collect())
                        .collect(),
                ),
                outgoing_keys: bytes(&outgoing),
                incoming_keys: bytes(&incoming),
            },
        )
        .map_err(JobError::crypto)?;
        let c4 = self.prove(prover, params, ShareDecryptionCircuit, config, &input, "c4")?;
        Ok(OwnDecryptionKey {
            key: sealed,
            c4a: c4,
            c4b: Vec::new(),
        })
    }

    /// A roster member's C4 counts when it has no smudging proof, states this setup, the
    /// member's slot and the roster, opens for each roster dealer the row commitments that
    /// dealer's C2 made for the member, opens the member's own C2 root, and holds.
    #[allow(clippy::too_many_arguments)]
    fn check_opening(
        &self,
        params: &CryptoParams,
        statement: &Statement,
        member: Address,
        committee: &[Address],
        roster: &[Address],
        c2: &BTreeMap<Address, DealerC2>,
        message: &DecryptionKeyMessage,
    ) -> Result<Verdict, JobError> {
        if !message.c4b.is_empty() {
            return Ok(Verdict::Invalid);
        }
        let Some(prover) = self.prover() else {
            return Ok(Verdict::Valid);
        };
        let c4 = (ProofType::C4aSkShareDecryption, &message.c4a.proof);
        let verdict = self.checked(prover, params, [c4], || {
            let (party, rows) = (slot(committee, member)?, statement.rows());
            let dealers = slots(committee, roster)?;
            let dealt = |dealer: &Address| {
                statement.decode_own(
                    CircuitName::SkShareComputation,
                    &c2.get(dealer)?.c2a,
                    slot(committee, *dealer).ok()?,
                )
            };
            let Some(c4) =
                statement.decode_own(CircuitName::DkgShareDecryption, &message.c4a.proof, party)
            else {
                return Ok(false);
            };
            let opened = c4.message_commitments().unwrap_or_default();
            let opens_rows = roster.iter().enumerate().all(|(index, dealer)| {
                dealt(dealer).is_some_and(|c2| {
                    let messages = c2.message_commitments().unwrap_or_default();
                    let mine = party as usize * rows..(party as usize + 1) * rows;
                    messages.get(mine) == opened.get(index * rows..(index + 1) * rows)
                })
            });
            let root = dealt(&member).and_then(|own| own.outgoing_root());
            Ok(c4.dealers() == Some(dealers)
                && root.is_some()
                && c4.outgoing_root() == root
                && opens_rows)
        })?;
        Ok(unaccused(verdict))
    }

    /// This dealer's join of its C1, C2 and C3 proofs, C3 recipient-major and row by row.
    #[allow(clippy::too_many_arguments)]
    fn join_dealer(
        &self,
        params: &CryptoParams,
        statement: &Statement,
        member: Address,
        committee: &[Address],
        c1: &ZkProof,
        c2: &ZkProof,
        c3: &BTreeMap<Address, Vec<ZkProof>>,
    ) -> Result<ZkProof, JobError> {
        let Some(prover) = self.prover() else {
            return placeholder::dealer_join(&self.blobs, c1, c2);
        };
        let context = statement.context(slot(committee, member)?);
        let c1 = proofs::load(&self.blobs, c1, CircuitName::PkGeneration)?;
        let c2 = proofs::load(&self.blobs, c2, CircuitName::SkShareComputation)?;
        let c3 = c3
            .values()
            .flatten()
            .map(|proof| proofs::load(&self.blobs, proof, CircuitName::ShareEncryption))
            .collect::<Result<Vec<_>, _>>()?;
        let join = DealerJoin {
            c1: &c1,
            c2: &c2,
            c3: &c3,
        };
        self.prove_with(
            prover,
            params,
            CircuitName::NodeFold,
            "dealer-join",
            |zk, work| provenance::prove_dealer(zk, &statement.config, &context, &join, work),
        )
    }

    /// A roster dealer's join counts when its recipient join can use it: it states this setup,
    /// the dealer's slot, the commitment of the public-key share and the C2 the dealer sent, an
    /// empty own slot, and for this node its C0 key and the ciphertexts it was sent; and it holds
    /// under the pinned dealer tree.
    #[allow(clippy::too_many_arguments)]
    fn check_join(
        &self,
        params: &CryptoParams,
        statement: &Statement,
        dealer: Address,
        committee: &[Address],
        own_key: &ZkProof,
        shares: &SharesMessage,
        join: &ZkProof,
    ) -> Result<Verdict, JobError> {
        let pk_share = self.blobs.get(&shares.pk_share)?;
        let Some(prover) = self.prover() else {
            let joins = placeholder::joins(join, &pk_share, &shares.c2a.proof);
            return Ok(placeholder::verdict(joins));
        };
        let crp = trbfv::crp_poly(params)?;
        let threshold_key =
            compute_pk_commitment_from_keyshare_bytes(&pk_share, &statement.config.threshold, &crp)
                .ok();
        let c2 = statement.decode(CircuitName::SkShareComputation, &shares.c2a.proof);
        let own = statement
            .decode(CircuitName::PkBfv, own_key)
            .and_then(|public| public.pk_commitment());
        let sent: Option<Vec<Field>> = shares
            .c3a
            .iter()
            .map(|c3| {
                statement
                    .decode(CircuitName::ShareEncryption, &c3.proof)?
                    .ciphertext_commitment()
            })
            .collect();
        let (Some(threshold_key), Some(c2), Some(own), Some(sent)) = (threshold_key, c2, own, sent)
        else {
            return Ok(Verdict::Invalid);
        };
        let (Some(outgoing_root), Some(messages)) = (c2.outgoing_root(), c2.message_commitments())
        else {
            return Ok(Verdict::Invalid);
        };
        let expected = ExpectedDealer {
            threshold_key,
            outgoing_root,
            messages,
            recipient: Some((slot(committee, shares.recipient)?, own, &sent)),
        };
        let join = proofs::load(&self.blobs, join, CircuitName::NodeFold)?;
        let context = statement.context(slot(committee, dealer)?);
        let holds = prover.checking(|zk| {
            provenance::verify_dealer(
                zk,
                &statement.config,
                &context,
                &expected,
                &join,
                &self.work("verify"),
            )
        })?;
        Ok(match holds {
            true => Verdict::Valid,
            false => Verdict::Invalid,
        })
    }

    /// This member's recipient join over its C0, C2 and C4 and the roster dealers' joins, and the
    /// setup it fixes: the roster's threshold keys, its dealer batch, the commitment of the key
    /// the roster's public-key shares sum to, and this member's row.
    #[allow(clippy::too_many_arguments)]
    fn join_recipient(
        &self,
        params: &CryptoParams,
        statement: &Statement,
        member: Address,
        committee: &[Address],
        roster: &[Address],
        c0: &ZkProof,
        c2: &ZkProof,
        c4: &ZkProof,
        joins: &[ZkProof],
        pk_shares: &[BlobRef],
    ) -> Result<OwnSetup, JobError> {
        let config = &statement.config;
        let party = slot(committee, member)?;
        let shares = pk_shares
            .iter()
            .map(|blob| self.blobs.get(blob))
            .collect::<Result<Vec<_>, _>>()?;
        let key = self.sum_shares(params, statement, &shares)?;
        let Some(prover) = self.prover() else {
            let statements: Vec<u8> = joins
                .iter()
                .flat_map(|join| join.public_inputs.iter().flat_map(|word| word.0))
                .collect();
            let setup = Setup {
                threshold_keys: shares.iter().map(alloy_primitives::keccak256).collect(),
                dealer_batch: placeholder::field(&statements),
                pk_commitment: placeholder::field(&key.to_bytes()),
                row: placeholder::row(c4),
            };
            let join = placeholder::recipient_join(&self.blobs, &setup, party as usize)?;
            return Ok(OwnSetup { join, setup });
        };
        let crp = trbfv::crp_poly(params)?;
        let threshold_keys = shares
            .iter()
            .map(|share| {
                compute_pk_commitment_from_keyshare_bytes(share, &config.threshold, &crp)
                    .map(B256::from)
                    .map_err(JobError::crypto)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let pk_commitment = compute_public_key_commitment(&config.threshold, &key)
            .map(B256::from)
            .map_err(JobError::crypto)?;
        let own_c4 = statement
            .decode_own(CircuitName::DkgShareDecryption, c4, party)
            .ok_or_else(|| JobError::crypto("this member's C4 states another setup"))?;
        let (Some(sk_commitment), Some(key_bundle)) = (own_c4.sk_commitment(), own_c4.key_bundle())
        else {
            return Err(JobError::crypto("this member's C4 has no anchors"));
        };
        let dealers = slots(committee, roster)?;
        let load = |proof, circuit| proofs::load(&self.blobs, proof, circuit);
        let nodes = joins
            .iter()
            .map(|join| load(join, CircuitName::NodeFold))
            .collect::<Result<Vec<_>, _>>()?;
        let dealer_batch = dealer_batch(
            config,
            statement.halves(),
            &dealers,
            &nodes.iter().map(child).collect::<Vec<_>>(),
        )
        .map(B256::from)
        .map_err(JobError::crypto)?;
        let (c0, c2, c4) = (
            load(c0, CircuitName::PkBfv)?,
            load(c2, CircuitName::SkShareComputation)?,
            load(c4, CircuitName::DkgShareDecryption)?,
        );
        let input = RecipientJoin {
            dealer_ids: &dealers,
            c0: &c0,
            own_c2: &c2,
            c4: &c4,
            nodes: &nodes,
        };
        let context = statement.context(party);
        let join = self.prove_with(
            prover,
            params,
            CircuitName::NodesFold,
            "recipient-join",
            |zk, work| provenance::prove_recipient(zk, config, &context, &input, work),
        )?;
        let setup = Setup {
            threshold_keys,
            dealer_batch,
            pk_commitment,
            row: SetupRow {
                sk_commitment: B256::from(sk_commitment),
                key_bundle: B256::from(key_bundle),
            },
        };
        let states = statement
            .decode_own(CircuitName::NodesFold, &join, party)
            .is_some_and(|public| {
                public
                    .threshold_keys()
                    .map(|keys| keys.iter().map(|key| B256::from(*key)).collect())
                    == Some(setup.threshold_keys.clone())
                    && public.dealer_batch() == Some(setup.dealer_batch.0)
            });
        match states {
            true => Ok(OwnSetup { join, setup }),
            false => Err(JobError::crypto("the recipient join states another setup")),
        }
    }

    /// A roster member's recipient join counts when it states this setup's roster, threshold keys
    /// and dealer batch for the member's slot and holds under the pinned tree; it proves the
    /// member's row.
    #[allow(clippy::too_many_arguments)]
    fn check_setup(
        &self,
        _params: &CryptoParams,
        statement: &Statement,
        member: Address,
        committee: &[Address],
        roster: &[Address],
        setup: &Setup,
        join: &ZkProof,
    ) -> Result<Option<SetupRow>, JobError> {
        let party = slot(committee, member)?;
        let Some(prover) = self.prover() else {
            return Ok(placeholder::setup_row(join, setup, party as usize));
        };
        let Some(public) = statement.decode(CircuitName::NodesFold, join) else {
            return Ok(None);
        };
        let (Some(sk_commitment), Some(key_bundle)) = (public.sk_commitment(), public.key_bundle())
        else {
            return Ok(None);
        };
        let dealers = slots(committee, roster)?;
        let threshold_keys: Vec<Field> = setup.threshold_keys.iter().map(|key| key.0).collect();
        let expected = ExpectedSetup {
            dealers: &dealers,
            threshold_keys: &threshold_keys,
            dealer_batch: setup.dealer_batch.0,
            sk_commitment,
            key_bundle,
        };
        let join = proofs::load(&self.blobs, join, CircuitName::NodesFold)?;
        let context = statement.context(party);
        let verified = prover.checking(|zk| {
            provenance::verify_recipient(
                zk,
                &statement.config,
                &context,
                &expected,
                &join,
                &self.work("verify"),
            )
        })?;
        Ok(verified.map(|_| SetupRow {
            sk_commitment: B256::from(sk_commitment),
            key_bundle: B256::from(key_bundle),
        }))
    }

    /// Sum the roster's public-key shares into the committee key, prove C5 and the publication
    /// over the roster's recipient joins, and check the publication states the setup and rows.
    #[allow(clippy::too_many_arguments)]
    fn publish_key(
        &self,
        params: &CryptoParams,
        statement: &Statement,
        member: Address,
        committee: &[Address],
        roster: &[Address],
        pk_shares: &[BlobRef],
        joins: &[ZkProof],
        setup: &Setup,
        rows: &[SetupRow],
    ) -> Result<AggregatedKey, JobError> {
        let config = &statement.config;
        let shares = pk_shares
            .iter()
            .map(|pk_share| self.blobs.get(pk_share))
            .collect::<Result<Vec<_>, _>>()?;
        let key = self.sum_shares(params, statement, &shares)?;
        let bytes = key.to_bytes();
        let public_key = self.blobs.put(&bytes)?;
        let dealers = slots(committee, roster)?;
        let Some(prover) = self.prover() else {
            let commitment = placeholder::field(&bytes);
            return Ok(AggregatedKey {
                public_key,
                commitment,
                proof: placeholder::synchronized_publication(
                    &self.blobs,
                    statement.binding,
                    &dealers,
                    setup,
                    rows,
                    commitment,
                )?,
            });
        };
        let commitment = compute_public_key_commitment(&config.threshold, &key)
            .map(B256::from)
            .map_err(JobError::crypto)?;
        if commitment != setup.pk_commitment {
            return Err(JobError::crypto(
                "the roster's keyshares sum to another key than the setup's",
            ));
        }
        let crp = trbfv::crp_poly(params)?;
        let pk0_shares = shares
            .iter()
            .map(|share| {
                PublicKeyShare::deserialize(share, &config.threshold, crp.clone())
                    .map(|share| CrtPolynomial::from_fhe_polynomial(&share.p0_share()))
                    .map_err(JobError::crypto)
            })
            .collect::<Result<_, _>>()?;
        let c5 = PkAggregationCircuitData {
            public_key: key.clone(),
            pk0_shares,
        };
        let c5 = self.prove_with(
            prover,
            params,
            CircuitName::PkAggregation,
            "c5",
            |zk, work| publication::prove_c5(zk, config, &c5, work),
        )?;
        let c5 = proofs::load(&self.blobs, &c5, CircuitName::PkAggregation)?;
        let recipients = joins
            .iter()
            .map(|join| proofs::load(&self.blobs, join, CircuitName::NodesFold))
            .collect::<Result<Vec<_>, _>>()?;
        let context = statement.context(slot(committee, member)?);
        let join = PublicationJoin {
            dealers: &dealers,
            recipients: &recipients,
            c5: &c5,
        };
        let proof = self.prove_with(
            prover,
            params,
            CircuitName::DkgAggregator,
            "publication",
            |zk, work| publication::prove_publication(zk, config, &context, &join, work),
        )?;
        let fields = |values: &mut dyn Iterator<Item = B256>| {
            values.map(|value| value.0).collect::<Vec<Field>>()
        };
        let threshold_keys = fields(&mut setup.threshold_keys.iter().copied());
        let sk_commitments = fields(&mut rows.iter().map(|row| row.sk_commitment));
        let key_bundles = fields(&mut rows.iter().map(|row| row.key_bundle));
        let expected = ExpectedPublication {
            dealers: &dealers,
            threshold_keys: &threshold_keys,
            dealer_batch: setup.dealer_batch.0,
            sk_commitments: &sk_commitments,
            key_bundles: &key_bundles,
            public_key: &key,
        };
        let loaded = proofs::load(&self.blobs, &proof, CircuitName::DkgAggregator)?;
        let verified = prover.checking(|zk| {
            publication::verify_publication(
                zk,
                config,
                &context,
                &expected,
                &loaded,
                &self.work("verify"),
            )
        })?;
        match verified {
            Some(_) => Ok(AggregatedKey {
                public_key,
                commitment,
                proof,
            }),
            None => Err(JobError::crypto(
                "the key's publication proof does not hold",
            )),
        }
    }

    /// The key the roster's public-key shares sum to.
    fn sum_shares(
        &self,
        params: &CryptoParams,
        statement: &Statement,
        shares: &[Vec<u8>],
    ) -> Result<PublicKey, JobError> {
        let crp = trbfv::crp_poly(params)?;
        shares
            .iter()
            .map(|share| {
                PublicKeyShare::deserialize(share, &statement.config.threshold, crp.clone())
                    .map_err(JobError::crypto)
            })
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .aggregate()
            .map_err(JobError::crypto)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trbfv::testing::{params, pk_share, reencoded};

    const PARTY: u32 = 1;

    /// A synchronized statement opens with the setup binding's halves and the prover's slot.
    fn opening(statement: &Statement, circuit: CircuitName) -> Vec<Field> {
        let count = statement.config.public_inputs(circuit).unwrap()
            + statement.config.public_outputs(circuit).unwrap();
        let mut fields = vec![[0; 32]; count];
        for (field, half) in fields.iter_mut().zip(statement.halves()) {
            field[16..].copy_from_slice(&half.to_be_bytes());
        }
        fields[2][28..].copy_from_slice(&PARTY.to_be_bytes());
        fields
    }

    fn proof(fields: &[Field]) -> ZkProof {
        ZkProof {
            data: BlobRef::of(&[]),
            public_inputs: fields.iter().copied().map(B256::from).collect(),
        }
    }

    /// The public parts of a synchronized dealing: C1 then carries the secret's and the share's
    /// commitments, C2 the secret's.
    #[derive(Clone)]
    struct Dealing {
        pk_share: Vec<u8>,
        c1: Vec<Field>,
        c2: Vec<Field>,
    }

    const SK: usize = 3;
    const PK: usize = 4;

    #[test]
    fn a_synchronized_dealing_holds_only_for_its_slot_setup_share_and_secret() {
        let params = params(BfvProfile::SyncDecInsecure64);
        let statement = Statement::new(&params, Some(B256::repeat_byte(7))).unwrap();
        let commitment = |pk_share: &[u8]| {
            let crp = trbfv::crp_poly(&params).unwrap();
            compute_pk_commitment_from_keyshare_bytes(pk_share, &statement.config.threshold, &crp)
                .unwrap()
        };
        let honest = {
            let pk_share = pk_share(&params, 1);
            let secret = B256::with_last_byte(5).0;
            let mut c1 = opening(&statement, CircuitName::PkGeneration);
            (c1[SK], c1[PK]) = (secret, commitment(&pk_share));
            let mut c2 = opening(&statement, CircuitName::SkShareComputation);
            c2[SK] = secret;
            Dealing { pk_share, c1, c2 }
        };
        let holds = |dealing: &Dealing, party| {
            let (c1, c2) = (proof(&dealing.c1), proof(&dealing.c2));
            dealing_holds(&params, &statement, party, &dealing.pk_share, &c1, &c2).unwrap()
        };
        assert!(holds(&honest, PARTY));
        assert!(!holds(&honest, 0), "another dealer's slot");
        let changed = |change: &dyn Fn(&mut Dealing)| {
            let mut dealing = honest.clone();
            change(&mut dealing);
            holds(&dealing, PARTY)
        };
        let other = B256::with_last_byte(9).0;
        for half in 0..2 {
            assert!(
                !changed(&|d| d.c1[half][31] ^= 1),
                "C1's binding half {half}"
            );
            assert!(
                !changed(&|d| d.c2[half][31] ^= 1),
                "C2's binding half {half}"
            );
            assert!(
                !changed(&|d| {
                    d.c1[half][31] ^= 1;
                    d.c2[half][31] ^= 1;
                }),
                "another setup's dealing, half {half}"
            );
        }
        assert!(!changed(&|d| d.c1[2][31] = 2), "C1 for another slot");
        assert!(!changed(&|d| d.c2[2][31] = 2), "C2 for another slot");
        assert!(!changed(&|d| d.c1[SK] = other), "C1's secret");
        assert!(!changed(&|d| d.c2[SK] = other), "C2's secret");
        assert!(!changed(&|d| d.c1[PK] = other), "C1's share");
        assert!(
            !changed(&|d| d.pk_share = pk_share(&params, 2)),
            "another share"
        );
        // The second encoding commits as the first does: only its encoding fails it.
        let second = reencoded(&honest.pk_share);
        assert_eq!(commitment(&second), commitment(&honest.pk_share));
        assert!(
            !changed(&|d| d.pk_share = second.clone()),
            "another encoding"
        );
    }
}
