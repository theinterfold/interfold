// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

use alloy_primitives::{keccak256, Address, B256, U256};
use e3_protocol::{
    accusation::{AccusationWork, AccusationWorkResult, Fault, Verdict},
    decryption::{
        DecryptionWork, DecryptionWorkResult, OwnShares as DecryptionShares, PlaintextPublication,
        Plan,
    },
    dkg::{
        AggregatedKey, DealerC2, DkgWork, DkgWorkResult, NodeFold, OwnDecryptionKey, OwnKey,
        OwnSetup, OwnShares, RecipientShares, Setup, SetupRow,
    },
    node::{CryptoParams, Job, Protocol, Work, WorkResult},
    proof::{ProofType, ZkProof},
    BlobRef, E3Id, SealedRef,
};
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha8Rng;
use std::collections::BTreeMap;

/// What runs the nodes' jobs, and what a requester's computation publishes as ciphertext.
pub trait Jobs {
    fn run(&mut self, node: usize, job: &Job) -> WorkResult;
    /// The ciphertext the chain publishes once the committee key `public_key` is out, and its
    /// commitment.
    fn ciphertext(
        &mut self,
        e3: E3Id,
        params: &CryptoParams,
        public_key: BlobRef,
    ) -> (BlobRef, B256);
}

pub struct MockJobs {
    rng: ChaCha8Rng,
    /// A dealer and its proof that fails.
    faulty: Option<(Address, ProofType)>,
    /// A node whose decryption shares' C6 proofs fail.
    failing_shares: Option<usize>,
}

/// The statement of a mock proof that fails its check.
const FAILS: B256 = B256::repeat_byte(0xfa);

impl MockJobs {
    pub fn new(seed: u64) -> Self {
        Self {
            rng: ChaCha8Rng::seed_from_u64(seed),
            faulty: None,
            failing_shares: None,
        }
    }

    /// Mock jobs in which `dealer` deals with a `proof_type` proof, its C1 or its C2a, that fails.
    pub fn with_faulty(seed: u64, dealer: Address, proof_type: ProofType) -> Self {
        Self {
            faulty: Some((dealer, proof_type)),
            ..Self::new(seed)
        }
    }

    /// Mock jobs in which the node at `node` makes decryption shares whose C6 proofs fail.
    pub fn with_failing_shares(seed: u64, node: usize) -> Self {
        Self {
            failing_shares: Some(node),
            ..Self::new(seed)
        }
    }
}

impl Jobs for MockJobs {
    fn run(&mut self, node: usize, job: &Job) -> WorkResult {
        match &job.work {
            Work::Decryption(work) => self.decrypt(node, work),
            _ => self.mock(job),
        }
    }

    fn ciphertext(&mut self, _: E3Id, _: &CryptoParams, public_key: BlobRef) -> (BlobRef, B256) {
        let ciphertext = blob(keccak256(public_key.hash));
        (ciphertext, ciphertext_commitment(&ciphertext))
    }
}

impl MockJobs {
    /// Mock work: no cryptography, but the same shape of results, drawn fresh on every run as real
    /// key and share generation are. A check passes when the checked bytes are the ones the mock
    /// derived for them.
    fn mock(&mut self, job: &Job) -> WorkResult {
        let synchronized = job.params.protocol == Protocol::Synchronized;
        let result = match &job.work {
            Work::Dkg(DkgWork::MakeEncryptionKey) => {
                let proof = self.proof();
                let public = blob(keccak256(proof.data.hash));
                DkgWorkResult::EncryptionKeyMade(OwnKey {
                    public,
                    secret: sealed(keccak256(public.hash)),
                    proof,
                })
            }
            Work::Dkg(DkgWork::CheckEncryptionKey { sender, key, proof }) => {
                DkgWorkResult::EncryptionKeyChecked {
                    sender: *sender,
                    verdict: verdict(key.hash == keccak256(proof.data.hash)),
                }
            }
            Work::Dkg(DkgWork::MakeShares {
                dealer,
                committee,
                keys,
                ..
            }) => {
                let fails = |proof_type| self.faulty == Some((*dealer, proof_type));
                let (c1_fails, c2a_fails) = (
                    fails(ProofType::C1PkGeneration),
                    fails(ProofType::C2aSkShareComputation),
                );
                let pk_share = blob(self.hash());
                let recipients = committee
                    .iter()
                    .filter(|member| *member != dealer)
                    .map(|member| {
                        let delivered = keys.contains_key(member).then(|| {
                            blob(keccak256(
                                [pk_share.hash.as_slice(), member.as_slice()].concat(),
                            ))
                        });
                        let c3a = (0..3).map(|_| self.proof()).collect();
                        let shares = RecipientShares {
                            shares: delivered,
                            c3a,
                            c3b: match synchronized {
                                true => Vec::new(),
                                false => (0..3).map(|_| self.proof()).collect(),
                            },
                        };
                        (*member, shares)
                    })
                    .collect();
                let c1 = ZkProof {
                    public_inputs: vec![match c1_fails {
                        true => FAILS,
                        false => pk_share.hash,
                    }],
                    ..self.proof()
                };
                DkgWorkResult::SharesMade(OwnShares {
                    pk_share,
                    own_share: sealed(self.hash()),
                    c1,
                    c2a: match c2a_fails {
                        true => ZkProof {
                            public_inputs: vec![FAILS],
                            ..self.proof()
                        },
                        false => self.proof(),
                    },
                    c2b: (!synchronized).then(|| self.proof()),
                    recipients,
                })
            }
            Work::Dkg(DkgWork::CheckShares {
                dealer, message, ..
            }) => {
                let expected = keccak256(
                    [
                        message.pk_share.hash.as_slice(),
                        message.recipient.as_slice(),
                    ]
                    .concat(),
                );
                let failing = [
                    (ProofType::C1PkGeneration, &message.c1.proof),
                    (ProofType::C2aSkShareComputation, &message.c2a.proof),
                ]
                .into_iter()
                .find(|(_, proof)| proof.public_inputs == [FAILS]);
                DkgWorkResult::SharesChecked {
                    dealer: *dealer,
                    // A synchronized check accuses no one: the dealer's slot stays empty.
                    verdict: match failing {
                        Some(_) if synchronized => Verdict::Invalid,
                        Some((proof_type, proof)) => Verdict::Fails(fault(proof_type, proof)),
                        None => verdict(
                            message.shares.hash == expected
                                && message.c1.proof.public_inputs == [message.pk_share.hash],
                        ),
                    },
                }
            }
            Work::Dkg(DkgWork::MakeDecryptionKey { c2, .. }) => {
                let binds = |proof: ZkProof| ZkProof {
                    public_inputs: vec![c2_commitment(c2)],
                    ..proof
                };
                let c4a = binds(self.proof());
                DkgWorkResult::DecryptionKeyMade(OwnDecryptionKey {
                    key: sealed(self.hash()),
                    c4a,
                    c4b: match synchronized {
                        true => Vec::new(),
                        false => vec![binds(self.proof())],
                    },
                })
            }
            Work::Dkg(DkgWork::CheckDecryptionKey {
                member,
                c2,
                message,
                ..
            }) => DkgWorkResult::DecryptionKeyChecked {
                member: *member,
                verdict: verdict(message.c4a.proof.public_inputs == [c2_commitment(c2)]),
            },
            Work::Dkg(DkgWork::FoldProofs { .. }) => DkgWorkResult::ProofsFolded(NodeFold {
                proof: self.proof(),
                sk_agg_commit: self.hash(),
                esm_agg_commit: self.hash(),
            }),
            Work::Dkg(DkgWork::JoinDealer { member, c1, .. }) => {
                let pk_share = c1.public_inputs.first().copied().unwrap_or_default();
                DkgWorkResult::DealerJoined(ZkProof {
                    public_inputs: vec![dealer_join(pk_share, *member)],
                    ..self.proof()
                })
            }
            Work::Dkg(DkgWork::CheckJoin {
                dealer,
                shares,
                join,
                ..
            }) => DkgWorkResult::JoinChecked {
                dealer: *dealer,
                verdict: verdict(
                    join.public_inputs == [dealer_join(shares.pk_share.hash, *dealer)],
                ),
            },
            Work::Dkg(DkgWork::JoinRecipient {
                member,
                c4,
                joins,
                pk_shares,
                ..
            }) => {
                let shares: Vec<B256> = pk_shares.iter().map(|share| share.hash).collect();
                let c4 = words(&c4.public_inputs);
                let setup = Setup {
                    dealer_batch: keccak256(words(
                        joins.iter().flat_map(|join| &join.public_inputs),
                    )),
                    pk_commitment: committee_key(&shares).1,
                    threshold_keys: shares,
                    row: SetupRow {
                        sk_commitment: keccak256([c4.as_slice(), b"sk"].concat()),
                        key_bundle: keccak256([c4.as_slice(), b"bundle"].concat()),
                    },
                };
                let join = ZkProof {
                    public_inputs: vec![
                        shared_setup(&setup, *member),
                        setup.row.sk_commitment,
                        setup.row.key_bundle,
                    ],
                    ..self.proof()
                };
                DkgWorkResult::RecipientJoined(OwnSetup { join, setup })
            }
            Work::Dkg(DkgWork::CheckSetup {
                member,
                setup,
                join,
                ..
            }) => DkgWorkResult::SetupChecked {
                member: *member,
                row: match join.public_inputs.as_slice() {
                    [shared, sk_commitment, key_bundle]
                        if *shared == shared_setup(setup, *member) =>
                    {
                        Some(SetupRow {
                            sk_commitment: *sk_commitment,
                            key_bundle: *key_bundle,
                        })
                    }
                    _ => None,
                },
            },
            Work::Dkg(DkgWork::PublishKey {
                committee,
                roster,
                pk_shares,
                setup,
                rows,
                ..
            }) => {
                let shares: Vec<B256> = pk_shares.iter().map(|share| share.hash).collect();
                let (public_key, commitment) = committee_key(&shares);
                // The verifier's layout, `6 + 4H`: the roster's slots from the fifth input, then
                // its dealer batch, threshold keys, SK and bundle commitments, and the key's.
                let slots = roster.iter().map(|member| {
                    let party = committee.iter().position(|candidate| candidate == member);
                    B256::from(U256::from(
                        party.expect("a roster member is in the committee"),
                    ))
                });
                let public_inputs = [B256::ZERO; 4]
                    .into_iter()
                    .chain(slots)
                    .chain([setup.dealer_batch])
                    .chain(setup.threshold_keys.iter().copied())
                    .chain(rows.iter().map(|row| row.sk_commitment))
                    .chain(rows.iter().map(|row| row.key_bundle))
                    .chain([commitment])
                    .collect();
                DkgWorkResult::KeyAggregated(AggregatedKey {
                    public_key,
                    commitment,
                    proof: ZkProof {
                        public_inputs,
                        ..self.proof()
                    },
                })
            }
            Work::Decryption(_) => unreachable!("decryption jobs run in `decrypt`"),
            Work::Accusation(AccusationWork::Verify { proof_type, proof }) => {
                return WorkResult::Accusation(AccusationWorkResult::Verified {
                    proof_type: *proof_type,
                    proof: proof.clone(),
                    fails: proof.public_inputs == [FAILS],
                    data_hash: data_hash(proof),
                })
            }
            Work::Dkg(DkgWork::FoldRoster { first, .. }) => DkgWorkResult::RosterFolded {
                first: *first,
                accumulator: self.proof(),
            },
            Work::Dkg(DkgWork::AggregateKey { pk_shares, .. }) => {
                let shares: Vec<B256> = pk_shares.iter().map(|share| share.hash).collect();
                let (public_key, commitment) = committee_key(&shares);
                DkgWorkResult::KeyAggregated(AggregatedKey {
                    public_key,
                    commitment,
                    proof: self.proof(),
                })
            }
        };
        WorkResult::Dkg(result)
    }

    /// Mock decryption: a share's C6 binds its plan, and the plaintext follows from the ciphertext
    /// alone, so every aggregator gets the same one. A synchronized ciphertext checks out under
    /// the commitment the mock chain publishes for it.
    fn decrypt(&mut self, node: usize, work: &DecryptionWork) -> WorkResult {
        let result = match work {
            DecryptionWork::CheckCiphertext {
                ciphertext,
                commitment,
            } => DecryptionWorkResult::CiphertextChecked {
                c0_commitment: (*commitment == ciphertext_commitment(ciphertext))
                    .then(|| keccak256(commitment)),
            },
            DecryptionWork::MakeShares {
                key,
                ciphertext,
                plan,
            } => DecryptionWorkResult::SharesMade(DecryptionShares {
                shares: vec![blob(keccak256([key.hash, ciphertext.hash].concat()))],
                c6: vec![ZkProof {
                    public_inputs: vec![match self.failing_shares == Some(node) {
                        true => FAILS,
                        false => bound(plan),
                    }],
                    ..self.proof()
                }],
            }),
            DecryptionWork::CheckShares {
                member,
                plan,
                message,
                ..
            } => {
                let failing = message
                    .c6
                    .iter()
                    .find(|signed| signed.proof.public_inputs == [FAILS]);
                let one = match plan {
                    Plan::SecretShared { .. } => true,
                    Plan::Synchronized(_) => message.shares.len() == 1 && message.c6.len() == 1,
                };
                DecryptionWorkResult::SharesChecked {
                    member: *member,
                    // A synchronized check accuses no one: the owner's share is left out.
                    verdict: match (failing, plan) {
                        (Some(_), Plan::Synchronized(_)) => Verdict::Invalid,
                        (Some(signed), Plan::SecretShared { .. }) => Verdict::Fails(fault(
                            ProofType::C6ThresholdShareDecryption,
                            &signed.proof,
                        )),
                        (None, _) => verdict(
                            one && message
                                .c6
                                .iter()
                                .all(|signed| signed.proof.public_inputs == [bound(plan)]),
                        ),
                    },
                }
            }
            DecryptionWork::AggregatePlaintext { ciphertext, .. } => {
                DecryptionWorkResult::PlaintextMade(PlaintextPublication {
                    plaintext: blob(keccak256(ciphertext.hash)),
                    proof: self.proof(),
                })
            }
        };
        WorkResult::Decryption(result)
    }

    fn hash(&mut self) -> B256 {
        B256::from(self.rng.random::<[u8; 32]>())
    }

    fn proof(&mut self) -> ZkProof {
        ZkProof {
            data: blob(self.hash()),
            public_inputs: vec![self.hash()],
        }
    }
}

fn sealed(hash: B256) -> SealedRef {
    SealedRef { hash, len: 1_000 }
}

fn blob(hash: B256) -> BlobRef {
    BlobRef { hash, len: 1_000 }
}

/// The commitment the mock chain publishes for a ciphertext.
fn ciphertext_commitment(ciphertext: &BlobRef) -> B256 {
    keccak256([b"commitment".as_slice(), ciphertext.hash.as_slice()].concat())
}

/// What a mock C6 binds: the domain of a secret-shared plan, and the domain, ciphertext, and
/// authority's binding of a synchronized one.
fn bound(plan: &Plan) -> B256 {
    match plan {
        Plan::SecretShared { domain } => *domain,
        Plan::Synchronized(plan) => keccak256(words([
            &plan.domain,
            &plan.ciphertext_commitment,
            &plan.c0_commitment,
            &plan.authority.setup_binding,
        ])),
    }
}

/// What a mock C4 proof commits to: the roster dealers' C2 statements, in roster order.
fn c2_commitment(c2: &BTreeMap<Address, DealerC2>) -> B256 {
    let statements = c2.values().flat_map(|c2| {
        let c2b = c2.c2b.iter().flat_map(|c2b| &c2b.public_inputs);
        c2.c2a.public_inputs.iter().chain(c2b)
    });
    keccak256(words(statements))
}

fn words<'a>(words: impl IntoIterator<Item = &'a B256>) -> Vec<u8> {
    words.into_iter().flat_map(|word| word.0).collect()
}

/// The mock committee key of the roster's public-key shares, and its commitment.
fn committee_key(shares: &[B256]) -> (BlobRef, B256) {
    let public_key = blob(keccak256(words(shares)));
    (public_key, keccak256(public_key.hash))
}

/// What a mock dealer join states: the dealer's public-key share, for its slot.
fn dealer_join(pk_share: B256, dealer: Address) -> B256 {
    keccak256([pk_share.as_slice(), dealer.as_slice()].concat())
}

/// What a mock recipient join states of the setup it shares with the roster, for its member.
fn shared_setup(setup: &Setup, member: Address) -> B256 {
    let keys = words(&setup.threshold_keys);
    keccak256(
        [
            keys.as_slice(),
            setup.dealer_batch.as_slice(),
            member.as_slice(),
        ]
        .concat(),
    )
}

fn verdict(valid: bool) -> Verdict {
    match valid {
        true => Verdict::Valid,
        false => Verdict::Invalid,
    }
}

/// A mock proof's evidence hash: mock jobs hold no proof bytes, so its blob's hash stands in.
pub(crate) fn data_hash(proof: &ZkProof) -> B256 {
    keccak256(proof.data.hash)
}

fn fault(proof_type: ProofType, proof: &ZkProof) -> Fault {
    Fault {
        proof_type,
        proof: proof.clone(),
        data_hash: data_hash(proof),
    }
}
