// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! The proofs of the node's work: circuits proved with `bb`, which the deployed verifiers and
//! peers check, or placeholders, which only the mock verifiers of a test deployment accept.

use crate::{trbfv, Attempt, Blobs, JobError, Jobs};
use alloy_primitives::{keccak256, B256};
use e3_committee::CiphernodesCommitteeSize;
use e3_fhe_params::BfvProfile;
use e3_protocol::{
    accusation::{disputed_proof, Fault, Verdict},
    decryption::DecryptionWork,
    dkg::DkgWork,
    node::{CryptoParams, Job, Protocol, Work},
    proof::{ProofType, ZkProof},
    E3Id,
};
use e3_utils::utility_types::ArcBytes;
use e3_zk_config::{CircuitName, CircuitVariant};
use e3_zk_prover::{
    synchronized, Cancel, DecryptedSharesAggregationCircuit, DkgShareDecryptionCircuit,
    PkAggregationCircuit, PkCircuit, PkGenerationCircuit, Proof, Provable, ShareComputationCircuit,
    ShareEncryptionCircuit, ThresholdShareDecryptionCircuit, ZkError, ZkProver,
};
use num_bigint::BigInt;
use rayon::{prelude::*, ThreadPool, ThreadPoolBuilder};
use std::{collections::BTreeSet, fmt::Display, fs, io};

pub enum Proofs {
    /// Proofs only the mock verifiers of a test deployment accept.
    #[cfg(any(test, feature = "testing"))]
    Placeholder,
    Circuits(Box<Circuits>),
}

/// What the node's proofs may use.
#[derive(Clone, Copy, Debug)]
pub struct ProofLimits {
    /// Proofs at once: each place holds one prover's memory.
    pub places: usize,
    /// Threads each place's `bb` may use.
    pub threads: usize,
    /// Bytes all proofs together may hold, where the machine's limit is known.
    pub memory: Option<u64>,
}

/// What a proving job holds of the node's proof places while it runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hold {
    Place,
    /// Every place: the job makes a proof larger than a place, so it runs alone.
    Pool,
}

/// Small proofs that share one place in the proof pool. The C3 encryption proofs are small:
/// four at once, each `bb` on a quarter of the place's threads, prove faster than one at a time on
/// all of them, in no more memory than one proof of a place. A place with fewer threads holds one
/// for each of them.
const SMALL_PROOFS_AT_ONCE: usize = 4;

/// The memory of the one proof larger than a place: a secure-8192 public-key aggregation (C5) of a
/// Medium committee. Its `bb prove` peaked at 14.3 GiB on Linux, and its retry, which saves memory
/// elsewhere, at 15.3 GiB.
const LARGE_PROOF_BYTES: u64 = 16 << 30;

/// Fewest threads for that proof's `bb`: bb 6.0.0 aborts on an allocator assertion with four
/// threads or fewer on that circuit. On fewer cores `bb` time-slices, slower but correct.
const LARGE_PROOF_THREADS: usize = 8;

/// Threads for the `bb` of a proof larger than a place, which runs alone: every place's, and never
/// fewer than it needs.
fn large_threads(places: usize, threads: usize) -> usize {
    LARGE_PROOF_THREADS.max(threads * places)
}

/// Whether a proof of `circuit` for `params` is larger than a place.
fn is_large(params: &CryptoParams, circuit: CircuitName) -> bool {
    let profile = trbfv::profile(params).ok();
    match circuit {
        CircuitName::PkAggregation => {
            params.committee_size == CiphernodesCommitteeSize::Medium
                && profile == Some(BfvProfile::SsSecure8192)
        }
        // Unmeasured on the machines nodes run on, so each runs alone.
        CircuitName::ThresholdShareDecryption | CircuitName::DecryptionAggregator => {
            profile == Some(BfvProfile::SyncDecX3Secure8192)
        }
        _ => false,
    }
}

/// The variant each circuit is proved in, and so verified in: C5 and C7 for the aggregation
/// circuits that verify them inside, every other circuit for its peers and the folds.
pub(crate) fn variant(circuit: CircuitName) -> CircuitVariant {
    match circuit {
        CircuitName::PkAggregation | CircuitName::DecryptedSharesAggregation => {
            CircuitVariant::Default
        }
        _ => CircuitVariant::Recursive,
    }
}

/// The compiled circuits and `bb`. A proof and its witness can hold gigabytes under the secure
/// parameters, so proofs run on their own pool, one thread for each place: a place runs one proof
/// or a group of small ones, and a thread runs one `bb` at a time. A proof larger than a place
/// runs alone, as its job holds the whole pool ([`Hold::Pool`]).
pub struct Circuits {
    /// The prover of a proof of a place, with the place's threads.
    prover: ZkProver,
    /// The prover of a small proof, with its share of a place's threads.
    small: ZkProver,
    /// The prover of a proof larger than a place, with every place's threads.
    large: ZkProver,
    /// Small proofs a place holds.
    width: usize,
    memory: Option<u64>,
    pool: ThreadPool,
    /// Each place's small proofs run on its own pool, a thread each, so their witnesses' parallel
    /// work stays within the place's threads.
    small_pools: Vec<ThreadPool>,
}

impl Circuits {
    pub fn new(prover: ZkProver, limits: ProofLimits) -> Result<Self, JobError> {
        let (places, threads) = (limits.places.max(1), limits.threads.max(1));
        let width = SMALL_PROOFS_AT_ONCE.min(threads);
        let pool = |threads: usize, name: &'static str| {
            ThreadPoolBuilder::new()
                .num_threads(threads)
                .thread_name(move |index| format!("{name}-{index}"))
                .build()
                .map_err(JobError::crypto)
        };
        Ok(Self {
            small: prover.with_threads(threads / width),
            large: prover.with_threads(large_threads(places, threads)),
            prover: prover.with_threads(threads),
            width,
            memory: limits.memory,
            pool: pool(places, "proof")?,
            small_pools: (0..places)
                .map(|_| pool(width, "small-proof"))
                .collect::<Result<_, _>>()?,
        })
    }

    /// The circuits as one attempt at a job uses them: it stops with the attempt's token, and
    /// after a failed attempt `bb` trades speed for a smaller memory peak.
    pub(crate) fn for_attempt<'a>(&'a self, attempt: &'a Attempt) -> Prover<'a> {
        let for_attempt = |prover: &ZkProver| {
            let zk = prover.with_cancel(attempt.cancel.clone());
            match attempt.number {
                0 => zk,
                _ => zk.with_slow_low_memory(),
            }
        };
        Prover {
            circuits: self,
            zk: for_attempt(&self.prover),
            small: for_attempt(&self.small),
            large: for_attempt(&self.large),
            cancel: &attempt.cancel,
        }
    }

    /// What `job` holds of the proof places while it runs. A job whose proof is larger than a
    /// place is unfit where the memory cannot hold that proof, or where the machine's memory is not
    /// known, so another aggregator takes the work over.
    pub(crate) fn hold(&self, job: &Job) -> Result<Hold, JobError> {
        let circuit = match job.work {
            Work::Dkg(DkgWork::AggregateKey { .. }) => Some(CircuitName::PkAggregation),
            Work::Decryption(DecryptionWork::MakeShares { .. }) => {
                Some(CircuitName::ThresholdShareDecryption)
            }
            Work::Decryption(DecryptionWork::AggregatePlaintext { .. }) => {
                Some(CircuitName::DecryptionAggregator)
            }
            _ => None,
        };
        let large = circuit.filter(|circuit| is_large(&job.params, *circuit));
        match (large, self.memory) {
            (None, _) => Ok(Hold::Place),
            (Some(_), Some(memory)) if memory >= LARGE_PROOF_BYTES => Ok(Hold::Pool),
            (Some(circuit), memory) => Err(JobError::Unfit(format!(
                "its {} proof needs {} GiB, and this machine has {} for proofs",
                circuit,
                LARGE_PROOF_BYTES >> 30,
                memory.map_or("an unknown amount".into(), |memory| format!(
                    "{} GiB",
                    memory >> 30
                )),
            ))),
        }
    }

    pub(crate) fn close(&self, e3: E3Id) -> io::Result<()> {
        match fs::remove_dir_all(self.prover.work_dir().join(directory(e3))) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        }
    }
}

/// One attempt's view of the circuits.
pub(crate) struct Prover<'a> {
    circuits: &'a Circuits,
    zk: ZkProver,
    small: ZkProver,
    large: ZkProver,
    cancel: &'a Cancel,
}

impl Prover<'_> {
    fn stop_if_cancelled(&self) -> Result<(), JobError> {
        match self.cancel.is_cancelled() {
            true => Err(JobError::Cancelled),
            false => Ok(()),
        }
    }

    /// An error of cancelled work says so, whatever failed first.
    fn outcome<T>(&self, result: Result<T, impl Display>) -> Result<T, JobError> {
        self.stop_if_cancelled()?;
        result.map_err(JobError::crypto)
    }

    /// Runs `prove`, which proves `circuit` for `params`, on the proof pool once one of its
    /// places is free. A proof larger than a place runs alone, as its job holds every place
    /// ([`Circuits::hold`]).
    pub(crate) fn proving<T: Send, E: Display + Send>(
        &self,
        params: &CryptoParams,
        circuit: CircuitName,
        prove: impl FnOnce(&ZkProver) -> Result<T, E> + Send,
    ) -> Result<T, JobError> {
        self.stop_if_cancelled()?;
        let zk = match is_large(params, circuit) {
            false => &self.zk,
            true => &self.large,
        };
        self.circuits.pool.install(|| {
            self.stop_if_cancelled()?;
            self.outcome(prove(zk))
        })
    }

    /// Runs the `small` proofs together on one place in the proof pool, once one is free: at most
    /// as many as a place holds.
    pub(crate) fn proving_small<T: Send>(
        &self,
        small: Vec<impl FnOnce(&ZkProver) -> Result<T, JobError> + Send>,
    ) -> Result<Vec<T>, JobError> {
        assert!(
            small.len() <= self.circuits.width,
            "more small proofs than a place holds"
        );
        self.stop_if_cancelled()?;
        self.circuits.pool.install(|| {
            self.stop_if_cancelled()?;
            // The place is held while a thread per proof waits for it on the place's small pool,
            // where its witness and its own `bb` run.
            let place = rayon::current_thread_index().unwrap_or_default();
            let small_pool = &self.circuits.small_pools[place];
            let results: Vec<Result<T, JobError>> = std::thread::scope(|scope| {
                let running: Vec<_> = small
                    .into_iter()
                    .map(|prove| scope.spawn(|| small_pool.install(|| prove(&self.small))))
                    .collect();
                running
                    .into_iter()
                    .map(|proof| {
                        proof
                            .join()
                            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
                    })
                    .collect()
            });
            self.stop_if_cancelled()?;
            results.into_iter().collect()
        })
    }

    /// Runs `check`, which verifies proofs whose statements the prover module checks.
    pub(crate) fn checking<T, E: Display>(
        &self,
        check: impl FnOnce(&ZkProver) -> Result<T, E>,
    ) -> Result<T, JobError> {
        self.stop_if_cancelled()?;
        self.outcome(check(&self.zk))
    }

    /// Small proofs a place holds.
    pub(crate) fn width(&self) -> usize {
        self.circuits.width
    }

    /// Verify `proof` as its circuit under `protocol` does: a secret-shared chained proof also
    /// checks the keys of its chunks, which the proof itself only carries as a hash. The
    /// synchronized C1, C2 and C4 are circuits of their own, without chunks.
    fn verify(
        &self,
        protocol: Protocol,
        proof_type: ProofType,
        proof: &Proof,
        work: &str,
        artifacts: &str,
    ) -> Result<bool, JobError> {
        self.stop_if_cancelled()?;
        let (zk, variant) = (&self.zk, variant(circuit(proof_type)));
        let valid = match (protocol, proof_type) {
            (Protocol::Synchronized, ProofType::C1PkGeneration) => {
                synchronized::PkGenerationCircuit
                    .verify_with_variant(zk, proof, work, 0, variant, artifacts)
            }
            (Protocol::Synchronized, ProofType::C2aSkShareComputation) => {
                synchronized::ShareComputationCircuit
                    .verify_with_variant(zk, proof, work, 0, variant, artifacts)
            }
            (Protocol::Synchronized, ProofType::C4aSkShareDecryption) => {
                synchronized::ShareDecryptionCircuit
                    .verify_with_variant(zk, proof, work, 0, variant, artifacts)
            }
            (_, proof_type) => self.verify_secret_shared(proof_type, proof, work, artifacts),
        };
        self.outcome(valid)
    }

    /// Verify `proof` as its circuit of the secret-shared protocol does; the circuits the two
    /// protocols share are the same.
    fn verify_secret_shared(
        &self,
        proof_type: ProofType,
        proof: &Proof,
        work: &str,
        artifacts: &str,
    ) -> Result<bool, ZkError> {
        let (zk, variant) = (&self.zk, variant(circuit(proof_type)));
        match proof_type {
            ProofType::C0PkBfv => {
                PkCircuit.verify_with_variant(zk, proof, work, 0, variant, artifacts)
            }
            ProofType::C1PkGeneration => {
                PkGenerationCircuit.verify_with_variant(zk, proof, work, 0, variant, artifacts)
            }
            ProofType::C2aSkShareComputation | ProofType::C2bESmShareComputation => {
                ShareComputationCircuit.verify_with_variant(zk, proof, work, 0, variant, artifacts)
            }
            ProofType::C3aSkShareEncryption | ProofType::C3bESmShareEncryption => {
                ShareEncryptionCircuit.verify_with_variant(zk, proof, work, 0, variant, artifacts)
            }
            ProofType::C4aSkShareDecryption | ProofType::C4bESmShareDecryption => {
                DkgShareDecryptionCircuit
                    .verify_with_variant(zk, proof, work, 0, variant, artifacts)
            }
            ProofType::C5PkAggregation => {
                PkAggregationCircuit.verify_with_variant(zk, proof, work, 0, variant, artifacts)
            }
            ProofType::C6ThresholdShareDecryption => ThresholdShareDecryptionCircuit
                .verify_with_variant(zk, proof, work, 0, variant, artifacts),
            ProofType::C7DecryptedSharesAggregation => DecryptedSharesAggregationCircuit
                .verify_with_variant(zk, proof, work, 0, variant, artifacts),
        }
    }
}

/// A failing proof stays the verdict: `bound` runs only once every proof holds.
fn settle(
    verdict: Verdict,
    bound: impl FnOnce() -> Result<bool, JobError>,
) -> Result<Verdict, JobError> {
    match verdict {
        Verdict::Valid if !bound()? => Ok(Verdict::Invalid),
        verdict => Ok(verdict),
    }
}

/// Each E3's proofs run `bb` in a directory of its own, which goes when the E3's work ends.
fn directory(e3: E3Id) -> String {
    format!("{}-{}", e3.chain_id, e3.number)
}

impl<B: Blobs> Jobs<'_, B> {
    /// The circuits, or none where placeholders stand in.
    pub(crate) fn prover(&self) -> Option<&Prover<'_>> {
        self.prover.as_ref()
    }

    /// Prove `input` with the request's compiled `circuit` and store the proof. `work` names it
    /// among this job's proofs, since every proof runs `bb` in its own directory. A repeated job
    /// has the same inputs (its random ones come from its kept seed), so a proof it finished
    /// before is taken as it is; a release with other circuits does not find it.
    pub(crate) fn prove<C: Provable>(
        &self,
        prover: &Prover<'_>,
        params: &CryptoParams,
        circuit: C,
        config: &C::Config,
        input: &C::Input,
        work: &str,
    ) -> Result<ZkProof, JobError> {
        let artifacts = self.artifacts(params)?;
        self.prove_with(prover, params, circuit.circuit(), work, |zk, directory| {
            circuit.prove(zk, config, input, directory, &artifacts)
        })
    }

    /// Prove `circuit` with `prove`, which takes the prover and the proof's directory, kept as
    /// [`Self::prove`] keeps a proof: for the joins and publications, which take other proofs.
    pub(crate) fn prove_with<E: Display + Send>(
        &self,
        prover: &Prover<'_>,
        params: &CryptoParams,
        circuit: CircuitName,
        work: &str,
        prove: impl FnOnce(&ZkProver, &str) -> Result<Proof, E> + Send,
    ) -> Result<ZkProof, JobError> {
        if let Some(kept) = self.kept_proof(work)? {
            return Ok(kept);
        }
        let directory = self.work(work);
        let proof = prover.proving(params, circuit, |zk| prove(zk, &directory))?;
        self.keep_proof(work, &proof)
    }

    /// Prove a statement of `circuit` for each of `items` as small proofs, which share places in
    /// the proof pool. `work` names an item's proof among the job's, as for [`Self::prove`], and
    /// `input` builds its statement only when it is proved. Each proof is kept as it is made, so
    /// an attempt after a failure makes only the rest.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn prove_small<C: Provable, T: Sync>(
        &self,
        prover: &Prover<'_>,
        params: &CryptoParams,
        circuit: C,
        config: &C::Config,
        items: &[T],
        work: impl Fn(&T) -> String + Sync,
        input: impl Fn(&T) -> Result<C::Input, JobError> + Sync,
    ) -> Result<Vec<ZkProof>, JobError> {
        let artifacts = self.artifacts(params)?;
        let mut proofs = items
            .iter()
            .map(|item| self.kept_proof(&work(item)))
            .collect::<Result<Vec<_>, _>>()?;
        let missing: Vec<usize> = (0..items.len()).filter(|i| proofs[*i].is_none()).collect();
        let made = missing
            .par_chunks(prover.width())
            .map(|place| {
                let small = place
                    .iter()
                    .map(|&i| {
                        let (circuit, input, artifacts) = (&circuit, &input, &artifacts);
                        let name = work(&items[i]);
                        move |zk: &ZkProver| {
                            let statement = input(&items[i])?;
                            let proof = circuit
                                .prove(zk, config, &statement, &self.work(&name), artifacts)
                                .map_err(JobError::crypto)?;
                            Ok((i, self.keep_proof(&name, &proof)?))
                        }
                    })
                    .collect();
                prover.proving_small(small)
            })
            .collect::<Result<Vec<_>, JobError>>()?;
        for (i, proof) in made.into_iter().flatten() {
            proofs[i] = Some(proof);
        }
        Ok(proofs.into_iter().flatten().collect())
    }

    /// The proof a repeated job finished before under the name `work`. A release with other
    /// circuits does not find it.
    fn kept_proof(&self, work: &str) -> Result<Option<ZkProof>, JobError> {
        match self.blobs.kept(&self.proof_key(work))? {
            Some(kept) => Ok(Some(bincode::deserialize(&kept).map_err(JobError::crypto)?)),
            None => Ok(None),
        }
    }

    fn keep_proof(&self, work: &str, proof: &Proof) -> Result<ZkProof, JobError> {
        let proof = store(&self.blobs, proof)?;
        let encoded = bincode::serialize(&proof).map_err(JobError::crypto)?;
        self.blobs.keep(&self.proof_key(work), &encoded)?;
        Ok(proof)
    }

    fn proof_key(&self, work: &str) -> B256 {
        keccak256([self.scope.as_slice(), self.job.as_slice(), work.as_bytes()].concat())
    }

    /// The verdict on proofs a member signed: the first that fails, or valid. A verifier that
    /// cannot run is an error, not a failing proof.
    pub(crate) fn verdict<'a>(
        &self,
        prover: &Prover<'_>,
        params: &CryptoParams,
        proofs: impl IntoIterator<Item = (ProofType, &'a ZkProof)>,
    ) -> Result<Verdict, JobError> {
        let artifacts = self.artifacts(params)?;
        // A message can repeat one proof to make the node verify it many times.
        let mut seen = BTreeSet::new();
        for (proof_type, proof) in proofs {
            if !seen.insert((proof_type, proof)) {
                continue;
            }
            let loaded = load(&self.blobs, proof, circuit(proof_type))?;
            let work = self.work("verify");
            let valid = prover.verify(params.protocol, proof_type, &loaded, &work, &artifacts)?;
            if !valid {
                return Ok(Verdict::Fails(Fault {
                    proof_type,
                    proof: proof.clone(),
                    data_hash: self.data_hash(proof)?,
                }));
            }
        }
        Ok(Verdict::Valid)
    }

    /// The verdict on a member's message: a signed proof that fails is an accusation whatever
    /// else is wrong with the message, and only once every proof holds does `bound` say whether
    /// they are about this message's bytes.
    pub(crate) fn checked<'a>(
        &self,
        prover: &Prover<'_>,
        params: &CryptoParams,
        proofs: impl IntoIterator<Item = (ProofType, &'a ZkProof)>,
        bound: impl FnOnce() -> Result<bool, JobError>,
    ) -> Result<Verdict, JobError> {
        settle(self.verdict(prover, params, proofs)?, bound)
    }

    /// The hash of the evidence that a slash of `proof` carries, which votes sign.
    pub(crate) fn data_hash(&self, proof: &ZkProof) -> Result<B256, JobError> {
        let bytes = self.blobs.get(&proof.data)?;
        Ok(keccak256(disputed_proof(&bytes, &proof.public_inputs)))
    }

    /// The directory of the request's compiled circuits.
    pub(crate) fn artifacts(&self, params: &CryptoParams) -> Result<String, JobError> {
        let profile = trbfv::profile(params)?;
        Ok(profile.artifacts_dir_for_committee(params.committee_size)?)
    }

    pub(crate) fn work(&self, name: &str) -> String {
        format!("{}/{name}", directory(self.e3))
    }
}

/// The circuit that proves `proof_type`'s statement.
pub(crate) fn circuit(proof_type: ProofType) -> CircuitName {
    match proof_type {
        ProofType::C0PkBfv => CircuitName::PkBfv,
        ProofType::C1PkGeneration => CircuitName::PkGeneration,
        ProofType::C2aSkShareComputation => CircuitName::SkShareComputation,
        ProofType::C2bESmShareComputation => CircuitName::ESmShareComputation,
        ProofType::C3aSkShareEncryption | ProofType::C3bESmShareEncryption => {
            CircuitName::ShareEncryption
        }
        ProofType::C4aSkShareDecryption | ProofType::C4bESmShareDecryption => {
            CircuitName::DkgShareDecryption
        }
        ProofType::C5PkAggregation => CircuitName::PkAggregation,
        ProofType::C6ThresholdShareDecryption => CircuitName::ThresholdShareDecryption,
        ProofType::C7DecryptedSharesAggregation => CircuitName::DecryptedSharesAggregation,
    }
}

/// The proof's bytes go to the blob store; its public signals, field elements of 32 bytes each,
/// become its public inputs.
pub(crate) fn store(blobs: &impl Blobs, proof: &Proof) -> Result<ZkProof, JobError> {
    let signals = &proof.public_signals[..];
    if !signals.len().is_multiple_of(32) {
        return Err(JobError::crypto(
            "public signals are not whole field elements",
        ));
    }
    Ok(ZkProof {
        data: blobs.put(&proof.data[..])?,
        public_inputs: signals.chunks(32).map(B256::from_slice).collect(),
    })
}

/// The public field `name` of a proof of `circuit`: one of its outputs, or of its leading inputs.
pub(crate) fn field(proof: &ZkProof, circuit: CircuitName, name: &str) -> Option<B256> {
    let signals: Vec<u8> = proof
        .public_inputs
        .iter()
        .flat_map(|input| input.0)
        .collect();
    let field = circuit
        .output_layout()
        .extract_field(&signals, name)
        .or_else(|| circuit.input_layout().extract_field(&signals, name))?;
    Some(B256::from_slice(field))
}

/// A commitment as a proof carries it: one field element, 32 big-endian bytes.
pub(crate) fn word(commitment: &BigInt) -> Option<B256> {
    let (_, bytes) = commitment.to_bytes_be();
    (bytes.len() <= 32).then(|| B256::left_padding_from(&bytes))
}

/// A stored proof of `circuit`, as the prover takes it.
pub(crate) fn load(
    blobs: &impl Blobs,
    proof: &ZkProof,
    circuit: CircuitName,
) -> Result<Proof, JobError> {
    let signals: Vec<u8> = proof
        .public_inputs
        .iter()
        .flat_map(|input| input.0)
        .collect();
    let data = ArcBytes::from_bytes(&blobs.get(&proof.data)?);
    Ok(Proof::new(circuit, data, ArcBytes::from_bytes(&signals)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::B256;
    use e3_protocol::BlobRef;

    fn failing() -> Verdict {
        Verdict::Fails(Fault {
            proof_type: ProofType::C4aSkShareDecryption,
            proof: ZkProof {
                data: BlobRef::of(b"proof"),
                public_inputs: Vec::new(),
            },
            data_hash: B256::ZERO,
        })
    }

    /// bb 6.0.0 aborts the large proof with four threads or fewer, so it gets eight even where the
    /// places have fewer, and every place's threads where they have more.
    #[test]
    fn a_proof_larger_than_a_place_never_runs_on_too_few_threads() {
        assert_eq!(large_threads(1, 1), 8);
        assert_eq!(large_threads(2, 3), 8);
        assert_eq!(large_threads(2, 8), 16);
    }

    /// A signed proof that fails must reach accusation even if the message's bytes are wrong too.
    #[test]
    fn a_failing_proof_is_the_verdict_whatever_the_bytes_say() {
        let bound = || panic!("the bytes are compared only once every proof holds");
        assert_eq!(settle(failing(), bound).unwrap(), failing());
    }

    #[test]
    fn proofs_that_hold_for_other_bytes_make_the_message_invalid() {
        assert_eq!(
            settle(Verdict::Valid, || Ok(false)).unwrap(),
            Verdict::Invalid
        );
        assert_eq!(settle(Verdict::Valid, || Ok(true)).unwrap(), Verdict::Valid);
    }
}
