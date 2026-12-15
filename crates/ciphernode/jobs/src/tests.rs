// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! A Minimum committee through every job with real threshold-BFV math: keys, shares, decryption
//! keys, the committee key, encryption, decryption shares, and the plaintext.

use crate::{
    trbfv, Attempt, BlobStore, Blobs, JobError, JobLimits, JobRunner, MemoryBlobs, Proofs,
};
use alloy_primitives::{Address, B256, U256};
use e3_committee::CiphernodesCommitteeSize;
use e3_crypto::Cipher;
use e3_fhe_params::BfvProfile;
use e3_protocol::proof::ProofType;
use e3_protocol::{
    accusation::Verdict,
    decryption::{DecryptionWork, DecryptionWorkResult, Plan, SharesMessage as DecryptionShares},
    dkg::{DkgWork, DkgWorkResult, OwnKey, OwnShares, SharesMessage},
    node::{CryptoParams, Job, Protocol, Work, WorkResult},
    proof::SignedProof,
    BlobRef, E3Id,
};
use e3_zk_config::CircuitName;
use std::{collections::BTreeMap, fs, path::Path};

fn params() -> CryptoParams {
    trbfv::testing::params(BfvProfile::SsInsecure64)
}

const E3: E3Id = E3Id {
    chain_id: 1,
    number: U256::ZERO,
};

fn job(work: Work) -> Job {
    Job {
        e3: E3,
        params: params(),
        binding: None,
        work,
    }
}

fn dkg(runner: &JobRunner<MemoryBlobs>, work: DkgWork) -> DkgWorkResult {
    match runner
        .run(&job(Work::Dkg(work)), &Attempt::default())
        .unwrap()
    {
        WorkResult::Dkg(result) => result,
        other => panic!("a DKG result, got {other:?}"),
    }
}

fn decryption(runner: &JobRunner<MemoryBlobs>, work: DecryptionWork) -> DecryptionWorkResult {
    match runner
        .run(&job(Work::Decryption(work)), &Attempt::default())
        .unwrap()
    {
        WorkResult::Decryption(result) => result,
        other => panic!("a decryption result, got {other:?}"),
    }
}

fn unsigned(proof: e3_protocol::proof::ZkProof) -> SignedProof {
    SignedProof {
        proof,
        signature: Default::default(),
    }
}

/// Tests share one store between nodes, as a network would carry their blobs.
fn runner(blobs: MemoryBlobs, cipher: Cipher, node: u8) -> JobRunner<MemoryBlobs> {
    let limits = JobLimits {
        threads: 2,
        scope: B256::repeat_byte(node),
    };
    JobRunner::new(
        blobs,
        cipher,
        Proofs::Placeholder,
        limits,
        crate::crypto_configs(),
    )
    .unwrap()
}

/// A node whose `bb` rejects every proof, over circuits that hold C1's key only.
fn rejecting(blobs: MemoryBlobs, cipher: Cipher, dir: &Path) -> JobRunner<MemoryBlobs> {
    use e3_zk_prover::{BBPath, ZkBackend, ZkProver};
    use std::os::unix::fs::PermissionsExt as _;
    let bb = dir.join("bb");
    fs::write(
        &bb,
        "#!/bin/sh\necho 'Proof verification failed' >&2\nexit 1\n",
    )
    .unwrap();
    fs::set_permissions(&bb, fs::Permissions::from_mode(0o755)).unwrap();
    let backend = ZkBackend::new(BBPath::Custom(bb), dir.join("circuits"), dir.join("work"));
    let zk = ZkProver::new(&backend);
    let (params, c1) = (params(), CircuitName::PkGeneration);
    let artifacts = trbfv::profile(&params)
        .unwrap()
        .artifacts_dir_for_committee(params.committee_size)
        .unwrap();
    let keys = zk
        .circuits_dir(crate::proofs::variant(c1), &artifacts)
        .join(c1.dir_path());
    fs::create_dir_all(&keys).unwrap();
    fs::write(keys.join(format!("{}.vk", c1.as_str())), b"key").unwrap();
    let limits = crate::ProofLimits {
        places: 1,
        threads: 1,
        memory: None,
    };
    JobRunner::new(
        blobs,
        cipher,
        Proofs::Circuits(Box::new(crate::Circuits::new(zk, limits).unwrap())),
        JobLimits {
            threads: 2,
            scope: B256::repeat_byte(0xbb),
        },
        crate::crypto_configs(),
    )
    .unwrap()
}

/// A job that runs again after a restart must use the inputs it drew before: its finished proofs
/// are only valid for those.
#[tokio::test]
async fn a_repeated_job_has_the_same_random_inputs() {
    let cipher = Cipher::from_password("node").await.unwrap();
    let runner = runner(MemoryBlobs::default(), cipher, 1);
    let key = || match dkg(&runner, DkgWork::MakeEncryptionKey) {
        DkgWorkResult::EncryptionKeyMade(own) => own,
        other => panic!("{other:?}"),
    };
    let (first, second) = (key(), key());
    assert_eq!(first.public, second.public);
    assert_eq!(first.proof, second.proof);

    let member = Address::repeat_byte(1);
    let committee = vec![member, Address::repeat_byte(2), Address::repeat_byte(3)];
    let keys = BTreeMap::from([(committee[1], first.public), (committee[2], first.public)]);
    let shares = || {
        let work = DkgWork::MakeShares {
            dealer: member,
            committee: committee.clone(),
            own_key: first.public,
            keys: keys.clone(),
        };
        match dkg(&runner, work) {
            DkgWorkResult::SharesMade(made) => made,
            other => panic!("{other:?}"),
        }
    };
    let (first, second) = (shares(), shares());
    assert_eq!(first.pk_share, second.pk_share);
    assert_eq!(first.c1, second.c1);
    assert_eq!(first.recipients, second.recipients);
}

/// The seed comes from the operating system: two nodes never draw the same key.
#[tokio::test]
async fn nodes_draw_different_keys() {
    let cipher = || Cipher::from_password("node");
    let (one, other) = (
        runner(MemoryBlobs::default(), cipher().await.unwrap(), 1),
        runner(MemoryBlobs::default(), cipher().await.unwrap(), 1),
    );
    let key = |runner: &JobRunner<MemoryBlobs>| match dkg(runner, DkgWork::MakeEncryptionKey) {
        DkgWorkResult::EncryptionKeyMade(own) => own.public,
        other => panic!("{other:?}"),
    };
    assert_ne!(key(&one), key(&other));
}

#[tokio::test]
async fn a_cancelled_job_does_not_run() {
    let cipher = Cipher::from_password("node").await.unwrap();
    let runner = runner(MemoryBlobs::default(), cipher, 1);
    let attempt = Attempt::default();
    attempt.cancel.cancel();
    let result = runner.run(&job(Work::Dkg(DkgWork::MakeEncryptionKey)), &attempt);
    assert!(matches!(result, Err(JobError::Cancelled)));
}

/// A job asks whether it is still owed on the pool worker that would run it, right before its
/// work: whatever it waited for, a place or a worker, the time it reads is the time it would begin.
/// One no longer owed does not begin. Its work here fails at once if it begins, so only an answer
/// before the work is `NotOwed`.
#[tokio::test]
async fn a_job_no_longer_owed_when_its_worker_takes_it_does_not_begin() {
    use std::sync::{Arc, Mutex};
    let cipher = Cipher::from_password("node").await.unwrap();
    let limits = JobLimits {
        threads: 1,
        scope: B256::repeat_byte(1),
    };
    let runner = JobRunner::new(
        MemoryBlobs::default(),
        cipher,
        Proofs::Placeholder,
        limits,
        crate::crypto_configs(),
    )
    .unwrap();
    let job = job(Work::Dkg(DkgWork::MakeShares {
        dealer: Address::repeat_byte(9),
        committee: Vec::new(),
        own_key: BlobRef {
            hash: B256::repeat_byte(7),
            len: 1,
        },
        keys: BTreeMap::new(),
    }));
    let begun = runner.run(&job, &Attempt::default());
    assert!(
        matches!(&begun, Err(error) if !matches!(error, JobError::NotOwed)),
        "{begun:?}"
    );
    let asked = Arc::new(Mutex::new(Vec::new()));
    let attempt = Attempt {
        owed: crate::Owed::new({
            let asked = asked.clone();
            move || {
                asked
                    .lock()
                    .unwrap()
                    .push(rayon::current_thread_index().is_some());
                false
            }
        }),
        ..Attempt::default()
    };
    let result = runner.run(&job, &attempt);
    assert!(matches!(result, Err(JobError::NotOwed)), "{result:?}");
    assert_eq!(*asked.lock().unwrap(), [true], "asked once, on the worker");
}

#[tokio::test]
async fn a_committee_s_jobs_decrypt_what_its_key_encrypts() {
    let blobs = MemoryBlobs::default();
    let mut members: Vec<Address> = (1..=3).map(Address::repeat_byte).collect();
    members.sort();
    let mut runners = Vec::new();
    for member in &members {
        let cipher = Cipher::from_password(&format!("node {member}"))
            .await
            .unwrap();
        runners.push(runner(blobs.clone(), cipher, member.0[0]));
    }

    let keys: Vec<OwnKey> = runners
        .iter()
        .map(|runner| match dkg(runner, DkgWork::MakeEncryptionKey) {
            DkgWorkResult::EncryptionKeyMade(own) => own,
            other => panic!("{other:?}"),
        })
        .collect();
    for (runner, key) in runners.iter().zip(&keys) {
        let checked = dkg(
            runner,
            DkgWork::CheckEncryptionKey {
                sender: members[0],
                key: keys[0].public,
                proof: keys[0].proof.clone(),
            },
        );
        assert_eq!(
            checked,
            DkgWorkResult::EncryptionKeyChecked {
                sender: members[0],
                verdict: Verdict::Valid
            }
        );
        let _ = key;
    }

    let dealt: Vec<OwnShares> = (0..3)
        .map(|dealer| {
            let others = (0..3)
                .filter(|other| *other != dealer)
                .map(|other| (members[other], keys[other].public))
                .collect();
            match dkg(
                &runners[dealer],
                DkgWork::MakeShares {
                    dealer: members[dealer],
                    committee: members.clone(),
                    own_key: keys[dealer].public,
                    keys: others,
                },
            ) {
                DkgWorkResult::SharesMade(made) => made,
                other => panic!("{other:?}"),
            }
        })
        .collect();
    let message = |dealer: usize, recipient: usize| {
        let shares = &dealt[dealer].recipients[&members[recipient]];
        SharesMessage {
            recipient: members[recipient],
            pk_share: dealt[dealer].pk_share,
            c1: unsigned(dealt[dealer].c1.clone()),
            shares: shares.shares.expect("every member has a key"),
            c2a: unsigned(dealt[dealer].c2a.clone()),
            c2b: dealt[dealer].c2b.clone().map(unsigned),
            c3a: shares.c3a.iter().cloned().map(unsigned).collect(),
            c3b: shares.c3b.iter().cloned().map(unsigned).collect(),
        }
    };
    let check = |runner: &JobRunner<MemoryBlobs>, message: SharesMessage| match dkg(
        runner,
        DkgWork::CheckShares {
            dealer: members[0],
            committee: members.clone(),
            secret: keys[1].secret,
            own_key: keys[1].proof.clone(),
            message: Box::new(message),
        },
    ) {
        DkgWorkResult::SharesChecked { dealer, verdict } if dealer == members[0] => verdict,
        other => panic!("{other:?}"),
    };
    assert_eq!(check(&runners[1], message(0, 1)), Verdict::Valid);
    let swapped = SharesMessage {
        shares: message(0, 2).shares,
        ..message(0, 1)
    };
    assert_eq!(check(&runners[1], swapped), Verdict::Invalid);
    // Every proof holds, but the public-key share is another dealer's: the C1 does not prove it.
    let another_pk_share = SharesMessage {
        pk_share: dealt[2].pk_share,
        ..message(0, 1)
    };
    assert_eq!(check(&runners[1], another_pk_share), Verdict::Invalid);
    // A secret-shared dealing without C2b proves no smudging noise.
    let without_c2b = || SharesMessage {
        c2b: None,
        ..message(0, 1)
    };
    assert_eq!(check(&runners[1], without_c2b()), Verdict::Invalid);
    // A signed C1 that fails accuses its dealer, though C2b is missing too.
    let dir = tempfile::tempdir().unwrap();
    let cipher = Cipher::from_password(&format!("node {}", members[1]))
        .await
        .unwrap();
    let rejecting = rejecting(blobs.clone(), cipher, dir.path());
    match check(&rejecting, without_c2b()) {
        Verdict::Fails(fault) => assert_eq!(
            (fault.proof_type, fault.proof),
            (ProofType::C1PkGeneration, dealt[0].c1.clone())
        ),
        other => panic!("C1 fails, got {other:?}"),
    }

    // The roster is the first two members; each sums the other's shares and its own.
    let roster = [0, 1];
    let decryption_keys: Vec<e3_protocol::SealedRef> = roster
        .iter()
        .map(|&member| {
            let other = roster
                .iter()
                .copied()
                .find(|other| *other != member)
                .unwrap();
            let shares = BTreeMap::from([(members[other], message(other, member).shares)]);
            match dkg(
                &runners[member],
                DkgWork::MakeDecryptionKey {
                    member: members[member],
                    committee: members.clone(),
                    roster: roster.iter().map(|member| members[*member]).collect(),
                    secret: keys[member].secret,
                    own_share: dealt[member].own_share,
                    shares,
                    c2: BTreeMap::new(),
                },
            ) {
                DkgWorkResult::DecryptionKeyMade(made) => made.key,
                other => panic!("{other:?}"),
            }
        })
        .collect();

    let pk_shares = roster
        .iter()
        .map(|&member| dealt[member].pk_share)
        .collect();
    let key = match dkg(
        &runners[2],
        DkgWork::AggregateKey {
            committee: members.clone(),
            roster: roster.iter().map(|member| members[*member]).collect(),
            pk_shares,
            folds: Vec::new(),
            accumulator: e3_protocol::proof::ZkProof {
                data: BlobRef::of(b"accumulator"),
                public_inputs: Vec::new(),
            },
        },
    ) {
        DkgWorkResult::KeyAggregated(key) => key,
        other => panic!("{other:?}"),
    };

    let message_values = vec![7u64, 11, 13];
    let (ciphertext, _) =
        crate::encrypt(&blobs.of(E3), &params(), &key.public_key, &message_values).unwrap();

    let plan = Plan::SecretShared {
        domain: B256::repeat_byte(0xd0),
    };
    let shares: BTreeMap<Address, DecryptionShares> = roster
        .iter()
        .zip(&decryption_keys)
        .map(|(&member, key)| {
            match decryption(
                &runners[member],
                DecryptionWork::MakeShares {
                    key: *key,
                    ciphertext,
                    plan: plan.clone(),
                },
            ) {
                DecryptionWorkResult::SharesMade(made) => (
                    members[member],
                    DecryptionShares {
                        shares: made.shares,
                        c6: made.c6.into_iter().map(unsigned).collect(),
                    },
                ),
                other => panic!("{other:?}"),
            }
        })
        .collect();
    for (member, message) in &shares {
        let checked = decryption(
            &runners[2],
            DecryptionWork::CheckShares {
                member: *member,
                committee: members.clone(),
                ciphertext,
                plan: plan.clone(),
                anchor: None,
                message: Box::new(message.clone()),
            },
        );
        assert_eq!(
            checked,
            DecryptionWorkResult::SharesChecked {
                member: *member,
                verdict: Verdict::Valid
            }
        );
    }
    let published = match decryption(
        &runners[2],
        DecryptionWork::AggregatePlaintext {
            committee: members.clone(),
            ciphertext,
            plan,
            shares,
        },
    ) {
        DecryptionWorkResult::PlaintextMade(published) => published,
        other => panic!("{other:?}"),
    };
    let decrypted = blobs.of(E3).get(&published.plaintext).unwrap();
    let values: Vec<u64> = decrypted
        .chunks(8)
        .map(|chunk| u64::from_le_bytes(chunk.try_into().unwrap()))
        .collect();
    assert_eq!(values[..3], message_values[..]);
}

#[tokio::test]
async fn a_secret_is_stored_sealed_and_a_key_that_does_not_decode_fails_its_check() {
    let blobs = MemoryBlobs::default();
    let cipher = Cipher::from_password("node").await.unwrap();
    let runner = runner(blobs.clone(), cipher, 1);
    let DkgWorkResult::EncryptionKeyMade(own) = dkg(&runner, DkgWork::MakeEncryptionKey) else {
        panic!("a key");
    };
    let dkg_params = trbfv::dkg_params(&params()).unwrap();
    let stored = blobs.of(E3).get_sealed(&own.secret).unwrap();
    assert!(e3_trbfv::helpers::deserialize_secret_key(&stored, &dkg_params).is_err());
    assert!(e3_trbfv::helpers::deserialize_secret_key(
        &runner
            .jobs(
                &job(Work::Dkg(DkgWork::MakeEncryptionKey)),
                &Attempt::default()
            )
            .unwrap()
            .unseal(&own.secret)
            .unwrap(),
        &dkg_params
    )
    .is_ok());

    let garbage = blobs.of(E3).put(b"not a key").unwrap();
    let proof = crate::placeholder::proof(&blobs.of(E3), ProofType::C0PkBfv, b"not a key").unwrap();
    let checked = dkg(
        &runner,
        DkgWork::CheckEncryptionKey {
            sender: Address::ZERO,
            key: garbage,
            proof,
        },
    );
    assert_eq!(
        checked,
        DkgWorkResult::EncryptionKeyChecked {
            sender: Address::ZERO,
            verdict: Verdict::Invalid
        }
    );
}

fn circuits(places: usize, threads: usize, memory: Option<u64>) -> crate::Circuits {
    use e3_zk_prover::{BBPath, ZkBackend, ZkProver};
    let backend = ZkBackend::new(
        BBPath::Custom("bb".into()),
        "circuits".into(),
        "work".into(),
    );
    let limits = crate::ProofLimits {
        places,
        threads,
        memory,
    };
    crate::Circuits::new(ZkProver::new(&backend), limits).unwrap()
}

fn secure_medium() -> CryptoParams {
    let (profile, size) = (BfvProfile::SsSecure8192, CiphernodesCommitteeSize::Medium);
    CryptoParams {
        param_set: profile.param_set(),
        committee_size: size,
        seed: B256::ZERO,
        config: profile.crypto_config_id(size).unwrap(),
        protocol: Protocol::SecretShared,
    }
}

#[test]
fn a_node_runs_at_most_its_limit_of_proofs_at_once() {
    use std::{
        sync::atomic::{AtomicUsize, Ordering},
        thread,
        time::Duration,
    };

    let circuits = circuits(2, 1, None);
    let attempt = crate::Attempt::default();
    let prover = circuits.for_attempt(&attempt);
    let (running, most) = (AtomicUsize::new(0), AtomicUsize::new(0));
    thread::scope(|scope| {
        for _ in 0..6 {
            scope.spawn(|| {
                prover
                    .proving(&params(), CircuitName::PkBfv, |_| {
                        let now = running.fetch_add(1, Ordering::SeqCst) + 1;
                        most.fetch_max(now, Ordering::SeqCst);
                        thread::sleep(Duration::from_millis(50));
                        running.fetch_sub(1, Ordering::SeqCst);
                        Ok::<_, JobError>(())
                    })
                    .unwrap()
            });
        }
    });
    assert_eq!(most.load(Ordering::SeqCst), 2);
}

/// A place holds four small proofs, or one for each of its threads where it has fewer, so their
/// `bb` runs never take more threads than the place has.
#[test]
fn a_place_holds_no_more_small_proofs_than_its_threads() {
    let attempt = crate::Attempt::default();
    for (threads, width) in [(1, 1), (3, 3), (4, 4), (16, 4)] {
        assert_eq!(
            circuits(1, threads, None).for_attempt(&attempt).width(),
            width
        );
    }
}

/// The secure public-key aggregation of a Medium committee is larger than a place: its job holds
/// every place, and a machine whose memory cannot hold it, or does not know its memory, leaves it
/// to another aggregator.
#[test]
fn a_proof_larger_than_a_place_runs_alone_where_the_memory_holds_it() {
    use crate::Hold;
    use e3_protocol::proof::ZkProof;
    let aggregation = |params: CryptoParams| Job {
        e3: E3,
        params,
        binding: None,
        work: Work::Dkg(DkgWork::AggregateKey {
            committee: Vec::new(),
            roster: Vec::new(),
            pk_shares: Vec::new(),
            folds: Vec::new(),
            accumulator: ZkProof {
                data: BlobRef::of(&[0]),
                public_inputs: Vec::new(),
            },
        }),
    };
    const GIB: u64 = 1 << 30;
    let hold = |memory, params| circuits(1, 1, memory).hold(&aggregation(params));
    assert!(matches!(
        hold(Some(16 * GIB), secure_medium()),
        Ok(Hold::Pool)
    ));
    assert!(matches!(
        hold(Some(15 * GIB), secure_medium()),
        Err(JobError::Unfit(_))
    ));
    assert!(matches!(
        hold(None, secure_medium()),
        Err(JobError::Unfit(_))
    ));
    assert!(matches!(hold(None, params()), Ok(Hold::Place)));
}

/// A dealer's C3 proofs count only when each names this node's key and the row the dealer's C2
/// commits to for this node's slot, one per row.
#[test]
fn c3_proofs_must_name_this_node_s_key_and_its_rows() {
    use e3_protocol::proof::ZkProof;
    let (rows, party) = (2, 1);
    let word = B256::repeat_byte;
    let proof = |inputs: Vec<B256>| ZkProof {
        data: BlobRef::of(&[0]),
        public_inputs: inputs,
    };
    let own_key = proof(vec![word(0xc0)]);
    // C2: the secret's commitment, then three parties' row commitments.
    let c2 = |base: u8| proof((0..1 + 3 * rows as u8).map(|i| word(base + i)).collect());
    let (c2a, c2b) = (c2(0x10), c2(0x40));
    let row = |c2: &ZkProof, party: usize, row: usize| c2.public_inputs[1 + party * rows + row];
    // C3: this key and that message as its inputs, the ciphertext's commitment as its output.
    let c3 = |key: u8, message: B256| unsigned(proof(vec![word(key), message, word(0xee)]));
    let rows_for = |c2: &ZkProof| -> Vec<SignedProof> {
        (0..rows).map(|n| c3(0xc0, row(c2, party, n))).collect()
    };
    let checks = |c3a: Vec<SignedProof>, c3b: Vec<SignedProof>| {
        let message = SharesMessage {
            recipient: Address::repeat_byte(1),
            pk_share: BlobRef::of(&[1]),
            c1: unsigned(proof(Vec::new())),
            shares: BlobRef::of(&[2]),
            c2a: unsigned(c2a.clone()),
            c2b: Some(unsigned(c2b.clone())),
            c3a,
            c3b,
        };
        crate::dkg::c3_names_this_node(&own_key, party, rows, &message)
    };
    assert!(checks(rows_for(&c2a), rows_for(&c2b)));

    let mut another_key = rows_for(&c2a);
    another_key[0] = c3(0xc1, row(&c2a, party, 0));
    assert!(!checks(another_key, rows_for(&c2b)));

    let mut another_slot = rows_for(&c2b);
    another_slot[1] = c3(0xc0, row(&c2b, 0, 1));
    assert!(!checks(rows_for(&c2a), another_slot));

    let mut missing = rows_for(&c2a);
    missing.pop();
    assert!(!checks(missing, rows_for(&c2b)));
}

/// The machine schedules the roster's fold steps and the circuits fix how many slots each takes,
/// so the two rules must agree for every roster size.
#[test]
fn the_machine_folds_the_roster_in_the_steps_the_circuits_take() {
    for slots in 2..=64 {
        let mut filled = 0;
        while filled < slots {
            let step = e3_protocol::dkg::roster_fold_step(filled, slots);
            assert_eq!(
                step,
                e3_zk_prover::nodes_fold_step_len(filled, slots),
                "{filled} of {slots}"
            );
            filled += step;
        }
    }
}
