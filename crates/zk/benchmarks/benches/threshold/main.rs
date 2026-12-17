// SPDX-License-Identifier: LGPL-3.0-only

//! Secure-16384 / Small host work on a fixed, public, single-dealer fixture.
#![deny(unsafe_code)]

#[cfg(feature = "threshold-heap")]
#[allow(unsafe_code)]
mod heap;

use e3_committee::CiphernodesCommitteeSize;
use e3_fhe_params::{smudging_bound_config, BfvPreset};
use e3_polynomial::{CrtPolynomial, Polynomial};
use e3_polynomial_fhe::FromFhePolynomial;
use e3_zk_config::{chunks::c2_chunk_size, dkg::share_encryption, threshold::share_decryption};
use e3_zk_witness::{
    commitments, dkg::share_encryption as c3, encoding::fhe_poly_to_crt_centered,
    threshold::share_decryption as c6,
};
use fhe::bfv::{BfvParameters, Encoding, Plaintext, PublicKey, SecretKey};
use fhe::lbfv::{LBFVPublicKey, LBFVRelinearizationKey};
use fhe::trbfv::{
    AggregatedSmudgingShare, ShamirSecretSharing, ShareManager, SmudgingBoundCalculator,
    SsSmudgingDecryptionConfig, SsSmudgingDecryptor, SsSmudgingNoiseGenerator,
};
use fhe_math::ntt::NttOperator;
use fhe_math::zq::Modulus;
use fhe_traits::{FheDecoder, FheDecrypter, FheEncoder, FheEncrypter};
use ndarray::Array2;
use num_bigint::BigInt;
use rand::{rngs::StdRng, SeedableRng};
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use std::{hint::black_box, sync::Arc};

const PRESET: BfvPreset = BfvPreset::SecureThreshold16384;
const SMALL: CiphernodesCommitteeSize = CiphernodesCommitteeSize::Small;
const IDS: [usize; 10] = [1, 2, 4, 6, 8, 9, 12, 14, 17, 19];

// The first result feeds the checks and later operations. Warm calls include drop.
#[cfg(not(feature = "threshold-heap"))]
fn probe<T>(name: &str, count: usize, mut run: impl FnMut() -> T) -> T {
    use std::time::Instant;
    let start = Instant::now();
    let result = black_box(run());
    let first = start.elapsed().as_secs_f64() * 1000.0;
    let mut times = Vec::with_capacity(count);
    for _ in 0..count {
        let start = Instant::now();
        drop(black_box(run()));
        times.push(start.elapsed().as_nanos());
    }
    if count != 0 {
        let mut sorted = times.clone();
        sorted.sort_unstable();
        let median = sorted[count / 2] as f64 / 1e6;
        println!("{name:20} first {first:11.4} ms   warm {median:11.4} ms   ns {times:?}");
    }
    result
}

#[cfg(feature = "threshold-heap")]
fn probe<T>(name: &str, _: usize, mut run: impl FnMut() -> T) -> T {
    let baseline = heap::begin();
    let result = black_box(run());
    println!("{name:20} {:?}", heap::read(baseline));
    result
}

fn split(params: &Arc<BfvParameters>, sk: &SecretKey) -> [Vec<Array2<u64>>; 2] {
    let mut manager = ShareManager::new(19, 9, params.clone()).unwrap();
    let config = smudging_bound_config(
        PRESET,
        params.clone(),
        19,
        5000,
        3,
        PRESET.lambda().unwrap(),
    )
    .unwrap();
    let generator = SsSmudgingNoiseGenerator::from_bound_calculator(
        SmudgingBoundCalculator::new(config).with_accepted_participant_count(19),
    )
    .unwrap();
    let mut rng = StdRng::seed_from_u64(2);
    let secret = manager.coeffs_to_poly_level0(sk.coeffs.as_ref()).unwrap();
    let keys = manager
        .generate_secret_shares_from_poly(secret, &mut rng)
        .unwrap();
    let noise = generator.generate(&mut rng).unwrap();
    let errors = manager
        .generate_smudging_shares(noise, &mut rng)
        .unwrap()
        .into_transport();
    [keys, errors]
}

fn transport_key(params: &Arc<BfvParameters>, party: usize) -> PublicKey {
    let mut rng = StdRng::seed_from_u64(100 + party as u64);
    PublicKey::new(&SecretKey::random(params, &mut rng), &mut rng)
}

fn encrypt_row(
    pk: &PublicKey,
    party: usize,
    limb: usize,
    kind: usize,
    row: &[u64],
) -> c3::ShareEncryptionCircuitData {
    let mut rng = StdRng::seed_from_u64((1000 + party * 12 + limb * 2 + kind) as u64);
    let pt = Plaintext::try_encode(row, Encoding::poly(), &pk.params).unwrap();
    let (ciphertext, coins) = pk.try_encrypt_with_intermediates(&pt, &mut rng).unwrap();
    c3::ShareEncryptionCircuitData {
        committee: SMALL.values(),
        party_idx: party as u32,
        mod_idx: limb as u32,
        chunk_size: c2_chunk_size(row.len(), SMALL.values().n) as u32,
        plaintext: pt,
        public_key: pk.clone(),
        ciphertext,
        u_rns: coins.randomness().clone(),
        e0_rns: coins.error_0().clone(),
        e1_rns: coins.error_1().clone(),
    }
}

fn dealer(
    params: &Arc<BfvParameters>,
    config: &share_encryption::Configs,
    sk: &SecretKey,
    count: usize,
    roots_only: bool,
) {
    let recipients: Vec<_> = (0..18).map(|p| transport_key(&config.params, p)).collect();
    let roots = if roots_only {
        // Derive the expected bindings from the original keys and plaintext
        // shares, before encryption, with one PK hash per recipient.
        let shares = split(params, sk);
        let pks = probe("prepare18", count, || {
            recipients
                .par_iter()
                .map(|pk| {
                    let convert = |i: usize| {
                        fhe_poly_to_crt_centered(&pk.c[i], config.params.moduli()).unwrap()
                    };
                    commitments::compute_dkg_pk_commitment(
                        &convert(0),
                        &convert(1),
                        config.bits.pk_bit,
                    )
                })
                .collect::<Vec<_>>()
        });
        probe("roots216", count, || {
            (0..216)
                .into_par_iter()
                .map(|i| {
                    let (party, kind, limb) = (i / 12, i / 6 % 2, i % 6);
                    let mut message =
                        Polynomial::from_u64_vector(shares[kind][limb].row(party).to_vec());
                    message.reverse();
                    let root = commitments::compute_sc_party_share_root_commitment(
                        party,
                        limb,
                        &message,
                        config.bits.msg_bit,
                        2048,
                    )
                    .unwrap();
                    (pks[party].clone(), root)
                })
                .collect::<Vec<_>>()
        })
    } else {
        // Dealer index 18 has no self-encryption. Stream each remote witness
        // to a digest sink, keeping the original parallelism within each row.
        probe("dealer", count, || {
            let mut roots = Vec::with_capacity(216);
            let shares = split(params, sk);
            for (party, pk) in recipients.iter().enumerate() {
                for (kind, limbs) in shares.iter().enumerate() {
                    for (i, limb) in limbs.iter().enumerate() {
                        let row = encrypt_row(pk, party, i, kind, &limb.row(party).to_vec());
                        let out = black_box(c3::Inputs::compute(config, &row).unwrap());
                        roots.push((out.pk_commitment, out.msg_commitment));
                    }
                }
            }
            roots
        })
    };
    check_rows(&roots);
}

fn check_rows(roots: &[(BigInt, BigInt)]) {
    assert_eq!(roots.len(), 216);
    let mut hash = Sha256::new();
    for (i, (pk, msg)) in roots.iter().enumerate() {
        hash.update(format!("row.{i} [{pk},{msg}]\n"));
    }
    // Computed from the original keys and labelled rows before encryption.
    assert_eq!(
        hex::encode(hash.finalize()),
        "b0aa00f49ad486fbeebf511017e562bbe7f7bd4631714fcbd7a212cc5dbfe17a"
    );
}

fn interpolate(moduli: &[u64], keys: &[Array2<u64>]) -> Vec<Vec<BigInt>> {
    moduli
        .par_iter()
        .zip(keys)
        .map(|(&p, limb)| {
            let shamir = ShamirSecretSharing::new(9, 19, p.into());
            (0..limb.ncols())
                .into_par_iter()
                .map(|j| {
                    let points: Vec<_> =
                        IDS.iter().map(|&x| (x, limb[[x - 1, j]].into())).collect();
                    shamir.recover(&points).unwrap()
                })
                .collect()
        })
        .collect()
}

fn kernels(count: usize, moduli: &[u64], keys: &[Array2<u64>]) {
    let q = Modulus::new(moduli[0]).unwrap();
    let a = keys[0].row(0).to_vec();
    let b = keys[0].row(1).to_vec();
    let multiply = probe("barrett", count, || {
        a.iter()
            .zip(&b)
            .map(|(&x, &y)| q.mul(x, y))
            .collect::<Vec<_>>()
    });
    let table = probe("shoup_prepare", count, || q.shoup_vec(&b));
    let shoup = probe("shoup", count, || {
        a.iter()
            .zip(&b)
            .zip(&table)
            .map(|((&x, &y), &t)| q.mul_shoup(x, y, t))
            .collect::<Vec<_>>()
    });
    for i in 0..a.len() {
        let expected = (a[i] as u128 * b[i] as u128 % moduli[0] as u128) as u64;
        assert_eq!((multiply[i], shoup[i]), (expected, expected));
        assert_eq!(table[i] as u128, ((b[i] as u128) << 64) / moduli[0] as u128);
    }
    let plans = probe("plans", count, || {
        moduli
            .iter()
            .map(|&p| NttOperator::new(&Modulus::new(p).unwrap(), a.len()).unwrap())
            .collect::<Vec<_>>()
    });
    let mut rows: Vec<_> = keys.iter().map(|x| x.row(0).to_vec()).collect();
    let expected = rows.clone();
    // Multiplication by X must shift by one and negate the wrapped term.
    let shifted = probe("forward", count, || {
        let mut out = expected.clone();
        for (plan, row) in plans.iter().zip(&mut out) {
            plan.forward(row);
        }
        out
    });
    let x: Vec<_> = plans
        .iter()
        .map(|plan| {
            let mut x = vec![0; a.len()];
            x[1] = 1;
            plan.forward(&mut x);
            x
        })
        .collect();
    let fields: Vec<_> = moduli.iter().map(|&p| Modulus::new(p).unwrap()).collect();
    let pointwise = probe("pointwise", count, || {
        let mut out = shifted.clone();
        for ((q, row), factor) in fields.iter().zip(&mut out).zip(&x) {
            for (v, &y) in row.iter_mut().zip(factor) {
                *v = q.mul(*v, y);
            }
        }
        out
    });
    let actual = probe("inverse", count, || {
        let mut out = pointwise.clone();
        for (plan, row) in plans.iter().zip(&mut out) {
            plan.backward(row);
        }
        out
    });
    for ((row, source), &p) in actual.iter().zip(&expected).zip(moduli) {
        assert_eq!(row[0], (p - source[a.len() - 1]) % p);
        assert_eq!(&row[1..], &source[..a.len() - 1]);
    }
    probe("ntt_round_trip", count, || {
        for (plan, row) in plans.iter().zip(&mut rows) {
            plan.forward(row);
            plan.backward(row);
            black_box(row);
        }
    });
    assert_eq!(rows, expected);
}

fn run(count: usize, mode: &str) {
    let (params, dkg) = probe("parameters", count, || PRESET.build_pair().unwrap());
    let config3 = probe("config3", count, || {
        share_encryption::Configs::new(&dkg).unwrap()
    });
    let sk = SecretKey::random(&params, &mut StdRng::seed_from_u64(1));
    if mode == "dealer" || mode == "roots" {
        return dealer(&params, &config3, &sk, count, mode == "roots");
    }
    assert_eq!(mode, "suite");
    let config6 = probe("config6", count, || {
        share_decryption::Configs::new(&params).unwrap()
    });
    let [keys, errors] = probe("split", count, || split(&params, &sk));
    let moduli = params.moduli();
    kernels(count, moduli, &keys);
    let recovered = probe("interpolate", count, || interpolate(moduli, &keys));
    for (limb, &p) in recovered.iter().zip(moduli) {
        assert_eq!(limb.len(), sk.coeffs.len());
        for (x, &y) in limb.iter().zip(sk.coeffs.iter()) {
            assert_eq!(x, &BigInt::from(y.rem_euclid(p as i64)));
        }
    }

    let recipient = probe("transport_key", count, || transport_key(&dkg, 0));
    let source = keys[0].row(0).to_vec();
    let row = probe("encrypt_row", count, || {
        encrypt_row(&recipient, 0, 0, 0, &source)
    });
    let w3 = probe("c3", count, || c3::Inputs::compute(&config3, &row).unwrap());
    let full = probe("encrypt_and_c3", count, || {
        let row = encrypt_row(&recipient, 0, 0, 0, &source);
        c3::Inputs::compute(&config3, &row).unwrap()
    });
    assert_eq!(full.to_json(), w3.to_json());
    drop(full);
    assert_eq!(
        probe("pk_commitment", count, || {
            commitments::compute_dkg_pk_commitment(&w3.pk0is, &w3.pk1is, config3.bits.pk_bit)
        }),
        w3.pk_commitment
    );
    assert_eq!(
        probe("share_root", count, || {
            commitments::compute_sc_party_share_root_commitment(
                0,
                0,
                &w3.message,
                config3.bits.msg_bit,
                2048,
            )
            .unwrap()
        }),
        w3.msg_commitment
    );
    drop(probe("c3_json", count, || w3.to_json()));

    let pk = probe("lbfv_key", count, || {
        LBFVPublicKey::new(&sk, &mut StdRng::seed_from_u64(3)).unwrap()
    });
    let rlk = probe("relin_key", count, || {
        LBFVRelinearizationKey::new(&sk, &pk, None, &mut StdRng::seed_from_u64(4)).unwrap()
    });
    let pt = Plaintext::try_encode(&[2u64, 3], Encoding::poly(), &params).unwrap();
    let ct = probe("encrypt", count, || {
        pk.try_encrypt(&pt, &mut StdRng::seed_from_u64(5)).unwrap()
    });
    let squared = probe("multiply_relin", count, || {
        let mut product = &ct * &ct;
        rlk.relinearizes(&mut product).unwrap();
        product
    });
    let decoded =
        Vec::<u64>::try_decode(&sk.try_decrypt(&squared).unwrap(), Encoding::poly()).unwrap();
    assert_eq!(&decoded[..3], &[4, 12, 9]);
    assert!(decoded[3..].iter().all(|&x| x == 0));

    let manager = ShareManager::new(19, 9, params.clone()).unwrap();
    let share = |rows: &[Array2<u64>], party| {
        let values = rows
            .iter()
            .flat_map(|x| x.row(party).to_vec())
            .collect::<Vec<_>>();
        manager.coeffs_to_poly_level0(values).unwrap()
    };
    let decryptor =
        SsSmudgingDecryptor::new(SsSmudgingDecryptionConfig::new(19, 9, params.clone()).unwrap());
    let partials: Vec<_> = IDS
        .iter()
        .map(|&x| {
            let s = share(&keys, x - 1).to_power_basis().into_ntt();
            let noise = AggregatedSmudgingShare::from_transport(share(&errors, x - 1));
            decryptor.decryption_share(&squared, &s, noise).unwrap()
        })
        .collect();
    let combined = probe("recover_decode", count, || {
        decryptor
            .decrypt_from_shares(&partials, &IDS, &squared)
            .unwrap()
    });
    assert_eq!(
        Vec::<u64>::try_decode(&combined, Encoding::poly()).unwrap(),
        decoded
    );
    let d = partials[0].clone().into_parts();
    let s = share(&keys, 0);
    let e = share(&errors, 0);
    let convert =
        |d: &fhe_math::rq::Poly<fhe_math::rq::PowerBasis>| c6::ShareDecryptionCircuitData {
            ciphertext: squared.clone(),
            s: CrtPolynomial::from_fhe_polynomial(&*s),
            e: CrtPolynomial::from_fhe_polynomial(&*e),
            d_share: CrtPolynomial::from_fhe_polynomial(d),
            domain_hi: 6,
            domain_lo: 7,
        };
    let data = probe("convert_c6", count, || convert(&d));
    let w6 = probe("c6", count, || {
        c6::Inputs::compute(&config6, &data).unwrap()
    });
    let open = || {
        let noise = AggregatedSmudgingShare::from_transport(e.clone());
        decryptor
            .decryption_share(&squared, &s.to_power_basis().into_ntt(), noise)
            .unwrap()
            .into_parts()
    };
    let partial = probe("partial", count, open);
    assert_eq!(partial.coefficients(), d.coefficients());
    let full = probe("partial_and_c6", count, || {
        c6::Inputs::compute(&config6, &convert(&open())).unwrap()
    });
    assert_eq!(full.to_json(), w6.to_json());
    drop(full);
    assert_eq!(
        probe("sk_commitment", count, || {
            commitments::compute_aggregated_shares_commitment(&w6.sk, config6.bits.sk_bit)
        }),
        w6.expected_sk_commitment
    );
    assert_eq!(
        probe("noise_commitment", count, || {
            commitments::compute_aggregated_shares_commitment(&w6.e_sm, config6.bits.sk_bit)
        }),
        w6.expected_e_sm_commitment
    );
    assert_eq!(
        probe("ct_commitment", count, || {
            commitments::compute_ciphertext_commitment(&w6.ct0, &w6.ct1, config6.bits.ct_bit)
        }),
        w6.ct_commitment
    );
    drop(probe("c6_json", count, || w6.to_json()));
    assert_eq!((&w6.domain_hi, &w6.domain_lo), (&6.into(), &7.into()));

    // This fingerprint covers the complete fixture previously checked against
    // independent integer arithmetic. Keep all intermediate values in memory.
    let mut hash = Sha256::new();
    macro_rules! record {
        ($($args:tt)*) => {{
            hash.update(format!($($args)*));
            hash.update(b"\n");
        }};
    }
    record!(
        "commitments [{},{},{},{},{}]",
        w3.pk_commitment,
        w3.msg_commitment,
        w6.expected_sk_commitment,
        w6.expected_e_sm_commitment,
        w6.ct_commitment
    );
    let committee = SMALL.values();
    record!("threshold {moduli:?}");
    record!("transport {:?}", dkg.moduli());
    record!(
        "profile {:?}",
        [
            params.degree(),
            params.plaintext() as usize,
            dkg.plaintext() as usize,
            committee.n,
            committee.h,
            committee.threshold
        ]
    );
    record!("ids {IDS:?}");
    record!("secret {:?}", sk.coeffs);
    record!("decoded {decoded:?}");
    for (&x, partial) in IDS.iter().zip(partials) {
        let poly = partial.into_parts();
        for (i, limb) in poly.coefficients().outer_iter().enumerate() {
            record!("partial.{i}.{x} {:?}", limb.to_vec());
        }
    }
    for (i, limb) in keys.iter().enumerate() {
        record!("noise.{i} {:?}", errors[i].row(0).to_vec());
        for x in IDS {
            record!("share.{i}.{x} {:?}", limb.row(x - 1).to_vec());
        }
        record!("recovered.{i} {:?}", recovered[i]);
    }
    record!(
        "binding {:?}",
        [w3.chunked as u32, w3.party_idx, w3.mod_idx, row.chunk_size]
    );
    record!("source {source:?}");
    for (name, p) in [
        ("message", &w3.message),
        ("u", &w3.u),
        ("e0", &w3.e0),
        ("e1", &w3.e1),
        ("carry", &w3.z.limbs[0]),
    ] {
        record!("{name} {:?}", p.coefficients());
    }
    for (name, crt) in [
        ("c3.0.pk", &w3.pk0is),
        ("c3.1.pk", &w3.pk1is),
        ("c3.0.ct", &w3.ct0is),
        ("c3.1.ct", &w3.ct1is),
        ("c3.0.r", &w3.ct0_r),
        ("c3.1.r", &w3.ct1_r),
        ("c6.c0", &w6.ct0),
        ("c6.c1", &w6.ct1),
        ("c6.s", &w6.sk),
        ("c6.e", &w6.e_sm),
        ("c6.d", &w6.d),
        ("c6.r", &w6.r),
        ("c6.prefix", &w6.d_native_trunc),
    ] {
        let (operation, field) = name.split_once('.').unwrap();
        for (i, p) in crt.limbs.iter().enumerate() {
            record!("{operation}.{i}.{field} {:?}", p.coefficients());
        }
    }
    assert_eq!(
        hex::encode(hash.finalize()),
        "fcdf2a3e62ed6ddbedd883ae05333c73a61f280864c611b0889a26face7d8cee"
    );
}

fn main() {
    // `cargo test --all-targets` also invokes binaries with a custom harness.
    if !std::env::args().any(|s| s == "--bench") {
        return;
    }
    let mut args = std::env::args().skip(1).filter(|s| s != "--bench");
    let mode = args.next().unwrap_or_else(|| "suite".into());
    let workers: usize = args.next().map_or(1, |s| s.parse().unwrap());
    assert!(matches!(workers, 1 | 4));
    let count = match args.next().as_deref() {
        Some("check") => 0,
        None if matches!(mode.as_str(), "suite" | "roots") => 3,
        None => 1,
        _ => panic!("expected [suite|roots|dealer] [1|4] [check]"),
    };
    assert!(args.next().is_none());
    println!("secure-16384 Small: {mode}, {workers} worker(s)");
    #[cfg(feature = "threshold-heap")]
    println!("heap: [requests, requested bytes, live at entry, peak live, live at return]");
    rayon::ThreadPoolBuilder::new()
        .num_threads(workers)
        .build()
        .unwrap()
        .install(|| {
            assert_eq!(rayon::current_num_threads(), workers);
            run(count, &mode);
        });
    println!("Verified {mode} fixture.");
}
