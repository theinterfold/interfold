// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! Standalone differential/size probe, outside circuit discovery. All keys are synthetic.

use e3_committee::CiphernodesCommitteeSize::{self, Micro, Minimum, Small};
use e3_fhe_params::{
    utils::{compute_modulus_bit, compute_native_crt_coeff_bit},
    BfvPreset,
};
use fhe::{
    bfv::{BfvParametersBuilder, Ciphertext},
    trbfv::{PartyPrfKeyTransport, PartyPrfKeys, SynchronizedPrf},
};
use fhe_math::rq::{Ntt, Poly};
use ndarray::Array2;
use std::{error::Error, fs, path::PathBuf, process::Command};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

fn main() -> Result<()> {
    let [case, dest]: [String; 2] = std::env::args()
        .skip(1)
        .collect::<Vec<_>>()
        .try_into()
        .map_err(|_| "usage: sync_prf CASE NEW_DIRECTORY")?;
    let (case, prf) = match case.strip_prefix("x3-") {
        Some(shape) => (shape, SynchronizedPrf::CommitmentX3),
        None => (case.as_str(), SynchronizedPrf::Legacy),
    };
    let vector = case.starts_with("vector");
    let historical = matches!(case, "vector-tail-one" | "vector-tail-two");
    let dimensions = |size: CiphernodesCommitteeSize| {
        let values = size.values();
        (values.n, values.threshold)
    };
    let (params, (parties, peers)) = match case {
        "vector" | "vector-micro" => (
            BfvParametersBuilder::new()
                .set_degree(8)
                .set_plaintext_modulus(17)
                .set_moduli(&[65537, 114689])
                .build_arc()?,
            dimensions(if case == "vector-micro" {
                Micro
            } else {
                Minimum
            }),
        ),
        // Historical five-party x3 fixture: a one/two-digit tail at the end of *each* limb.
        "vector-tail-one" | "vector-tail-two" => (
            BfvParametersBuilder::new()
                .set_degree(if case == "vector-tail-one" { 16 } else { 8 })
                .set_plaintext_modulus(2)
                .set_moduli(&[65537, 134217089])
                .build_arc()?,
            (5, 2),
        ),
        // Exercise all production CRT widths against fhe.rs without an 8192-coefficient CI circuit.
        "vector-secure-moduli" => (
            BfvParametersBuilder::new()
                .set_degree(8)
                .set_plaintext_modulus(17)
                .set_moduli(BfvPreset::SecureThreshold8192.build_pair()?.0.moduli())
                .build_arc()?,
            dimensions(Minimum),
        ),
        "vector-insecure-small" => (
            BfvPreset::InsecureThreshold64.build_pair()?.0,
            dimensions(Small),
        ),
        "vector-insecure-micro" => (
            BfvPreset::InsecureThreshold64.build_pair()?.0,
            dimensions(Micro),
        ),
        "insecure-minimum" => (
            BfvPreset::InsecureThreshold64.build_pair()?.0,
            dimensions(Minimum),
        ),
        "secure-minimum" => (
            BfvPreset::SecureThreshold8192.build_pair()?.0,
            dimensions(Minimum),
        ),
        "secure-micro" | "vector-secure-micro" => (
            BfvPreset::SecureThreshold8192.build_pair()?.0,
            dimensions(Micro),
        ),
        "secure-small" | "vector-secure-small" => (
            BfvPreset::SecureThreshold8192.build_pair()?.0,
            dimensions(Small),
        ),
        _ => return Err("expected a vector or sizing shape (optionally prefixed with x3-)".into()),
    };
    let d = params.degree();
    let qis = params.moduli();
    let l = qis.len();
    let dir = PathBuf::from(dest);
    fs::create_dir(&dir)?;
    fs::create_dir(dir.join("src"))?;
    let circuits = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../circuits")
        .canonicalize()?;
    let lib = match prf {
        SynchronizedPrf::Legacy => circuits.join("lib"),
        SynchronizedPrf::CommitmentX3 => {
            let lib = dir.canonicalize()?.join("lib");
            let status = Command::new("python3")
                .arg(circuits.join("experiments/sync-prf-x3/stage.py"))
                .arg("lib")
                .arg(&lib)
                .status()?;
            if !status.success() {
                return Err("failed to stage the experimental x3 library".into());
            }
            lib
        }
    };
    fs::write(
        dir.join("Nargo.toml"),
        format!(
            "[package]\nname = \"sync_prf_probe\"\ntype = \"bin\"\nauthors = []\n\
             [dependencies]\nlib = {{ path = {lib:?} }}\n"
        ),
    )?;
    let check = match prf {
        SynchronizedPrf::Legacy => format!(
            "assert(lib::core::synchronized::prf::mask(ids, ct, {qis:?}, outgoing, incoming) == expected);"
        ),
        SynchronizedPrf::CommitmentX3 => {
            let bit = compute_modulus_bit(&params);
            let min_bits = compute_native_crt_coeff_bit(&[*qis.iter().min().ok_or("no CRT moduli")?]);
            let max_bits = compute_native_crt_coeff_bit(qis);
            format!(
                "let qis: [Field; {l}] = {qis:?};\n\
                 let c0 = lib::core::synchronized::threshold_decryption::centered_for(ct[0], qis);\n\
                 let c1 = lib::core::synchronized::threshold_decryption::centered_for(ct[1], qis);\n\
                 let commitment = lib::math::commitments::compute_ciphertext_commitment_checked::<{d}, {l}, {bit}>(c0, c1);\n\
                 assert(lib::core::synchronized::prf::x3::mask::<{d}, {l}, {peers}, {min_bits}, {max_bits}>(ids, commitment, {qis:?}, outgoing, incoming) == expected);"
            )
        }
    };
    fs::write(
        dir.join("src/main.nr"),
        format!(
            "fn main(ids: [u32; {}], ct: [[[u64; {d}]; {l}]; 2], outgoing: [[u8; 32]; {peers}], \
             incoming: [[u8; 32]; {peers}], expected: pub [[u64; {d}]; {l}]) {{\n\
             {check}\n}}\n",
            peers + 1
        ),
    )?;

    // The first small case reproduces fhe.rs's prf_power_basis_reference_vector.
    // Vary ciphertext and keys independently; repeated-byte keys alone cannot test endian order.
    let variations = if case == "vector" { 4 } else { 1 };
    for variation in 0..variations {
        let roster = match case {
            "vector-insecure-micro" | "vector-secure-micro" => Some(Micro),
            "vector-insecure-small" | "vector-secure-small" => Some(Small),
            _ => None,
        };
        let ids: Vec<_> = match roster {
            Some(size) => e3_zk_samples::threshold::synchronized::candidate_roster(size)?[..=peers]
                .iter()
                .map(|&owner| owner as usize + 1)
                .collect(),
            None => (0..=peers)
                .map(|i| if variation == 3 { i + 1 } else { 2 * i + 1 })
                .collect(),
        };
        let ctx = params.context_at_level(0)?;
        let ct = Ciphertext::new(
            (0..2)
                .map(|c| {
                    let mut poly = Poly::<Ntt>::zero(ctx);
                    if !historical {
                        poly.set_coefficients(Array2::from_shape_fn((l, d), |(r, j)| {
                            (c * 100
                                + r * 10
                                + j
                                + 1
                                + usize::from(variation > 0 && c == 1 && j == 0))
                                as u64
                        }));
                    }
                    poly
                })
                .collect(),
            &params,
        )?;
        let power: Vec<_> = ct
            .iter()
            .map(|p| rows(p.clone().into_power_basis().coefficients()))
            .collect();
        let key = |i: usize, j: usize| -> [u8; 32] {
            let seed = (10 * i + j) as u8;
            std::array::from_fn(|b| {
                if historical {
                    if b == 0 {
                        seed
                    } else {
                        0
                    }
                } else if case == "vector" && variation < 2 {
                    seed
                } else if matches!(
                    case,
                    "insecure-minimum" | "vector-insecure-micro" | "vector-insecure-small"
                ) && b >= 8
                {
                    0 // only the insecure DKG transport is width-limited
                } else {
                    seed.wrapping_add((b as u8).wrapping_mul(29))
                }
            })
        };
        let owners = if vector { &ids[..] } else { &ids[..1] };
        for &owner in owners {
            let keys = PartyPrfKeys::from_transport(PartyPrfKeyTransport::new(
                owner,
                parties,
                (1..=parties).map(|j| key(owner, j)).collect(),
                (1..=parties).map(|j| key(j, owner)).collect(),
            )?)?;
            let mask = keys.mask_with_prf(&ids, &ct, prf)?;
            // Secure Small has no legacy C6 VK. Keep a same-profile transcript control for
            // every Small vector, holding the ciphertext, owner, set and directed keys fixed.
            if roster == Some(Small)
                && prf == SynchronizedPrf::CommitmentX3
                && keys.mask(&ids, &ct)?.coefficients() == mask.coefficients()
            {
                return Err(
                    format!("Small owner {owner} did not distinguish legacy from x3").into(),
                );
            }
            let expected = rows(mask.coefficients());
            let others = || ids.iter().copied().filter(|&peer| peer != owner);
            let outgoing: Vec<_> = others().map(|j| key(owner, j)).collect();
            let incoming: Vec<_> = others().map(|j| key(j, owner)).collect();
            let name = if vector {
                format!("v{variation}-owner{owner}")
            } else {
                "Prover".into()
            };
            fs::write(
                dir.join(format!("{name}.toml")),
                format!(
                    "ids = {ids:?}\nct = {power:?}\noutgoing = {outgoing:?}\n\
                     incoming = {incoming:?}\nexpected = {expected:?}\n"
                ),
            )?;
        }
    }
    Ok(())
}

fn rows(matrix: ndarray::ArrayView2<'_, u64>) -> Vec<Vec<u64>> {
    matrix.outer_iter().map(|r| r.to_vec()).collect()
}
