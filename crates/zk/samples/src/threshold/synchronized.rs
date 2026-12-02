// SPDX-License-Identifier: LGPL-3.0-only

//! One artificial decryption. Native setup and sampling are outside the measured phases.
use super::receiver_shares;
use anyhow::{ensure, Context, Result};
use e3_fhe_params::create_deterministic_crp_from_default_seed;
use e3_trbfv::synchronized::{contribution_noise_v1, weighted_share, PrfKey};
use e3_zk_config::{synchronized::Configs, MAX_MSG_NON_ZERO_COEFFS};
use e3_zk_witness::{
    compute_aggregated_shares_commitment, compute_ciphertext_commitment,
    encoding::fhe_poly_to_crt_centered,
    synchronized::{
        commitments, plaintext_aggregation, threshold_decryption::Opening, KeyBytes, SetupBinding,
    },
};
use fhe::{
    bfv::{Ciphertext, Encoding, Plaintext, PublicKey, SecretKey},
    mbfv::{Aggregate as _, PublicKeyShare},
    trbfv::{ShareManager, SynchronizedDecryptor},
};
use fhe_math::rq::{Poly, PowerBasis};
use fhe_traits::{FheDecoder, FheEncoder, FheEncrypter};
use num_bigint::BigInt;
use rand::RngCore;
use zeroize::Zeroizing;

/// Historical Minimum roster used when replaying saved benchmarks.
pub const OWNERS: [u32; 2] = [0, 2];
const SETUP: SetupBinding = [2461, 1];
const DOMAIN: [u128; 2] = [2461, 2];

struct Partial {
    sk: Zeroizing<Poly<PowerBasis>>,
    outgoing: Zeroizing<Vec<KeyBytes>>,
    incoming: Zeroizing<Vec<KeyBytes>>,
    noise: Vec<BigInt>,
    share: Poly<PowerBasis>,
    owner_coordinate: usize,
    designated_coordinates: Vec<usize>,
}

pub struct Sample {
    ciphertext: Ciphertext,
    commitment: BigInt,
    roster: Vec<u32>,
    sk_commitments: Vec<BigInt>,
    bundles: Vec<BigInt>,
    partials: Vec<Partial>,
    plaintext: Vec<u64>,
}

impl Sample {
    pub fn generate(cfg: &Configs) -> Result<Self> {
        let committee = cfg.committee.values();
        // Include both ends of the committee, so a roster index is not a full-committee ID.
        let roster: Vec<u32> = std::iter::once(0)
            .chain(((committee.n - committee.h + 1) as u32)..committee.n as u32)
            .collect();
        let designated = &roster[..=committee.threshold];
        let params = &cfg.threshold;
        let mut rng = rand::rng();
        let mut manager = ShareManager::new(committee.n, committee.threshold, params.clone())?;
        let crp = create_deterministic_crp_from_default_seed(params);
        let mut public_shares = Vec::new();
        let mut dealer_shares = Vec::new();
        let keys = roster
            .iter()
            .map(|_| {
                (0..committee.n)
                    .map(|_| PrfKey::random(cfg.profile, &mut rng))
                    .collect::<Result<Vec<_>>>()
            })
            .collect::<Result<Vec<_>>>()?;
        for _ in &roster {
            let secret = SecretKey::random(params, &mut rng);
            public_shares.push(PublicKeyShare::new(&secret, crp.clone(), &mut rng)?);
            let polynomial = manager.coeffs_to_poly_level0(secret.coeffs.as_ref())?;
            dealer_shares.push(manager.generate_secret_shares_from_poly(polynomial, &mut rng)?);
        }
        let pk = PublicKey::from_shares(public_shares)?;
        let encrypt = |v, rng: &mut _| -> Result<_> {
            let pt = Plaintext::try_encode(&[v], Encoding::poly(), params)?;
            Ok(pk.try_encrypt(&pt, rng)?)
        };
        let ciphertext = &encrypt(19u64, &mut rng)? + &encrypt(18u64, &mut rng)?;
        let centered = |p| fhe_poly_to_crt_centered(p, params.moduli());
        let commitment = compute_ciphertext_commitment(
            &centered(&ciphertext[0])?,
            &centered(&ciphertext[1])?,
            cfg.aggregate_bit,
        );
        let decryptor =
            SynchronizedDecryptor::new(committee.n, committee.threshold, params.clone())?;
        let mut partials = Vec::new();
        let mut native = Vec::new();
        let mut sk_commitments = Vec::with_capacity(committee.h);
        let mut bundles = Vec::with_capacity(committee.h);
        for (dealer_index, &owner) in roster.iter().enumerate() {
            let i = owner as usize;
            let sk = Zeroizing::new(
                manager.aggregate_collected_shares(
                    &dealer_shares
                        .iter()
                        .map(|shares| receiver_shares(shares, i, params))
                        .collect::<Vec<_>>(),
                )?,
            );
            let outgoing = Zeroizing::new(
                keys[dealer_index]
                    .iter()
                    .map(|k| *k.as_bytes())
                    .collect::<Vec<_>>(),
            );
            let incoming = Zeroizing::new(
                keys.iter()
                    .map(|row| *row[i].as_bytes())
                    .collect::<Vec<_>>(),
            );
            let sk_commitment = compute_aggregated_shares_commitment(
                &fhe_poly_to_crt_centered(&*sk, params.moduli())?,
                cfg.aggregate_bit,
            );
            let bundle = commitments::key_bundle(
                cfg,
                SETUP,
                owner,
                &roster,
                &sk_commitment,
                &outgoing,
                &incoming,
            )?;
            sk_commitments.push(sk_commitment);
            bundles.push(bundle);
            // All H rows belong to the DKG authority. Only the canonical T+1 owners decrypt.
            if dealer_index >= designated.len() {
                continue;
            }
            let mut seed = Zeroizing::new([0u8; 32]);
            rng.fill_bytes(&mut *seed);
            let noise = contribution_noise_v1(cfg.profile, cfg.committee, &seed)?;
            let share = weighted_share(
                cfg.profile,
                cfg.committee,
                owner,
                &roster,
                designated,
                &outgoing,
                &incoming,
                &sk,
                &ciphertext,
                &noise,
            )?;
            native.push(share.clone());
            let (share, owner_coordinate, designated_coordinates) = share.into_parts();
            partials.push(Partial {
                sk,
                outgoing,
                incoming,
                noise,
                share,
                owner_coordinate,
                designated_coordinates,
            });
        }
        let pt = decryptor.decrypt_from_shares(&native, &ciphertext)?;
        let mut plaintext = Vec::<u64>::try_decode(&pt, Encoding::poly())?;
        ensure!(
            plaintext[0] == 37 && plaintext[1..].iter().all(|&v| v == 0),
            "native decryption did not recover 19 + 18"
        );
        plaintext.truncate(MAX_MSG_NON_ZERO_COEFFS);
        Ok(Self {
            ciphertext,
            commitment,
            roster,
            sk_commitments,
            bundles,
            partials,
            plaintext,
        })
    }

    pub fn designated_owners(&self) -> &[u32] {
        &self.roster[..self.partials.len()]
    }

    pub fn c6_inputs(&self, cfg: &Configs, index: usize) -> Result<serde_json::Value> {
        let p = self
            .partials
            .get(index)
            .context("unknown designated slot")?;
        let owner = self.roster[index];
        let opening = Opening {
            setup: SETUP,
            domain: DOMAIN,
            owner,
            roster: &self.roster,
            expected_sk: &self.sk_commitments[index],
            expected_bundle: &self.bundles[index],
            expected_ct: &self.commitment,
            outgoing: &p.outgoing,
            incoming: &p.incoming,
            sk: &p.sk,
        };
        Ok(opening.prepare(
            cfg,
            &self.ciphertext,
            &p.noise,
            (&p.share, p.owner_coordinate, &p.designated_coordinates),
        )?)
    }

    pub fn c7_inputs(&self, cfg: &Configs, rows: &[&[u8]]) -> Result<serde_json::Value> {
        ensure!(
            rows.len() == self.partials.len(),
            "missing verified C6 rows"
        );
        let contributions = rows
            .iter()
            .zip(&self.partials)
            .map(|(row, p)| plaintext_aggregation::Contribution {
                public_signals: row,
                share: &p.share,
            })
            .collect::<Vec<_>>();
        Ok(plaintext_aggregation::prepare(
            cfg,
            SETUP,
            DOMAIN,
            &self.roster,
            &self.ciphertext,
            &contributions,
            &self.plaintext,
        )?)
    }

    /// Independent public expected values for a standalone EVM verifier call.
    pub fn public_authority(&self) -> serde_json::Value {
        let binding = |[hi, lo]: [u128; 2]| format!("0x{hi:032x}{lo:032x}");
        serde_json::json!({
            "setup": binding(SETUP), "domain": binding(DOMAIN), "owners": self.roster,
            "sk": self.sk_commitments.iter().map(|v| format!("0x{v:064x}")).collect::<Vec<_>>(),
            "bundles": self.bundles.iter().map(|v| format!("0x{v:064x}")).collect::<Vec<_>>(),
            "ciphertext": format!("0x{:064x}",self.commitment),
            "plaintext": self.plaintext.iter().flat_map(|c| c.to_le_bytes()).collect::<Vec<_>>(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use e3_committee::CiphernodesCommitteeSize::Minimum;
    use e3_fhe_params::BfvProfile;

    #[test]
    fn minimum_sample_prepares_both_noncontiguous_owner_openings() -> Result<()> {
        let cfg = Configs::for_profile(BfvProfile::SyncDecInsecure64, Minimum)?;
        let sample = Sample::generate(&cfg)?;
        let openings = [sample.c6_inputs(&cfg, 0)?, sample.c6_inputs(&cfg, 1)?];
        for (index, owner) in OWNERS.into_iter().enumerate() {
            let opening = &openings[index];
            assert_eq!(opening["owner"], owner);
            assert_eq!(opening["roster"], serde_json::json!([0, 2]));
            assert_eq!(opening["incoming"].as_array().unwrap().len(), 2);
            for (dealer, row) in openings.iter().enumerate() {
                assert!(opening["incoming"][dealer] == row["outgoing"][owner as usize]);
            }
        }
        assert_eq!(sample.plaintext[0], 37);
        Ok(())
    }

    fn check_larger_committees(profile: BfvProfile) -> Result<()> {
        use e3_committee::CiphernodesCommitteeSize::{Micro, Small};

        for (size, h, decryptors) in [(Micro, 5, 5), (Small, 14, 10)] {
            let cfg = Configs::for_profile(profile, size)?;
            let sample = Sample::generate(&cfg)?;
            let authority = sample.public_authority();
            let roster = authority["owners"].as_array().unwrap();
            assert_eq!(roster.len(), h);
            assert_eq!(authority["sk"].as_array().unwrap().len(), h);
            assert_eq!(authority["bundles"].as_array().unwrap().len(), h);
            assert!(roster[1].as_u64().unwrap() > 1, "exercise non-prefix IDs");
            for (slot, owner) in roster.iter().take(decryptors).enumerate() {
                let opening = sample.c6_inputs(&cfg, slot)?;
                assert_eq!(&opening["owner"], owner);
                assert_eq!(opening["roster"], authority["owners"]);
                assert_eq!(opening["incoming"].as_array().unwrap().len(), h);
            }
            assert!(sample.c6_inputs(&cfg, decryptors).is_err());
            assert_eq!(sample.plaintext[0], 37);
            assert!(sample.plaintext[1..].iter().all(|&v| v == 0));
        }
        Ok(())
    }

    #[test]
    fn insecure_micro_and_small_recover_the_sum_with_the_designated_owners() -> Result<()> {
        check_larger_committees(BfvProfile::SyncDecInsecure64)
    }

    #[test]
    #[ignore = "degree-8192 native decryption and C6 preparation for both larger committees"]
    fn secure_micro_and_small_recover_the_sum_with_the_designated_owners() -> Result<()> {
        check_larger_committees(BfvProfile::SyncDecSecure8192)
    }
}
