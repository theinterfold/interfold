// SPDX-License-Identifier: LGPL-3.0-only

//! One artificial synchronized decryption. Native setup and sampling are outside the measured phases.
use super::receiver_shares;
use anyhow::{ensure, Context, Result};
use e3_committee::CiphernodesCommitteeSize;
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
    trbfv::{
        PartyPrfKeyTransport, PartyPrfKeys, ShareManager, SmudgingBoundCalculatorConfig,
        SmudgingNoiseGenerator, SynchronizedDecryptor, SynchronizedPrf,
    },
};
use fhe_math::rq::{Poly, PowerBasis};
use fhe_traits::{FheDecoder, FheEncoder, FheEncrypter};
use num_bigint::BigInt;
use rand::RngCore;
use zeroize::Zeroizing;

pub const OWNERS: [u32; 2] = [0, 2];
/// The five non-prefix owners used by the recorded legacy Micro decryption benchmark.
pub const MICRO_OWNERS: [u32; 5] = [0, 5, 6, 7, 8];
const SETUP: SetupBinding = [2461, 1];
const DOMAIN: [u128; 2] = [2461, 2];

struct Partial {
    sk: Zeroizing<Poly<PowerBasis>>,
    outgoing: Zeroizing<Vec<KeyBytes>>,
    incoming: Zeroizing<Vec<KeyBytes>>,
    noise: Vec<BigInt>,
    share: Poly<PowerBasis>,
    coordinate: usize,
    designated: Vec<usize>,
    sk_commitment: BigInt,
    bundle: BigInt,
}

pub struct Sample {
    roster: &'static [u32],
    ciphertext: Ciphertext,
    commitment: BigInt,
    partials: Vec<Partial>,
    plaintext: Vec<u64>,
}

impl Sample {
    pub fn generate(cfg: &Configs) -> Result<Self> {
        ensure!(cfg.committee == CiphernodesCommitteeSize::Minimum);
        Self::generate_for(cfg, &OWNERS, SynchronizedPrf::Legacy)
    }

    pub fn micro_x3(cfg: &Configs) -> Result<Self> {
        ensure!(cfg.committee == CiphernodesCommitteeSize::Micro);
        Self::generate_for(cfg, &MICRO_OWNERS, SynchronizedPrf::CommitmentX3)
    }

    fn generate_for(cfg: &Configs, roster: &'static [u32], prf: SynchronizedPrf) -> Result<Self> {
        let committee = cfg.committee.values();
        ensure!(committee.h == roster.len() && committee.threshold + 1 == roster.len());
        let params = &cfg.threshold;
        let mut rng = rand::rng();
        let mut manager = ShareManager::new(committee.n, committee.threshold, params.clone())?;
        let crp = create_deterministic_crp_from_default_seed(params);
        let mut public_shares = Vec::new();
        let mut dealer_shares = Vec::new();
        let keys = (0..committee.n)
            .map(|_| {
                (0..committee.n)
                    .map(|_| PrfKey::random(cfg.profile, &mut rng))
                    .collect::<Result<Vec<_>>>()
            })
            .collect::<Result<Vec<_>>>()?;
        for _ in roster {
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
            SynchronizedDecryptor::new(committee.n, committee.threshold, params.clone())?
                .with_prf(prf);
        // Minimum still exercises the request's seed sampler and weighted-share adapter.
        // Micro cannot pass their request gate; use the pinned native API for this sample.
        let micro_noise = match prf {
            SynchronizedPrf::Legacy => None,
            SynchronizedPrf::CommitmentX3 => {
                let preset = cfg.profile.threshold_preset();
                let generator = SmudgingNoiseGenerator::new(SmudgingBoundCalculatorConfig::new(
                    params.clone(),
                    committee.n,
                    preset
                        .search_defaults()
                        .context("missing noise parameters")?
                        .z as usize,
                    preset.lambda()?,
                )?)?;
                ensure!(generator.smudging_bound() == &cfg.pk_generation.bounds.e_sm_bound);
                Some(generator)
            }
        };
        let designated: Vec<_> = roster.iter().map(|&id| id as usize + 1).collect();
        let mut partials = Vec::new();
        let mut native = Vec::new();
        for &owner in roster {
            let i = owner as usize;
            let sk = Zeroizing::new(
                manager.aggregate_collected_shares(
                    &dealer_shares
                        .iter()
                        .map(|shares| receiver_shares(shares, i, params))
                        .collect::<Vec<_>>(),
                )?,
            );
            let outgoing =
                Zeroizing::new(keys[i].iter().map(|k| *k.as_bytes()).collect::<Vec<_>>());
            let incoming = Zeroizing::new(
                roster
                    .iter()
                    .map(|&dealer| *keys[dealer as usize][i].as_bytes())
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
                roster,
                &sk_commitment,
                &outgoing,
                &incoming,
            )?;
            let (share, noise) = if let Some(generator) = &micro_noise {
                // Native keys use full committee indices; the C4 opening selects its H rows.
                let native_keys = PartyPrfKeys::from_transport(PartyPrfKeyTransport::new(
                    i + 1,
                    committee.n,
                    outgoing.to_vec(),
                    keys.iter().map(|row| *row[i].as_bytes()).collect(),
                )?)?;
                let bound = BigInt::from(generator.smudging_bound().clone());
                let noise = fhe_math::rq::sample_uniform_coefficients_bigint(
                    &bound,
                    params.degree(),
                    &mut rng,
                );
                let share = decryptor.decryption_share(
                    &ciphertext,
                    &Zeroizing::new((*sk).clone().into_ntt()),
                    i + 1,
                    &designated,
                    generator.wrap_signed_coefficients(&noise)?,
                    &native_keys,
                )?;
                (share, noise)
            } else {
                let mut seed = Zeroizing::new([0u8; 32]);
                rng.fill_bytes(&mut *seed);
                let noise = contribution_noise_v1(cfg.profile, cfg.committee, &seed)?;
                let share = weighted_share(
                    cfg.profile,
                    cfg.committee,
                    owner,
                    roster,
                    roster,
                    &outgoing,
                    &incoming,
                    &sk,
                    &ciphertext,
                    &noise,
                )?;
                (share, noise)
            };
            native.push(share.clone());
            let (share, coordinate, designated) = share.into_parts();
            partials.push(Partial {
                sk,
                outgoing,
                incoming,
                noise,
                share,
                coordinate,
                designated,
                sk_commitment,
                bundle,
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
            roster,
            ciphertext,
            commitment,
            partials,
            plaintext,
        })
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
            roster: self.roster,
            expected_sk: &p.sk_commitment,
            expected_bundle: &p.bundle,
            expected_ct: &self.commitment,
            outgoing: &p.outgoing,
            incoming: &p.incoming,
            sk: &p.sk,
        };
        Ok(opening.prepare(
            cfg,
            &self.ciphertext,
            &p.noise,
            (&p.share, p.coordinate, &p.designated),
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
            self.roster,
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
            "sk": self.partials.iter().map(|p| format!("0x{:064x}",p.sk_commitment)).collect::<Vec<_>>(),
            "bundles": self.partials.iter().map(|p| format!("0x{:064x}",p.bundle)).collect::<Vec<_>>(),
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
    fn micro_x3_prepares_five_distinct_native_partials_for_the_sum() -> Result<()> {
        let cfg = Configs::for_micro_candidate(BfvProfile::SyncDecInsecure64)?;
        let sample = Sample::micro_x3(&cfg)?;
        let openings = (0..5)
            .map(|slot| sample.c6_inputs(&cfg, slot))
            .collect::<Result<Vec<_>>>()?;
        for (slot, &owner) in MICRO_OWNERS.iter().enumerate() {
            assert_eq!(openings[slot]["owner"], owner);
            assert_eq!(openings[slot]["roster"], serde_json::json!(MICRO_OWNERS));
            for (peer, other) in openings.iter().enumerate() {
                assert_eq!(
                    openings[slot]["incoming"][peer],
                    other["outgoing"][owner as usize]
                );
            }
        }
        assert!(sample.c6_inputs(&cfg, 5).is_err());
        assert_eq!(sample.plaintext[0], 37);
        Ok(())
    }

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
}
