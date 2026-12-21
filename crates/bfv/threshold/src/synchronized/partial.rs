// SPDX-License-Identifier: LGPL-3.0-only

use anyhow::{ensure, Context, Result};
use e3_committee::CiphernodesCommitteeSize;
use e3_fhe_params::{BfvParamSet, BfvProfile};
use fhe::{
    bfv::{Ciphertext, Plaintext},
    trbfv::{
        DecryptionShare, PartyPrfKeyTransport, PartyPrfKeys, SynchronizedDecryptor, SynchronizedPrf,
    },
};
use fhe_math::rq::{Poly, PowerBasis};
use num_bigint::BigInt;
use zeroize::Zeroizing;

/// Select the suite from the request profile. A raw share polynomial carries no suite tag.
pub fn request_prf(profile: BfvProfile) -> Result<SynchronizedPrf> {
    match profile {
        BfvProfile::SyncDecX3Insecure64 | BfvProfile::SyncDecX3Secure8192 => {
            Ok(SynchronizedPrf::CommitmentX3)
        }
        BfvProfile::SyncDecInsecure64 | BfvProfile::SyncDecSecure8192 => {
            anyhow::bail!("retired synchronized configuration: {profile}")
        }
        BfvProfile::SsInsecure64
        | BfvProfile::SsSecure8192
        | BfvProfile::SsInsecureLbfv
        | BfvProfile::SsSecure16384 => {
            anyhow::bail!("expected a synchronized request")
        }
    }
}

/// Open the already authenticated C6 polynomials under the request's suite. Return those exact
/// openings in owner order for C7. Importing the bytes cannot establish their provenance.
pub fn reconstruct_from_openings(
    profile: BfvProfile,
    committee: CiphernodesCommitteeSize,
    ciphertext: &Ciphertext,
    owners: &[u32],
    polynomials: Vec<Poly<PowerBasis>>,
) -> Result<(Plaintext, Vec<Poly<PowerBasis>>)> {
    profile.validate_committee(committee)?;
    let prf = request_prf(profile)?;
    let values = committee.values();
    ensure!(
        owners.len() == values.threshold + 1
            && owners.len() == polynomials.len()
            && owners.windows(2).all(|pair| pair[0] < pair[1])
            && owners.iter().all(|&id| (id as usize) < values.n),
        "invalid synchronized opening roster"
    );
    let coordinates: Vec<_> = owners.iter().map(|&id| id as usize + 1).collect();
    let shares = polynomials
        .into_iter()
        .zip(&coordinates)
        .map(|(poly, &coordinate)| {
            DecryptionShare::from_parts_with_prf(
                poly,
                coordinate,
                coordinates.clone(),
                ciphertext,
                prf,
            )
        })
        .collect::<Result<Vec<_>, _>>()?;
    let params = BfvParamSet::from(profile.threshold_preset()).build_arc();
    let plaintext = SynchronizedDecryptor::new(values.n, values.threshold, params)?
        .with_prf(prf)
        .decrypt_from_shares(&shares, ciphertext)?;
    Ok((
        plaintext,
        shares.into_iter().map(|s| s.into_parts().0).collect(),
    ))
}

/// The caller supplies the confirmed H and authorized subset in runtime coordinates. Native
/// transport indexes both key columns by full committee slot; C4 retains incoming keys in H order.
#[allow(clippy::too_many_arguments)]
pub fn weighted_share(
    profile: BfvProfile,
    committee: CiphernodesCommitteeSize,
    owner: u32,
    roster: &[u32],
    designated: &[u32],
    outgoing: &[[u8; 32]],
    incoming: &[[u8; 32]],
    sk: &Poly<PowerBasis>,
    ciphertext: &Ciphertext,
    noise: &[BigInt],
) -> Result<DecryptionShare> {
    let prf = request_prf(profile)?;
    let values = committee.values();
    ensure!(
        roster.len() == values.h
            && roster.windows(2).all(|p| p[0] < p[1])
            && designated.len() == values.threshold + 1
            && designated.windows(2).all(|p| p[0] < p[1])
            && designated.iter().all(|id| roster.binary_search(id).is_ok())
            && (profile.supports_replacement(committee) || roster.starts_with(designated))
            && designated.contains(&owner)
            && incoming.len() == roster.len()
            && outgoing.len() == values.n,
        "invalid synchronized owner, roster or key dimensions"
    );
    let (generator, params) = super::noise::noise_generator(profile, committee)?;
    let mut slots = Zeroizing::new(vec![[0; 32]; values.n]);
    for (&id, &key) in roster.iter().zip(incoming) {
        *slots
            .get_mut(id as usize)
            .context("dealer outside committee")? = key;
    }
    let coord = owner as usize + 1;
    let set = designated
        .iter()
        .map(|&id| id as usize + 1)
        .collect::<Vec<_>>();
    let keys = PartyPrfKeys::from_transport(PartyPrfKeyTransport::new(
        coord,
        values.n,
        outgoing.to_vec(),
        std::mem::take(&mut *slots),
    )?)?;
    let draw = generator.wrap_signed_coefficients(noise)?;
    let decryptor = SynchronizedDecryptor::new(values.n, values.threshold, params)?.with_prf(prf);
    let ntt = Zeroizing::new(sk.clone().into_ntt());
    Ok(decryptor.decryption_share(ciphertext, &ntt, coord, &set, draw, &keys)?)
}
