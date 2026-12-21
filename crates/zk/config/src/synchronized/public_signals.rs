// SPDX-License-Identifier: LGPL-3.0-only

//! Exact public layouts of synchronized definitions, excluding Honk protocol fields.

use super::Configs;
use crate::{field::get_zkp_modulus, CircuitName, ConfigError};
use num_bigint::{BigInt, Sign};

pub type Field = [u8; 32];

pub struct PublicSignals {
    circuit: CircuitName,
    fields: Vec<Field>,
    n: usize,
    l: usize,
    h: usize,
    designated_mask: Option<u64>,
}

impl PublicSignals {
    pub fn canonical_field(bytes: &Field) -> bool {
        BigInt::from_bytes_be(Sign::Plus, bytes) < get_zkp_modulus()
    }

    pub fn decode(
        config: &Configs,
        circuit: CircuitName,
        encoded: &[u8],
    ) -> Result<Self, ConfigError> {
        let invalid = || ConfigError::Other("invalid synchronized public-signal layout".into());
        let count = config.public_inputs(circuit).ok_or_else(invalid)?
            + config.public_outputs(circuit).ok_or_else(invalid)?;
        if encoded.len() != count * 32 {
            return Err(invalid());
        }
        match circuit {
            CircuitName::DecryptedSharesAggregation => {
                Self::decode_c7(config, encoded)?;
            }
            // Two child VK pins precede the unchanged C7 statement.
            CircuitName::DecryptionAggregator => {
                Self::decode_c7(config, &encoded[64..])?;
            }
            _ => {}
        }
        let fields: Vec<Field> = encoded
            .chunks_exact(32)
            .map(|field| field.try_into().unwrap())
            .collect();
        if fields.iter().any(|field| !Self::canonical_field(field)) {
            return Err(invalid());
        }
        let shape = config.committee.values();
        let designated_mask = if circuit == CircuitName::ThresholdShareDecryption
            && config.profile.supports_replacement(config.committee)
        {
            let field = &fields[8 + shape.h];
            let mask = u64::from_be_bytes(field[24..].try_into().unwrap());
            if field[..24] != [0; 24]
                || mask >> shape.h != 0
                || mask.count_ones() as usize != shape.threshold + 1
            {
                return Err(invalid());
            }
            Some(mask)
        } else {
            None
        };
        let result = Self {
            circuit,
            fields,
            n: config.committee.values().n,
            l: config.threshold.moduli().len(),
            h: config.committee.values().h,
            designated_mask,
        };
        if matches!(
            circuit,
            CircuitName::PkGeneration
                | CircuitName::SkShareComputation
                | CircuitName::DkgShareDecryption
                | CircuitName::ThresholdShareDecryption
                | CircuitName::NodeFold
                | CircuitName::NodesFold
                | CircuitName::DkgAggregator
        ) {
            let start = result.identity_start();
            for field in &result.fields[start..start + 2] {
                if field[..16] != [0; 16] {
                    return Err(invalid());
                }
            }
            if circuit != CircuitName::DkgAggregator
                && result.party_id().is_none_or(|id| id as usize >= result.n)
            {
                return Err(invalid());
            }
        }
        if matches!(
            circuit,
            CircuitName::DkgShareDecryption
                | CircuitName::ThresholdShareDecryption
                | CircuitName::NodesFold
                | CircuitName::DkgAggregator
        ) {
            let dealers = result.dealers().ok_or_else(invalid)?;
            if dealers.iter().any(|&dealer| dealer as usize >= result.n)
                || dealers.windows(2).any(|pair| pair[0] >= pair[1])
            {
                return Err(invalid());
            }
            if circuit == CircuitName::ThresholdShareDecryption {
                let slot = dealers
                    .binary_search(&result.party_id().ok_or_else(invalid)?)
                    .map_err(|_| invalid())?;
                let mask = designated_mask.unwrap_or((1 << (shape.threshold + 1)) - 1);
                if mask & (1 << slot) == 0
                    || result.fields[3 + result.h..5 + result.h]
                        .iter()
                        .any(|f| f[..16] != [0; 16])
                {
                    return Err(invalid());
                }
            }
        }
        Ok(result)
    }

    pub fn binding(&self) -> Option<[u128; 2]> {
        if self.circuit != CircuitName::DkgAggregator {
            self.party_id()?;
        }
        let start = self.identity_start();
        Some([
            u128::from_be_bytes(self.fields[start][16..].try_into().unwrap()),
            u128::from_be_bytes(self.fields[start + 1][16..].try_into().unwrap()),
        ])
    }

    pub fn fields(&self) -> &[Field] {
        &self.fields
    }

    pub fn decode_c7(
        config: &Configs,
        encoded: &[u8],
    ) -> Result<(Vec<Self>, Vec<u64>), ConfigError> {
        let invalid = || ConfigError::Other("invalid synchronized C7 statement".into());
        let row_bytes = config.c6_public_fields() * 32;
        let (batch, message) = encoded
            .split_at_checked((config.committee.values().threshold + 1) * row_bytes)
            .ok_or_else(invalid)?;
        if message.len() != crate::MAX_MSG_NON_ZERO_COEFFS * 32 {
            return Err(invalid());
        }
        let rows = Self::decode_c6_batch(config, batch.chunks_exact(row_bytes))?;
        let plaintext = message
            .chunks_exact(32)
            .map(|field| {
                let value = u64::from_be_bytes(field[24..].try_into().unwrap());
                (field[..24] == [0; 24] && value < config.threshold.plaintext())
                    .then_some(value)
                    .ok_or_else(invalid)
            })
            .collect::<Result<_, _>>()?;
        Ok((rows, plaintext))
    }

    /// Decode a complete ordered C6 statement batch. This checks public consistency, not proof validity.
    pub fn decode_c6_batch<'a>(
        config: &Configs,
        encoded: impl ExactSizeIterator<Item = &'a [u8]>,
    ) -> Result<Vec<Self>, ConfigError> {
        let invalid =
            || ConfigError::Other("incomplete or inconsistent synchronized C6 batch".into());
        if encoded.len() != config.committee.values().threshold + 1 {
            return Err(invalid());
        }
        let rows = encoded
            .map(|row| Self::decode(config, CircuitName::ThresholdShareDecryption, row))
            .collect::<Result<Vec<_>, _>>()?;
        let first = &rows[0];
        let roster = first.dealers().ok_or_else(invalid)?;
        let mask = first.designated_mask.unwrap_or((1 << rows.len()) - 1);
        let owners = roster
            .iter()
            .enumerate()
            .filter(|(i, _)| mask & (1 << i) != 0);
        for (row, (_, owner)) in rows.iter().zip(owners) {
            if row.party_id() != Some(*owner)
                || row.designated_mask != first.designated_mask
                || row.binding() != first.binding()
                || row.dealers().as_ref() != Some(&roster)
                || row.decryption_domain() != first.decryption_domain()
                || row.ciphertext_commitment() != first.ciphertext_commitment()
                || row.c0_commitment() != first.c0_commitment()
            {
                return Err(invalid());
            }
        }
        Ok(rows)
    }

    pub fn designated_mask(&self) -> Option<u64> {
        self.designated_mask
    }

    pub fn decryption_domain(&self) -> Option<[u128; 2]> {
        (self.circuit == CircuitName::ThresholdShareDecryption).then(|| {
            [3 + self.h, 4 + self.h]
                .map(|i| u128::from_be_bytes(self.fields[i][16..].try_into().unwrap()))
        })
    }

    pub fn decryption_share_commitment(&self) -> Option<Field> {
        (self.circuit == CircuitName::ThresholdShareDecryption)
            .then(|| self.fields[self.fields.len() - 2])
    }

    pub fn c0_commitment(&self) -> Option<Field> {
        (self.circuit == CircuitName::ThresholdShareDecryption)
            .then(|| self.fields[self.fields.len() - 1])
    }

    pub fn identity_fields(&self) -> Option<[Field; 3]> {
        self.party_id()?;
        let start = self.identity_start();
        Some(self.fields[start..start + 3].try_into().unwrap())
    }

    pub fn ciphertext_commitment(&self) -> Option<Field> {
        match self.circuit {
            CircuitName::ShareEncryption => Some(self.fields[2]),
            CircuitName::ThresholdShareDecryption => Some(self.fields[7 + self.h]),
            _ => None,
        }
    }

    pub fn party_id(&self) -> Option<u32> {
        matches!(
            self.circuit,
            CircuitName::PkGeneration
                | CircuitName::SkShareComputation
                | CircuitName::DkgShareDecryption
                | CircuitName::ThresholdShareDecryption
                | CircuitName::NodeFold
                | CircuitName::NodesFold
        )
        .then(|| decode_id(&self.fields[self.identity_start() + 2]))
        .flatten()
    }

    pub fn sk_commitment(&self) -> Option<Field> {
        match self.circuit {
            CircuitName::PkGeneration | CircuitName::SkShareComputation => Some(self.fields[3]),
            CircuitName::DkgShareDecryption => Some(self.fields[self.fields.len() - 2]),
            CircuitName::ThresholdShareDecryption => Some(self.fields[5 + self.h]),
            CircuitName::NodesFold => Some(self.fields[self.fields.len() - 2]),
            _ => None,
        }
    }

    pub fn pk_commitment(&self) -> Option<Field> {
        match self.circuit {
            CircuitName::PkGeneration => Some(self.fields[4]),
            CircuitName::PkBfv | CircuitName::ShareEncryption => Some(self.fields[0]),
            CircuitName::NodeFold => Some(self.fields[4]),
            CircuitName::PkAggregation | CircuitName::DkgAggregator => self.fields.last().copied(),
            _ => None,
        }
    }

    pub fn outgoing_root(&self) -> Option<Field> {
        match self.circuit {
            CircuitName::SkShareComputation => self.fields.last().copied(),
            CircuitName::DkgShareDecryption => Some(self.fields[3 + self.h]),
            CircuitName::NodeFold => Some(self.fields[5]),
            _ => None,
        }
    }

    pub fn message_commitments(&self) -> Option<&[Field]> {
        match self.circuit {
            CircuitName::SkShareComputation => Some(&self.fields[4..4 + self.n * self.l]),
            CircuitName::DkgShareDecryption => {
                Some(&self.fields[4 + self.h..4 + self.h + self.h * self.l])
            }
            CircuitName::ShareEncryption => Some(&self.fields[1..2]),
            CircuitName::NodeFold => Some(&self.fields[6..6 + self.n * self.l]),
            _ => None,
        }
    }

    pub fn dealers(&self) -> Option<Vec<u32>> {
        let start = match self.circuit {
            CircuitName::DkgShareDecryption | CircuitName::ThresholdShareDecryption => 3,
            CircuitName::NodesFold => 4,
            CircuitName::DkgAggregator => 4,
            _ => return None,
        };
        self.fields[start..start + self.h]
            .iter()
            .map(decode_id)
            .collect()
    }

    pub fn key_bundle(&self) -> Option<Field> {
        if self.circuit == CircuitName::ThresholdShareDecryption {
            return Some(self.fields[6 + self.h]);
        }
        matches!(
            self.circuit,
            CircuitName::DkgShareDecryption | CircuitName::NodesFold
        )
        .then(|| *self.fields.last().unwrap())
    }

    pub fn tree_hash(&self) -> Option<Field> {
        match self.circuit {
            CircuitName::NodeFold => Some(self.fields[3]),
            CircuitName::NodesFold => Some(self.fields[0]),
            CircuitName::DkgAggregator => Some(self.fields[0]),
            _ => None,
        }
    }

    pub fn recipient_keys(&self) -> Option<&[Field]> {
        (self.circuit == CircuitName::NodeFold)
            .then(|| &self.fields[6 + self.n * self.l..6 + self.n * self.l + self.n])
    }

    pub fn ciphertext_commitments(&self) -> Option<&[Field]> {
        (self.circuit == CircuitName::NodeFold)
            .then(|| &self.fields[6 + self.n * self.l + self.n..])
    }

    pub fn threshold_keys(&self) -> Option<&[Field]> {
        match self.circuit {
            CircuitName::NodesFold => Some(&self.fields[4 + self.h..4 + 2 * self.h]),
            CircuitName::PkAggregation => Some(&self.fields[..self.h]),
            CircuitName::DkgAggregator => Some(&self.fields[5 + self.h..5 + 2 * self.h]),
            _ => None,
        }
    }

    pub fn dealer_batch(&self) -> Option<Field> {
        match self.circuit {
            CircuitName::NodesFold => Some(self.fields[4 + 2 * self.h]),
            CircuitName::DkgAggregator => Some(self.fields[4 + self.h]),
            _ => None,
        }
    }

    pub fn c5_key_hash(&self) -> Option<Field> {
        (self.circuit == CircuitName::DkgAggregator).then(|| self.fields[1])
    }

    pub fn recipient_sk_commitments(&self) -> Option<&[Field]> {
        (self.circuit == CircuitName::DkgAggregator)
            .then(|| &self.fields[5 + 2 * self.h..5 + 3 * self.h])
    }

    pub fn recipient_key_bundles(&self) -> Option<&[Field]> {
        (self.circuit == CircuitName::DkgAggregator)
            .then(|| &self.fields[5 + 3 * self.h..5 + 4 * self.h])
    }

    fn identity_start(&self) -> usize {
        match self.circuit {
            CircuitName::NodesFold => 1,
            CircuitName::DkgAggregator => 2,
            _ => 0,
        }
    }
}

fn decode_id(field: &Field) -> Option<u32> {
    (field[..28] == [0; 28]).then(|| u32::from_be_bytes(field[28..].try_into().unwrap()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use e3_committee::CiphernodesCommitteeSize;
    use e3_fhe_params::BfvProfile;

    #[test]
    fn masked_batch_requires_exact_roster_positions_and_one_shared_mask() {
        for size in [
            CiphernodesCommitteeSize::Small,
            CiphernodesCommitteeSize::Medium,
        ] {
            let cfg = Configs::for_profile(BfvProfile::SyncDecX3Insecure64, size).unwrap();
            let shape = size.values();
            let mask = ((1u64 << (shape.threshold + 1)) - 1) << 1;
            let index = 32 * (8 + shape.h);
            let row = |position: usize, mask: u64| {
                let mut row = vec![0; cfg.c6_public_fields() * 32];
                for i in 0..shape.h {
                    row[(3 + i) * 32 + 31] = (i + 2) as u8;
                }
                row[95] = (position + 2) as u8;
                row[index + 24..index + 32].copy_from_slice(&mask.to_be_bytes());
                row[index + 63] = 37;
                row[index + 95] = 41;
                row
            };
            let decode = |rows: &[Vec<u8>]| {
                PublicSignals::decode_c6_batch(&cfg, rows.iter().map(Vec::as_slice))
            };
            let mut rows: Vec<_> = (1..=shape.threshold + 1)
                .map(|pos| row(pos, mask))
                .collect();
            let decoded = decode(&rows).unwrap();
            assert_eq!(decoded[0].designated_mask(), Some(mask));
            assert_eq!(decoded[0].decryption_share_commitment().unwrap()[31], 37);
            assert_eq!(decoded[0].c0_commitment().unwrap()[31], 41);
            for other in [mask | 1, mask & !2, mask ^ 4 ^ (1 << shape.h), mask >> 1] {
                rows[0] = row(1, other);
                assert!(decode(&rows).is_err());
            }
            rows[0] = row(0, mask);
            assert!(decode(&rows).is_err());
            rows[0] = row(1, mask);
            rows[0][index + 23] = 1;
            assert!(decode(&rows).is_err());
        }
    }

    #[test]
    fn c6_requires_designated_owner_and_two_u128_domain_limbs() {
        let config = Configs::for_profile(
            BfvProfile::SyncDecInsecure64,
            CiphernodesCommitteeSize::Minimum,
        )
        .unwrap();
        let mut row = vec![0; 12 * 32]; // Minimum C6 wire row
        row[4 * 32 + 31] = 2; // non-prefix roster [0, 2]
        let decode = |bytes: &[u8]| {
            PublicSignals::decode(&config, CircuitName::ThresholdShareDecryption, bytes)
        };
        assert!(decode(&row).is_ok());
        for limb in [5, 6] {
            let mut oversized = row.clone();
            oversized[limb * 32 + 15] = 1;
            assert!(decode(&oversized).is_err());
        }
        row[2 * 32 + 31] = 1; // valid committee ID, outside the designated set
        assert!(decode(&row).is_err());
    }

    #[test]
    fn exact_sync_layout_rejects_noncanonical_fields_context_and_rosters() {
        let config = Configs::for_profile(
            BfvProfile::SyncDecInsecure64,
            CiphernodesCommitteeSize::Minimum,
        )
        .unwrap();
        for circuit in CircuitName::SYNCHRONIZED_DKG {
            let count =
                config.public_inputs(circuit).unwrap() + config.public_outputs(circuit).unwrap();
            let mut bytes = vec![0; count * 32];
            if matches!(
                circuit,
                CircuitName::DkgShareDecryption
                    | CircuitName::NodesFold
                    | CircuitName::DkgAggregator
            ) {
                let start = if circuit != CircuitName::DkgShareDecryption {
                    4
                } else {
                    3
                };
                bytes[(start + 1) * 32 + 31] = 2; // Non-prefix H=[0,2].
            }
            let public = PublicSignals::decode(&config, circuit, &bytes).unwrap();
            assert!(PublicSignals::decode(&config, circuit, &bytes[..bytes.len() - 1]).is_err());
            let mut longer = bytes.clone();
            longer.extend([0; 32]);
            assert!(PublicSignals::decode(&config, circuit, &longer).is_err());
            let (_, modulus) = get_zkp_modulus().to_bytes_be();
            let mut noncanonical = bytes.clone();
            noncanonical[..32].copy_from_slice(&modulus);
            assert!(PublicSignals::decode(&config, circuit, &noncanonical).is_err());
            if public.binding().is_some() {
                let start = public.identity_start();
                let mut large_context = bytes.clone();
                large_context[start * 32 + 15] = 1;
                assert!(PublicSignals::decode(&config, circuit, &large_context).is_err());
            }
            if public.party_id().is_some() {
                let start = public.identity_start();
                let mut outside = bytes.clone();
                outside[(start + 2) * 32 + 31] = 3;
                assert!(PublicSignals::decode(&config, circuit, &outside).is_err());
                outside[(start + 2) * 32] = 1;
                assert!(PublicSignals::decode(&config, circuit, &outside).is_err());
            }
            if matches!(
                circuit,
                CircuitName::DkgShareDecryption
                    | CircuitName::NodesFold
                    | CircuitName::DkgAggregator
            ) {
                assert_eq!(public.dealers(), Some(vec![0, 2]));
                let start = if circuit != CircuitName::DkgShareDecryption {
                    4
                } else {
                    3
                };
                bytes[(start + 1) * 32 + 31] = 0;
                assert!(PublicSignals::decode(&config, circuit, &bytes).is_err());
            }
        }
    }

    #[test]
    fn c6_batch_checks_shared_fields_and_owner_order_independently() {
        let config = Configs::for_profile(
            BfvProfile::SyncDecInsecure64,
            CiphernodesCommitteeSize::Minimum,
        )
        .unwrap();
        let mut first = vec![0; config.c6_public_fields() * 32];
        first[4 * 32 + 31] = 2;
        let mut second = first.clone();
        second[2 * 32 + 31] = 2;
        let batch = |second: &[u8]| {
            PublicSignals::decode_c6_batch(&config, [first.as_slice(), second].into_iter())
        };
        assert!(batch(&second).is_ok());
        for (index, replacement) in [
            (0, 1),
            (1, 1),
            (2, 0),
            (3, 1),
            (5, 1),
            (6, 1),
            (9, 1),
            (11, 1),
        ] {
            let mut other = second.clone();
            other[index * 32 + 31] = replacement;
            // The row is valid in isolation; the batch must detect the mismatch.
            assert!(
                PublicSignals::decode(&config, CircuitName::ThresholdShareDecryption, &other)
                    .is_ok()
            );
            assert!(batch(&other).is_err(), "accepted changed row field {index}");
        }
    }
}
