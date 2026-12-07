// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! Shared committee configurations and canonical parameter values.

mod membership;
pub use membership::Committee;

use std::fmt;
use std::str::FromStr;

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};

/// Committee sizes in their serialized variant order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CiphernodesCommitteeSize {
    /// Minimum committee size (fast local/testing).
    Minimum,
    /// Micro committee size.
    Micro,
    /// Small committee size (higher assurance).
    Small,
    /// Medium committee size.
    Medium,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CiphernodesCommittee {
    /// Total number of parties (N_PARTIES).
    pub n: usize,
    /// Number of honest parties (H).
    pub h: usize,
    /// Threshold value (T).
    pub threshold: usize,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CommitteeMetadata {
    pub name: &'static str,
    pub committee_size: u8,
    pub n: usize,
    pub t: usize,
    pub h: usize,
}

impl From<CiphernodesCommitteeSize> for CommitteeMetadata {
    fn from(committee: CiphernodesCommitteeSize) -> Self {
        let values = committee.values();
        Self {
            name: committee.as_str(),
            committee_size: committee as u8,
            n: values.n,
            t: values.threshold,
            h: values.h,
        }
    }
}

impl CiphernodesCommitteeSize {
    /// Supported committees in their serialized declaration order.
    pub const ALL: [Self; 4] = [Self::Minimum, Self::Micro, Self::Small, Self::Medium];

    /// Derives the committee size from threshold values (M, N).
    pub fn from_threshold(threshold_m: usize, threshold_n: usize) -> Result<Self> {
        for size in Self::ALL {
            let committee = size.values();
            if (committee.threshold, committee.n) == (threshold_m, threshold_n) {
                return Ok(size);
            }
        }
        bail!(
            "Unknown committee size for threshold ({}, {})",
            threshold_m,
            threshold_n
        )
    }

    /// Derives the committee size from total parties (N) and honest count (H).
    pub fn from_n_h(n: usize, h: usize) -> Result<Self> {
        for size in Self::ALL {
            let committee = size.values();
            if (committee.n, committee.h) == (n, h) {
                return Ok(size);
            }
        }
        bail!("Unknown committee size for (n={n}, h={h})")
    }

    /// Lower-case name as written into `circuits/bin/.active-preset.json` and the
    /// `--committee` flag of `pnpm build:circuits`. Use this for stamp/env cross-checks.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Minimum => "minimum",
            Self::Micro => "micro",
            Self::Small => "small",
            Self::Medium => "medium",
        }
    }

    /// Returns `(num_parties, num_honest_parties, threshold)` for this size.
    pub fn values(self) -> CiphernodesCommittee {
        match self {
            CiphernodesCommitteeSize::Minimum => CiphernodesCommittee {
                n: 3,
                h: 2,
                threshold: 1,
            },
            CiphernodesCommitteeSize::Micro => CiphernodesCommittee {
                n: 9,
                h: 5,
                threshold: 4,
            },
            CiphernodesCommitteeSize::Small => CiphernodesCommittee {
                n: 19,
                h: 14,
                threshold: 9,
            },
            CiphernodesCommitteeSize::Medium => CiphernodesCommittee {
                n: 45,
                h: 34,
                threshold: 22,
            },
        }
    }
}

impl FromStr for CiphernodesCommitteeSize {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s.to_lowercase().as_str() {
            "minimum" => Ok(Self::Minimum),
            "micro" => Ok(Self::Micro),
            "small" => Ok(Self::Small),
            "medium" => Ok(Self::Medium),
            _ => bail!("Unknown committee size '{s}'. Expected minimum|micro|small|medium"),
        }
    }
}

impl TryFrom<u8> for CiphernodesCommitteeSize {
    type Error = anyhow::Error;

    fn try_from(value: u8) -> Result<Self> {
        Self::ALL
            .into_iter()
            .find(|committee| *committee as u8 == value)
            .ok_or_else(|| anyhow::anyhow!("Unsupported committee size enum value {value}"))
    }
}

impl fmt::Display for CiphernodesCommitteeSize {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn medium_names_slot_three_and_reserves_large_for_a_different_committee() {
        let size = CiphernodesCommitteeSize::try_from(3).unwrap();
        assert_eq!("medium".parse::<CiphernodesCommitteeSize>().unwrap(), size);
        assert_eq!(size.to_string(), "medium");
        assert_eq!(CommitteeMetadata::from(size).name, "medium");
        assert!("large".parse::<CiphernodesCommitteeSize>().is_err());
    }

    #[test]
    fn committee_configuration_preserves_wire_variants_and_numeric_values() {
        for (size, name, bytes, (n, h, threshold)) in [
            (
                CiphernodesCommitteeSize::Minimum,
                "Minimum",
                [0, 0, 0, 0],
                (3, 2, 1),
            ),
            (
                CiphernodesCommitteeSize::Micro,
                "Micro",
                [1, 0, 0, 0],
                (9, 5, 4),
            ),
            (
                CiphernodesCommitteeSize::Small,
                "Small",
                [2, 0, 0, 0],
                (19, 14, 9),
            ),
            (
                CiphernodesCommitteeSize::Medium,
                "Medium",
                [3, 0, 0, 0],
                (45, 34, 22),
            ),
        ] {
            assert_eq!(bincode::serialize(&size).unwrap(), bytes);
            assert_eq!(
                bincode::deserialize::<CiphernodesCommitteeSize>(&bytes).unwrap(),
                size
            );
            assert_eq!(serde_json::to_value(size).unwrap(), name);
            let committee = size.values();
            assert_eq!(
                (committee.n, committee.h, committee.threshold),
                (n, h, threshold)
            );
            assert_eq!(
                CiphernodesCommitteeSize::from_threshold(threshold, n).unwrap(),
                size
            );
            assert_eq!(CiphernodesCommitteeSize::from_n_h(n, h).unwrap(), size);
            assert_eq!(
                CiphernodesCommitteeSize::try_from(size as u8).unwrap(),
                size
            );
        }
        assert!(CiphernodesCommitteeSize::from_threshold(2, 3).is_err());
        assert!(CiphernodesCommitteeSize::from_n_h(3, 3).is_err());
        assert!(CiphernodesCommitteeSize::try_from(255).is_err());
    }
}
