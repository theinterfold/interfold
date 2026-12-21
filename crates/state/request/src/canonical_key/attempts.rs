// SPDX-License-Identifier: LGPL-3.0-only

//! The confirmed registry log is the only source of new decryption attempts.
use super::*;
use e3_events::{EventContext, Sequenced};

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
pub struct DecryptionAttempt {
    pub number: u32,
    pub designated: u64,
    pub eligible: u64,
    /// Attempt zero starts at the frozen deadline minus the frozen decryption window.
    pub activated_at: u64,
}

impl DecryptionAttempt {
    pub fn initial(size: CiphernodesCommitteeSize) -> Self {
        let shape = size.values();
        Self {
            number: 0,
            designated: (1 << (shape.threshold + 1)) - 1,
            eligible: (1 << shape.h) - 1,
            activated_at: 0,
        }
    }

    pub fn validate_successor(
        self,
        size: CiphernodesCommitteeSize,
        removed: u64,
        next: Self,
    ) -> Result<()> {
        let shape = size.values();
        ensure!(
            next.number == self.number + 1
                && (next.number as usize) < shape.h - shape.threshold
                && next.activated_at > 0
                && next.activated_at >= self.activated_at
                && removed != 0
                && removed & !self.designated == 0
                && next.eligible == self.eligible & !removed
                && next.designated & !next.eligible == 0
                && next.designated.count_ones() as usize == shape.threshold + 1,
            "invalid synchronized decryption transition"
        );
        Ok(())
    }
}

impl CanonicalPublicKeys {
    pub fn remember_synchronized_attempt(
        &self,
        id: &E3id,
        removed: u64,
        next: DecryptionAttempt,
        live: Option<&EventContext<Sequenced>>,
    ) -> Result<()> {
        let mut state = self.0.write().expect("canonical key lock");
        let key = state
            .authority
            .get(id)
            .ok_or_else(|| anyhow::anyhow!("attempt before DKG authority"))?;
        let size = key.committee_size;
        ensure!(
            key.params_profile.supports_replacement(size),
            "request has no replacement route"
        );
        let publication = state
            .synchronized_outputs
            .get_mut(id)
            .filter(|p| p.ready && p.output.is_some())
            .ok_or_else(|| anyhow::anyhow!("attempt before ciphertext publication"))?;
        ensure!(next.number > 0, "attempt zero is implicit");
        let index = next.number as usize - 1;
        ensure!(
            index <= publication.attempts.len(),
            "missing attempt predecessor"
        );
        let parent = if index == 0 {
            DecryptionAttempt::initial(size)
        } else {
            publication.attempts[index - 1]
        };
        parent.validate_successor(size, removed, next)?;
        if let Some(old) = publication.attempts.get(index) {
            ensure!(*old == next, "conflicting confirmed decryption attempt");
            return Ok(());
        }
        publication.attempts.push(next);
        publication.live_attempt = live.cloned().map(|ec| (next.number, ec));
        Ok(())
    }

    pub fn live_synchronized_attempt(&self, id: &E3id) -> Option<(u32, EventContext<Sequenced>)> {
        self.0
            .read()
            .expect("canonical key lock")
            .synchronized_outputs
            .get(id)?
            .live_attempt
            .clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_advance_excludes_an_owner_forever_and_consumes_one_attempt() {
        for size in CiphernodesCommitteeSize::ALL {
            let shape = size.values();
            let mut parent = DecryptionAttempt::initial(size);
            let mut seen = std::collections::BTreeSet::from([parent.designated]);
            for k in 1..=shape.h - shape.threshold {
                let removed = 1 << (k - 1);
                let next = DecryptionAttempt {
                    number: k as u32,
                    activated_at: k as u64,
                    designated: parent.designated << 1,
                    eligible: parent.eligible & !removed,
                };
                assert!(parent.validate_successor(size, 0, next).is_err());
                assert!(parent
                    .validate_successor(
                        size,
                        removed,
                        DecryptionAttempt {
                            designated: parent.designated,
                            ..next
                        }
                    )
                    .is_err());
                if k == shape.h - shape.threshold {
                    assert!(parent.validate_successor(size, removed, next).is_err());
                    break;
                }
                parent.validate_successor(size, removed, next).unwrap();
                assert!(seen.insert(next.designated));
                parent = next;
            }
            assert_eq!(seen.len(), shape.h - shape.threshold);
        }
    }
}
