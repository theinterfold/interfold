// SPDX-License-Identifier: LGPL-3.0-only

//! The request's wrapper serializes C4 choices. Only replay of its confirmed events advances
//! this projection. An approval, a submitted transaction and a local timeout do not.

use super::*;
use alloy::{primitives::U256, sol_types::SolValue};
use anyhow::Context;
use e3_events::{DkgDealer, SynchronizedDkgContext};
use std::collections::BTreeSet;

/// Advisory head for scheduling an approval attempt. The wrapper enforces both bounds.
#[derive(Clone, Copy, Debug)]
pub struct C4Window {
    pub parent: B256,
    pub deadline: u64,
    pub timestamp: u64,
}

/// Locally authenticated publication deliveries. Missing rows can motivate a replacement,
/// but are never proof of a fault. A standby can reconstruct these from its own journal.
#[derive(Clone, Debug)]
pub struct C4Progress {
    pub parent: B256,
    pub recipients: BTreeSet<u64>,
    pub consents: BTreeSet<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct C4Proposal {
    pub parent: B256,
    pub dealers: Vec<DkgDealer>,
    pub deadline: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct C4Round {
    pub proposal: C4Proposal,
    pub digest: B256,
    pub replace_after: u64,
    pub retired: BTreeSet<u64>,
    pub index: usize,
}

impl C4Round {
    pub fn dealers(&self) -> Vec<u32> {
        self.proposal
            .dealers
            .iter()
            .map(|d| d.party_id as u32)
            .collect()
    }

    pub fn matches(&self, ids: &[u32]) -> bool {
        self.proposal
            .dealers
            .iter()
            .map(|d| d.party_id)
            .eq(ids.iter().copied().map(u64::from))
    }
}

impl C4Proposal {
    fn validate(
        &self,
        selection: &SynchronizedDkgSelection,
        prior: Option<&C4Round>,
    ) -> Result<BTreeSet<u64>> {
        let shape = selection.committee_size.values();
        ensure!(
            selection.params_profile.is_sync_x3()
                && self.deadline != 0
                && self.dealers.len() == shape.h
                && self
                    .dealers
                    .windows(2)
                    .all(|p| p[0].party_id < p[1].party_id)
                && self
                    .dealers
                    .iter()
                    .all(|d| d.party_id < shape.n as u64 && d.contribution_hash != [0; 32]),
            "invalid C4 selection"
        );
        let Some(prior) = prior else {
            ensure!(self.parent == B256::ZERO, "missing C4 history");
            return Ok(BTreeSet::new());
        };
        ensure!(
            self.parent == prior.digest && self.deadline == prior.proposal.deadline,
            "C4 parent or deadline changed"
        );
        let mut retired = prior.retired.clone();
        for dealer in &prior.proposal.dealers {
            if !self.dealers.contains(dealer) {
                retired.insert(dealer.party_id);
            }
        }
        ensure!(
            retired.len() > prior.retired.len()
                && self.dealers.iter().all(|d| !retired.contains(&d.party_id)),
            "C4 must permanently remove at least one dealer and preserve retained versions"
        );
        Ok(retired)
    }

    fn digest(
        &self,
        id: &E3id,
        controller: Address,
        context: SynchronizedDkgContext,
    ) -> Result<B256> {
        let numeric: U256 = id.clone().try_into()?;
        let ids = self
            .dealers
            .iter()
            .map(|d| U256::from(d.party_id))
            .collect::<Vec<_>>();
        let versions = self
            .dealers
            .iter()
            .map(|d| B256::from(d.contribution_hash))
            .collect::<Vec<_>>();
        Ok(keccak256(
            (
                keccak256("interfold:sync-c4-roster:v1"),
                U256::from(id.chain_id()),
                controller,
                context.registry,
                context.verifying_contract,
                B256::from(context.crypto_config_id),
                numeric,
                U256::from(self.deadline),
                self.parent,
                keccak256((ids, versions).abi_encode_params()),
            )
                .abi_encode(),
        ))
    }
}

impl CanonicalKeyState {
    pub(super) fn uses_c4_rounds(&self, id: &E3id) -> bool {
        self.synchronized_contexts.get(id).is_some_and(|context| {
            self.c4_wrappers
                .contains(&(id.chain_id(), context.verifying_contract))
        })
    }
}

impl CanonicalPublicKeys {
    /// Only a local, flushed publication record can supply the signing actor's delivery view.
    pub fn record_c4_progress(&self, id: &E3id, progress: C4Progress) {
        let mut keys = self.0.write().expect("canonical key lock");
        if keys
            .c4
            .get(id)
            .and_then(|r| r.last())
            .is_some_and(|r| r.digest == progress.parent)
        {
            keys.c4_progress.insert(id.clone(), progress);
        }
    }

    pub fn c4_progress(&self, id: &E3id) -> Option<C4Progress> {
        self.0
            .read()
            .expect("canonical key lock")
            .c4_progress
            .get(id)
            .cloned()
    }

    /// Configure the same wrapper addresses as the confirmed log reader, before replay.
    /// The registry's frozen context selects the route, including before the first approval.
    pub fn watch_c4_wrapper(&self, chain: u64, wrapper: Address) -> Result<()> {
        ensure!(!wrapper.is_zero(), "missing C4 wrapper");
        self.0
            .write()
            .expect("canonical key lock")
            .c4_wrappers
            .insert((chain, wrapper));
        Ok(())
    }

    pub fn uses_c4_rounds(&self, id: &E3id) -> bool {
        self.0
            .read()
            .expect("canonical key lock")
            .uses_c4_rounds(id)
    }

    pub fn accepts_c4_roster(&self, id: &E3id, dealers: &[u32]) -> bool {
        let keys = self.0.read().expect("canonical key lock");
        !keys.uses_c4_rounds(id)
            || keys
                .c4
                .get(id)
                .and_then(|history| history.last())
                .is_some_and(|round| round.matches(dealers))
    }

    pub fn c4_round(&self, id: &E3id) -> Option<C4Round> {
        self.0
            .read()
            .expect("canonical key lock")
            .c4
            .get(id)?
            .last()
            .cloned()
    }

    pub fn c4_approval_digest(&self, id: &E3id, proposal: &C4Proposal) -> Result<B256> {
        let keys = self.0.read().expect("canonical key lock");
        ensure!(
            keys.uses_c4_rounds(id) && !keys.authority.contains_key(id),
            "C4 is not open"
        );
        let selection = keys
            .synchronized_selections
            .get(id)
            .context("missing finalized C4 committee")?;
        let context = keys
            .synchronized_contexts
            .get(id)
            .context("missing C4 wrapper")?;
        proposal.validate(
            selection,
            keys.c4.get(id).and_then(|history| history.last()),
        )?;
        proposal.digest(id, selection.interfold_address, *context)
    }

    /// Called in confirmed log order. Exact redelivery is harmless, including a replayed prefix.
    pub fn remember_c4_round(
        &self,
        id: E3id,
        emitter: Address,
        proposal: C4Proposal,
        digest: B256,
        replace_after: u64,
    ) -> Result<()> {
        let mut keys = self.0.write().expect("canonical key lock");
        let selection = keys
            .synchronized_selections
            .get(&id)
            .context("missing finalized C4 committee")?;
        let context = keys
            .synchronized_contexts
            .get(&id)
            .context("missing C4 wrapper")?;
        ensure!(
            keys.uses_c4_rounds(&id)
                && emitter == context.verifying_contract
                && digest != B256::ZERO
                && digest == proposal.digest(&id, selection.interfold_address, *context)?,
            "C4 acceptance differs from frozen context"
        );
        let history = keys.c4.get(&id).map(Vec::as_slice).unwrap_or_default();
        if let Some(record) = history.iter().find(|r| r.digest == digest) {
            ensure!(
                record.proposal == proposal && record.replace_after == replace_after,
                "conflicting C4 replay"
            );
            return Ok(());
        }
        ensure!(
            !keys.authority.contains_key(&id) && replace_after != 0,
            "C4 is closed"
        );
        let retired = proposal.validate(selection, history.last())?;
        let round = C4Round {
            index: history.len(),
            proposal,
            digest,
            replace_after,
            retired,
        };
        keys.c4_progress.remove(&id);
        keys.c4.entry(id).or_default().push(round);
        Ok(())
    }
}
