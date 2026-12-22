// SPDX-License-Identifier: LGPL-3.0-only

//! Opt-in relay for one isolated x3 request. A promoted standby reads its own publication
//! journal and can recollect approvals without inheriting the former relayer's state.

use actix::{Message, Recipient};
use alloy::primitives::Signature;
use anyhow::{ensure, Result};
use e3_request::canonical_key::{C4Progress, C4Proposal, C4Window};
use std::{collections::BTreeSet, sync::Arc, time::Duration};

#[derive(Clone, Message)]
#[rtype(result = "Result<Option<C4Proposal>>")]
pub(crate) struct ProposeC4 {
    pub window: C4Window,
    pub progress: Option<C4Progress>,
    pub unavailable: BTreeSet<u64>,
}

#[derive(Message)]
#[rtype(result = "Result<Signature>")]
pub struct ApproveC4(pub C4Proposal);

/// Read the same head as the confirmed projection and the local flushed publication record.
/// The transaction adapter must verify the ordered signatures and repeat chain preflight.
/// Neither a successful submission nor an RPC error changes the confirmed round.
#[async_trait::async_trait(?Send)]
pub trait C4RelayIo: Send + Sync {
    async fn observe(&self) -> Result<(C4Window, Option<C4Progress>)>;
    async fn approve(&self, party: u64, proposal: C4Proposal) -> Result<Signature>;
    async fn submit(&self, proposal: C4Proposal, approvals: Vec<Signature>) -> Result<()>;
}

#[derive(Clone, Message)]
#[rtype(result = "Result<()>")]
pub struct C4Relay {
    pub io: Arc<dyn C4RelayIo>,
    pub retry: Duration,
}

impl C4Relay {
    /// Retry a missed successor approval before dropping a slot for this attempt only.
    /// A refusal is never an accusation.
    /// A later attempt always starts at a fresh head, including after an ambiguous RPC result.
    pub(crate) async fn attempt(&self, proposer: Recipient<ProposeC4>) -> Result<()> {
        let (window, progress) = self.io.observe().await?;
        ensure!(window.timestamp < window.deadline, "C4 deadline elapsed");
        let mut request = ProposeC4 {
            window,
            progress,
            unavailable: BTreeSet::new(),
        };
        let timeout = Duration::from_secs(30);
        let mut retried = BTreeSet::new();
        loop {
            let Some(proposal) = proposer.send(request.clone()).timeout(timeout).await?? else {
                return Ok(());
            };
            let mut approvals = Vec::with_capacity(proposal.dealers.len());
            for dealer in &proposal.dealers {
                let id = dealer.party_id;
                let ask = self.io.approve(id, proposal.clone());
                let Ok(Ok(signature)) = actix::clock::timeout(timeout, ask).await else {
                    if !proposal.parent.is_zero() && retried.insert(id) {
                        actix::clock::sleep(self.retry).await;
                    } else {
                        ensure!(
                            request.unavailable.insert(id),
                            "repeated unavailable C4 dealer"
                        );
                    }
                    break;
                };
                approvals.push(signature);
            }
            // A delayed C4, recipient or last consent can end the stall during collection.
            let (head, progress) = self.io.observe().await?;
            if head.parent != proposal.parent
                || head.deadline != proposal.deadline
                || head.timestamp >= head.deadline
            {
                return Ok(());
            }
            request.window = head;
            request.progress = progress;
            if approvals.len() != proposal.dealers.len() {
                continue;
            }
            if proposer.send(request).timeout(timeout).await??.as_ref() == Some(&proposal) {
                self.io.submit(proposal, approvals).await?;
            }
            return Ok(());
        }
    }
}
