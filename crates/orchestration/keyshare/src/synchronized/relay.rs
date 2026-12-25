// SPDX-License-Identifier: LGPL-3.0-only

//! Opt-in relay for one isolated x3 request. A promoted standby reads its own publication
//! journal and can recollect approvals without inheriting the former relayer's state.

use actix::{Message, Recipient};
use alloy::primitives::{Signature, B256};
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

/// Transient scheduling hints. Never change eligibility or survive a change of parent.
#[derive(Default)]
pub(crate) struct C4Retries {
    parent: B256,
    unavailable: BTreeSet<u64>,
    retried: BTreeSet<u64>,
}

impl C4Relay {
    /// Keep completed timeouts across the outer attempt cap, but always read a fresh head.
    pub(crate) async fn attempt(
        &self,
        proposer: Recipient<ProposeC4>,
        retries: &mut C4Retries,
    ) -> Result<()> {
        let (window, progress) = self.io.observe().await?;
        ensure!(window.timestamp < window.deadline, "C4 deadline elapsed");
        if retries.parent != window.parent {
            *retries = C4Retries {
                parent: window.parent,
                ..Default::default()
            };
        }
        let mut request = ProposeC4 {
            window,
            progress,
            unavailable: retries.unavailable.clone(),
        };
        let timeout = Duration::from_secs(30);
        loop {
            let Some(proposal) = proposer.send(request.clone()).timeout(timeout).await?? else {
                // Every alternative has been tried or the stall healed. Allow recovered peers.
                *retries = C4Retries::default();
                return Ok(());
            };
            // join_all preserves proposal order, even when the last owner answers first.
            let replies = futures_util::future::join_all(proposal.dealers.iter().map(|dealer| {
                actix::clock::timeout(timeout, self.io.approve(dealer.party_id, proposal.clone()))
            }))
            .await;
            let mut approvals = Vec::with_capacity(replies.len());
            let mut retry = false;
            for (dealer, reply) in proposal.dealers.iter().zip(replies) {
                let id = dealer.party_id;
                match reply {
                    Ok(Ok(signature)) => approvals.push(signature),
                    _ if !proposal.parent.is_zero() && retries.retried.insert(id) => retry = true,
                    _ => {
                        ensure!(
                            retries.unavailable.insert(id),
                            "repeated unavailable C4 dealer"
                        );
                    }
                }
            }
            if retry {
                actix::clock::sleep(self.retry).await;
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
            request.unavailable.clone_from(&retries.unavailable);
            if approvals.len() != proposal.dealers.len() {
                continue;
            }
            if proposer.send(request).timeout(timeout).await??.as_ref() == Some(&proposal) {
                self.io.submit(proposal, approvals).await?;
            }
            *retries = C4Retries::default();
            return Ok(());
        }
    }
}
