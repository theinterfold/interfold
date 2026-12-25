// SPDX-License-Identifier: LGPL-3.0-only

//! The C4 wrapper is frozen per request. Preserve its emitting address in the journal so
//! replay checks it against the registry context, even when two wrappers share an ABI.

use super::*;
use alloy::providers::{Provider, WalletProvider};
use e3_events::{DkgDealer, EvmLogObserved};
use e3_evm_contracts::synchronized_dkg::ISynchronizedC4::{self, C4RosterAccepted, Proposal};
use e3_request::canonical_key::{C4Proposal, C4Window};

pub fn c4_reader(next: &crate::EvmEventProcessor) -> crate::EvmEventProcessor {
    crate::EvmParser::with_emitter(next, |row| {
        Ok(observe_c4_roster(row.chain_id, &row.log)?.into())
    })
    .start()
    .recipient()
}

/// Read timing and preflight at one head. A different parent means wait for confirmation;
/// the head must never supply a missing roster or authorize any local calculation.
pub async fn read_c4_window<P: Provider + Clone>(
    provider: &crate::EthProvider<P>,
    keys: &CanonicalPublicKeys,
    id: &E3id,
) -> Result<C4Window> {
    ensure!(
        provider.chain_id() == id.chain_id() && keys.uses_c4_rounds(id) && keys.get(id).is_none(),
        "not an open C4 request"
    );
    let wrapper = keys
        .synchronized_context(id)
        .context("no C4 wrapper")?
        .verifying_contract;
    let controller = keys
        .synchronized_selection(id)
        .context("no C4 committee")?
        .interfold_address;
    let provider = provider.provider();
    let head = provider
        .get_block_by_number(alloy::eips::BlockNumberOrTag::Latest)
        .await?
        .context("missing C4 head")?
        .header;
    let controller = e3_evm_contracts::IInterfold::new(controller, provider);
    let numeric: U256 = id.clone().try_into()?;
    let e3 = controller
        .getE3(numeric)
        .block(head.hash.into())
        .call()
        .await?;
    let dkg = controller
        .getDeadlines(numeric)
        .block(head.hash.into())
        .call()
        .await?
        .dkgDeadline;
    let deadline = dkg.min(e3.inputWindow[1]).try_into()?;
    let parent = ISynchronizedC4::new(wrapper, provider)
        .currentRoster(numeric)
        .block(head.hash.into())
        .call()
        .await?;
    ensure!(
        e3.pkVerifier == wrapper
            && e3.committeePublicKey == B256::ZERO
            && head.timestamp < deadline
            && parent == keys.c4_round(id).map(|r| r.digest).unwrap_or_default(),
        "C4 head closed or ahead of confirmed history"
    );
    Ok(C4Window {
        parent,
        deadline,
        timestamp: head.timestamp,
    })
}

/// One relay attempt. Losing a race, or losing the receipt, requires a fresh observation of
/// confirmed history before replanning. Only the reader can install the successor.
pub async fn relay_c4_advance<P: Provider + WalletProvider + Clone + 'static>(
    provider: &crate::EthProvider<P>,
    keys: &CanonicalPublicKeys,
    id: &E3id,
    proposal: &C4Proposal,
    approvals: &[alloy::primitives::Signature],
) -> Result<alloy::rpc::types::TransactionReceipt> {
    let window = read_c4_window(provider, keys, id).await?;
    ensure!(
        window.deadline == proposal.deadline && window.parent == proposal.parent,
        "stale C4 proposal"
    );
    let wrapper = keys
        .synchronized_context(id)
        .context("missing C4 wrapper")?
        .verifying_contract;
    let payload = prepare_c4_advance(keys, id, proposal, approvals)?;
    let contract = ISynchronizedC4::new(wrapper, provider.provider());
    let call = contract.advanceRoster(id.clone().try_into()?, proposal.parent, payload);
    call.call().await?;
    let receipt = crate::send_with_next_nonce(provider, call)
        .await?
        .get_receipt()
        .await?;
    e3_evm_transactions::require_successful_receipt("advance C4 roster", &receipt)?;
    Ok(receipt)
}

/// Assemble an ordered call for any relayer, including a standby. There is no proposer key.
/// A successful preflight or a mined transaction alone must never update local C4 authority.
pub fn prepare_c4_advance(
    keys: &CanonicalPublicKeys,
    id: &E3id,
    proposal: &C4Proposal,
    signatures: &[alloy::primitives::Signature],
) -> Result<Proposal> {
    let digest = keys.c4_approval_digest(id, proposal)?;
    let selection = keys
        .synchronized_selection(id)
        .context("lost C4 committee")?;
    ensure!(
        signatures.len() == proposal.dealers.len(),
        "incomplete C4 approvals"
    );
    for (dealer, signature) in proposal.dealers.iter().zip(signatures) {
        ensure!(
            selection.committee.get(dealer.party_id as usize)
                == Some(&signature.recover_address_from_prehash(&digest)?),
            "wrong C4 owner or round"
        );
    }
    Ok(Proposal {
        dealers: proposal
            .dealers
            .iter()
            .map(|d| U256::from(d.party_id))
            .collect(),
        versions: proposal
            .dealers
            .iter()
            .map(|d| B256::from(d.contribution_hash))
            .collect(),
        approvals: signatures
            .iter()
            .map(|s| Bytes::copy_from_slice(&s.as_bytes()))
            .collect(),
    })
}

/// Adapter for an explicitly watched wrapper after the chain reader's confirmation boundary.
fn observe_c4_roster(chain_id: u64, log: &alloy::rpc::types::Log) -> Result<EvmLogObserved> {
    ensure!(
        !log.removed && log.block_number.is_some() && log.block_hash.is_some(),
        "unmined or removed C4 log"
    );
    let decoded = log.log_decode::<C4RosterAccepted>()?.inner.data;
    Ok(EvmLogObserved {
        contract: log.address().to_string(),
        chain_id,
        e3_id: Some(E3id::new(decoded.e3Id.to_string(), chain_id)),
        event_name: "C4RosterAccepted".into(),
        signature: Some(C4RosterAccepted::SIGNATURE.into()),
        known: true,
        topics: log.topics().iter().map(ToString::to_string).collect(),
        data: ArcBytes::from_bytes(&log.data().data),
    })
}

impl CanonicalKeyProjection {
    // Continuing after a rejected advance or publication would leave workers on the parent
    // while cold replay stops at the gap. Peer messages and candidate bytes are not authority.
    pub(super) fn is_c4_authority_fact(&self, event: &InterfoldEvent) -> bool {
        if event.source() != EventSource::Evm || event.block().is_none() {
            return false;
        }
        match event.get_data() {
            InterfoldEventData::EvmLogObserved(log) if log.event_name == "C4RosterAccepted" => true,
            InterfoldEventData::EvmLogObserved(_)
            | InterfoldEventData::E3Requested(_)
            | InterfoldEventData::SynchronizedDkgContextEstablished(_)
            | InterfoldEventData::CommitteeFinalized(_) => event
                .get_e3_id()
                .is_some_and(|id| self.keys.uses_c4_rounds(&id)),
            _ => false,
        }
    }

    pub(super) fn record_c4_round(
        &self,
        event: &InterfoldEvent,
        log: &EvmLogObserved,
    ) -> Result<()> {
        if !self.interfold_addresses.contains_key(&log.chain_id) {
            return Ok(());
        }
        let topics = log
            .topics
            .iter()
            .map(|t| t.parse::<B256>())
            .collect::<Result<Vec<_>, _>>()?;
        let row = C4RosterAccepted::decode_raw_log(topics, &log.data)?;
        let id = E3id::new(row.e3Id.to_string(), log.chain_id);
        ensure!(
            log.e3_id.as_ref() == Some(&id)
                && event.aggregate_id().to_chain_id() == Some(log.chain_id)
                && row.dealers.len() == row.versions.len(),
            "inconsistent C4 observation"
        );
        // A watched wrapper can also serve profiles the request reader skipped.
        // A tracked request still requires its complete committee and parent history.
        if !self.requests.contains_key(&id) {
            return Ok(());
        }
        let dealers = row
            .dealers
            .into_iter()
            .zip(row.versions)
            .map(|(party, version)| {
                Ok(DkgDealer {
                    party_id: party.try_into()?,
                    contribution_hash: version.0,
                })
            })
            .collect::<Result<_>>()?;
        self.keys.remember_c4_round(
            id,
            log.contract.parse()?,
            C4Proposal {
                parent: row.parent,
                dealers,
                deadline: row.deadline.try_into()?,
            },
            row.digest,
            row.replaceAfter.try_into()?,
        )
    }
}
