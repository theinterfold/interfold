// SPDX-License-Identifier: LGPL-3.0-only

//! Read the deadlines frozen for an E3 when its committee was finalized.

use crate::{
    contracts::{synchronized_dkg::ISynchronizedAttemptTiming, IInterfold},
    helpers::EthProvider,
};
use alloy::{primitives::Address, providers::Provider};
use anyhow::{ensure, Context, Result};
use e3_events::E3id;
use e3_request::canonical_key::{CanonicalPublicKeys, FailoverTiming};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CanonicalDkgTiming {
    pub deadline_unix_secs: u64,
    pub window_secs: u64,
}

/// Frozen deadline and chain time from the same head; host wall time is not lifecycle authority.
pub async fn read_decryption_window<P: Provider + Clone>(
    provider: &EthProvider<P>,
    address: Address,
    e3: &E3id,
) -> Result<(u64, u64)> {
    decryption_window(provider, address, e3, None, |_| {}).await
}

impl<P: Provider + Clone> EthProvider<P> {
    /// Fetch phase budgets only for a confirmed masked request, at the same head as
    /// the frozen deadline. Keep them on the shared projection through takeover.
    pub async fn read_synchronized_window(
        &self,
        address: Address,
        e3: &E3id,
        keys: &CanonicalPublicKeys,
    ) -> Result<(u64, u64)> {
        decryption_window(self, address, e3, Some(keys), |_| {}).await
    }
}

pub(crate) async fn decryption_window<P: Provider + Clone>(
    provider: &EthProvider<P>,
    address: Address,
    e3: &E3id,
    keys: Option<&CanonicalPublicKeys>,
    observe_head: impl FnOnce(u64),
) -> Result<(u64, u64)> {
    ensure!(
        provider.chain_id() == e3.chain_id(),
        "decryption deadline reader is on the wrong chain"
    );
    let contract = IInterfold::new(address, provider.provider());
    let head = provider
        .provider()
        .get_block_by_number(alloy::eips::BlockNumberOrTag::Latest)
        .await?
        .context("missing head for decryption deadline")?
        .header;
    // The writer must retain this observation even if a subsequent RPC fails.
    observe_head(head.timestamp);
    let id = e3.clone().try_into()?;
    let deadline: u64 = contract
        .getDeadlines(id)
        .block(head.hash.into())
        .call()
        .await?
        .decryptionDeadline
        .try_into()?;
    ensure!(deadline > 0, "missing frozen decryption deadline for {e3}");
    if let Some(keys) = keys.filter(|k| k.needs_failover_timing(e3)) {
        let window: u64 = contract
            .getE3TimeoutConfig(id)
            .block(head.hash.into())
            .call()
            .await?
            .decryptionWindow
            .try_into()?;
        let e = contract.getE3(id).block(head.hash.into()).call().await?;
        let policy = ISynchronizedAttemptTiming::new(e.decryptionVerifier, provider.provider())
            .attemptTiming()
            .block(head.hash.into())
            .call()
            .await?;
        keys.configure_synchronized_failover(
            e3,
            FailoverTiming {
                opened_at: deadline
                    .checked_sub(window)
                    .context("invalid frozen decryption window")?,
                deadline,
                commitment_window: policy.commitmentWindow,
                proof_window: policy.proofWindow,
                ready_ttl: policy.readyTtl,
                proposer_stagger: policy.proposerStagger,
                completion_reserve: policy.completionReserve,
            },
        )?;
    }
    Ok((deadline, head.timestamp))
}

pub async fn read_canonical_dkg_timing<P: Provider + Clone>(
    provider: &EthProvider<P>,
    contract_address: Address,
    e3_id: &E3id,
) -> Result<CanonicalDkgTiming> {
    let id = e3_id.clone().try_into()?;
    let contract = IInterfold::new(contract_address, provider.provider());
    let stage = contract.getE3Stage(id).call().await?;
    ensure!(
        stage == 2,
        "E3 {e3_id} is not at CommitteeFinalized (stage {stage})"
    );

    let deadline_unix_secs = contract
        .getDeadlines(id)
        .call()
        .await?
        .dkgDeadline
        .try_into()
        .context("DKG deadline does not fit in u64")?;
    let window_secs = contract
        .getE3TimeoutConfig(id)
        .call()
        .await?
        .dkgWindow
        .try_into()
        .context("DKG window does not fit in u64")?;
    ensure!(
        deadline_unix_secs > 0 && window_secs > 0,
        "E3 {e3_id} has no frozen DKG timing"
    );

    Ok(CanonicalDkgTiming {
        deadline_unix_secs,
        window_secs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::{
        primitives::{Bytes, U256},
        providers::ProviderBuilder,
        sol_types::SolValue,
        transports::mock::Asserter,
    };

    #[tokio::test]
    async fn reads_the_e3_frozen_deadline_and_window() -> Result<()> {
        let asserter = Asserter::new();
        asserter.push_success(&"0x1");
        let provider =
            EthProvider::new(ProviderBuilder::new().connect_mocked_client(asserter.clone()))
                .await?;
        asserter.push_success(&Bytes::from(U256::from(2).abi_encode()));
        asserter.push_success(&Bytes::from(
            (U256::from(4_600), U256::ZERO, U256::ZERO).abi_encode(),
        ));
        asserter.push_success(&Bytes::from(
            (U256::from(3_600), U256::ZERO, U256::ZERO).abi_encode(),
        ));

        let timing =
            read_canonical_dkg_timing(&provider, Address::ZERO, &E3id::new("7", 1)).await?;

        assert_eq!(
            timing,
            CanonicalDkgTiming {
                deadline_unix_secs: 4_600,
                window_secs: 3_600,
            }
        );
        Ok(())
    }

    #[tokio::test]
    async fn does_not_start_dkg_before_committee_finalization() -> Result<()> {
        let asserter = Asserter::new();
        asserter.push_success(&"0x1");
        let provider =
            EthProvider::new(ProviderBuilder::new().connect_mocked_client(asserter.clone()))
                .await?;
        asserter.push_success(&Bytes::from(U256::from(1).abi_encode()));

        let error = read_canonical_dkg_timing(&provider, Address::ZERO, &E3id::new("7", 1))
            .await
            .unwrap_err();

        assert!(error.to_string().contains("not at CommitteeFinalized"));
        Ok(())
    }
}
