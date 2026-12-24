// SPDX-License-Identifier: LGPL-3.0-only

use super::*;
use crate::contracts::ISynchronizedDkgPublication;
use crate::helpers::send_with_next_nonce_if;
use alloy::sol_types::SolValue;
use e3_evm_transactions::{RPC_RETRY_ATTEMPTS, RPC_RETRY_FIRST_DELAY_MS};
use e3_request::canonical_key::CanonicalDkgAnchors;
use e3_utils::{backoff_delay, retry_with_backoff, RetryError};
use std::sync::Mutex;
use tokio::time::Instant;

const COLLECTOR_POLL_CAP: Duration = Duration::from_secs(8);

struct CollectorWait {
    start: Instant,
    budget: Duration,
    polls: u32,
}

impl CollectorWait {
    fn observe_head(&mut self, requested: Instant, ttl: Duration) {
        // A newer head can shorten the wait. A stalled head or RPC retry cannot extend it.
        self.budget = self
            .budget
            .min(requested.duration_since(self.start).saturating_add(ttl));
    }

    fn remaining(&self) -> Duration {
        self.budget.saturating_sub(self.start.elapsed())
    }

    fn next_delay(&mut self) -> Duration {
        self.polls = self.polls.saturating_add(1);
        backoff_delay(
            Duration::from_millis(RPC_RETRY_FIRST_DELAY_MS),
            self.polls,
            COLLECTOR_POLL_CAP,
        )
        .min(self.remaining())
    }
}

impl<P: Provider + WalletProvider + Clone + 'static> CiphernodeRegistrySolWriter<P> {
    /// Explicit qualification boundary. Preflight can suppress a duplicate transaction, but
    /// only confirmed registry logs extend the local authorization history.
    pub async fn advance_decryption_definition(
        provider: EthProvider<P>,
        keys: &CanonicalPublicKeys,
        intent: &e3_events::SynchronizedAdvanceReady,
    ) -> Result<Option<TransactionReceipt>> {
        anyhow::ensure!(
            provider.chain_id() == intent.e3_id.chain_id(),
            "wrong attempt chain"
        );
        // A transport failure can come after broadcast. Recheck settlement, the current
        // certificate and its expiry on every try, keeping one wait budget across retries.
        let ttl = keys
            .synchronized_ready_ttl(&intent.e3_id)
            .context("missing frozen READY lifetime")?;
        let lifetime = Duration::from_secs(ttl);
        let collector_wait = Mutex::new(CollectorWait {
            start: Instant::now(),
            budget: lifetime,
            polls: 0,
        });
        let advance = retry_with_backoff(
            || async {
                Self::try_advance(&provider, keys, intent, &collector_wait)
                    .await
                    .map_err(|error| {
                        let encoded = format!("{error:?}");
                        // InvalidDecryptionAttempt also covers a lagging block during
                        // estimation. Recheck settlement, time and evidence on retry.
                        if [
                            ISynchronizedDkgPublication::InvalidDecryptionReady::SELECTOR,
                            ISynchronizedDkgPublication::StaleDecryptionAttempt::SELECTOR,
                        ]
                        .into_iter()
                        .any(|selector| contains_error_selector(&encoded, selector))
                        {
                            RetryError::Failure(error)
                        } else {
                            RetryError::Retry(error)
                        }
                    })
            },
            RPC_RETRY_ATTEMPTS,
            RPC_RETRY_FIRST_DELAY_MS,
        );
        // A stalled RPC or receipt must release this parent's slot. A broadcast
        // can still land, so keep its nonce reservation and rely on confirmed logs.
        tokio::time::timeout(lifetime, advance).await.unwrap_or_else(|_| {
            tracing::warn!(e3 = %intent.e3_id, parent = intent.parent, "READY lifetime elapsed without a confirmed receipt");
            Ok(None)
        })
    }

    async fn try_advance(
        provider: &EthProvider<P>,
        keys: &CanonicalPublicKeys,
        intent: &e3_events::SynchronizedAdvanceReady,
        collector_wait: &Mutex<CollectorWait>,
    ) -> Result<Option<TransactionReceipt>> {
        let e3 = &intent.e3_id;
        let key = keys.get(e3).context("missing confirmed decryption key")?;
        let (ct, _) = keys
            .synchronized_opening(e3)
            .context("missing confirmed ciphertext")?;
        let plan = keys
            .synchronized_decryption_definition(e3, key.params_profile, std::slice::from_ref(&ct))?
            .context("missing attempt authority")?;
        anyhow::ensure!(plan.designated_mask().is_some(), "fixed-set decryption");
        let id = e3.clone().try_into()?;
        let registry = plan.authority().context.registry;
        let contract = ISynchronizedDkgPublication::new(registry, provider.provider());
        if plan.attempt().number != intent.parent {
            return Ok(None);
        }
        let sender = provider.provider().default_signer_address();
        let proposer = plan
            .authority()
            .party_ids
            .iter()
            .copied()
            .find(|&p| plan.roster_signer(p).ok() == Some(sender))
            .context("proposer outside confirmed roster")?;
        // Keyshare emits each certificate once. Allow verification to catch up without
        // spending transport retries, bounded by the remaining TTL even if the head stalls.
        loop {
            if contract
                .isAuthorizedDecryptionSet(id, intent.designated)
                .call()
                .await?
            {
                return Ok(None);
            }
            let requested = Instant::now();
            let (deadline, now) = crate::dkg_timing::decryption_window(
                provider,
                key.interfold_address,
                e3,
                Some(keys),
                |timestamp| {
                    let ttl = intent.ready.valid_until.saturating_sub(timestamp);
                    collector_wait
                        .lock()
                        .expect("collector wait lock")
                        .observe_head(requested, Duration::from_secs(ttl));
                },
            )
            .await?;
            if now >= intent.ready.valid_until.min(deadline)
                || plan.check_current(keys, &ct).is_err()
            {
                return Ok(None);
            }
            // A new scan can start during gas estimation or the signer lock wait.
            // If it is still pending, resume polling against the same expiry.
            let mut lag = None;
            let mut should_send = || match keys.preflight_synchronized_failover(&plan) {
                Ok(None) => false,
                Ok(Some((delivery, timing, active))) => {
                    if timing.deadline != deadline {
                        return false;
                    }
                    let matches_at = |timestamp| {
                        delivery
                            .certificate(&plan, timing, timestamp, active, proposer)
                            .as_ref()
                            == Some(intent)
                    };
                    if !matches_at(now) {
                        // The writer's provider can trail the signing head across a vote
                        // interval or proposer stagger. Only wait if the same evidence still
                        // selects this exact certificate by its last usable second.
                        if matches_at(intent.ready.valid_until - 1) {
                            lag = Some(anyhow::anyhow!("writer head precedes READY eligibility"));
                        }
                        return false;
                    }
                    !collector_wait
                        .lock()
                        .expect("collector wait lock")
                        .remaining()
                        .is_zero()
                }
                Err(error) => {
                    lag = Some(error);
                    false
                }
            };
            if should_send() {
                let certificate = ISynchronizedDkgPublication::Certificate {
                    parent: intent.parent,
                    removed: intent.ready.removed,
                    designated: intent.designated,
                    phase: intent.ready.phase as u8,
                    validUntil: intent.ready.valid_until,
                    signatures: intent
                        .signatures
                        .iter()
                        .map(|s| Bytes::copy_from_slice(s))
                        .collect(),
                }
                .abi_encode();
                if let Some(pending) = send_with_next_nonce_if(
                    provider,
                    contract.advanceDecryptionAttempt(id, certificate.into()),
                    should_send,
                )
                .await?
                {
                    let receipt = pending.get_receipt().await?;
                    require_successful_receipt("advance decryption attempt", &receipt)?;
                    return Ok(Some(receipt));
                }
            }
            let Some(error) = lag else {
                return Ok(None);
            };
            let delay = collector_wait
                .lock()
                .expect("collector wait lock")
                .next_delay();
            if delay.is_zero() {
                return Ok(None);
            }
            debug!(%error, ?delay, "Waiting for synchronized advance preflight");
            tokio::time::sleep(delay).await;
        }
    }
}

#[derive(Debug)]
struct ConflictingAuthority;
impl std::fmt::Display for ConflictingAuthority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "on-chain synchronized authority differs from local publication"
        )
    }
}
impl std::error::Error for ConflictingAuthority {}

pub(super) fn is_terminal(error: &anyhow::Error) -> bool {
    error.is::<ConflictingAuthority>()
        || [
            ISynchronizedDkgPublication::InvalidSynchronizedDkgPublication::SELECTOR,
            ISynchronizedDkgPublication::InvalidPublication::SELECTOR,
        ]
        .into_iter()
        .any(|selector| contains_error_selector(&format!("{error:?}"), selector))
}

pub(super) fn authority(
    candidate: &CanonicalPublicKey,
) -> Result<(Address, ISynchronizedDkgPublication::Authority)> {
    let CanonicalDkgAnchors::Synchronized(anchors) = &candidate.dkg_anchors else {
        anyhow::bail!("synchronized publication requires distinct setup authority");
    };
    Ok((
        anchors.context.registry,
        ISynchronizedDkgPublication::Authority {
            version: anchors.version,
            verifier: anchors.context.verifying_contract,
            cryptoConfigId: anchors.context.crypto_config_id.into(),
            setupBinding: anchors.setup_binding.into(),
            dealerBatch: anchors.dealer_batch.into(),
            pkCommitment: candidate.pk_commitment.into(),
            partyIds: anchors.party_ids.iter().copied().map(U256::from).collect(),
            thresholdPkCommits: anchors
                .threshold_pk_commits
                .iter()
                .copied()
                .map(B256::from)
                .collect(),
            skAggCommits: anchors
                .sk_agg_commits
                .iter()
                .copied()
                .map(B256::from)
                .collect(),
            keyBundleCommits: anchors
                .key_bundle_commits
                .iter()
                .copied()
                .map(B256::from)
                .collect(),
        },
    ))
}

async fn settled<P: Provider + WalletProvider + Clone + 'static>(
    provider: EthProvider<P>,
    registry: Address,
    id: U256,
    expected: ISynchronizedDkgPublication::Authority,
) -> Result<bool> {
    let contract = ISynchronizedDkgPublication::new(registry, provider.provider());
    let actual = contract.getSynchronizedDkgAuthority(id).call().await?;
    if actual.version == 0 {
        return Ok(false);
    }
    if actual != expected {
        return Err(ConflictingAuthority.into());
    }
    Ok(true)
}

/// Explicit below-admission qualification boundary. Uses confirmed selection/context and actual
/// registry/receipt checks; it does not enable runtime profile admission or install key authority.
pub async fn publish_synchronized_committee_definition<
    P: Provider + WalletProvider + Clone + 'static,
>(
    provider: EthProvider<P>,
    keys: &CanonicalPublicKeys,
    intent: &SynchronizedDkgPublicationReady,
) -> Result<Vec<TransactionReceipt>> {
    anyhow::ensure!(
        provider.chain_id() == intent.e3_id.chain_id(),
        "publication belongs to another chain"
    );
    let selection = keys
        .synchronized_selection(&intent.e3_id)
        .context("missing confirmed selection")?;
    let context = keys
        .synchronized_context(&intent.e3_id)
        .context("missing frozen context")?;
    let candidate = selection.validate_publication(context, intent)?;
    if let Some(confirmed) = keys.get(&intent.e3_id) {
        anyhow::ensure!(
            confirmed == candidate,
            "publication differs from confirmed authority"
        );
    }
    publish_validated(provider, intent, &candidate).await
}

pub(super) async fn publish_validated<P: Provider + WalletProvider + Clone + 'static>(
    provider: EthProvider<P>,
    intent: &SynchronizedDkgPublicationReady,
    candidate: &CanonicalPublicKey,
) -> Result<Vec<TransactionReceipt>> {
    let (registry, expected) = authority(candidate)?;
    let id: U256 = intent.e3_id.clone().try_into()?;
    let mut receipts = Vec::new();
    if !settled(provider.clone(), registry, id, expected.clone()).await? {
        let publication = ISynchronizedDkgPublication::Publication {
            pkCommitment: expected.pkCommitment,
            dealerBatch: expected.dealerBatch,
            partyIds: expected.partyIds.clone(),
            proof: encode_zk_proof(&intent.proof)?,
            signatures: intent
                .consents
                .iter()
                .map(|consent| Bytes::copy_from_slice(&consent.signature))
                .collect(),
        };
        let outcome = send_tx_idempotent(
            "publishSynchronizedCommittee",
            &["CommitteeNotFinalized"],
            || settled(provider.clone(), registry, id, expected.clone()),
            || {
                let provider = provider.clone();
                let publication = publication.clone();
                async move {
                    let contract = ISynchronizedDkgPublication::new(registry, provider.provider());
                    let pending = send_with_next_nonce(
                        &provider,
                        contract.publishSynchronizedCommittee(id, publication),
                    )
                    .await?;
                    let receipt = pending.get_receipt().await?;
                    require_successful_receipt("publish synchronized committee", &receipt)?;
                    Ok(receipt)
                }
            },
        )
        .await?;
        if let Some(receipt) = outcome.receipt() {
            receipts.push(receipt.clone());
        }
    }
    // A preflight/receipt is transaction settlement, not confirmed canonical-key admission.
    // Compare all anchors again before completing a partially published key after restart.
    anyhow::ensure!(
        settled(provider.clone(), registry, id, expected).await?,
        "synchronized authority unavailable after publication"
    );
    receipts.push(
        super::super::effects::publish_committee_public_key_to_registry(
            provider,
            registry,
            intent.e3_id.clone(),
            intent.expected.public_key.clone(),
        )
        .await?,
    );
    Ok(receipts)
}
