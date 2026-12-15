// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

use crate::{Account, Call, Estimate, KeyChunk, OnChain, RpcError};
use alloy::{
    eips::{eip1559::Eip1559Estimation, BlockId},
    network::TransactionBuilder,
    providers::{Provider, WalletProvider},
    rpc::types::{Filter, TransactionRequest},
    transports::{RpcError as TransportFailure, TransportErrorKind},
};
use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use alloy_sol_types::SolEvent;
use e3_evm_contracts::ICiphernodeRegistry::CommitteePublicKeyChunkPublished;
use e3_evm_transactions::nonce::{broadcast_refused, next_free_nonce};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fs,
    future::IntoFuture,
    io::{self, Write},
    path::{Path, PathBuf},
    sync::{Mutex as SyncMutex, PoisonError},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::Mutex;
use tracing::warn;

/// How long a send waits for its receipt before the writer checks the chain again.
const RECEIPT_TIMEOUT: Duration = Duration::from_secs(300);

/// The operator's account on one chain over JSON-RPC. Calls run concurrently; only choosing a
/// nonce and broadcasting take turns. Whether a call goes out follows the reader's view of the
/// chain: it is checked against the confirmed head and counts as landed once its block is
/// confirmed, so no reorg the reader would survive undoes a call the writer finished. Its gas
/// follows where it will run, the newest block.
pub struct Wallet<P> {
    provider: P,
    chain_id: u64,
    /// Blocks closer to the head than this may still be replaced.
    confirmations: u64,
    nonces: Mutex<Nonces>,
    /// How many senders drive each call, by the call's hash: a send under way, or a delivery that
    /// waits to try again.
    driven: SyncMutex<HashMap<B256, usize>>,
}

struct Nonces {
    /// The nonces this process sent, with their send times.
    sent: BTreeMap<u64, Instant>,
    unmined: Unmined,
    /// The unmined nonces whose calls had no sender at the last pass.
    suspects: BTreeSet<u64>,
}

impl Nonces {
    /// Undoes a send the chain node refused, which never ran: a new send frees its nonce, and a
    /// replacement leaves the transaction it was to replace as it was, fees included, so the next
    /// replacement raises them from what the chain has.
    fn refused(&mut self, nonce: u64, replaced: Option<Pending>) {
        if replaced.is_none() {
            self.sent.remove(&nonce);
        }
        self.unmined.settle(|sends| {
            match replaced {
                Some(earlier) => sends.insert(nonce, earlier),
                None => sends.remove(&nonce),
            };
        });
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Sent {
    nonce: u64,
    fees: Eip1559Estimation,
}

/// A transaction at a nonce the chain has not used yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Pending {
    /// The hash of the call's target and data; none for the empty transaction that frees the
    /// nonce.
    call: Option<B256>,
    /// The highest fees of the sends at this nonce that a chain node may still hold, which a
    /// replacement must beat; a later send at lower fees, as one capped by the balance, does not
    /// lower them.
    #[serde(with = "fees")]
    fees: Eip1559Estimation,
    /// When it was sent last, in Unix seconds.
    at: u64,
}

/// The last send at each nonce the chain has not used yet. It is kept in a file, so that after a
/// restart the node still replaces a transaction stuck on low fees instead of queueing behind it.
struct Unmined {
    path: PathBuf,
    sends: BTreeMap<u64, Pending>,
    /// The file misses a settled change; the next write brings it up to date.
    behind: bool,
}

impl Unmined {
    fn open(path: PathBuf) -> io::Result<Self> {
        let sends = match fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => BTreeMap::new(),
            Err(error) => return Err(error),
        };
        Ok(Self {
            path,
            sends,
            behind: false,
        })
    }

    /// The nonce of `call`'s unmined send, and the send.
    fn of(&self, call: &B256) -> Option<(u64, Pending)> {
        let mut sends = self.sends.iter();
        let (nonce, pending) = sends.find(|(_, pending)| pending.call == Some(*call))?;
        Some((*nonce, *pending))
    }

    /// Keeps a send before its broadcast. It counts only once the file holds it for good, so a
    /// broadcast is never made that a restart would not know. A send at a kept nonce replaces the
    /// earlier one, which a chain node may still hold, so the record keeps the higher of each fee.
    fn insert(&mut self, nonce: u64, mut pending: Pending) -> io::Result<()> {
        if let Some(earlier) = self.sends.get(&nonce) {
            pending.fees = Eip1559Estimation {
                max_fee_per_gas: pending
                    .fees
                    .max_fee_per_gas
                    .max(earlier.fees.max_fee_per_gas),
                max_priority_fee_per_gas: pending
                    .fees
                    .max_priority_fee_per_gas
                    .max(earlier.fees.max_priority_fee_per_gas),
            };
        }
        if self.sends.get(&nonce) == Some(&pending) && !self.behind {
            return Ok(());
        }
        let mut sends = self.sends.clone();
        sends.insert(nonce, pending);
        self.write(&sends)?;
        self.sends = sends;
        self.behind = false;
        Ok(())
    }

    /// Forgets the send at `nonce` if it still carries `call`.
    fn landed(&mut self, nonce: u64, call: &B256) {
        self.settle(|sends| {
            if sends
                .get(&nonce)
                .is_some_and(|sent| sent.call == Some(*call))
            {
                sends.remove(&nonce);
            }
        });
    }

    /// Forgets the sends whose nonces the chain used, `mined` being the account's mined count.
    fn forget_mined(&mut self, mined: u64) {
        self.settle(|sends| sends.retain(|nonce, _| *nonce >= mined));
    }

    /// Applies what the process learned of sends that ended or never went out. It is already
    /// true, so it counts at once and fails nothing; the file follows, now or at the next write.
    /// Until it does, a restart meets such a send as one that may have gone out, and sends its call
    /// again at the same nonce.
    fn settle(&mut self, change: impl FnOnce(&mut BTreeMap<u64, Pending>)) {
        let before = self.sends.clone();
        change(&mut self.sends);
        if self.sends == before && !self.behind {
            return;
        }
        self.behind = match self.write(&self.sends) {
            Ok(()) => false,
            Err(error) => {
                warn!(%error, "saving the unmined sends failed; the next write tries again");
                true
            }
        };
    }

    fn write(&self, sends: &BTreeMap<u64, Pending>) -> io::Result<()> {
        let partial = self.path.with_extension("partial");
        let mut file = fs::File::create(&partial)?;
        file.write_all(&serde_json::to_vec(sends)?)?;
        file.sync_all()?;
        fs::rename(&partial, &self.path)?;
        let dir = self.path.parent().filter(|dir| !dir.as_os_str().is_empty());
        fs::File::open(dir.unwrap_or(Path::new(".")))?.sync_all()
    }
}

mod fees {
    use alloy::eips::eip1559::Eip1559Estimation;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub(super) fn serialize<S: Serializer>(
        fees: &Eip1559Estimation,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        (fees.max_fee_per_gas, fees.max_priority_fee_per_gas).serialize(serializer)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Eip1559Estimation, D::Error> {
        let (max_fee_per_gas, max_priority_fee_per_gas) = Deserialize::deserialize(deserializer)?;
        Ok(Eip1559Estimation {
            max_fee_per_gas,
            max_priority_fee_per_gas,
        })
    }
}

/// A call sent again while its last send waits replaces that transaction at higher fees, so it
/// does not queue behind a transaction stuck on low fees. Nodes take a replacement only for at
/// least a tenth more on both fees.
///
/// The raise stops at `ceiling`, the most per gas the balance pays, but never below the market's
/// `fees`. The earlier send may never have gone out, as one a restart found in the file: then the
/// chain node takes this one. A node that holds the earlier one refuses a raise too small.
fn replacement(earlier: Sent, fees: Eip1559Estimation, ceiling: u128) -> Sent {
    let raise = |fee: u128| fee + fee / 4 + 1;
    let max_fee_per_gas = fees
        .max_fee_per_gas
        .max(raise(earlier.fees.max_fee_per_gas).min(ceiling));
    let max_priority_fee_per_gas = fees
        .max_priority_fee_per_gas
        .max(raise(earlier.fees.max_priority_fee_per_gas))
        .min(max_fee_per_gas);
    Sent {
        nonce: earlier.nonce,
        fees: Eip1559Estimation {
            max_fee_per_gas,
            max_priority_fee_per_gas,
        },
    }
}

/// The most per gas `balance` pays for `gas`.
fn ceiling(balance: U256, gas: u64) -> u128 {
    u128::try_from(balance / U256::from(gas.max(1))).unwrap_or(u128::MAX)
}

/// Counts a call as driven for as long as it lives.
pub struct Driving<'a> {
    driven: &'a SyncMutex<HashMap<B256, usize>>,
    call: B256,
}

impl Drop for Driving<'_> {
    fn drop(&mut self) {
        let mut driven = self.driven.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(senders) = driven.get_mut(&self.call) {
            *senders -= 1;
            if *senders == 0 {
                driven.remove(&self.call);
            }
        }
    }
}

/// A call's identity in the account's records: the hash of its target and data.
fn call_hash(call: &Call) -> B256 {
    keccak256([call.to.as_slice(), &call.data].concat())
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

impl<P> Wallet<P> {
    fn driving(&self, call: B256) -> Driving<'_> {
        let mut driven = self.driven.lock().unwrap_or_else(PoisonError::into_inner);
        *driven.entry(call).or_default() += 1;
        Driving {
            driven: &self.driven,
            call,
        }
    }

    fn driven(&self, call: Option<B256>) -> bool {
        let driven = self.driven.lock().unwrap_or_else(PoisonError::into_inner);
        call.is_some_and(|call| driven.contains_key(&call))
    }
}

impl<P: Provider + WalletProvider> Wallet<P> {
    /// `unmined` is the file that keeps the sends the chain has not mined across restarts.
    pub fn new(
        provider: P,
        chain_id: u64,
        confirmations: u64,
        unmined: PathBuf,
    ) -> io::Result<Self> {
        let nonces = Nonces {
            sent: BTreeMap::new(),
            unmined: Unmined::open(unmined)?,
            suspects: BTreeSet::new(),
        };
        Ok(Self {
            provider,
            chain_id,
            confirmations,
            nonces: Mutex::new(nonces),
            driven: SyncMutex::new(HashMap::new()),
        })
    }

    /// Replaces the transaction at `nonce` with an empty one to the account itself, at fees a
    /// chain node takes as its replacement. Whichever of the two lands uses the nonce.
    async fn free(
        &self,
        nonces: &mut Nonces,
        account: Address,
        nonce: u64,
    ) -> Result<(), RpcError> {
        let Some(earlier) = nonces.unmined.sends.get(&nonce).copied() else {
            return Ok(());
        };
        let request = TransactionRequest::default()
            .with_from(account)
            .with_to(account)
            .with_value(U256::ZERO)
            .with_nonce(nonce)
            .with_chain_id(self.chain_id);
        let (estimate, balance, gas) = tokio::try_join!(
            self.provider.estimate_eip1559_fees(),
            self.provider.get_balance(account).into_future(),
            self.provider.estimate_gas(request.clone()).into_future(),
        )
        .map_err(RpcError::new)?;
        let ceiling = ceiling(balance, gas);
        let fees = replacement(
            Sent {
                nonce,
                fees: earlier.fees,
            },
            estimate,
            ceiling,
        )
        .fees;
        // Decided before the send is kept, as for any send.
        if fees.max_fee_per_gas > ceiling {
            warn!(
                nonce,
                "the balance cannot pay to free a nonce; the next pass tries again"
            );
            return Ok(());
        }
        let request = request
            .with_max_fee_per_gas(fees.max_fee_per_gas)
            .with_max_priority_fee_per_gas(fees.max_priority_fee_per_gas);
        // A delivery of the call can start during those reads. Then it keeps its transaction; a
        // delivery that starts later sends at a new nonce.
        if self.driven(earlier.call) {
            return Ok(());
        }
        let pending = Pending {
            call: None,
            fees,
            at: unix_now(),
        };
        // Kept before the broadcast, as for any send.
        nonces
            .unmined
            .insert(nonce, pending)
            .map_err(RpcError::new)?;
        match self
            .provider
            .send_transaction(request.with_gas_limit(gas))
            .await
        {
            Ok(_) => warn!(nonce, "freed a nonce whose call no one sends any more"),
            Err(error) => {
                let error = alloy::contract::Error::TransportError(error);
                if broadcast_refused(&error) {
                    nonces.refused(nonce, Some(earlier));
                }
                warn!(nonce, %error, "freeing a nonce failed; the next pass tries again");
            }
        }
        Ok(())
    }

    fn request(&self, call: &Call) -> TransactionRequest {
        TransactionRequest::default()
            .with_from(self.provider.default_signer_address())
            .with_to(call.to)
            .with_input(call.data.clone())
    }
}

/// What a call's failure says: the revert it hit, or a chain node that did not answer.
fn revert_of(error: TransportFailure<TransportErrorKind>) -> Result<Bytes, RpcError> {
    match error
        .as_error_resp()
        .and_then(|reply| reply.as_revert_data())
    {
        Some(revert) => Ok(revert),
        None => Err(RpcError::new(error)),
    }
}

/// Refuses a call whose window has ended: none of its calldata leaves the node from then on.
fn in_window(call: &Call) -> Result<(), RpcError> {
    match call.is_late() {
        true => Err(RpcError::new(io::Error::other("the call's window ended"))),
        false => Ok(()),
    }
}

impl<P: Provider + WalletProvider + Send + Sync> Account for Wallet<P> {
    async fn estimate(&self, call: &Call) -> Result<Estimate, RpcError> {
        let head = self
            .provider
            .get_block_number()
            .await
            .map_err(RpcError::new)?;
        let confirmed = BlockId::number(head.saturating_sub(self.confirmations));
        let request = self.request(call);
        // Each read hands the calldata to the chain node.
        in_window(call)?;
        if let Err(error) = self.provider.call(request.clone()).block(confirmed).await {
            return Ok(Estimate::Reverts(revert_of(error)?));
        }
        in_window(call)?;
        match self
            .provider
            .estimate_gas(request)
            .block(BlockId::latest())
            .await
        {
            Ok(gas) => Ok(Estimate::Gas(gas)),
            Err(error) => Ok(Estimate::NotYet(revert_of(error)?)),
        }
    }

    async fn key_chunk(&self, chunk: &KeyChunk) -> Result<OnChain, RpcError> {
        let head = self
            .provider
            .get_block_number()
            .await
            .map_err(RpcError::new)?;
        let filter = Filter::new()
            .address(chunk.registry)
            .event_signature(CommitteePublicKeyChunkPublished::SIGNATURE_HASH)
            .topic1(B256::from(chunk.e3))
            .topic2(self.provider.default_signer_address().into_word())
            .topic3(chunk.candidate)
            .from_block(chunk.since)
            .to_block(head);
        let logs = self
            .provider
            .get_logs(&filter)
            .await
            .map_err(RpcError::new)?;
        let oldest = logs
            .iter()
            .filter_map(|log| {
                let event = log.log_decode::<CommitteePublicKeyChunkPublished>().ok()?;
                (event.inner.data.chunkIndex == chunk.index).then_some(log.block_number?)
            })
            .min();
        Ok(match oldest {
            None => OnChain::Absent,
            Some(block) if block <= head.saturating_sub(self.confirmations) => OnChain::Confirmed,
            Some(_) => OnChain::Unconfirmed,
        })
    }

    /// Fees are estimated before the nonce is chosen, so the turn only signs and broadcasts. An
    /// RPC node's pending count can miss a transaction that another node behind the same endpoint
    /// accepted a moment ago, so a new nonce also skips the ones this process sent recently. The
    /// turn ends before the receipt, so a slow confirmation holds up no other call.
    async fn send(&self, call: &Call, estimate: u64) -> Result<bool, RpcError> {
        let key = call_hash(call);
        let _driving = self.driving(key);
        let account = self.provider.default_signer_address();
        // Independent reads: together they take one round trip.
        let (fees, balance) = tokio::try_join!(
            self.provider.estimate_eip1559_fees(),
            self.provider.get_balance(account).into_future(),
        )
        .map_err(RpcError::new)?;
        let (nonce, pending) = {
            let mut nonces = self.nonces.lock().await;
            let mined = self
                .provider
                .get_transaction_count(account)
                .latest()
                .await
                .map_err(RpcError::new)?;
            nonces.unmined.forget_mined(mined);
            let replaced = nonces.unmined.of(&key);
            let send = match replaced {
                Some((nonce, earlier)) => replacement(
                    Sent {
                        nonce,
                        fees: earlier.fees,
                    },
                    fees,
                    ceiling(balance, estimate),
                ),
                None => {
                    let count = self
                        .provider
                        .get_transaction_count(account)
                        .pending()
                        .await
                        .map_err(RpcError::new)?;
                    let mut nonce = next_free_nonce(&mut nonces.sent, count, Instant::now());
                    // A chain node's pending count can miss a transaction this account still
                    // keeps, as after a restart. Its nonce stays taken until it is mined or freed.
                    while nonces.unmined.sends.contains_key(&nonce)
                        || nonces.sent.contains_key(&nonce)
                    {
                        nonce += 1;
                    }
                    Sent { nonce, fees }
                }
            };
            // Decided before the send is kept: a call the chain would refuse leaves no trace.
            let affordable = balance / U256::from(send.fees.max_fee_per_gas.max(1));
            let affordable = u64::try_from(affordable).unwrap_or(u64::MAX);
            let gas = call
                .gas_limit(estimate, affordable)
                .map_err(RpcError::new)?;
            let unmined = Pending {
                call: Some(key),
                fees: send.fees,
                at: unix_now(),
            };
            // Kept before the broadcast: the node can take the transaction and lose its answer, or
            // this process can stop before the answer.
            nonces
                .unmined
                .insert(send.nonce, unmined)
                .map_err(RpcError::new)?;
            nonces.sent.insert(send.nonce, Instant::now());
            // The last look before the broadcast, after the writes above: a reverted transaction
            // still shows its calldata. A send that does not go out leaves the nonces as they were.
            if let Err(late) = in_window(call) {
                nonces.refused(send.nonce, replaced.map(|(_, earlier)| earlier));
                return Err(late);
            }
            let request = self
                .request(call)
                .with_gas_limit(gas)
                .with_max_fee_per_gas(send.fees.max_fee_per_gas)
                .with_max_priority_fee_per_gas(send.fees.max_priority_fee_per_gas)
                .with_chain_id(self.chain_id)
                .with_nonce(send.nonce);
            match self.provider.send_transaction(request).await {
                Ok(pending) => (send.nonce, pending),
                Err(error) => {
                    let error = alloy::contract::Error::TransportError(error);
                    if broadcast_refused(&error) {
                        let earlier = replaced.map(|(_, earlier)| earlier);
                        nonces.refused(send.nonce, earlier);
                    }
                    return Err(RpcError::new(error));
                }
            }
        };
        let receipt = pending
            .with_required_confirmations(self.confirmations + 1)
            .with_timeout(Some(RECEIPT_TIMEOUT))
            .get_receipt()
            .await
            .map_err(RpcError::new)?;
        let mut nonces = self.nonces.lock().await;
        nonces.unmined.landed(nonce, &key);
        Ok(receipt.status())
    }

    fn drive(&self, call: &Call) -> impl Send + '_ {
        self.driving(call_hash(call))
    }

    /// A transaction whose call no one sends any more, because the node stopped it or no longer
    /// owes it, can sit on low fees for good, and every later transaction of the account waits
    /// behind it. Such a nonce is freed when two passes in a row find no sender for its call: a
    /// call the node starts again can come between the two.
    async fn free_abandoned(&self) -> Result<(), RpcError> {
        let account = self.provider.default_signer_address();
        let mut nonces = self.nonces.lock().await;
        let mined = self
            .provider
            .get_transaction_count(account)
            .latest()
            .await
            .map_err(RpcError::new)?;
        nonces.unmined.forget_mined(mined);
        let unsent: BTreeSet<u64> = nonces
            .unmined
            .sends
            .iter()
            .filter(|(_, pending)| !self.driven(pending.call))
            .map(|(nonce, _)| *nonce)
            .collect();
        let free = &unsent & &nonces.suspects;
        nonces.suspects = &unsent - &free;
        for nonce in free {
            let call = nonces.unmined.sends.get(&nonce).and_then(|sent| sent.call);
            // A sender can start in the meantime; it then sends at a new nonce.
            if !self.driven(call) {
                self.free(&mut nonces, account, nonce).await?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod anvil_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::{
        network::EthereumWallet,
        providers::{mock::Asserter, ProviderBuilder},
        rpc::types::Log,
        signers::local::PrivateKeySigner,
    };
    use alloy_primitives::{Address, U256};
    use serde::de::DeserializeOwned;
    use serde_json::json;

    const CONFIRMATIONS: u64 = 3;

    fn wallet(
        asserter: Asserter,
        dir: &tempfile::TempDir,
    ) -> Wallet<impl Provider + WalletProvider> {
        let provider = ProviderBuilder::new()
            .wallet(EthereumWallet::from(PrivateKeySigner::random()))
            .connect_mocked_client(asserter);
        Wallet::new(provider, 1, CONFIRMATIONS, dir.path().join("unmined.json")).unwrap()
    }

    fn call() -> Call {
        Call {
            label: "acknowledgeNodeRelease",
            to: Address::repeat_byte(1),
            data: Bytes::from_static(&[1]),
            headroom: 0,
            until: None,
        }
    }

    /// The JSON-RPC error of a call that reverted with `data`.
    fn revert_payload<Payload: DeserializeOwned>(data: &str) -> Payload {
        let payload = json!({ "code": 3, "message": "execution reverted", "data": data });
        serde_json::from_value(payload).unwrap()
    }

    /// The gas is the newest block's; the confirmed state only says whether the call goes out.
    #[tokio::test]
    async fn the_gas_comes_from_the_estimate_after_the_confirmed_state_took_the_call() {
        let (asserter, dir) = (Asserter::new(), tempfile::tempdir().unwrap());
        asserter.push_success(&U256::from(100));
        asserter.push_success(&Bytes::new());
        asserter.push_success(&U256::from(259_000));
        let estimate = wallet(asserter, &dir).estimate(&call()).await.unwrap();
        assert_eq!(estimate, Estimate::Gas(259_000));
    }

    #[tokio::test]
    async fn the_confirmed_state_refusing_a_call_is_a_revert() {
        let (asserter, dir) = (Asserter::new(), tempfile::tempdir().unwrap());
        asserter.push_success(&U256::from(100));
        asserter.push_failure(revert_payload("0x1234"));
        let estimate = wallet(asserter, &dir).estimate(&call()).await.unwrap();
        assert_eq!(
            estimate,
            Estimate::Reverts(Bytes::from_static(&[0x12, 0x34]))
        );
    }

    #[tokio::test]
    async fn the_newest_blocks_refusing_a_call_is_not_yet_a_revert() {
        let (asserter, dir) = (Asserter::new(), tempfile::tempdir().unwrap());
        asserter.push_success(&U256::from(100));
        asserter.push_success(&Bytes::new());
        asserter.push_failure(revert_payload("0x1234"));
        let estimate = wallet(asserter, &dir).estimate(&call()).await.unwrap();
        assert_eq!(
            estimate,
            Estimate::NotYet(Bytes::from_static(&[0x12, 0x34]))
        );
    }

    #[tokio::test]
    async fn a_chain_node_that_does_not_answer_is_no_verdict() {
        let (asserter, dir) = (Asserter::new(), tempfile::tempdir().unwrap());
        asserter.push_success(&U256::from(100));
        asserter.push_failure_msg("the chain node is overloaded");
        assert!(wallet(asserter, &dir).estimate(&call()).await.is_err());
    }

    fn chunk(index: u16) -> KeyChunk {
        KeyChunk {
            registry: Address::repeat_byte(9),
            e3: U256::from(7),
            candidate: B256::repeat_byte(5),
            index,
            since: 10,
        }
    }

    /// A log of the chunk at `index`, in `block`.
    fn chunk_log(index: u16, block: u64) -> Log {
        let event = CommitteePublicKeyChunkPublished {
            e3Id: U256::from(7),
            publisher: Address::repeat_byte(2),
            candidateHash: B256::repeat_byte(5),
            nodes: Vec::new(),
            pkCommitment: B256::repeat_byte(6),
            chunkIndex: index,
            chunkCount: 5,
            totalLength: 100,
            chunk: Bytes::from_static(&[1]),
        };
        Log {
            inner: alloy_primitives::Log {
                address: Address::repeat_byte(9),
                data: event.encode_log_data(),
            },
            block_number: Some(block),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn a_chunk_counts_once_its_block_is_confirmed() {
        let found = |logs: Vec<Log>| async move {
            let (asserter, dir) = (Asserter::new(), tempfile::tempdir().unwrap());
            asserter.push_success(&U256::from(100));
            asserter.push_success(&logs);
            wallet(asserter, &dir).key_chunk(&chunk(2)).await.unwrap()
        };
        assert_eq!(found(Vec::new()).await, OnChain::Absent);
        assert_eq!(found(vec![chunk_log(1, 50)]).await, OnChain::Absent);
        assert_eq!(found(vec![chunk_log(2, 97)]).await, OnChain::Confirmed);
        assert_eq!(found(vec![chunk_log(2, 98)]).await, OnChain::Unconfirmed);
        assert_eq!(
            found(vec![chunk_log(2, 99), chunk_log(2, 60)]).await,
            OnChain::Confirmed
        );
    }

    fn fees(max_fee_per_gas: u128, max_priority_fee_per_gas: u128) -> Eip1559Estimation {
        Eip1559Estimation {
            max_fee_per_gas,
            max_priority_fee_per_gas,
        }
    }

    #[test]
    fn a_restart_still_knows_a_stuck_send_until_its_nonce_is_mined() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("unmined.json");
        let call = B256::repeat_byte(1);
        let sent = Pending {
            call: Some(call),
            fees: fees(100, 10),
            at: 1_000,
        };
        Unmined::open(path.clone())
            .unwrap()
            .insert(7, sent)
            .unwrap();
        let mut reopened = Unmined::open(path.clone()).unwrap();
        assert_eq!(reopened.of(&call), Some((7, sent)));
        reopened.forget_mined(8);
        assert_eq!(Unmined::open(path).unwrap().of(&call), None);
    }

    /// A refused send never ran. A new one frees its nonce; a refused replacement keeps the fees
    /// of the transaction still waiting, so the next one does not raise them twice.
    #[test]
    fn a_refused_send_leaves_the_kept_sends_as_they_were() {
        let dir = tempfile::tempdir().unwrap();
        let mut nonces = Nonces {
            sent: BTreeMap::new(),
            unmined: Unmined::open(dir.path().join("unmined.json")).unwrap(),
            suspects: BTreeSet::new(),
        };
        let call = B256::repeat_byte(1);
        let pending = |fee| Pending {
            call: Some(call),
            fees: fees(fee, 10),
            at: 1_000,
        };
        nonces.unmined.insert(7, pending(100)).unwrap();
        nonces.unmined.insert(7, pending(126)).unwrap();
        nonces.refused(7, Some(pending(100)));
        assert_eq!(nonces.unmined.of(&call), Some((7, pending(100))));

        let other = B256::repeat_byte(2);
        nonces.sent.insert(8, Instant::now());
        let new = Pending {
            call: Some(other),
            ..pending(100)
        };
        nonces.unmined.insert(8, new).unwrap();
        nonces.refused(8, None);
        assert!(!nonces.sent.contains_key(&8));
        assert!(!nonces.unmined.sends.contains_key(&8));
    }

    /// An unmined-sends file whose writes fail while `broken` holds: a folder stands where the
    /// write's partial file goes, whoever runs the test.
    fn breakable() -> (tempfile::TempDir, PathBuf, impl Fn(bool)) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("unmined.json");
        let partial = path.with_extension("partial");
        let broken = move |broken: bool| match broken {
            true => fs::create_dir(&partial).unwrap(),
            false => fs::remove_dir(&partial).unwrap(),
        };
        (dir, path, broken)
    }

    fn stuck(fee: u128) -> Pending {
        Pending {
            call: Some(B256::repeat_byte(1)),
            fees: fees(fee, 10),
            at: 1_000,
        }
    }

    /// A send whose record cannot be saved never goes out, so it must leave no record: a retry
    /// would take it for a stuck transaction and raise fees that nothing on chain paid.
    #[test]
    fn a_send_the_file_does_not_hold_is_not_kept() {
        let (_dir, path, broken) = breakable();
        let mut unmined = Unmined::open(path.clone()).unwrap();
        let call = B256::repeat_byte(1);
        unmined.insert(7, stuck(100)).unwrap();
        broken(true);
        assert!(unmined.insert(7, stuck(126)).is_err());
        broken(false);
        assert_eq!(unmined.of(&call), Some((7, stuck(100))));
        assert_eq!(
            Unmined::open(path).unwrap().of(&call),
            Some((7, stuck(100)))
        );
    }

    /// A refused replacement never went out, so the process takes it back even when the file
    /// cannot follow at once; the next write, even one that changes nothing, brings the file up to
    /// date.
    #[test]
    fn a_refused_send_is_taken_back_when_the_file_cannot_follow() {
        let (_dir, path, broken) = breakable();
        let mut nonces = Nonces {
            sent: BTreeMap::new(),
            unmined: Unmined::open(path.clone()).unwrap(),
            suspects: BTreeSet::new(),
        };
        let call = B256::repeat_byte(1);
        nonces.unmined.insert(7, stuck(100)).unwrap();
        nonces.unmined.insert(7, stuck(126)).unwrap();
        broken(true);
        nonces.refused(7, Some(stuck(100)));
        assert_eq!(nonces.unmined.of(&call), Some((7, stuck(100))));
        let reopened = || Unmined::open(path.clone()).unwrap().of(&call);
        assert_eq!(reopened(), Some((7, stuck(126))));
        broken(false);
        nonces.unmined.forget_mined(0);
        assert_eq!(reopened(), Some((7, stuck(100))));
    }

    /// Nodes refuse a replacement that raises either fee by less than a tenth.
    #[test]
    fn a_retry_replaces_the_stuck_transaction_at_fees_nodes_take() {
        let earlier = Sent {
            nonce: 7,
            fees: fees(100, 10),
        };
        let again = replacement(earlier, fees(90, 9), u128::MAX);
        assert_eq!(again.nonce, 7);
        assert!(again.fees.max_fee_per_gas * 10 >= 100 * 11);
        assert!(again.fees.max_priority_fee_per_gas * 10 >= 10 * 11);
        assert_eq!(
            replacement(earlier, fees(500, 50), u128::MAX).fees,
            fees(500, 50)
        );
    }

    /// A replacement capped below the transaction a chain node may still hold, whose refusal never
    /// reached this process, must not lower the fees the next replacement has to beat.
    #[test]
    fn a_capped_replacement_keeps_the_fees_it_must_beat() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("unmined.json");
        let mut unmined = Unmined::open(path.clone()).unwrap();
        let call = B256::repeat_byte(1);
        let send = |max_fee, tip, at| Pending {
            call: Some(call),
            fees: fees(max_fee, tip),
            at,
        };
        unmined.insert(7, send(100, 10, 1_000)).unwrap();
        unmined.insert(7, send(70, 40, 2_000)).unwrap();
        let kept = Some((7, send(100, 40, 2_000)));
        assert_eq!(unmined.of(&call), kept);
        assert_eq!(Unmined::open(path).unwrap().of(&call), kept);
    }

    /// The raise stops at what the balance pays, and never goes below the market.
    #[test]
    fn a_replacement_raises_fees_only_as_far_as_the_balance_pays() {
        let earlier = Sent {
            nonce: 7,
            fees: fees(100, 10),
        };
        assert_eq!(
            replacement(earlier, fees(90, 9), 110).fees.max_fee_per_gas,
            110
        );
        assert_eq!(
            replacement(earlier, fees(90, 9), 50).fees.max_fee_per_gas,
            90
        );
    }
}
