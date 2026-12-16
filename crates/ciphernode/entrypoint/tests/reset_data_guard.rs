// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! `interfold node reset-data` must not delete a key share that an active E3 needs, or a slash
//! report that the node has not submitted.
//!
//! All scenarios run in one test. `execute` opens its store through the process-wide event bus,
//! and that bus stops with the actix system that started it. A second test in this binary could
//! stop that system while this test still uses the bus.

mod common;

use anyhow::Result;
use common::{close_store, wait_for_store_unlock};
use e3_ciphernode_config::{NodeConfig, UnscopedNodeConfig};
use e3_data::{DataStore, Repositories, RepositoriesFactory};
use e3_entrypoint::helpers::datastore::setup_datastore;
use e3_entrypoint::nodes::reset_data::execute;
use e3_event_system::get_interfold_bus_handle;
use e3_events::{E3Stage, E3id};
use e3_evm::{
    EthPrivateKeyRepositoryFactory, SlashingWriterRecoveryState, SlashingWriterRepositoryFactory,
};
use e3_keyshare::ThresholdKeyshareRepositoryFactory;
use e3_net::NetRepositoryFactory;
use e3_request::E3LifecycleRepositoryFactory;
use std::collections::HashMap;
use std::path::Path;

/// A node whose data and configuration directories are under `root`.
fn node_config(root: &Path) -> Result<NodeConfig> {
    let config: UnscopedNodeConfig = serde_yaml::from_str("node:\n  network: local\n")?;
    config.into_scoped_with_defaults(
        "_default",
        &root.join("data"),
        &root.join("config"),
        &root.to_path_buf(),
    )
}

async fn open(config: &NodeConfig) -> Result<Repositories> {
    // A refusal leaves the old DB; a successful reset can create a new DB to restore identity.
    if config.db_file().join("db").try_exists()? {
        wait_for_store_unlock(config).await?;
    }
    let bus = get_interfold_bus_handle()?;
    Ok(setup_datastore(config, &bus)?.repositories())
}

/// Store a stage for `e3_id` and a key-share record for it, as a committee member does.
async fn write_state(config: &NodeConfig, e3_id: &E3id, stage: E3Stage) -> Result<()> {
    let repositories = open(config).await?;
    repositories
        .e3_lifecycle()
        .write_sync(&HashMap::from([(e3_id.clone(), stage)]))
        .await?;
    DataStore::from(repositories.threshold_keyshare(e3_id))
        .write_sync(vec![1_u8, 2, 3])
        .await?;
    close_store(config, repositories).await
}

type StoredState = (Option<HashMap<E3id, E3Stage>>, Option<Vec<u8>>);

/// The stage map and the key-share record that the store holds for `e3_id`.
async fn read_state(config: &NodeConfig, e3_id: &E3id) -> Result<StoredState> {
    let repositories = open(config).await?;
    let stages = repositories.e3_lifecycle().read().await?;
    let key_share = DataStore::from(repositories.threshold_keyshare(e3_id))
        .read::<Vec<u8>>()
        .await?;
    close_store(config, repositories).await?;
    Ok((stages, key_share))
}

#[actix::test]
async fn reset_keeps_state_that_the_chain_cannot_restore() -> Result<()> {
    let e3_id = E3id::new("42", 1);

    // A key share for an active E3 blocks the reset, and the refusal deletes nothing.
    let active_node = tempfile::tempdir()?;
    let config = node_config(active_node.path())?;
    write_state(&config, &e3_id, E3Stage::KeyPublished).await?;

    let error = execute(&config, false)
        .await
        .expect_err("a key share for an active E3 must block the reset");
    // The CLI prints only the top-level message.
    let message = error.to_string();
    assert!(
        message.contains("E3 1:42 at stage KeyPublished"),
        "the refusal must name the E3 and its stage, got: {message}"
    );
    assert!(
        message.contains("--allow-active-e3s"),
        "the refusal must name the override, got: {message}"
    );
    assert_eq!(
        read_state(&config, &e3_id).await?,
        (
            Some(HashMap::from([(e3_id.clone(), E3Stage::KeyPublished)])),
            Some(vec![1, 2, 3]),
        ),
        "the refusal must not delete any state"
    );

    // The override deletes the state.
    execute(&config, true).await?;
    assert_eq!(read_state(&config, &e3_id).await?, (None, None));

    // A key share for a terminal E3 does not block the reset.
    let finished_node = tempfile::tempdir()?;
    let config = node_config(finished_node.path())?;
    write_state(&config, &e3_id, E3Stage::Complete).await?;
    let repositories = open(&config).await?;
    repositories
        .eth_private_key()
        .write_sync(&vec![1u8; 32])
        .await?;
    repositories
        .libp2p_keypair()
        .write_sync(&vec![2u8; 32])
        .await?;
    close_store(&config, repositories).await?;
    assert!(execute(&config, false).await?.identity_restored);
    assert_eq!(read_state(&config, &e3_id).await?, (None, None));

    // The E3 is complete, so its key share does not block the reset, but its slash report does.
    let reporting_node = tempfile::tempdir()?;
    let config = node_config(reporting_node.path())?;
    write_state(&config, &e3_id, E3Stage::Complete).await?;
    let repositories = open(&config).await?;
    let mut pending = SlashingWriterRecoveryState::default();
    pending.record(e3_events::AccusationQuorumReached {
        e3_id: e3_id.clone(),
        accuser: alloy::primitives::Address::repeat_byte(1),
        accused: alloy::primitives::Address::repeat_byte(2),
        proof_type: e3_events::ProofType::C1PkGeneration,
        votes_for: Vec::new(),
        outcome: e3_events::AccusationOutcome::AccusedFaulted,
        evidence: alloy::primitives::Bytes::new(),
    })?;
    repositories
        .slashing_writer_recovery(1)
        .write_sync(&pending)
        .await?;
    close_store(&config, repositories).await?;

    let error = execute(&config, false)
        .await
        .expect_err("an unsubmitted slash report must block the reset");
    let message = error.to_string();
    assert!(
        message.contains("chain 1: 1 report(s)"),
        "the refusal must name the chain and the count, got: {message}"
    );
    let repositories = open(&config).await?;
    let kept = repositories.slashing_writer_recovery(1).read().await?;
    close_store(&config, repositories).await?;
    assert_eq!(
        kept.map(|state| state.pending_count()),
        Some(1),
        "the refusal must not delete the slash report"
    );

    // The override deletes it.
    execute(&config, true).await?;
    let repositories = open(&config).await?;
    let deleted = repositories.slashing_writer_recovery(1).read().await?;
    close_store(&config, repositories).await?;
    assert!(deleted.is_none());

    // A key share and a slash report block the reset together, and one refusal lists both, so an
    // override for the key share cannot delete a slash report that the operator has not seen.
    let mixed_node = tempfile::tempdir()?;
    let config = node_config(mixed_node.path())?;
    let failed = E3id::new("43", 1);
    write_state(&config, &failed, E3Stage::Failed).await?;
    let repositories = open(&config).await?;
    repositories
        .slashing_writer_recovery(1)
        .write_sync(&pending)
        .await?;
    close_store(&config, repositories).await?;
    let error = execute(&config, false)
        .await
        .expect_err("a key share and a slash report must block the reset");
    let message = error.to_string();
    assert!(
        message.contains("E3 1:43 at stage Failed") && message.contains("chain 1: 1 report(s)"),
        "one refusal must list the key share and the slash report, got: {message}"
    );
    Ok(())
}
