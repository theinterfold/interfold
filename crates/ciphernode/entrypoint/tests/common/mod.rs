// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

use anyhow::{Context, Result};
use e3_ciphernode_config::NodeConfig;
use e3_data::{Repositories, SledDb};
use std::time::Duration;

pub(super) async fn close_store(config: &NodeConfig, repositories: Repositories) -> Result<()> {
    repositories.store.shutdown().await?;
    SledDb::close_connection(&config.db_file());
    wait_for_store_unlock(config).await
}

pub(super) async fn wait_for_store_unlock(config: &NodeConfig) -> Result<()> {
    // sled can retain its file lock briefly after shutdown while background I/O finishes.
    // Probe the existing file, not sled::open: reopening sled would start more background work.
    let path = config.db_file().join("db");
    let file = std::fs::File::open(&path)?;
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match file.try_lock() {
                Ok(()) => return file.unlock(),
                Err(std::fs::TryLockError::WouldBlock) => {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Err(std::fs::TryLockError::Error(error)) => return Err(error),
            }
        }
    })
    .await
    .with_context(|| {
        format!(
            "fixture store did not release its lock at {}",
            path.display()
        )
    })??;
    Ok(())
}
