// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

use crate::Jobs;
use alloy_primitives::B256;
use e3_crypto::Cipher;
use e3_fhe_params::BfvProfile;
use e3_jobs::{BlobStore, Blobs, JobError, JobLimits, JobRunner, MemoryBlobs, Proofs};
use e3_protocol::{
    node::{CryptoParams, Job, WorkResult},
    BlobRef, E3Id,
};

/// The nodes' real job runners, each with its own cipher, over one blob store that stands in for
/// the network's; the requester encrypts `message` under the committee key.
pub struct RealJobs {
    blobs: MemoryBlobs,
    runners: Vec<JobRunner<MemoryBlobs>>,
    message: Vec<u64>,
}

impl RealJobs {
    pub fn new(nodes: usize, message: Vec<u64>) -> Self {
        let blobs = MemoryBlobs::default();
        let runtime = tokio::runtime::Runtime::new().expect("a runtime for the ciphers");
        let runners = (0..nodes)
            .map(|node| {
                let cipher = runtime
                    .block_on(Cipher::from_password(&format!("node {node}")))
                    .expect("a cipher");
                let limits = JobLimits {
                    threads: 2,
                    scope: B256::with_last_byte(node as u8),
                };
                let configs = e3_jobs::crypto_configs_of(BfvProfile::ALL);
                JobRunner::new(blobs.clone(), cipher, Proofs::Placeholder, limits, configs)
                    .expect("a job runner")
            })
            .collect();
        Self {
            blobs,
            runners,
            message,
        }
    }

    pub fn blobs(&self) -> &MemoryBlobs {
        &self.blobs
    }

    /// The node's job, which may fail.
    pub fn try_run(&self, node: usize, job: &Job) -> Result<WorkResult, JobError> {
        self.runners[node].run(job, &Default::default())
    }
}

impl Jobs for RealJobs {
    fn run(&mut self, node: usize, job: &Job) -> WorkResult {
        self.try_run(node, job)
            .expect("an honest node's job succeeds")
    }

    fn ciphertext(
        &mut self,
        e3: E3Id,
        params: &CryptoParams,
        public_key: BlobRef,
    ) -> (BlobRef, B256) {
        e3_jobs::encrypt(&self.blobs.of(e3), params, &public_key, &self.message)
            .expect("the committee key encrypts")
    }
}

impl RealJobs {
    /// The plaintext values in a published plaintext blob.
    pub fn values(&self, e3: E3Id, plaintext: &BlobRef) -> Vec<u64> {
        let bytes = self
            .blobs
            .of(e3)
            .get(plaintext)
            .expect("a published plaintext");
        bytes
            .chunks(8)
            .map(|chunk| u64::from_le_bytes(chunk.try_into().expect("eight-byte values")))
            .collect()
    }
}
