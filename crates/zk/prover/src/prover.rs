// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

use crate::backend::ZkBackend;
use crate::chonk::{ivc_inputs, ChonkStackCircuit};
use crate::error::ZkError;
use e3_events::Proof;
use e3_utils::utility_types::ArcBytes;
use e3_zk_config::{CircuitName, CircuitVariant};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command as StdCommand, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};
use tracing::{debug, info, warn};

/// Unique bb job directories — shared [`ZkBackend::work_dir`] must not reuse the same paths
/// when prove/verify runs concurrently (integration harness + `multithread_concurrent_jobs` > 1).
static BB_WORK_JOB_COUNTER: AtomicU64 = AtomicU64::new(0);

const PROCESS_OUTPUT_LIMIT: usize = 4 * 1024;

enum VerifyKey<'a> {
    Installed(CircuitVariant, &'a str),
    PinnedC6(&'a [u8]),
}

impl VerifyKey<'_> {
    fn rejected_proof(&self, version: &str, code: Option<i32>, stderr: &str, stdout: &str) -> bool {
        if matches!(self, Self::PinnedC6(_)) {
            if version != "6.0.0" || code != Some(1) {
                return false;
            }
            // bb 6 field_conversion.hpp can stop before the usual verdict. Only accept
            // the decoder's final reason, with the exact key checked against the pin.
            let last = stderr.trim_end().lines().next_back().map(str::trim_start);
            if matches!(
                last,
                Some(
                    "Deserialized point is not on the curve"
                        | "Reason : Conversion error here usually implies some bad proof serde or parsing"
                        | "Reason : Non-canonical field element: value >= fq::modulus"
                )
            ) {
                return !invalid_vk_size(stderr, stdout);
            }
        }
        verifier_reported_invalid_proof(stderr, stdout)
    }
}

struct JobDirGuard(PathBuf);

impl Drop for JobDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn prepare_job_dir(job_dir: &Path) -> Result<JobDirGuard, std::io::Error> {
    // A process-level kill cannot run `JobDirGuard::drop`. The per-process counter restarts at
    // zero, so remove only this deterministic attempt directory before a recovered job reuses it.
    if job_dir.exists() {
        fs::remove_dir_all(job_dir)?;
    }
    fs::create_dir_all(job_dir)?;
    Ok(JobDirGuard(job_dir.to_path_buf()))
}

/// The end of a finished process's output: bb's verdict comes last, after any `-v` progress.
fn bounded_process_output(output: &[u8]) -> String {
    bounded_tail(&mut io::Cursor::new(output), output.len() as u64)
        .expect("reading an in-memory buffer cannot fail")
}

/// The end of a process output file, for a process that was killed: its last lines say what it
/// was doing when the cap hit. Only the last `PROCESS_OUTPUT_LIMIT` bytes are read, so a process
/// that filled its output until the cap does not cost that much memory here.
fn read_process_output_tail(path: &Path) -> io::Result<String> {
    let mut file = fs::File::open(path)?;
    let len = file.metadata()?.len();
    bounded_tail(&mut file, len)
}

/// The last `PROCESS_OUTPUT_LIMIT` bytes of `output`, whose length was `len` when it was measured.
///
/// `take` bounds the read itself: a descendant of a killed wrapper can still append to the file,
/// and bytes written after the length was measured must not grow the buffer.
fn bounded_tail<R: io::Read + io::Seek>(output: &mut R, len: u64) -> io::Result<String> {
    use std::io::{Read, SeekFrom};

    let skipped = len.saturating_sub(PROCESS_OUTPUT_LIMIT as u64);
    output.seek(SeekFrom::Start(skipped))?;
    let mut tail = Vec::with_capacity(PROCESS_OUTPUT_LIMIT);
    output
        .take(len.saturating_sub(skipped).min(PROCESS_OUTPUT_LIMIT as u64))
        .read_to_end(&mut tail)?;

    let value = String::from_utf8_lossy(&tail);
    if skipped == 0 {
        return Ok(value.into_owned());
    }
    // A cut inside a multi-byte character leaves a replacement character at the start.
    let value = value.trim_start_matches(char::REPLACEMENT_CHARACTER);
    Ok(format!("... truncated {skipped} byte(s)\n{value}"))
}

// bb 6 prefixes a malformed local key with the same failure text as a rejected proof.
fn invalid_vk_size(stderr: &str, stdout: &str) -> bool {
    [stderr, stdout]
        .iter()
        .any(|s| s.contains("invalid VK size"))
}

/// `bb prove` verifies the proof it wrote and says so on stderr when that check fails. A Chonk
/// run reports "Failed to verify the generated proof!" in place of the UltraHonk message.
fn verifier_reported_invalid_proof(stderr: &str, stdout: &str) -> bool {
    if invalid_vk_size(stderr, stdout) {
        return false;
    }
    [stderr, stdout].into_iter().any(|stream| {
        stream.contains("Proof verification failed")
            || stream.contains("Failed to verify the generated proof")
    })
}

/// The error for a `bb prove` that exited unsuccessfully: a proof bb rejected on its own
/// verification, or any other failure, each with the end of its output.
fn bb_prove_failure(output: &Output) -> ZkError {
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let message = format!(
        "bb prove failed:\nstderr: {}\nstdout: {}",
        bounded_process_output(&output.stderr),
        bounded_process_output(&output.stdout)
    );
    if verifier_reported_invalid_proof(&stderr, &stdout) {
        ZkError::ProofRejected(message)
    } else {
        ZkError::ProveFailed(message)
    }
}

/// Runs bb and kills it at `timeout`. Output goes to files in `job_dir` so a full pipe
/// cannot stall bb, and `JobDirGuard` removes them. The timeout error carries the elapsed time
/// and the end of bb's stderr, because the job directory is gone once the caller returns.
/// `threads` caps bb's worker threads (`HARDWARE_CONCURRENCY`); `None` lets bb use every core.
fn run_bb(
    bb: &Path,
    args: &[&str],
    job_dir: &Path,
    timeout: Duration,
    threads: Option<usize>,
) -> io::Result<Output> {
    let stdout_path = job_dir.join("bb.stdout");
    let stderr_path = job_dir.join("bb.stderr");
    let mut command = StdCommand::new(bb);
    if let Some(threads) = threads {
        command.env("HARDWARE_CONCURRENCY", threads.to_string());
    }
    let mut child = command
        .args(args)
        .stdin(Stdio::null())
        .stdout(fs::File::create(&stdout_path)?)
        .stderr(fs::File::create(&stderr_path)?)
        .spawn()?;
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if started.elapsed() >= timeout {
            let _ = child.kill();
            child.wait()?;
            let stderr = read_process_output_tail(&stderr_path).unwrap_or_default();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "bb did not finish within {timeout:?} and was killed after {:?}; last stderr: {stderr}",
                    started.elapsed(),
                ),
            ));
        }
        thread::sleep(Duration::from_millis(100));
    };
    Ok(Output {
        status,
        stdout: fs::read(stdout_path)?,
        stderr: fs::read(stderr_path)?,
    })
}

fn next_bb_work_subdir(prefix: &str) -> String {
    let id = BB_WORK_JOB_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("{prefix}_{id}")
}

#[derive(Clone)]
pub struct ZkProver {
    bb_binary: PathBuf,
    required_bb_version: String,
    circuits_dir: PathBuf,
    work_dir: PathBuf,
    slow_low_memory: bool,
    /// Wall-clock cap of one bb run, from the backend.
    bb_timeout: Duration,
    /// bb worker threads for this prover's runs; `None` uses every core.
    bb_threads: Option<usize>,
}

impl ZkProver {
    pub fn new(backend: &ZkBackend) -> Self {
        Self {
            bb_binary: backend.bb_binary.clone(),
            required_bb_version: backend.config.required_bb_version.clone(),
            circuits_dir: backend.circuits_dir.clone(),
            work_dir: backend.work_dir.clone(),
            slow_low_memory: false,
            bb_timeout: backend.bb_timeout,
            bb_threads: None,
        }
    }

    /// Return a prover whose bb runs use `threads` worker threads, for a job that shares the
    /// machine with others of its kind.
    pub fn with_bb_threads(&self, threads: usize) -> Self {
        Self {
            bb_threads: Some(threads.max(1)),
            ..self.clone()
        }
    }

    /// Return a prover that asks Barretenberg to trade speed for a smaller memory peak.
    pub fn with_slow_low_memory(&self) -> Self {
        Self {
            slow_low_memory: true,
            ..self.clone()
        }
    }

    pub fn circuits_dir(&self, variant: CircuitVariant, artifacts_dir: &str) -> PathBuf {
        self.circuits_dir.join(artifacts_dir).join(variant.as_str())
    }

    pub fn work_dir(&self) -> &PathBuf {
        &self.work_dir
    }

    pub fn bb_binary(&self) -> &PathBuf {
        &self.bb_binary
    }

    pub(crate) fn required_bb_version(&self) -> &str {
        &self.required_bb_version
    }

    pub fn generate_proof(
        &self,
        circuit: CircuitName,
        witness_data: &[u8],
        e3_id: &str,
        artifacts_dir: &str,
    ) -> Result<Proof, ZkError> {
        self.generate_proof_with_variant(
            circuit,
            witness_data,
            e3_id,
            CircuitVariant::Recursive,
            artifacts_dir,
        )
    }

    pub fn generate_proof_with_variant(
        &self,
        circuit: CircuitName,
        witness_data: &[u8],
        e3_id: &str,
        variant: CircuitVariant,
        artifacts_dir: &str,
    ) -> Result<Proof, ZkError> {
        self.generate_proof_impl(
            circuit,
            witness_data,
            e3_id,
            &circuit.dir_path(),
            variant,
            artifacts_dir,
        )
    }

    /// Proof for a `recursive_aggregation/*` bin circuit (Default / `noir-recursive-no-zk`).
    pub fn generate_recursive_aggregation_bin_proof(
        &self,
        circuit: CircuitName,
        witness_data: &[u8],
        e3_id: &str,
        artifacts_dir: &str,
    ) -> Result<Proof, ZkError> {
        self.generate_proof_impl(
            circuit,
            witness_data,
            e3_id,
            &circuit.dir_path(),
            CircuitVariant::Default,
            artifacts_dir,
        )
    }

    fn generate_proof_impl(
        &self,
        circuit: CircuitName,
        witness_data: &[u8],
        e3_id: &str,
        dir_path: &str,
        variant: CircuitVariant,
        artifacts_dir: &str,
    ) -> Result<Proof, ZkError> {
        self.generate_proof_impl_with_dir(
            circuit,
            witness_data,
            e3_id,
            dir_path,
            variant.verifier_target(),
            self.circuits_dir(variant, artifacts_dir),
        )
    }

    /// Proof for a rollup bin circuit (`noir-rollup-no-zk`): a Default-variant artifact whose
    /// proof carries an IPA claim for a later root rollup to close.
    pub fn generate_rollup_proof(
        &self,
        circuit: CircuitName,
        witness_data: &[u8],
        e3_id: &str,
        artifacts_dir: &str,
    ) -> Result<Proof, ZkError> {
        self.generate_proof_impl_with_dir(
            circuit,
            witness_data,
            e3_id,
            &circuit.dir_path(),
            "noir-rollup-no-zk",
            self.circuits_dir(CircuitVariant::Default, artifacts_dir),
        )
    }

    fn generate_proof_impl_with_dir(
        &self,
        circuit: CircuitName,
        witness_data: &[u8],
        e3_id: &str,
        dir_path: &str,
        verifier_target: &str,
        base_dir: std::path::PathBuf,
    ) -> Result<Proof, ZkError> {
        if !self.bb_binary.exists() {
            return Err(ZkError::BbNotInstalled);
        }

        let circuit_dir = base_dir.join(dir_path);
        let circuit_path = circuit_dir.join(format!("{}.json", circuit.as_str()));
        let vk_path = circuit_dir.join(format!("{}.vk", circuit.as_str()));

        if !circuit_path.exists() {
            return Err(ZkError::CircuitNotFound(format!(
                "Circuit not found: {} (expected at {})",
                circuit.as_str(),
                circuit_path.display()
            )));
        }
        if !vk_path.exists() {
            return Err(ZkError::CircuitNotFound(format!(
                "VK not found: {}",
                vk_path.display()
            )));
        }

        let job_dir = self
            .work_dir
            .join(e3_id)
            .join(next_bb_work_subdir(&format!("prove_{}", circuit.as_str())));
        let witness_path = job_dir.join("witness.gz");
        let output_dir = job_dir.join("out");
        let _job_dir_guard = prepare_job_dir(&job_dir)?;

        fs::write(&witness_path, witness_data)?;

        debug!(
            "generating proof for circuit {} using circuit: {}, vk: {}",
            circuit.as_str(),
            circuit_path.display(),
            vk_path.display()
        );

        let circuit_path_s = circuit_path.to_string_lossy();
        let witness_path_s = witness_path.to_string_lossy();
        let vk_path_s = vk_path.to_string_lossy();
        let output_dir_s = output_dir.to_string_lossy();

        let mut args = vec![
            "prove",
            "-b",
            circuit_path_s.as_ref(),
            "-w",
            witness_path_s.as_ref(),
            "-k",
            vk_path_s.as_ref(),
            "-o",
            output_dir_s.as_ref(),
            "-v",
            "-t",
            verifier_target,
        ];
        if self.slow_low_memory {
            args.push("--slow_low_memory");
        }

        let output = run_bb(
            &self.bb_binary,
            &args,
            &job_dir,
            self.bb_timeout,
            self.bb_threads,
        )?;

        if !output.status.success() {
            return Err(bb_prove_failure(&output));
        }

        let proof_path = output_dir.join("proof");
        let public_inputs_path = output_dir.join("public_inputs");
        let proof_data = fs::read(&proof_path).map_err(|e| {
            ZkError::OutputReadError(format!(
                "bb output {}: {} (if bb exited 0, check bb version / prover flags)",
                proof_path.display(),
                e
            ))
        })?;
        let public_signals = fs::read(&public_inputs_path).map_err(|e| {
            ZkError::OutputReadError(format!("bb output {}: {}", public_inputs_path.display(), e))
        })?;

        info!(
            "generated proof ({} bytes) for {} / {}",
            proof_data.len(),
            circuit.as_str(),
            e3_id
        );

        Ok(Proof::new(
            circuit,
            ArcBytes::from_bytes(&proof_data),
            ArcBytes::from_bytes(&public_signals),
        ))
    }

    /// Proves one Chonk stack with `bb prove --scheme chonk`. Returns the Chonk proof's fields with
    /// its public inputs first, as one byte string of 32-byte fields. bb verifies the proof it
    /// writes. The run goes through [`run_bb`], so it has the timeout, the stderr tail and the
    /// low-memory retry of every other proof.
    pub(crate) fn generate_chonk_proof(
        &self,
        stack: &[ChonkStackCircuit<'_>],
        e3_id: &str,
    ) -> Result<Vec<u8>, ZkError> {
        if !self.bb_binary.exists() {
            return Err(ZkError::BbNotInstalled);
        }
        let label = stack
            .first()
            .map_or("chonk", |entry| entry.circuit.as_str());
        let job_dir = self
            .work_dir
            .join(e3_id)
            .join(next_bb_work_subdir(&format!("prove_{label}")));
        let _job_dir_guard = prepare_job_dir(&job_dir)?;
        let inputs_path = job_dir.join("ivc-inputs.msgpack");
        let output_dir = job_dir.join("out");
        fs::write(&inputs_path, ivc_inputs(stack)?)?;

        debug!("generating proof for circuit {label} (Chonk stack)");
        let inputs_path_s = inputs_path.to_string_lossy();
        let output_dir_s = output_dir.to_string_lossy();
        let mut args = vec![
            "prove",
            "--scheme",
            "chonk",
            "--ivc_inputs_path",
            inputs_path_s.as_ref(),
            "-o",
            output_dir_s.as_ref(),
            "-v",
        ];
        if self.slow_low_memory {
            args.push("--slow_low_memory");
        }
        let output = run_bb(
            &self.bb_binary,
            &args,
            &job_dir,
            self.bb_timeout,
            self.bb_threads,
        )?;
        if !output.status.success() {
            return Err(bb_prove_failure(&output));
        }
        let proof_path = output_dir.join("proof");
        let proof = fs::read(&proof_path).map_err(|e| {
            ZkError::OutputReadError(format!("bb output {}: {e}", proof_path.display()))
        })?;
        info!(
            "generated proof ({} bytes) for {label} / {e3_id}",
            proof.len()
        );
        Ok(proof)
    }

    /// Verifies a proof (Recursive variant, matching `prove()`).
    pub fn verify_proof(
        &self,
        proof: &Proof,
        e3_id: &str,
        party_id: u64,
        artifacts_dir: &str,
    ) -> Result<bool, ZkError> {
        self.verify_proof_with_variant(
            proof,
            e3_id,
            party_id,
            CircuitVariant::Recursive,
            artifacts_dir,
        )
    }

    pub fn verify_proof_with_variant(
        &self,
        proof: &Proof,
        e3_id: &str,
        party_id: u64,
        variant: CircuitVariant,
        artifacts_dir: &str,
    ) -> Result<bool, ZkError> {
        self.verify_proof_impl(
            proof,
            e3_id,
            party_id,
            VerifyKey::Installed(variant, artifacts_dir),
            variant.verifier_target(),
        )
    }

    /// Use the exact bytes authenticated against the synchronized C6 pin. Reopening the
    /// installed key here would make a key decoding failure indistinguishable from a bad proof.
    pub(crate) fn verify_pinned_c6(
        &self,
        proof: &Proof,
        e3_id: &str,
        party_id: u64,
        key: &[u8],
    ) -> Result<bool, ZkError> {
        self.verify_proof_impl(
            proof,
            e3_id,
            party_id,
            VerifyKey::PinnedC6(key),
            CircuitVariant::Recursive.verifier_target(),
        )
    }

    /// Verifies a rollup bin proof (`noir-rollup-no-zk`, Default variant), as
    /// [`Self::generate_rollup_proof`] proves it. bb checks the pairing and then the proof's IPA
    /// claim against its appended IPA proof (`UltraVerifier_::verify_ipa`, bb v6.0.0). In the
    /// protocol no node verifies a rollup proof natively: a root rollup (`c3ab_fold`,
    /// `c6_chonk_root`) closes the claim in-circuit.
    pub fn verify_rollup_proof(
        &self,
        proof: &Proof,
        e3_id: &str,
        artifacts_dir: &str,
    ) -> Result<bool, ZkError> {
        self.verify_proof_impl(
            proof,
            e3_id,
            0,
            VerifyKey::Installed(CircuitVariant::Default, artifacts_dir),
            "noir-rollup-no-zk",
        )
    }

    /// Verifies a recursive-aggregation bin proof (Default variant).
    pub fn verify_fold_proof(
        &self,
        proof: &Proof,
        e3_id: &str,
        party_id: u64,
        artifacts_dir: &str,
    ) -> Result<bool, ZkError> {
        self.verify_proof_with_variant(
            proof,
            e3_id,
            party_id,
            CircuitVariant::Default,
            artifacts_dir,
        )
    }

    fn verify_proof_impl(
        &self,
        proof: &Proof,
        e3_id: &str,
        party_id: u64,
        key: VerifyKey<'_>,
        verifier_target: &str,
    ) -> Result<bool, ZkError> {
        if !self.bb_binary.exists() {
            return Err(ZkError::BbNotInstalled);
        }

        let circuit = proof.circuit;
        let job_dir = self.work_dir.join(e3_id).join(next_bb_work_subdir(&format!(
            "verify_party_{party_id}_{}",
            circuit.as_str()
        )));
        let vk_path = match key {
            VerifyKey::Installed(variant, dir) => {
                let path = self
                    .circuits_dir(variant, dir)
                    .join(circuit.dir_path())
                    .join(format!("{}.vk", circuit.as_str()));
                if !path.exists() {
                    return Err(ZkError::CircuitNotFound(format!(
                        "VK not found: {}",
                        path.display()
                    )));
                }
                path
            }
            VerifyKey::PinnedC6(_) => job_dir.join("c6.vk"),
        };
        let _job_dir_guard = prepare_job_dir(&job_dir)?;
        if let VerifyKey::PinnedC6(bytes) = key {
            fs::write(&vk_path, bytes)?;
        }

        debug!(
            "verifying proof for circuit {} (party {}) using VK: {}",
            circuit.as_str(),
            party_id,
            vk_path.display()
        );

        let out_dir = job_dir.join("out");
        fs::create_dir_all(&out_dir)?;

        let proof_path = job_dir.join("proof");
        let public_inputs_path = out_dir.join("public_inputs");

        fs::write(&proof_path, &proof.data[..])?;
        fs::write(&public_inputs_path, &proof.public_signals[..])?;

        let public_inputs_s = public_inputs_path.to_string_lossy();
        let proof_s = proof_path.to_string_lossy();
        let vk_s = vk_path.to_string_lossy();

        let args = vec![
            "verify",
            "--scheme",
            "ultra_honk",
            "-i",
            public_inputs_s.as_ref(),
            "-p",
            proof_s.as_ref(),
            "-k",
            vk_s.as_ref(),
            "-t",
            verifier_target,
        ];

        let output = run_bb(
            &self.bb_binary,
            &args,
            &job_dir,
            self.bb_timeout,
            self.bb_threads,
        )?;

        if !output.status.success() {
            let stderr = bounded_process_output(&output.stderr);
            let stdout = bounded_process_output(&output.stdout);
            if !key.rejected_proof(
                &self.required_bb_version,
                output.status.code(),
                &stderr,
                &stdout,
            ) {
                return Err(ZkError::VerifyFailed(format!(
                    "bb verification process failed without an invalid-proof result:\n\
                     stderr: {stderr}\nstdout: {stdout}"
                )));
            }
            warn!(
                "bb verification failed for {}:\nVK: {}\nstderr: {}\nstdout: {}",
                circuit.as_str(),
                vk_path.display(),
                stderr,
                stdout
            );
        }

        Ok(output.status.success())
    }

    pub fn cleanup(&self, e3_id: &str) -> Result<(), ZkError> {
        let job_dir = self.work_dir.join(e3_id);
        if job_dir.exists() {
            fs::remove_dir_all(&job_dir)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::DEFAULT_BB_TIMEOUT;
    use crate::chonk::ChonkKind;
    use crate::test_utils::get_tempdir;
    use crate::witness::CompiledCircuit;
    use crate::BBPath;

    #[test]
    fn test_prover_requires_bb() {
        let temp = get_tempdir().unwrap();
        let temp_path = temp.path();
        let noir_dir = temp_path.join("noir");
        let bb_binary = noir_dir.join("bin").join("bb");
        let circuits_dir = noir_dir.join("circuits");
        let work_dir = noir_dir.join("work").join("test_node");
        let backend = ZkBackend::new(BBPath::Default(bb_binary), circuits_dir, work_dir);
        let prover = ZkProver::new(&backend);

        let result = prover.generate_proof(CircuitName::PkBfv, b"witness", "e3-1", "insecure-64");
        assert!(matches!(result, Err(ZkError::BbNotInstalled)));
    }

    #[test]
    fn process_output_is_bounded() {
        let input = vec![b'x'; PROCESS_OUTPUT_LIMIT + 100];
        let output = bounded_process_output(&input);

        assert!(output.contains("truncated 100 byte(s)"));
        assert!(output.len() < input.len());
    }

    #[test]
    fn low_memory_retry_enables_the_barretenberg_option() {
        let temp = get_tempdir().unwrap();
        let backend = ZkBackend::new(
            BBPath::Default(temp.path().join("bb")),
            temp.path().join("circuits"),
            temp.path().join("work"),
        );

        let prover = ZkProver::new(&backend).with_slow_low_memory();

        assert!(prover.slow_low_memory);
    }

    #[test]
    fn job_directory_guard_removes_failed_attempt_files() {
        let temp = get_tempdir().unwrap();
        let job_dir = temp.path().join("job");
        fs::create_dir_all(&job_dir).unwrap();
        fs::write(job_dir.join("partial-proof"), b"partial").unwrap();

        {
            let _guard = JobDirGuard(job_dir.clone());
        }

        assert!(!job_dir.exists());
    }

    #[test]
    fn recovered_job_removes_a_stale_attempt_directory() {
        let temp = get_tempdir().unwrap();
        let job_dir = temp.path().join("job");
        fs::create_dir_all(&job_dir).unwrap();
        fs::write(job_dir.join("partial-proof"), b"partial").unwrap();

        let guard = prepare_job_dir(&job_dir).unwrap();

        assert!(job_dir.exists());
        assert!(!job_dir.join("partial-proof").exists());
        drop(guard);
        assert!(!job_dir.exists());
    }

    #[test]
    fn synchronized_c6_decoding_requires_a_checked_key_and_normal_verifier_exit() {
        let installed = VerifyKey::Installed(CircuitVariant::Recursive, "insecure-64");
        let pinned = VerifyKey::PinnedC6(&[]);
        for diagnostic in [
            "  Reason : Conversion error here usually implies some bad proof serde or parsing\n",
            "  Reason : Non-canonical field element: value >= fq::modulus\n\n",
            "Deserialized point is not on the curve\n",
        ] {
            assert!(
                pinned.rejected_proof("6.0.0", Some(1), diagnostic, ""),
                "{diagnostic}"
            );
            assert!(!installed.rejected_proof("6.0.0", Some(1), diagnostic, ""));
            assert!(!pinned.rejected_proof("unknown", Some(1), diagnostic, ""));
            assert!(!pinned.rejected_proof("6.0.0", None, diagnostic, ""));
            assert!(!pinned.rejected_proof("6.0.0", Some(2), diagnostic, ""));
            assert!(!pinned.rejected_proof("6.0.0", Some(1), diagnostic, "invalid VK size"));
            let interrupted = format!("{diagnostic}failed to read temporary file");
            assert!(!pinned.rejected_proof("6.0.0", Some(1), &interrupted, ""));
        }
        assert!(!pinned.rejected_proof("6.0.0", Some(1), "  Reason : Conversion error", ""));
        assert!(!pinned.rejected_proof("6.0.0", Some(1), "std::bad_alloc", ""));
        assert!(!pinned.rejected_proof(
            "6.0.0",
            Some(1),
            "Proof verification failed: invalid VK size",
            ""
        ));
    }

    #[test]
    fn only_an_explicit_verifier_result_is_an_invalid_proof() {
        assert!(verifier_reported_invalid_proof(
            "Proof verification failed",
            ""
        ));
        assert!(verifier_reported_invalid_proof(
            "",
            "Proof verification failed: invalid proof size"
        ));
        assert!(verifier_reported_invalid_proof(
            "ChonkVerifier: verification failed\nFailed to verify the generated proof!\n",
            ""
        ));
        assert!(!verifier_reported_invalid_proof("std::bad_alloc", ""));
        assert!(!verifier_reported_invalid_proof(
            "Cannot allocate memory",
            ""
        ));
        assert!(!verifier_reported_invalid_proof(
            "failed to write temporary file",
            ""
        ));
    }

    #[test]
    fn a_hung_bb_is_killed_at_the_wall_clock_cap() {
        let temp = get_tempdir().unwrap();
        let started = Instant::now();

        // bb reports its progress on stderr. The job directory is removed after the kill, so the
        // error must carry what bb was doing and how long it ran.
        let result = run_bb(
            Path::new("/bin/sh"),
            &["-c", "echo 'proving step 3' >&2; sleep 30"],
            temp.path(),
            Duration::from_millis(300),
            None,
        );

        let error = result.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        let message = error.to_string();
        assert!(message.contains("proving step 3"), "{message}");
        assert!(message.contains("was killed after"), "{message}");
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn the_prover_takes_the_cap_from_the_backend() {
        let temp = get_tempdir().unwrap();
        let circuits_dir = temp.path().join("circuits");
        let backend = ZkBackend::new(
            BBPath::Default(temp.path().join("bb")),
            circuits_dir,
            temp.path().join("work"),
        );
        assert_eq!(ZkProver::new(&backend).bb_timeout, DEFAULT_BB_TIMEOUT);

        let backend = backend.with_bb_timeout(Duration::from_secs(90));
        assert_eq!(ZkProver::new(&backend).bb_timeout, Duration::from_secs(90));
    }

    #[test]
    fn the_output_tail_keeps_the_last_lines_of_the_file() {
        let temp = get_tempdir().unwrap();
        let path = temp.path().join("bb.stderr");

        fs::write(
            &path,
            format!("{}END", "x".repeat(PROCESS_OUTPUT_LIMIT + 10)),
        )
        .unwrap();
        let tail = read_process_output_tail(&path).unwrap();
        assert!(tail.starts_with("... truncated 13 byte(s)\n"), "{tail}");
        assert!(tail.ends_with("END"));
        assert!(tail.len() <= PROCESS_OUTPUT_LIMIT + 40, "{}", tail.len());

        fs::write(&path, "short").unwrap();
        assert_eq!(read_process_output_tail(&path).unwrap(), "short");
    }

    #[test]
    fn output_appended_after_the_length_was_measured_is_not_read() {
        // A descendant of the killed wrapper keeps writing: the file holds 100 bytes more than the
        // measured length. The read must stop at the limit instead of following the file to its end.
        let measured = (PROCESS_OUTPUT_LIMIT + 50) as u64;
        let content = format!(
            "{}{}",
            "x".repeat(PROCESS_OUTPUT_LIMIT + 50),
            "APPENDED".repeat(13)
        );
        let mut output = io::Cursor::new(content.into_bytes());

        let tail = bounded_tail(&mut output, measured).unwrap();

        assert!(tail.starts_with("... truncated 50 byte(s)\n"), "{tail}");
        assert!(
            !tail.contains("APPENDED"),
            "the read followed the file past the limit"
        );
        assert_eq!(
            tail.len(),
            "... truncated 50 byte(s)\n".len() + PROCESS_OUTPUT_LIMIT
        );
    }

    #[test]
    fn a_short_output_tail_stops_at_the_measured_length() {
        let temp = get_tempdir().unwrap();
        let path = temp.path().join("bb.stderr");
        fs::write(&path, "shortAPPENDED").unwrap();
        let mut output = fs::File::open(&path).unwrap();

        assert_eq!(bounded_tail(&mut output, 5).unwrap(), "short");
    }

    #[test]
    fn a_configured_cap_stops_a_hung_proof() {
        // The cap must reach bb through the prover's own prove path, not only through run_bb.
        let temp = get_tempdir().unwrap();
        let bb = temp.path().join("bb");
        fs::write(&bb, "#!/bin/sh\necho 'still proving' >&2\nsleep 30\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&bb, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let circuits_dir = temp.path().join("circuits");
        let backend = ZkBackend::new(BBPath::Default(bb), circuits_dir, temp.path().join("work"))
            .with_bb_timeout(Duration::from_millis(300));
        let prover = ZkProver::new(&backend);
        // generate_proof selects the circuit's variant itself; place the files under both.
        let circuit = CircuitName::PkBfv;
        for variant in [CircuitVariant::Default, CircuitVariant::Recursive] {
            let circuit_dir = prover
                .circuits_dir(variant, "insecure-64")
                .join(circuit.dir_path());
            fs::create_dir_all(&circuit_dir).unwrap();
            fs::write(
                circuit_dir.join(format!("{}.json", circuit.as_str())),
                b"{}",
            )
            .unwrap();
            fs::write(circuit_dir.join(format!("{}.vk", circuit.as_str())), b"vk").unwrap();
        }

        let started = Instant::now();
        let error = prover
            .generate_proof(CircuitName::PkBfv, b"witness", "e3-1", "insecure-64")
            .unwrap_err();

        let message = format!("{error}");
        assert!(message.contains("was killed after"), "{message}");
        assert!(message.contains("still proving"), "{message}");
        assert!(started.elapsed() < Duration::from_secs(5));

        // Verification runs bb through its own call and must honour the same cap.
        let proof = Proof::new(
            CircuitName::PkBfv,
            ArcBytes::from_bytes(b"proof"),
            ArcBytes::from_bytes(b"public"),
        );
        let started = Instant::now();
        let error = prover
            .verify_proof(&proof, "e3-1", 1, "insecure-64")
            .unwrap_err();
        let message = format!("{error}");
        assert!(message.contains("was killed after"), "{message}");
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn a_configured_cap_stops_a_hung_chonk_stack() {
        // A Chonk stack goes through the same bounded bb run as every other proof.
        let temp = get_tempdir().unwrap();
        let bb = temp.path().join("bb");
        fs::write(&bb, "#!/bin/sh\necho 'accumulating' >&2\nsleep 30\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&bb, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let backend = ZkBackend::new(
            BBPath::Default(bb),
            temp.path().join("circuits"),
            temp.path().join("work"),
        )
        .with_bb_timeout(Duration::from_millis(300));
        let compiled = CompiledCircuit::from_json(
            r#"{"bytecode":"AAAA","abi":{"parameters":[],"return_type":null,"error_types":{}}}"#,
        )
        .unwrap();
        let stack = [ChonkStackCircuit {
            circuit: CircuitName::C3ChonkApp,
            kind: ChonkKind::App,
            compiled: &compiled,
            verification_key: b"vk",
            witness: b"witness",
        }];

        let started = Instant::now();
        let error = ZkProver::new(&backend)
            .generate_chonk_proof(&stack, "e3-1")
            .unwrap_err();

        assert!(
            matches!(&error, ZkError::IoError(e) if e.kind() == io::ErrorKind::TimedOut),
            "{error:?}"
        );
        let message = format!("{error}");
        assert!(message.contains("was killed after"), "{message}");
        assert!(message.contains("accumulating"), "{message}");
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    /// The error of a one-circuit Chonk stack proved by a fake bb running `script`.
    fn chonk_stack_error(script: &str) -> ZkError {
        let temp = get_tempdir().unwrap();
        let bb = temp.path().join("bb");
        fs::write(&bb, script).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&bb, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let backend = ZkBackend::new(
            BBPath::Default(bb),
            temp.path().join("circuits"),
            temp.path().join("work"),
        );
        let compiled = CompiledCircuit::from_json(
            r#"{"bytecode":"AAAA","abi":{"parameters":[],"return_type":null,"error_types":{}}}"#,
        )
        .unwrap();
        let stack = [ChonkStackCircuit {
            circuit: CircuitName::C3ChonkApp,
            kind: ChonkKind::App,
            compiled: &compiled,
            verification_key: b"vk",
            witness: b"witness",
        }];

        ZkProver::new(&backend)
            .generate_chonk_proof(&stack, "e3-1")
            .unwrap_err()
    }

    #[test]
    fn a_failed_chonk_stack_reports_the_exit_status_and_stderr() {
        let error = chonk_stack_error("#!/bin/sh\necho 'bad witness' >&2\nexit 3\n");

        assert!(matches!(&error, ZkError::ProveFailed(_)), "{error:?}");
        assert!(format!("{error}").contains("bad witness"), "{error}");
    }

    #[test]
    fn a_verbose_rejection_keeps_bb_verdict() {
        // `-v` progress fills more than the kept output before bb reports its own check failed.
        let error = chonk_stack_error(&format!(
            "#!/bin/sh\nhead -c {} /dev/zero | tr '\\0' 'x' >&2\n\
             echo >&2\necho 'Failed to verify the generated proof!' >&2\nexit 1\n",
            2 * PROCESS_OUTPUT_LIMIT
        ));

        assert!(matches!(&error, ZkError::ProofRejected(_)), "{error:?}");
        let message = format!("{error}");
        assert!(
            message.contains("Failed to verify the generated proof"),
            "{message}"
        );
        assert!(message.contains("truncated"), "{message}");
    }

    #[test]
    fn a_finishing_bb_returns_its_output() {
        let temp = get_tempdir().unwrap();

        let output = run_bb(
            Path::new("/bin/echo"),
            &["proof-ok"],
            temp.path(),
            DEFAULT_BB_TIMEOUT,
            None,
        )
        .unwrap();

        assert!(output.status.success());
        assert_eq!(output.stdout, b"proof-ok\n");
    }

    #[test]
    fn an_enormous_cap_allows_bb_to_finish() {
        let temp = get_tempdir().unwrap();

        let output = run_bb(
            Path::new("/bin/sh"),
            &["-c", "sleep 0.1; echo proof-ok"],
            temp.path(),
            Duration::from_secs(u64::MAX),
            None,
        )
        .unwrap();

        assert!(output.status.success());
        assert_eq!(output.stdout, b"proof-ok\n");
    }
}
