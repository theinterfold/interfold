// SPDX-License-Identifier: LGPL-3.0-only

//! Offline x3 proof replay and verification-key derivation for distinct request definitions.
use anyhow::{ensure, Context, Result};
use clap::{Parser, ValueEnum};
use e3_committee::CiphernodesCommitteeSize;
use e3_events::Proof;
use e3_fhe_params::{BfvPreset, BfvProfile};
use e3_zk_build::synchronized_x3::{build_request_dkg, StagedSources};
use e3_zk_config::{
    synchronized::{public_signals::PublicSignals, verifier::X3RequestPins, Configs},
    CircuitName::{
        self, DecryptedSharesAggregation as C7, DecryptionAggregator as Outer,
        ThresholdShareDecryption as C6,
    },
};
use e3_zk_prover::{
    inputs_json_to_input_map, BBPath, CompiledCircuit, WitnessGenerator, ZkBackend, ZkProver,
};
use e3_zk_samples::threshold::synchronized::{candidate_roster, Sample};
use e3_zk_witness::synchronized::{
    decryption_aggregation,
    provenance::{Child, VerificationKey},
};
use serde_json::Value;
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    time::Instant,
};

const X3: &str = "x3";

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Action {
    Prove,
    Verify,
    /// Derive candidate VK pins for the exact request identity without making proofs or archives.
    RequestPins,
    /// Build the signed-DKG graph in a new private directory for proof qualification or replay.
    RequestDkg,
}

#[derive(Parser)]
#[command(about = "Prove or replay an offline x3 graph, or derive exact x3 request pins")]
struct Options {
    #[arg(long, default_value = "micro")]
    committee: CiphernodesCommitteeSize,
    /// Skip H position zero to exercise the first non-prefix replacement set.
    #[arg(long)]
    replacement: bool,
    #[arg(value_enum)]
    action: Action,
    profile: BfvProfile,
    /// Public proof directory, or a new JSON file for request-pins.
    directory: PathBuf,
}

fn run(command: &mut Command) -> Result<String> {
    let output = command
        .output()
        .with_context(|| format!("start {command:?}"))?;
    ensure!(
        output.status.success(),
        "{command:?} exited with {}: {}{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(String::from_utf8(output.stdout)?)
}

struct Circuit {
    role: CircuitName,
    compiled: PathBuf,
    key: Vec<u8>,
    hash: [u8; 32],
}

impl Circuit {
    fn compile(sources: &StagedSources, prover: &ZkProver, role: CircuitName) -> Result<Self> {
        let variant = role
            .synchronized_variant()
            .context("missing verifier target")?;
        let compiled =
            sources.compile(prover.bb_binary(), &prover.circuits_dir(variant, X3), role)?;
        let key = fs::read(compiled.with_extension("vk"))?;
        let hash = fs::read(compiled.with_extension("vk_hash"))?
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid VK hash length"))?;
        Ok(Self {
            role,
            compiled,
            key,
            hash,
        })
    }

    fn check_legacy_pin(&self, legacy_manifest: &Value, same_key: bool) -> Result<[u8; 32]> {
        let role = self.role;
        let variant = role.synchronized_variant().unwrap();
        let pin = legacy_manifest["circuits"]
            .as_array()
            .context("missing legacy manifest")?
            .iter()
            .find(|r| {
                r["role"] == role.as_str()
                    && r["path"] == format!("{}/{}", variant.as_str(), role.dir_path())
            })
            .context("missing legacy role")?;
        let hash_hex = format!("0x{}", hex::encode(self.hash));
        let legacy_hash = pin["vkHash"].as_str().context("missing legacy VK hash")?;
        let legacy_digest = pin["vkSha256"]
            .as_str()
            .context("missing legacy VK checksum")?;
        let digest = e3_zk_build::checksum(&self.compiled.with_extension("vk"))?;
        ensure!(
            pin["target"] == variant.verifier_target()
                && (hash_hex == legacy_hash) == same_key
                && (digest == legacy_digest) == same_key,
            "unexpected {role} key relative to the legacy manifest"
        );
        let mut hash = [0; 32];
        hex::decode_to_slice(
            legacy_hash.strip_prefix("0x").context("invalid VK hash")?,
            &mut hash,
        )?;
        Ok(hash)
    }

    fn child_key(&self) -> VerificationKey<'_> {
        VerificationKey {
            fields: &self.key,
            hash: self.hash,
        }
    }

    fn prove(&self, prover: &ZkProver, input: Value, output: &Path) -> Result<Proof> {
        let start = Instant::now();
        let witness = WitnessGenerator::new().generate_witness(
            &CompiledCircuit::from_file(&self.compiled)?,
            inputs_json_to_input_map(&input)?,
        )?;
        let execution = start.elapsed();
        let start = Instant::now();
        let variant = self.role.synchronized_variant().unwrap();
        let proof =
            prover.generate_proof_with_variant(self.role, &witness, "offline", variant, X3)?;
        let proving = start.elapsed();
        ensure!(
            prover.verify_proof_with_variant(&proof, "offline", 0, variant, X3)?,
            "invalid generated {}",
            self.role
        );
        fs::write(output, serde_json::to_vec(&proof)?)?;
        eprintln!(
            "{}: witness {:.2}s; bb prove {:.2}s",
            output.file_name().unwrap().to_string_lossy(),
            execution.as_secs_f64(),
            proving.as_secs_f64()
        );
        Ok(proof)
    }
}

fn child(proof: &Proof) -> Child<'_> {
    Child {
        circuit: proof.circuit,
        proof: &proof.data,
        public_signals: &proof.public_signals,
    }
}

fn read_proof(prover: &ZkProver, file: &Path, role: CircuitName) -> Result<Proof> {
    let proof: Proof = serde_json::from_slice(&fs::read(file)?)?;
    ensure!(
        proof.circuit == role
            && prover.verify_proof_with_variant(
                &proof,
                "replay",
                0,
                role.synchronized_variant().unwrap(),
                X3
            )?,
        "wrong role or invalid proof: {}",
        file.display()
    );
    Ok(proof)
}

fn request_pins(root: &Path, prover: &ZkProver, cfg: &Configs, output: &Path) -> Result<()> {
    ensure!(!output.exists(), "request-pins requires a new JSON file");
    let provenance = e3_zk_build::x3_request_provenance(root, cfg.profile, cfg.committee)?;
    let sources = StagedSources::new(root, cfg.committee, cfg.profile)?;
    let compile = |role| -> Result<Circuit> {
        let circuit = Circuit::compile(&sources, prover, role)?;
        let digest = e3_zk_build::checksum(&circuit.compiled.with_extension("vk"))?;
        eprintln!("{role}: VK SHA-256 {digest}");
        Ok(circuit)
    };
    let hash = |value: [u8; 32]| format!("0x{}", hex::encode(value));
    let child_pin = |role| -> Result<_> {
        let circuit = compile(role)?;
        circuit.child_key().validate_recursive_honk()?;
        Ok(hash(circuit.hash))
    };
    let mut record = serde_json::json!({
        "profile": cfg.profile.name(), "committee": cfg.committee.as_str(),
        "cryptoConfigId": cfg.profile.crypto_config_id(cfg.committee)?,
        "provenance": provenance,
        "c6": child_pin(C6)?, "c7": child_pin(C7)?,
    });
    let mut keys = std::collections::HashMap::new();
    for role in CircuitName::synchronized_dkg(cfg.committee) {
        if role != CircuitName::DkgAggregator {
            let circuit = compile(role)?;
            keys.insert(role, (circuit.key, circuit.hash));
        }
    }
    let dkg = e3_zk_build::publication_keys(cfg.committee, &keys)?;
    record["dkg"] = serde_json::json!({"tree": hash(dkg.tree()?), "c5": hash(dkg.c5.hash)});
    ensure!(
        record["provenance"]
            == e3_zk_build::x3_request_provenance(root, cfg.profile, cfg.committee)?,
        "request inputs changed during key derivation"
    );
    let parent = output
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    use std::io::Write;
    writeln!(file, "{}", serde_json::to_string_pretty(&record)?)?;
    file.persist_noclobber(output)?;
    Ok(())
}

fn main() -> Result<()> {
    let Options {
        replacement,
        action,
        profile,
        committee,
        directory,
    } = Options::parse();
    ensure!(
        !replacement
            || (profile.supports_replacement(committee)
                && matches!(action, Action::Prove | Action::Verify)),
        "expected a masked proof run"
    );
    if committee == CiphernodesCommitteeSize::Small
        && profile.threshold_preset() == BfvPreset::SecureThreshold8192
    {
        ensure!(
            std::env::var("BB_MSM_LEGACY").as_deref() == Ok("1"),
            "secure Small requires BB_MSM_LEGACY=1 with bb 6.0.0"
        );
    }
    let root = e3_zk_prover::test_utils::workspace_root();
    let cfg = if action == Action::Verify && !profile.is_sync_x3() {
        // The first offline x3 graphs predate the x3 request IDs.
        Configs::for_offline_candidate(profile, committee)?
    } else {
        ensure!(profile.is_sync_x3(), "expected the x3 request profile");
        Configs::for_profile(profile, committee)?
    };
    let bb =
        std::env::var_os("E3_CUSTOM_BB").context("set E3_CUSTOM_BB to the pinned bb executable")?;
    let bb = fs::canonicalize(bb)?;
    if action == Action::RequestDkg {
        return build_request_dkg(root, &cfg, &bb, &directory);
    }
    let work = tempfile::tempdir()?;
    let backend = ZkBackend::new(
        BBPath::Custom(bb),
        work.path().join("artifacts"),
        work.path().join("work"),
    );
    let prover = ZkProver::new(&backend);
    let (noir, bb_pin) = e3_zk_build::pinned_toolchain(root)?;
    ensure!(
        bb_pin == backend.config.required_bb_version
            && e3_zk_build::reports_version(&run(Command::new("nargo").arg("--version"))?, &noir)
            && e3_zk_build::reports_version(
                &run(Command::new(prover.bb_binary()).arg("--version"))?,
                &bb_pin
            ),
        "wrong nargo or bb version"
    );
    if action == Action::RequestPins {
        return request_pins(root, &prover, &cfg, &directory);
    }
    ensure!(
        matches!(
            committee,
            CiphernodesCommitteeSize::Micro
                | CiphernodesCommitteeSize::Small
                | CiphernodesCommitteeSize::Medium
        ),
        "offline proof exports require Micro, Small or Medium"
    );
    let roster = candidate_roster(committee)?;
    let first = usize::from(replacement);
    let owners = &roster[first..=first + committee.values().threshold];
    if action == Action::Prove {
        fs::create_dir(&directory).context("prove requires a new public output directory")?;
    } else {
        ensure!(directory.is_dir(), "missing public proof export");
    }
    // Medium has no legacy graph. Small's masked graph changes both C7 and the outer.
    let legacy_profile = match (committee, profile.threshold_preset()) {
        (CiphernodesCommitteeSize::Micro, BfvPreset::SecureThreshold8192) => {
            BfvProfile::SyncDecSecure8192
        }
        _ => BfvProfile::SyncDecInsecure64,
    };
    let lib = StagedSources::new(root, committee, profile)?;
    let c6 = Circuit::compile(&lib, &prover, C6)?;
    let c7 = Circuit::compile(&lib, &prover, C7)?;
    let outer = Circuit::compile(&lib, &prover, Outer)?;
    let legacy_c6 = if committee != CiphernodesCommitteeSize::Medium {
        let manifest: Value = serde_json::from_slice(&fs::read(
            root.join("circuits/qualification")
                .join(legacy_profile.name())
                .join(committee.as_str())
                .join("manifest.json"),
        )?)?;
        ensure!(
            manifest["nargo"] == noir
                && manifest["bb"] == backend.config.required_bb_version
                && manifest["formatVersion"] == 1
                && manifest["scope"] == "decryption-only"
                && manifest["admissionEnabled"] == false
                && manifest["profile"] == legacy_profile.name()
                && manifest["committee"] == committee.as_str()
                && manifest["cryptoConfigId"]
                    == legacy_profile
                        .definition_crypto_config_id(committee)?
                        .to_string(),
            "mismatched legacy comparison manifest or toolchain"
        );
        let unchanged_layout = !profile.supports_replacement(committee);
        c7.check_legacy_pin(
            &manifest,
            unchanged_layout && legacy_profile.threshold_preset() == profile.threshold_preset(),
        )?;
        outer.check_legacy_pin(&manifest, unchanged_layout)?;
        Some(c6.check_legacy_pin(&manifest, false)?)
    } else {
        None
    };
    if profile.is_sync_x3() {
        let pins = X3RequestPins::for_profile(profile, committee)?.children;
        ensure!(
            c6.hash == pins.c6.0 && c7.hash == pins.c7.0,
            "wrong request child keys"
        );
    }
    let owner_path = |id| directory.join(format!("c6-owner-{id}.json"));
    let c7_path = directory.join("c7.json");
    let outer_path = directory.join("outer.json");
    let mut partials = Vec::new();
    let (aggregate, root_proof) = if action == Action::Prove {
        let gates = run(Command::new(prover.bb_binary())
            .args(["gates", "-t", "noir-recursive", "-b"])
            .arg(&c6.compiled))?;
        fs::write(directory.join("c6-gates.json"), gates)?;
        fs::write(directory.join("decryption_aggregator.vk"), &outer.key)?;
        let sample = if replacement {
            Sample::replacement(&cfg)?
        } else {
            Sample::candidate_x3(&cfg)?
        };
        fs::write(
            directory.join("authority.json"),
            serde_json::to_vec_pretty(&sample.public_authority())?,
        )?;
        for (slot, &owner) in owners.iter().enumerate() {
            partials.push(c6.prove(&prover, sample.c6_inputs(&cfg, slot)?, &owner_path(owner))?);
        }
        let rows = partials
            .iter()
            .map(|p| p.public_signals.as_ref())
            .collect::<Vec<_>>();
        let aggregate = c7.prove(&prover, sample.c7_inputs(&cfg, &rows)?, &c7_path)?;
        let input = decryption_aggregation::prepare(
            &cfg,
            &partials.iter().map(child).collect::<Vec<_>>(),
            child(&aggregate),
            c6.child_key(),
            c7.child_key(),
        )?;
        let root_proof = outer.prove(&prover, input, &outer_path)?;
        (aggregate, root_proof)
    } else {
        let archived = "archived";
        if let Some(legacy_c6) = legacy_c6 {
            e3_zk_build::stage_archived_c6_vk(
                root,
                legacy_profile,
                committee,
                legacy_c6,
                &prover.circuits_dir(C6.synchronized_variant().unwrap(), archived),
            )?;
        }
        for &owner in owners {
            let proof = read_proof(&prover, &owner_path(owner), C6)?;
            if legacy_c6.is_some() {
                let old = Configs::for_offline_candidate(legacy_profile, committee)?;
                // bb aborts on a mismatched public width, which is not an invalid-proof verdict.
                // Exercise the archived decoder first and the VK when the shapes agree.
                let rejected = if old.c6_public_fields() != cfg.c6_public_fields() {
                    PublicSignals::decode(&old, C6, &proof.public_signals).is_err()
                } else {
                    !prover.verify_proof(&proof, "archived-rejection", owner.into(), archived)?
                };
                ensure!(rejected, "archived C6 accepted owner {owner}");
            }
            partials.push(proof);
        }
        (
            read_proof(&prover, &c7_path, C7)?,
            read_proof(&prover, &outer_path, Outer)?,
        )
    };
    let (rows, message) = PublicSignals::decode_c7(&cfg, &aggregate.public_signals)?;
    ensure!(
        rows[0].dealers().as_deref() == Some(roster)
            && rows
                .iter()
                .map(|r| r.party_id())
                .eq(owners.iter().copied().map(Some))
            && message[0] == 37
            && message[1..].iter().all(|&x| x == 0),
        "wrong roster or plaintext"
    );
    let batch: Vec<u8> = partials
        .iter()
        .flat_map(|p| p.public_signals.iter().copied())
        .collect();
    ensure!(
        batch.len() == owners.len() * cfg.c6_public_fields() * 32
            && aggregate.public_signals.starts_with(&batch),
        "C7 changed an owner row"
    );
    ensure!(
        root_proof.public_signals.as_ref()
            == [&c6.hash[..], &c7.hash, &aggregate.public_signals].concat(),
        "outer changed child pins or C7 statement"
    );
    println!("{profile}/{committee}, owners {owners:?}, C7 and EVM outer verified; plaintext 37");
    Ok(())
}
