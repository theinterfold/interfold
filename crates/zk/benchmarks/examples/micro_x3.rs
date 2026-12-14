// SPDX-License-Identifier: LGPL-3.0-only

//! Offline Micro decryption. `verify` recompiles from source and needs only the public proof export.
use anyhow::{ensure, Context, Result};
use clap::{Parser, ValueEnum};
use e3_events::Proof;
use e3_fhe_params::BfvProfile;
use e3_zk_config::{
    synchronized::{public_signals::PublicSignals, Configs},
    CircuitName::{
        self, DecryptedSharesAggregation as C7, DecryptionAggregator as Outer,
        ThresholdShareDecryption as C6,
    },
};
use e3_zk_prover::{
    inputs_json_to_input_map, BBPath, CompiledCircuit, WitnessGenerator, ZkBackend, ZkProver,
};
use e3_zk_samples::threshold::synchronized::{Sample, MICRO_OWNERS};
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

const X3: &str = "micro-x3";
const LEGACY: &str = "micro-legacy";

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Action {
    Prove,
    Verify,
}

#[derive(Parser)]
#[command(about = "Prove or independently replay the offline Micro x3 graph")]
struct Options {
    #[arg(value_enum)]
    action: Action,
    profile: BfvProfile,
    /// Public proof directory. Proving requires a new directory; verification only reads it.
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

fn stage_library(root: &Path, work: &Path, namespace: &str) -> Result<PathBuf> {
    let lib = work.join(namespace);
    let mode = if namespace == X3 { "lib" } else { "legacy-lib" };
    run(Command::new("python3")
        .arg(root.join("circuits/experiments/sync-prf-x3/stage.py"))
        .arg(mode)
        .arg(&lib))?;
    // Both profiles use the outer's degree-64 import for T and row width.
    for profile in [BfvProfile::SyncDecInsecure64, BfvProfile::SyncDecSecure8192] {
        let config = Configs::for_micro_candidate(profile)?;
        let name = config.source_path();
        fs::write(
            lib.join(Path::new(&name).strip_prefix("circuits/lib")?),
            config.render()?,
        )?;
    }
    Ok(lib)
}

struct Circuit {
    role: CircuitName,
    compiled: PathBuf,
    key: Vec<u8>,
    hash: [u8; 32],
}

impl Circuit {
    fn compile(
        root: &Path,
        lib: &Path,
        prover: &ZkProver,
        namespace: &str,
        profile: BfvProfile,
        role: CircuitName,
        legacy_manifest: &Value,
    ) -> Result<Self> {
        let source = root.join("circuits/bin").join(
            role.source_path(profile)
                .context("missing synchronized entry point")?,
        );
        let package = tempfile::tempdir()?;
        fs::create_dir(package.path().join("src"))?;
        fs::copy(
            source.join("src/main.nr"),
            package.path().join("src/main.nr"),
        )?;
        let mut manifest: toml::Value =
            toml::from_str(&fs::read_to_string(source.join("Nargo.toml"))?)?;
        manifest["dependencies"]["lib"]["path"] = toml::Value::String(lib.to_string_lossy().into());
        fs::write(
            package.path().join("Nargo.toml"),
            toml::to_string(&manifest)?,
        )?;
        let start = Instant::now();
        run(Command::new("nargo")
            .arg("compile")
            .current_dir(package.path()))?;
        let variant = role
            .synchronized_variant()
            .context("missing verifier target")?;
        let dest = prover
            .circuits_dir(variant, namespace)
            .join(role.dir_path());
        fs::create_dir_all(&dest)?;
        let name = format!("{}.json", role.as_str());
        let compiled = dest.join(&name);
        fs::copy(package.path().join("target").join(name), &compiled)?;
        run(Command::new(prover.bb_binary())
            .args(["write_vk", "-t", variant.verifier_target(), "-b"])
            .arg(&compiled)
            .arg("-o")
            .arg(package.path()))?;
        let key = fs::read(package.path().join("vk"))?;
        fs::write(compiled.with_extension("vk"), &key)?;
        let hash: [u8; 32] = fs::read(package.path().join("vk_hash"))?
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid VK hash length"))?;
        let pin = legacy_manifest["circuits"]
            .as_array()
            .context("missing legacy manifest")?
            .iter()
            .find(|r| {
                r["role"] == role.as_str()
                    && r["path"] == format!("{}/{}", variant.as_str(), role.dir_path())
            })
            .context("missing legacy role")?;
        let hash_hex = format!("0x{}", hex::encode(hash));
        let legacy_hash = pin["vkHash"].as_str().context("missing legacy VK hash")?;
        let legacy_digest = pin["vkSha256"]
            .as_str()
            .context("missing legacy VK checksum")?;
        let digest = e3_zk_build::checksum(&compiled.with_extension("vk"))?;
        let unchanged = namespace == LEGACY || role != C6;
        ensure!(
            pin["target"] == variant.verifier_target()
                && (hash_hex == legacy_hash) == unchanged
                && (digest == legacy_digest) == unchanged,
            "unexpected {namespace} {role} key relative to the legacy Micro manifest"
        );
        eprintln!(
            "{namespace} {role}: compiled and keyed in {:.2}s; VK {hash_hex}",
            start.elapsed().as_secs_f64()
        );
        Ok(Self {
            role,
            compiled,
            key,
            hash,
        })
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

fn main() -> Result<()> {
    let Options {
        action,
        profile,
        directory,
    } = Options::parse();
    let cfg = Configs::for_micro_candidate(profile)?;
    if action == Action::Prove {
        fs::create_dir(&directory).context("prove requires a new public output directory")?;
    } else {
        ensure!(directory.is_dir(), "missing public proof export");
    }
    let root = e3_zk_prover::test_utils::workspace_root();
    let work = tempfile::tempdir()?;
    let bb =
        std::env::var_os("E3_CUSTOM_BB").context("set E3_CUSTOM_BB to the pinned bb executable")?;
    let backend = ZkBackend::new(
        BBPath::Custom(fs::canonicalize(bb)?),
        work.path().join("artifacts"),
        work.path().join("work"),
    );
    let prover = ZkProver::new(&backend);
    let manifest: Value = serde_json::from_slice(&fs::read(
        root.join("circuits/qualification")
            .join(profile.name())
            .join("micro/manifest.json"),
    )?)?;
    let noir = e3_zk_build::pinned_noir_version(&fs::read_to_string(
        root.join("crates/zk/prover/Cargo.toml"),
    )?)?;
    ensure!(
        e3_zk_build::reports_version(&run(Command::new("nargo").arg("--version"))?, &noir)
            && e3_zk_build::reports_version(
                &run(Command::new(prover.bb_binary()).arg("--version"))?,
                &backend.config.required_bb_version
            )
            && manifest["nargo"] == noir
            && manifest["bb"] == backend.config.required_bb_version
            && manifest["formatVersion"] == 1
            && manifest["scope"] == "decryption-only"
            && manifest["admissionEnabled"] == false
            && manifest["profile"] == profile.name()
            && manifest["committee"] == "micro"
            && manifest["cryptoConfigId"]
                == profile
                    .definition_crypto_config_id(cfg.committee)?
                    .to_string(),
        "mismatched Micro definition or toolchain"
    );
    let lib = stage_library(root, work.path(), X3)?;
    let build = |role| Circuit::compile(root, &lib, &prover, X3, profile, role, &manifest);
    let c6 = build(C6)?;
    let c7 = build(C7)?;
    let outer = build(Outer)?;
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
        let sample = Sample::micro_x3(&cfg)?;
        fs::write(
            directory.join("authority.json"),
            serde_json::to_vec_pretty(&sample.public_authority())?,
        )?;
        for (slot, &owner) in MICRO_OWNERS.iter().enumerate() {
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
        let lib = stage_library(root, work.path(), LEGACY)?;
        Circuit::compile(root, &lib, &prover, LEGACY, profile, C6, &manifest)?;
        for owner in MICRO_OWNERS {
            let proof = read_proof(&prover, &owner_path(owner), C6)?;
            ensure!(
                !prover.verify_proof(&proof, "legacy-rejection", owner.into(), LEGACY)?,
                "legacy C6 accepted owner {owner}"
            );
            eprintln!("owner {owner}: verified with rebuilt x3 C6; rejected by rebuilt legacy C6");
            partials.push(proof);
        }
        (
            read_proof(&prover, &c7_path, C7)?,
            read_proof(&prover, &outer_path, Outer)?,
        )
    };
    let (rows, message) = PublicSignals::decode_c7(&cfg, &aggregate.public_signals)?;
    ensure!(
        rows[0].dealers().as_deref() == Some(MICRO_OWNERS.as_slice())
            && message[0] == 37
            && message[1..].iter().all(|&x| x == 0),
        "wrong roster or plaintext"
    );
    let batch: Vec<u8> = partials
        .iter()
        .flat_map(|p| p.public_signals.iter().copied())
        .collect();
    ensure!(
        batch.len() == MICRO_OWNERS.len() * cfg.c6_public_fields() * 32
            && aggregate.public_signals.starts_with(&batch),
        "C7 changed an owner row"
    );
    ensure!(
        root_proof.public_signals.as_ref()
            == [&c6.hash[..], &c7.hash, &aggregate.public_signals].concat(),
        "outer changed child pins or C7 statement"
    );
    println!("{profile}/micro, owners {MICRO_OWNERS:?}, C7 and EVM outer verified; plaintext 37");
    Ok(())
}
