// SPDX-License-Identifier: LGPL-3.0-only

//! Offline x3 proof replay and verification-key derivation for distinct request definitions.
use anyhow::{ensure, Context, Result};
use clap::{Parser, ValueEnum};
use e3_committee::CiphernodesCommitteeSize;
use e3_events::Proof;
use e3_fhe_params::{BfvPreset, BfvProfile};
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
const LEGACY: &str = "legacy";

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Action {
    Prove,
    Verify,
    /// Derive candidate VK pins for the exact request identity without making proofs or archives.
    RequestPins,
}

#[derive(Parser)]
#[command(about = "Prove or replay an offline x3 graph, or derive secure x3 request pins")]
struct Options {
    #[arg(long, default_value = "micro")]
    committee: CiphernodesCommitteeSize,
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

fn stage_library(
    root: &Path,
    work: &Path,
    namespace: &str,
    committee: CiphernodesCommitteeSize,
    secure: BfvProfile,
) -> Result<PathBuf> {
    let lib = work.join(namespace);
    let mode = if namespace == X3 { "lib" } else { "legacy-lib" };
    run(Command::new("python3")
        .arg(root.join("circuits/experiments/sync-prf-x3/stage.py"))
        .arg(mode)
        .arg(&lib))?;
    // Both profiles use the outer's degree-64 import for T and row width.
    for profile in [BfvProfile::SyncDecInsecure64, secure] {
        let config = if profile.supports_committee(committee) {
            Configs::for_profile(profile, committee)?
        } else {
            Configs::for_offline_candidate(profile, committee)?
        };
        let source = config.source_path();
        fs::write(
            lib.join(Path::new(&source).strip_prefix("circuits/lib")?),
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
        eprintln!(
            "{profile} {namespace} {role}: compiled and keyed in {:.2}s; VK 0x{}",
            start.elapsed().as_secs_f64(),
            hex::encode(hash)
        );
        Ok(Self {
            role,
            compiled,
            key,
            hash,
        })
    }

    fn check_legacy_pin(&self, legacy_manifest: &Value, same_key: bool) -> Result<()> {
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
        Ok(())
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

fn request_pins(
    root: &Path,
    work: &Path,
    prover: &ZkProver,
    cfg: &Configs,
    output: &Path,
) -> Result<()> {
    ensure!(!output.exists(), "request-pins requires a new JSON file");
    let provenance = e3_zk_build::x3_request_provenance(root, cfg.committee)?;
    let lib = stage_library(root, work, X3, cfg.committee, cfg.profile)?;
    let compile = |role| Circuit::compile(root, &lib, prover, X3, cfg.profile, role);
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
    // Secure Small needs the grouped dealer join. Never pin the Minimum/Micro direct tree for it.
    if cfg.committee != CiphernodesCommitteeSize::Small {
        let mut keys = std::collections::HashMap::new();
        for role in CircuitName::SYNCHRONIZED_DKG {
            if role != CircuitName::DkgAggregator {
                let circuit = compile(role)?;
                keys.insert(role, (circuit.key, circuit.hash));
            }
        }
        let [tree, c5] = e3_zk_build::publication_pins(&keys)?;
        record["dkg"] = serde_json::json!({"tree": hash(tree), "c5": hash(c5)});
    }
    ensure!(
        record["provenance"] == e3_zk_build::x3_request_provenance(root, cfg.committee)?,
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
        action,
        profile,
        committee,
        directory,
    } = Options::parse();
    if committee == CiphernodesCommitteeSize::Small
        && profile.threshold_preset() == BfvPreset::SecureThreshold8192
    {
        ensure!(
            std::env::var("BB_MSM_LEGACY").as_deref() == Ok("1"),
            "secure Small requires BB_MSM_LEGACY=1 with bb 6.0.0"
        );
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
        ensure!(
            profile == BfvProfile::SyncDecX3Secure8192,
            "expected the x3 request profile"
        );
        return request_pins(
            root,
            work.path(),
            &prover,
            &Configs::for_profile(profile, committee)?,
            &directory,
        );
    }
    let cfg = Configs::for_offline_candidate(profile, committee)?;
    let roster = candidate_roster(committee)?;
    let owners = &roster[..=committee.values().threshold];
    if action == Action::Prove {
        fs::create_dir(&directory).context("prove requires a new public output directory")?;
    } else {
        ensure!(directory.is_dir(), "missing public proof export");
    }
    // Secure Small's legacy C6 exceeds bb's 25-round shape. Its degree-64 sibling has the
    // same public width and outer, and a real historical legacy key for a substitution control.
    let legacy_profile = match (committee, profile) {
        (CiphernodesCommitteeSize::Small, BfvProfile::SyncDecSecure8192) => {
            BfvProfile::SyncDecInsecure64
        }
        _ => profile,
    };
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
    let x3_lib = stage_library(
        root,
        work.path(),
        X3,
        committee,
        BfvProfile::SyncDecSecure8192,
    )?;
    let c6 = Circuit::compile(root, &x3_lib, &prover, X3, profile, C6)?;
    c6.check_legacy_pin(&manifest, false)?;
    // C7 and the outer do not use the PRF. Rebuild them from the canonical library on replay.
    let lib = if action == Action::Verify {
        stage_library(
            root,
            work.path(),
            LEGACY,
            committee,
            BfvProfile::SyncDecSecure8192,
        )?
    } else {
        x3_lib
    };
    let c7 = Circuit::compile(root, &lib, &prover, X3, profile, C7)?;
    c7.check_legacy_pin(&manifest, legacy_profile == profile)?;
    let outer = Circuit::compile(root, &lib, &prover, X3, profile, Outer)?;
    outer.check_legacy_pin(&manifest, true)?;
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
        let sample = Sample::candidate_x3(&cfg)?;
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
        let legacy = Circuit::compile(root, &lib, &prover, LEGACY, legacy_profile, C6)?;
        legacy.check_legacy_pin(&manifest, true)?;
        for &owner in owners {
            let proof = read_proof(&prover, &owner_path(owner), C6)?;
            ensure!(
                !prover.verify_proof(&proof, "legacy-rejection", owner.into(), LEGACY)?,
                "legacy C6 accepted owner {owner}"
            );
            eprintln!("owner {owner}: verified with rebuilt x3 C6; rejected by rebuilt {legacy_profile}/{committee} legacy C6");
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
