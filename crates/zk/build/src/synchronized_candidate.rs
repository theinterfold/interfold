// SPDX-License-Identifier: LGPL-3.0-only

//! Source-built synchronized candidates, never release/archive stamps.
use crate::{
    artifacts, configuration, identity, run, write_json, CommitteeSelection, GroupSelection,
    Operation, PresetSelection, Request,
};
use alloy_primitives::{Bytes, B256, U256};
use anyhow::{ensure, Context, Result};
use ark_ff::PrimeField;
use e3_committee::CiphernodesCommitteeSize;
use e3_fhe_params::BfvProfile;
use e3_zk_config::{synchronized::verifier::RecordedGraphs, CircuitName};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
    process::Command,
};

#[derive(Deserialize)]
struct Publication {
    proof: Bytes,
    public_inputs: Vec<B256>,
    crypto_config_id: B256,
}

type BuiltKeys = HashMap<CircuitName, (Vec<u8>, [u8; 32])>;

fn recorded_dkg_manifest(graphs: &RecordedGraphs) -> Result<Value> {
    let (profile, committee) = (graphs.profile, graphs.committee);
    let record: Value = serde_json::from_str(graphs.publication)?;
    ensure!(
        record["scope"] == "dkg-publication"
            && record["formatVersion"] == 1
            && record["admissionEnabled"] == false
            && record["profile"] == profile.name()
            && record["committee"] == committee.as_str()
            && record["cryptoConfigId"]
                == profile.definition_crypto_config_id(committee)?.to_string(),
        "wrong recorded DKG candidate for {profile}/{committee}"
    );
    Ok(record)
}

pub(super) fn recorded_dkg_pins(graphs: &RecordedGraphs) -> Result<(B256, B256)> {
    let manifest = recorded_dkg_manifest(graphs)?;
    let pin = |name: &str| -> Result<B256> {
        let hash: B256 = manifest[name]
            .as_str()
            .with_context(|| format!("missing {name}"))?
            .parse()?;
        ensure!(
            !hash.is_zero()
                && U256::from_be_bytes(hash.0) < U256::from_limbs(ark_bn254::Fr::MODULUS.0),
            "invalid {name} for {}/{}",
            graphs.profile,
            graphs.committee
        );
        Ok(hash)
    };
    Ok((pin("setupTreeHash")?, pin("c5KeyHash")?))
}

impl Operation {
    pub(super) fn synchronized_roles(
        self,
        committee: CiphernodesCommitteeSize,
    ) -> Vec<CircuitName> {
        match self {
            Self::DkgCandidate | Self::QualifyDkgCandidate => {
                CircuitName::synchronized_dkg(committee)
            }
            Self::DecryptionCandidate => CircuitName::SYNCHRONIZED_DECRYPTION.to_vec(),
            _ => {
                let mut roles = CircuitName::synchronized_dkg(committee);
                roles.extend(CircuitName::SYNCHRONIZED_DECRYPTION);
                roles
            }
        }
    }
}

fn publication_pins(
    keys: &BuiltKeys,
    committee: CiphernodesCommitteeSize,
) -> Result<[[u8; 32]; 2]> {
    use e3_zk_witness::synchronized::{provenance, publication};
    use CircuitName::*;
    let key = |role| -> Result<provenance::VerificationKey<'_>> {
        let (fields, hash) = keys
            .get(&role)
            .context("missing synchronized DKG descendant")?;
        let key = provenance::VerificationKey {
            fields,
            hash: *hash,
        };
        key.validate_recursive_honk()?;
        Ok(key)
    };
    let descendants = provenance::VerificationKeys {
        c0: key(PkBfv)?,
        c1: key(PkGeneration)?,
        c2: key(SkShareComputation)?,
        c3: key(ShareEncryption)?,
        c3_group: (committee == CiphernodesCommitteeSize::Small)
            .then(|| key(SynchronizedC3Group))
            .transpose()?,
        c4: key(DkgShareDecryption)?,
        node: key(NodeFold)?,
    }
    .setup_tree()?;
    let publication = publication::VerificationKeys {
        setup: key(NodesFold)?,
        descendants,
        c5: key(PkAggregation)?,
    };
    Ok([publication.tree()?, publication.c5.hash])
}

fn stage_sources(root: &Path, request: &Request, dest: &Path) -> Result<Vec<(PathBuf, String)>> {
    let profile = request.single_profile()?;
    let updates = configuration::candidate_updates(root, request.single_committee()?)?;
    let copy = |relative: &str| {
        artifacts::copy_tree(
            &root.join(relative),
            &dest.join(relative),
            &["target", "Prover.toml", "Witness.toml"],
        )
    };
    copy("circuits/lib")?;
    copy("circuits/bin/synchronized")?;
    if profile == BfvProfile::SyncDecSecure8192 {
        copy("circuits/bin/synchronized_secure")?;
    }
    for (path, contents) in &updates {
        fs::write(dest.join(path.strip_prefix(root)?), contents)?;
    }
    Ok(updates)
}

pub(super) fn export_sources(root: &Path, request: &Request) -> Result<()> {
    let dest = request.absolute_output_dir(root)?;
    ensure!(
        !dest.try_exists()?,
        "candidate source directory already exists"
    );
    let parent = dest
        .parent()
        .context("missing output parent")?
        .canonicalize()?;
    ensure!(
        !parent.starts_with(root.join("circuits").canonicalize()?),
        "export outside the circuit source tree"
    );
    let tmp = tempfile::tempdir_in(parent)?;
    stage_sources(root, request, tmp.path())?;
    fs::rename(tmp.path(), &dest)?;
    Ok(())
}

/// Bootstrap either proof graph in a new private namespace. Only the subsequent rebuild against
/// an exported proof can produce a qualification manifest.
pub fn compile_candidate(
    root: &Path,
    operation: Operation,
    profile: BfvProfile,
    committee: CiphernodesCommitteeSize,
    bb: &Path,
    dest: &Path,
) -> Result<Value> {
    ensure!(
        matches!(
            operation,
            Operation::DkgCandidate | Operation::DecryptionCandidate
        ),
        "select a synchronized DKG or decryption candidate"
    );
    let request = Request {
        operation,
        preset: PresetSelection::Single(profile),
        committee: CommitteeSelection::Single(committee),
        groups: GroupSelection::All,
        circuits: vec![],
        output: Some(dest.into()),
        skip_vk: false,
        skip_checksums: false,
        skip_utils_patch: false,
        no_clean: false,
        no_clean_targets: false,
        skip_if_built: false,
        hydrate_bin_only: false,
        dry_run: false,
    };
    request.validate(root)?;
    ensure!(
        !dest.try_exists()?,
        "candidate build directory already exists"
    );
    let tmp = tempfile::tempdir_in(dest.parent().context("missing output parent")?)?;
    let record = compile_graph(root, &request, bb, tmp.path())?;
    fs::rename(tmp.path(), dest)?;
    Ok(record)
}

fn compile_graph(root: &Path, request: &Request, bb_binary: &Path, dest: &Path) -> Result<Value> {
    let profile = request.single_profile()?;
    let committee = request.single_committee()?;
    let roles = request.operation.synchronized_roles(committee);
    identity::check_tools(root, true, false)?;
    let (noir, bb) = identity::toolchain(root)?;
    let observed = run(Command::new(bb_binary).arg("--version"))?;
    ensure!(
        identity::reports_version(&observed, &bb),
        "bb must be pinned version {bb}; observed {}",
        observed.trim()
    );
    let sources = tempfile::tempdir()?;
    let updates = stage_sources(root, request, sources.path())?;
    let source_hash = identity::source_hash_with_updates(
        root,
        request,
        Some(profile.artifacts_namespace()),
        Some(committee.as_str()),
        &updates,
    )?;
    let circuits = artifacts::discover(sources.path(), request)?;
    let mut records = Vec::new();
    for role in roles {
        let variant = role
            .synchronized_variant()
            .context("not a synchronized proof role")?;
        let circuit = circuits
            .iter()
            .find(|c| c.group == role.group() && c.name == role.as_str())
            .context("missing profile-specific definition")?;
        let target = variant.verifier_target();
        let subdir = format!("{}/{}", variant.as_str(), role.dir_path());
        let dir = dest.join(&subdir);
        fs::create_dir_all(&dir)?;
        run(Command::new("nargo")
            .args(["compile", "--package", &circuit.package])
            .current_dir(&circuit.path))?;
        let name = format!("{}.json", circuit.package);
        let acir = dir.join(&name);
        fs::copy(
            artifacts::target_dir(sources.path(), circuit)?.join(&name),
            &acir,
        )?;
        artifacts::sanitize_paths(&acir)?;
        let gates: serde_json::Value = serde_json::from_str(&run(Command::new(bb_binary)
            .args(["gates", "-t", target, "-b"])
            .arg(&acir))?)?;
        let count = gates
            .pointer("/functions/0/circuit_size")
            .and_then(|v| v.as_u64())
            .context("missing bb circuit size")?;
        // bb 6 pads both recursive Ultra flavors to CONST_PROOF_SIZE_LOG_N=25. Generating a
        // large VK cannot make a 26-round circuit fit its parent's fixed proof input.
        ensure!(
            bb != "6.0.0" || variant == e3_zk_config::CircuitVariant::Evm || count <= 1 << 25,
            "{profile}/{committee} {role}: {count} gates exceed the 25-round {target} proof shape in bb {bb}"
        );
        run(Command::new(bb_binary)
            .args(["write_vk", "-t", target, "-b"])
            .arg(&acir)
            .arg("-o")
            .arg(&dir))?;
        let pin = fs::read(dir.join("vk_hash"))?;
        ensure!(pin.len() == 32, "invalid BB VK hash");
        let vk = acir.with_extension("vk");
        fs::rename(dir.join("vk"), &vk)?;
        fs::rename(dir.join("vk_hash"), acir.with_extension("vk_hash"))?;
        let mut record = json!({"role":role.as_str(),"path":subdir,"target":target,"gates":count,"circuitSha256":identity::checksum(&acir)?,
            "vkSha256":identity::checksum(&vk)?,"vkHash":format!("0x{}",hex::encode(&pin))});
        if variant == e3_zk_config::CircuitVariant::Evm {
            run(Command::new("pnpm")
                .args(["exec", "tsx", "scripts/circuits/render-sync-honk.ts"])
                .arg(&dir)
                .arg(role.as_str())
                .env("E3_CUSTOM_BB", bb_binary)
                .current_dir(root))?;
            record["soliditySha256"] =
                json!(identity::checksum(&dir.join("SynchronizedHonk.sol"))?);
        }
        records.push(record);
    }
    Ok(
        json!({"formatVersion":1,"scope":"source-build","admissionEnabled":false,
        "profile":profile.name(),"committee":committee.as_str(),"cryptoConfigId":profile.definition_crypto_config_id(committee)?.to_string(),
        "sourceHash":source_hash,"nargo":noir,"bb":bb,"circuits":records}),
    )
}

pub(super) fn build(root: &Path, request: &Request) -> Result<()> {
    let profile = request.single_profile()?;
    let committee = request.single_committee()?;
    let export = fs::canonicalize(request.output.as_ref().context("missing proof directory")?)?;
    let dkg = request.operation != Operation::DecryptionCandidate;
    let destination = export.join(if dkg { "dkg-candidate" } else { "candidate" });
    ensure!(!destination.exists(), "candidate directory already exists");
    let evidence = tempfile::tempdir_in(&export)?;
    let roles = request.operation.synchronized_roles(committee);
    let (outer, children) = roles.split_last().context("missing candidate graph")?;
    let proof_dir = if dkg {
        let publication: Publication =
            serde_json::from_slice(&fs::read(export.join("publication.json"))?)?;
        ensure!(
            publication.crypto_config_id == profile.definition_crypto_config_id(committee)?,
            "publication belongs to a different profile or committee"
        );
        fs::write(evidence.path().join("proof"), &publication.proof)?;
        fs::write(
            evidence.path().join("public_inputs"),
            publication
                .public_inputs
                .iter()
                .flat_map(|v| v.0)
                .collect::<Vec<_>>(),
        )?;
        evidence.path()
    } else {
        &export
    };
    let fields = fs::read(proof_dir.join("public_inputs"))?;
    let config = e3_zk_config::synchronized::Configs::for_profile(profile, committee)?;
    e3_zk_config::synchronized::public_signals::PublicSignals::decode(&config, *outer, &fields)?;
    let tmp = tempfile::tempdir_in(&export)?;
    let mut manifest = compile_graph(root, request, Path::new("bb"), tmp.path())?;
    let role_dir = |role: CircuitName| {
        tmp.path()
            .join(role.synchronized_variant().unwrap().as_str())
            .join(role.dir_path())
    };
    let mut keys = HashMap::new();
    for (i, &role) in children.iter().enumerate() {
        let stem = role_dir(role).join(role.as_str());
        let pin: [u8; 32] = fs::read(stem.with_extension("vk_hash"))?
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid {role} VK hash"))?;
        if dkg {
            keys.insert(role, (fs::read(stem.with_extension("vk"))?, pin));
        } else {
            ensure!(
                pin[..] == fields[i * 32..(i + 1) * 32],
                "qualified proof does not pin {role}"
            );
        }
    }
    let dir = role_dir(*outer);
    run(Command::new("bb")
        .args([
            "verify",
            "-t",
            outer.synchronized_variant().unwrap().verifier_target(),
            "-k",
        ])
        .arg(dir.join(outer.as_str()).with_extension("vk"))
        .arg("-p")
        .arg(proof_dir.join("proof"))
        .arg("-i")
        .arg(proof_dir.join("public_inputs")))?;
    manifest["scope"] = json!(if dkg {
        "dkg-publication"
    } else {
        "decryption-only"
    });
    if dkg {
        ensure!(
            publication_pins(&keys, committee)?.concat() == fields[..64],
            "DKG proof does not pin the independently built setup tree and C5"
        );
        ensure!(
            fs::read(export.join("DkgHonk.sol"))? == fs::read(dir.join("SynchronizedHonk.sol"))?,
            "DKG verifier differs from the signed rehearsal"
        );
        manifest["setupTreeHash"] = json!(format!("0x{}", hex::encode(&fields[..32])));
        manifest["c5KeyHash"] = json!(format!("0x{}", hex::encode(&fields[32..64])));
    }
    if request.operation == Operation::QualifyDkgCandidate {
        let record = root
            .join("circuits/qualification")
            .join(profile.name())
            .join(committee.as_str())
            .join("dkg-publication.json");
        let recorded = fs::read(&record).with_context(|| format!("read {}", record.display()))?;
        check_dkg_manifest(serde_json::from_slice(&recorded)?, manifest.clone())
            .with_context(|| format!("qualify against {}", record.display()))?;
    }
    write_json(&tmp.path().join("manifest.json"), &manifest)?;
    fs::rename(tmp.path(), &destination)?;
    println!("Verified candidate: {}", destination.display());
    Ok(())
}

fn check_dkg_manifest(mut recorded: Value, mut rebuilt: Value) -> Result<()> {
    // A tooling-only change also changes sourceHash. Keep both stamps in their original records.
    for manifest in [&mut recorded, &mut rebuilt] {
        let stamp = manifest
            .as_object_mut()
            .and_then(|m| m.remove("sourceHash"));
        ensure!(
            stamp
                .as_ref()
                .and_then(Value::as_str)
                .is_some_and(|s| s.len() == 16 && s.bytes().all(|b| b.is_ascii_hexdigit())),
            "invalid DKG sourceHash"
        );
    }
    for (key, expected) in recorded.as_object().context("invalid DKG manifest")? {
        ensure!(
            rebuilt.get(key) == Some(expected),
            "rebuilt DKG candidate differs at {key}"
        );
    }
    ensure!(
        recorded == rebuilt,
        "rebuilt DKG candidate has unrecorded fields"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qualification_preserves_source_provenance_but_rejects_artifact_drift() {
        let minimum = |profile| {
            let graphs = e3_zk_config::synchronized::verifier::RECORDED_GRAPHS
                .iter()
                .find(|g| g.profile == profile && g.committee == CiphernodesCommitteeSize::Minimum)
                .unwrap();
            recorded_dkg_manifest(graphs).unwrap()
        };
        let recorded = minimum(BfvProfile::SyncDecSecure8192);
        let mut rebuilt = recorded.clone();
        rebuilt["sourceHash"] = json!("0123456789abcdef");
        check_dkg_manifest(recorded.clone(), rebuilt.clone()).unwrap();

        let other = minimum(BfvProfile::SyncDecInsecure64);
        for key in ["setupTreeHash", "c5KeyHash", "circuits"] {
            let mut changed = rebuilt.clone();
            changed[key] = other[key].clone();
            assert!(
                check_dkg_manifest(recorded.clone(), changed).is_err(),
                "{key}"
            );
        }
        rebuilt["circuits"][0]["vkSha256"] = Value::Null;
        assert!(check_dkg_manifest(recorded, rebuilt).is_err());
    }
}
