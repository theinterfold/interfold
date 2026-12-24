// SPDX-License-Identifier: LGPL-3.0-only

use super::*;
use crate::{
    artifacts, configuration,
    configuration::{compact, PresetMaterial},
    identity, vk_tree, CommitteeSelection, GroupSelection, Operation, PresetSelection, Request,
};
use ark_bn254::Fr;
use ark_ff::{BigInteger, PrimeField};
use e3_zk_witness::compute_vk_hash;
use std::time::{Duration, SystemTime};

#[test]
fn source_hash_matches_the_formatted_build_projection_for_every_pair() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    for preset in crate::ARTIFACT_PRESETS {
        for committee in CiphernodesCommitteeSize::ALL {
            // `medium` serves only the trBFV presets.
            if !crate::committee_presets(committee)
                .iter()
                .any(|served| crate::tier(*served) == crate::tier(preset))
            {
                continue;
            }
            let mut request = request();
            request.preset = PresetSelection::Single(super::profile(preset_name(preset)).unwrap());
            request.committee = CommitteeSelection::Single(committee);
            let mut selection =
                configuration::prepare_selection(&root, preset, committee, true).unwrap();
            selection.format(&root).unwrap();
            let name = preset_name(preset);
            let committee = committee.to_string();
            assert_eq!(
                identity::source_hash(&root, &request, Some(name), Some(&committee)).unwrap(),
                identity::source_hash_with_updates(
                    &root,
                    &request,
                    Some(name),
                    Some(&committee),
                    &selection.noir
                )
                .unwrap(),
                "{name}/{committee}: hash CLI and staged build disagree; projected selector: {}",
                selection
                    .noir
                    .iter()
                    .find(|(path, _)| path.ends_with("configs/default/mod.nr"))
                    .unwrap()
                    .1,
            );
        }
    }
}

#[test]
#[ignore = "requires pinned nargo; exercises source selection only, with no circuit compilation"]
fn source_refresh_normalizes_matrix_selections_without_touching_artifacts() {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    seed_sync_sources(&repo, root);
    for file in [
        "scripts/circuits/build-pairs.json",
        "packages/interfold-contracts/scripts/utils.ts",
        "packages/interfold-contracts/contracts/lib/BfvProtocol.sol",
    ] {
        write(root, file, fs::read(repo.join(file)).unwrap());
    }
    write(
        root,
        "dist/circuits/saved/.build-stamp.json",
        "original artifact stamp",
    );
    write(
        root,
        "dist/circuits/saved/compiled.json",
        "original compiled bytes",
    );
    let archived = snapshot(&root.join("dist"));
    for [preset, committee] in build_pairs(root).unwrap() {
        let mut selection = configuration::prepare_selection(
            root,
            super::preset(&preset).unwrap(),
            committee.parse().unwrap(),
            false,
        )
        .unwrap();
        selection.format(root).unwrap();
        selection.publish().unwrap();
    }
    let selected_utils =
        fs::read(root.join("packages/interfold-contracts/scripts/utils.ts")).unwrap();
    let error = configuration::check(root, &request())
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("differs from generated configuration"),
        "{error}"
    );
    configuration::sync_sources(root).unwrap();
    configuration::check(root, &request()).unwrap();
    assert_eq!(
        fs::read(root.join("packages/interfold-contracts/scripts/utils.ts")).unwrap(),
        selected_utils
    );
    assert_eq!(snapshot(&root.join("dist")), archived);
    let normalized = snapshot(root);
    configuration::sync_sources(root).unwrap();
    assert_eq!(snapshot(root), normalized);
}

pub(crate) fn request() -> Request {
    Request {
        operation: Operation::Build,
        preset: PresetSelection::Single(BfvProfile::SsInsecure64),
        committee: CommitteeSelection::Single(CiphernodesCommitteeSize::Minimum),
        groups: GroupSelection::All,
        circuits: Vec::new(),
        output: None,
        skip_vk: false,
        skip_checksums: false,
        skip_utils_patch: false,
        no_clean: false,
        no_clean_targets: false,
        skip_if_built: false,
        hydrate_bin_only: false,
        dry_run: false,
    }
}

/// The default request for one preset's minimum pair.
pub(crate) fn request_for(preset: BfvPreset) -> Request {
    Request {
        preset: PresetSelection::Single(profile(preset_name(preset)).unwrap()),
        ..request()
    }
}

pub(crate) fn write(root: &Path, path: &str, bytes: impl AsRef<[u8]>) {
    let path = root.join(path);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, bytes).unwrap();
}

#[test]
fn relative_output_is_resolved_from_the_caller_before_changing_tool_directories() {
    let checkout = tempfile::tempdir().unwrap();
    let mut request = request();
    let relative = Path::new("not-yet-built").join("out");
    request.output = Some(relative.clone());
    assert_eq!(
        request.absolute_output_dir(checkout.path()).unwrap(),
        std::env::current_dir().unwrap().join(relative)
    );
}

/// Seed the pinned-tool manifests that formatter probes read.
pub(crate) fn write_pins(root: &Path) {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    write(
        root,
        "crates/zk/prover/Cargo.toml",
        fs::read_to_string(repo.join("crates/zk/prover/Cargo.toml")).unwrap(),
    );
    write(
        root,
        "crates/zk/prover/versions.json",
        fs::read_to_string(repo.join("crates/zk/prover/versions.json")).unwrap(),
    );
}

/// A build root with one tiny circuit per group, the tracked generated library, and no
/// pinned-tool manifests: any tool probe fails on the missing pin file.
fn circuit_root_without_tools() -> tempfile::TempDir {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    write(
        root,
        "scripts/circuits/build-pairs.json",
        r#"[["insecure-64","minimum"]]"#,
    );
    artifacts::copy_tree(
        &repo.join("circuits/lib"),
        &root.join("circuits/lib"),
        &["target", "Prover.toml", "Witness.toml"],
    )
    .unwrap();
    for (group, name, workspace) in [("dkg", "pk", true), ("threshold", "pk_generation", false)] {
        write(
            root,
            &format!("circuits/bin/{group}/{name}/Nargo.toml"),
            format!("[package]\nname = \"{name}\"\ntype = \"bin\"\nauthors = []\n"),
        );
        write(
            root,
            &format!("circuits/bin/{group}/{name}/src/main.nr"),
            "fn main(x: Field) -> pub Field { x }\n",
        );
        if workspace {
            write(
                root,
                &format!("circuits/bin/{group}/Nargo.toml"),
                format!("[workspace]\nmembers = [\"{name}\"]\n"),
            );
        }
    }
    temp
}

#[test]
fn build_policy_rejects_disabled_pairs_before_tools_and_filters_all_selectors() {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let mut pairs = build_pairs(&repo).unwrap();
    let mut all = request();
    all.preset = PresetSelection::All;
    all.committee = CommitteeSelection::All;
    assert_eq!(all.selected_pairs(&repo).unwrap(), pairs);
    let count = pairs.len();
    pairs.retain(|pair| pair != &["secure-8192".to_string(), "micro".to_string()]);
    assert_eq!(pairs.len(), count - 1);
    let temp = tempfile::tempdir().unwrap();
    write(
        temp.path(),
        "scripts/circuits/build-pairs.json",
        serde_json::to_vec(&pairs).unwrap(),
    );
    let mut hydration = request();
    hydration.hydrate_bin_only = true;
    hydration.skip_vk = true;
    hydration.preset = PresetSelection::All;
    assert!(hydration
        .validate(temp.path())
        .unwrap_err()
        .to_string()
        .contains("Hydration requires a complete artifact pair"));
    let mut disabled = request();
    disabled.preset = PresetSelection::Single(BfvProfile::SsSecure8192);
    disabled.committee = CommitteeSelection::Single(CiphernodesCommitteeSize::Micro);
    assert!(disabled
        .validate(temp.path())
        .unwrap_err()
        .to_string()
        .contains("Unsupported preset/committee pair"));
    // This build root has no toolchain, tool pins, or circuits. Policy rejection must come first.
    assert!(artifacts::build(temp.path(), &disabled)
        .unwrap_err()
        .to_string()
        .contains("Unsupported preset/committee pair"));
    assert!(!temp.path().join("circuits").exists());
    assert!(!temp.path().join("dist").exists());
    assert_eq!(all.selected_pairs(temp.path()).unwrap(), pairs);
    for name in ["INSECURE_DKG_64", "SECURE_DKG_8192"] {
        assert!(name.parse::<PresetSelection>().is_err());
    }
    let mut empty = request();
    empty.groups = GroupSelection::Selected(Vec::new());
    assert!(execute(temp.path(), &empty)
        .unwrap_err()
        .to_string()
        .contains("Select at least one circuit group"));
    for (options, expected) in [
        (
            {
                let mut r = request();
                r.preset = PresetSelection::Single(BfvProfile::SsSecure8192);
                r.committee = CommitteeSelection::All;
                r
            },
            // minimum, small, and medium; micro was removed above.
            3,
        ),
        (
            {
                let mut r = request();
                r.preset = PresetSelection::All;
                r.committee = CommitteeSelection::Single(CiphernodesCommitteeSize::Micro);
                r
            },
            crate::ARTIFACT_PRESETS.len() - 1,
        ),
    ] {
        let selected = options.selected_pairs(temp.path()).unwrap();
        for pair in &selected {
            assert!(pairs.contains(pair));
        }
        assert_eq!(selected.len(), expected);
        options.validate(temp.path()).unwrap();
    }
}

#[test]
fn release_pairs_exclude_retired_and_unqualified_synchronized_artifacts() {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let temp = tempfile::tempdir().unwrap();
    write(
        temp.path(),
        "scripts/circuits/build-pairs.json",
        fs::read(repo.join("scripts/circuits/build-pairs.json")).unwrap(),
    );
    let before = snapshot(temp.path());
    for profile in [
        BfvProfile::SyncDecInsecure64,
        BfvProfile::SyncDecSecure8192,
        BfvProfile::SyncDecX3Insecure64,
        BfvProfile::SyncDecX3Secure8192,
    ] {
        for operation in [
            Operation::Build,
            Operation::Hash,
            Operation::SyncPreset,
            Operation::SyncConfig,
        ] {
            let mut selected = request();
            selected.preset = PresetSelection::Single(profile);
            selected.operation = operation;
            assert!(execute(temp.path(), &selected)
                .unwrap_err()
                .to_string()
                .contains("Unsupported preset/committee pair"));
            assert_eq!(snapshot(temp.path()), before);
        }
    }
    let pairs = build_pairs(&repo).unwrap();
    assert_eq!(
        pairs
            .iter()
            .filter(
                |pair| profile(&pair[0]).unwrap().protocol() == BfvDecryptionProtocol::SecretShared
            )
            .count(),
        CiphernodesCommitteeSize::ALL
            .iter()
            .map(|committee| crate::committee_presets(*committee).len())
            .sum::<usize>()
    );
    let sync: Vec<_> = pairs
        .iter()
        .filter(|pair| profile(&pair[0]).unwrap().protocol() == BfvDecryptionProtocol::Synchronized)
        .collect();
    assert!(sync.is_empty());
    let mut secure = request();
    secure.preset = PresetSelection::Single(BfvProfile::SyncDecSecure8192);
    assert!(secure.validate(&repo).is_err());
    assert!(!BfvProfile::SyncDecSecure8192.admission_enabled());
    assert!(!BfvProfile::SyncDecInsecure64.admission_enabled());
    for profile in [
        BfvProfile::SyncDecX3Insecure64,
        BfvProfile::SyncDecX3Secure8192,
    ] {
        secure.preset = PresetSelection::Single(profile);
        for size in CiphernodesCommitteeSize::ALL {
            secure.committee = CommitteeSelection::Single(size);
            assert!(
                secure.validate(&repo).is_err(),
                "no x3 release pair for {profile}/{size}"
            );
        }
    }
}

#[test]
fn release_policy_rejects_synchronized_namespaces_and_aliases() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    for preset in [
        "sync-insecure-64",
        "sync-secure-8192",
        "sync-x3-secure-8192",
        "sync-x3-insecure-64",
    ] {
        write(
            root,
            "scripts/circuits/build-pairs.json",
            format!(r#"[["{preset}","minimum"]]"#),
        );
        assert!(build_pairs(root).is_err());
    }
    write(
        root,
        "scripts/circuits/build-pairs.json",
        r#"[["ss-insecure-64","minimum"]]"#,
    );
    assert!(
        build_pairs(root).is_err(),
        "aliases must not create duplicate artifact namespaces"
    );
    assert!(!root.join("circuits").exists());
    assert!(!root.join("dist").exists());
}

#[test]
#[ignore = "requires pinned nargo; checks the grouped packages at their request dimensions"]
fn grouped_x3_workspaces_typecheck_with_their_own_committee() -> Result<()> {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    identity::check_tools(&repo, true, false)?;
    for size in [
        CiphernodesCommitteeSize::Small,
        CiphernodesCommitteeSize::Medium,
    ] {
        let sources =
            synchronized_x3::StagedSources::new(&repo, size, BfvProfile::SyncDecX3Insecure64)?;
        let workspace = format!("bin/synchronized/{size}/recursive_aggregation");
        let staged = sources.library().parent().unwrap().join(&workspace);
        artifacts::copy_tree(
            &repo.join("circuits").join(workspace),
            &staged,
            &["target", "Prover.toml", "Witness.toml"],
        )?;
        run(Command::new("nargo")
            .arg("check")
            .arg("--workspace")
            .current_dir(staged))?;
    }
    Ok(())
}

#[test]
fn x3_group_and_dealer_sources_are_bound_to_their_own_committee() {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    seed_sync_sources(&repo, root);
    let provenance = || {
        CiphernodesCommitteeSize::ALL
            .map(|size| x3_request_provenance(root, BfvProfile::SyncDecX3Secure8192, size).unwrap())
    };
    let original = provenance();
    for committee in [
        CiphernodesCommitteeSize::Small,
        CiphernodesCommitteeSize::Medium,
    ] {
        for role in ["c3_group", "node_fold"] {
            let path = root.join(format!(
                "circuits/bin/synchronized/{committee}/recursive_aggregation/{role}/src/main.nr"
            ));
            let bytes = fs::read(&path).unwrap();
            fs::write(&path, "fn main() {}").unwrap();
            let changed = provenance();
            for (index, size) in CiphernodesCommitteeSize::ALL.into_iter().enumerate() {
                assert_eq!(
                    changed[index] != original[index],
                    size == committee,
                    "{role} for {size}"
                );
            }
            fs::write(path, bytes).unwrap();
        }
    }
}

#[test]
fn dry_run_lists_selections_without_tools_or_writes() {
    // The root has no pinned-tool manifests: any tool probe fails on the missing file, so this
    // passes only while the dry run runs before every probe.
    let temp = circuit_root_without_tools();
    let root = temp.path();
    let mut dry = request();
    dry.dry_run = true;
    execute(root, &dry).unwrap();
    assert!(!root.join("dist").exists());
    assert!(!root.join("circuits/bin/.active-preset.json").exists());
    let content = fs::read_to_string(root.join("circuits/bin/dkg/pk/src/main.nr")).unwrap();
    assert_eq!(content, "fn main(x: Field) -> pub Field { x }\n");
    dry.groups = GroupSelection::Selected(vec![Group::Threshold, Group::Dkg, Group::Threshold]);
    execute(root, &dry).unwrap();
    let discovered = artifacts::discover(root, &dry).unwrap();
    assert_eq!(
        discovered
            .iter()
            .map(|circuit| circuit.group.as_str())
            .collect::<Vec<_>>(),
        ["threshold", "dkg"]
    );
    assert!(!dry.groups.is_complete());
    dry.groups = GroupSelection::Selected(vec![
        Group::Threshold,
        Group::Dkg,
        Group::Dkg,
        Group::RecursiveAggregation,
    ]);
    assert!(!dry.groups.is_complete());
    dry.groups = GroupSelection::Selected(vec![
        Group::Threshold,
        Group::Dkg,
        Group::Chonk,
        Group::RecursiveAggregation,
    ]);
    assert!(dry.groups.is_complete());
}

#[test]
fn full_build_probes_pinned_tools_before_any_artifact_write() {
    let temp = circuit_root_without_tools();
    let root = temp.path();
    write(
        root,
        "circuits/lib/src/configs/committee/active.nr",
        "// stale selection\n",
    );
    write(root, "circuits/bin/.active-preset.json", "old stamp");
    write(root, "dist/circuits/keep", "old artifact");
    write(root, "circuits/bin/dkg/target/keep", "old target");
    let before = snapshot(root);
    assert!(execute(root, &request())
        .unwrap_err()
        .to_string()
        .contains("crates/zk/prover/Cargo.toml"));
    assert_eq!(snapshot(root), before, "tool failure changed live files");
}

#[test]
fn current_selection_sync_preserves_bytes_and_mtimes_without_tools() {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let selector =
        fs::read_to_string(repo.join("circuits/lib/src/configs/default/mod.nr")).unwrap();
    let preset = if selector.contains("super::secure::") {
        BfvPreset::SecureThreshold8192
    } else if selector.contains("super::secure_16384::") {
        BfvPreset::SecureThreshold16384
    } else if selector.contains("super::insecure_lbfv::") {
        BfvPreset::InsecureThreshold
    } else {
        BfvPreset::InsecureThreshold64
    };
    let active =
        fs::read_to_string(repo.join("circuits/lib/src/configs/committee/active.nr")).unwrap();
    let committee = COMMITTEES
        .iter()
        .find(|name| active.contains(&format!("committee::{name}::N_PARTIES")))
        .unwrap()
        .parse()
        .unwrap();
    artifacts::copy_tree(
        &repo.join("circuits/lib"),
        &root.join("circuits/lib"),
        &["target", "Prover.toml", "Witness.toml"],
    )
    .unwrap();
    for relative in [
        "scripts/circuits/build-pairs.json",
        "packages/interfold-contracts/scripts/utils.ts",
        "packages/interfold-contracts/contracts/lib/BfvProtocol.sol",
    ] {
        write(root, relative, fs::read(repo.join(relative)).unwrap());
    }
    // Seed the current generator's projected output without a live formatter. Historical committed
    // provenance is intentionally retained by the merge, rather than rewritten as test setup.
    let selection = configuration::prepare_selection(root, preset, committee, false).unwrap();
    for (path, contents) in selection.noir {
        fs::write(path, contents).unwrap();
    }
    configuration::sync_protocol(
        root,
        preset,
        committee,
        false,
        &configuration::OperationParams::both().unwrap(),
    )
    .unwrap();
    let files = snapshot(root);
    let relatives: Vec<_> = files.keys().map(|path| path.to_str().unwrap()).collect();
    age_files(root, &relatives);
    let before = snapshot(root);
    // No pin manifests exist. Both syncs must avoid even a formatter version probe.
    for _ in 0..2 {
        let mut selection =
            configuration::prepare_selection(root, preset, committee, false).unwrap();
        selection.format(root).unwrap();
        selection.publish().unwrap();
        assert_eq!(
            snapshot(root),
            before,
            "current generated selection was rewritten"
        );
    }
}

pub(crate) fn snapshot(root: &Path) -> std::collections::BTreeMap<PathBuf, (Vec<u8>, SystemTime)> {
    fn walk(
        root: &Path,
        directory: &Path,
        out: &mut std::collections::BTreeMap<PathBuf, (Vec<u8>, SystemTime)>,
    ) {
        for entry in fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(root, &path, out);
            } else {
                out.insert(
                    path.strip_prefix(root).unwrap().to_owned(),
                    (
                        fs::read(&path).unwrap(),
                        fs::metadata(path).unwrap().modified().unwrap(),
                    ),
                );
            }
        }
    }
    let mut out = std::collections::BTreeMap::new();
    walk(root, root, &mut out);
    out
}

/// Move file modification times into the past so rewrites are observable.
fn age_files(root: &Path, relatives: &[&str]) {
    let past = SystemTime::now() - Duration::from_secs(3600);
    for relative in relatives {
        let file = fs::File::options()
            .write(true)
            .open(root.join(relative))
            .unwrap();
        file.set_times(std::fs::FileTimes::new().set_modified(past))
            .unwrap();
    }
}

#[test]
fn source_identity_tracks_inputs_not_generated_selections_or_tests() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    identity::tests::seed_sources(root);
    let opts = request();
    let hash = || identity::source_hash(root, &opts, Some("insecure-64"), Some("micro")).unwrap();
    let config = "circuits/lib/src/configs/insecure/threshold.nr";
    write(root, config, "pub global PK_GENERATION_E_SM_BOUND: Field = 10;\npub global PK_GENERATION_E_SM_QUOTIENT_BOUNDS: [Field; L] =\n    [1, 2];\npub global L: u32 = 2;\n");
    let before = hash();
    write(root, config, "pub global PK_GENERATION_E_SM_BOUND: Field = 20;\npub global PK_GENERATION_E_SM_QUOTIENT_BOUNDS: [Field; L] =\n    [3, 4];\npub global L: u32 = 2;\n");
    assert_eq!(hash(), before);
    write(root, "crates/zk/build/src/tests.rs", "test-only source");
    assert_eq!(hash(), before);
    write(root, config, "pub global PK_GENERATION_E_SM_BOUND: Field = 20;\npub global PK_GENERATION_E_SM_QUOTIENT_BOUNDS: [Field; L] =\n    [3, 4];\npub global L: u32 = 3;\n");
    assert_ne!(hash(), before);
    for path in [
        "crates/zk/build/src/main.rs",
        "crates/zk/build/src/configuration.rs",
        "crates/zk/config/src/threshold/pk_generation.rs",
        "crates/zk/witness/src/commitments.rs",
        "crates/committee/src/lib.rs",
        "crates/bfv/params/src/presets.rs",
        "crates/polynomial/src/lib.rs",
        "crates/polynomial/fhe-adapter/src/lib.rs",
    ] {
        write(
            root,
            path,
            "pub fn bound() -> u64 { 7 }\n#[cfg(test)]\nmod tests {\n    fn sample() {}\n}\n",
        );
        let before = hash();
        for visibility in ["", "pub ", "pub(crate) ", "pub(super) "] {
            write(root, path, format!("pub fn bound() -> u64 {{ 7 }}\n#[cfg(test)]\n{visibility}mod tests {{\n    fn another_sample() {{}}\n}}\n"));
            assert_eq!(hash(), before, "test-only edit of {path} ({visibility})");
        }
        write(root, path, "pub fn bound() -> u64 { 8 }\n#[cfg(test)]\nmod tests {\n    fn another_sample() {}\n}\n");
        assert_ne!(hash(), before, "generator edit of {path}");
    }
    let selector = "circuits/lib/src/configs/default/mod.nr";
    write(root, selector, "// preset: insecure-64\npub use super::insecure::threshold;\npub global MAX_MSG_NON_ZERO_COEFFS: u32 = 50;\n");
    let before = hash();
    write(root, selector, "// preset: secure-8192\npub use super::secure::threshold;\npub global MAX_MSG_NON_ZERO_COEFFS: u32 = 50;\n");
    assert_eq!(hash(), before);
    write(root, selector, "// preset: secure-8192\npub use super::secure::threshold;\npub global MAX_MSG_NON_ZERO_COEFFS: u32 = 51;\n");
    assert_ne!(hash(), before);
    for path in [
        "circuits/lib/src/core/dkg/pk.nr",
        "circuits/lib/src/math/commitments.nr",
        "circuits/lib/Nargo.toml",
        "circuits/lib/src/configs/committee/micro/mod.nr",
        "scripts/circuits/build-pairs.json",
        "crates/zk/build/templates/committee_active.nr.in",
    ] {
        write(root, path, "original");
        let before = hash();
        write(root, path, "changed");
        assert_ne!(hash(), before, "{path}");
    }
    let generated = root.join("circuits/lib/src/configs/committee/micro/generated.nr");
    let updates = vec![(generated.clone(), "generated source\n".to_owned())];
    let projected = identity::source_hash_with_updates(
        root,
        &opts,
        Some("insecure-64"),
        Some("micro"),
        &updates,
    )
    .unwrap();
    assert!(
        !generated.exists(),
        "projected identity published a missing source"
    );
    fs::write(&generated, &updates[0].1).unwrap();
    assert_eq!(
        hash(),
        projected,
        "projected identity does not match published sources"
    );
}

#[test]
fn source_identity_frames_file_boundaries_and_source_roots() {
    let cases = [
        (
            "directory file boundaries",
            vec![
                ("crates/zk/config/src/a.rs", "// first"),
                ("crates/zk/config/src/b.rs", "// secondc.rs// third"),
            ],
            vec![
                ("crates/zk/config/src/a.rs", "// firstb.rs// second"),
                ("crates/zk/config/src/c.rs", "// third"),
            ],
        ),
        (
            "source root identity",
            vec![("crates/zk/config/src/lib.rs", "// source")],
            vec![("crates/zk/witness/src/lib.rs", "// source")],
        ),
        (
            "top-level file boundaries",
            vec![
                ("circuits/lib/Nargo.toml", "# first"),
                (
                    "circuits/lib/src/lib.nr",
                    "// secondcircuits/lib/src/configs/mod.nr// third",
                ),
            ],
            vec![
                (
                    "circuits/lib/Nargo.toml",
                    "# firstcircuits/lib/src/lib.nr// second",
                ),
                ("circuits/lib/src/configs/mod.nr", "// third"),
            ],
        ),
    ];
    for (case, left, right) in cases {
        let first = tempfile::tempdir().unwrap();
        let second = tempfile::tempdir().unwrap();
        for (root, files) in [(first.path(), left), (second.path(), right)] {
            identity::tests::seed_sources(root);
            for (path, contents) in files {
                write(root, path, contents);
            }
        }
        let hash = |root| {
            identity::source_hash(root, &request(), Some("insecure-64"), Some("minimum")).unwrap()
        };
        assert_ne!(hash(first.path()), hash(second.path()), "{case}");
    }
}

#[test]
fn source_identity_tracks_external_pins_and_pinned_tools() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    identity::tests::seed_sources(root);
    let opts = request();
    let lock = "version = 3\n[[package]]\nname = \"e3-example\"\nversion = \"0.14.0\"\ndependencies = [\"external\"]\n[[package]]\nname = \"external\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"1111\"\n";
    write(root, "Cargo.lock", lock);
    let manifest = "[package]\nedition = \"2021\"\nversion = \"0.19.0\"\n[dependencies]\ne3-polynomial = { workspace = true, features = [\"serde\"] }\n[dev-dependencies]\ne3-zk-witness = { workspace = true }\n";
    write(root, "crates/zk/build/Cargo.toml", manifest);
    write(
        root,
        "crates/zk/prover/Cargo.toml",
        "nargo = { git = \"https://github.com/noir-lang/noir\", tag = \"v1.0.0-beta.26\" }\n",
    );
    write(
        root,
        "crates/zk/prover/versions.json",
        r#"{"required_bb_version":"5.2.0","required_circuits_version":"0.19.0"}"#,
    );
    let hash = || identity::source_hash(root, &opts, Some("insecure-64"), Some("minimum")).unwrap();
    let before = hash();
    write(
        root,
        "crates/zk/build/Cargo.toml",
        manifest.replace("0.19.0", "0.20.0").replace(
            "e3-zk-witness = { workspace = true }",
            "e3-other = { workspace = true }",
        ),
    );
    assert_eq!(hash(), before);
    write(
        root,
        "crates/zk/build/Cargo.toml",
        manifest.replace("features = [\"serde\"]", "features = []"),
    );
    assert_ne!(hash(), before);
    write(root, "crates/zk/build/Cargo.toml", manifest);
    write(
        root,
        "Cargo.lock",
        lock.replace("0.14.0", "0.15.0")
            .replace("[\"external\"]", "[]"),
    );
    assert_eq!(hash(), before);
    write(root, "Cargo.lock", lock.replace("1111", "2222"));
    assert_ne!(hash(), before);
    write(root, "Cargo.lock", lock);
    write(
        root,
        "crates/zk/prover/versions.json",
        r#"{"required_bb_version":"5.2.0","required_circuits_version":"9.9.9"}"#,
    );
    assert_eq!(hash(), before);
    write(
        root,
        "crates/zk/prover/versions.json",
        r#"{"required_bb_version":"5.2.1"}"#,
    );
    assert_ne!(hash(), before);
    write(
        root,
        "crates/zk/prover/versions.json",
        r#"{"required_bb_version":"5.2.0"}"#,
    );
    write(
        root,
        "crates/zk/prover/Cargo.toml",
        "nargo = { git = \"https://github.com/noir-lang/noir\", tag = \"v1.0.0-beta.27\" }\n",
    );
    assert_ne!(hash(), before);
}

#[test]
fn exact_tool_versions_accept_build_metadata_not_other_releases() {
    for (text, version, accepted) in [
        (
            "nargo version = 1.0.0-beta.26+abcdef\n",
            "1.0.0-beta.26",
            true,
        ),
        ("v5.2.0\r\n", "5.2.0", true),
        ("5.2.01\n", "5.2.0", false),
        ("15.2.0\n", "5.2.0", false),
        ("5.2.0-nightly\n", "5.2.0", false),
        (
            "nargo version = 1.0.0-beta.26-dev\n",
            "1.0.0-beta.26",
            false,
        ),
    ] {
        assert_eq!(identity::reports_version(text, version), accepted, "{text}");
    }
}

#[test]
fn checksum_streams_files_of_any_size_to_the_same_digest() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("artifact");
    // 20_000 bytes cross several read buffers. The expected digests are SHA-256 of this exact
    // content, computed independently of the implementation.
    let bytes = vec![0xAB_u8; 20_000];
    fs::write(&path, &bytes).unwrap();
    assert_eq!(
        checksum(&path).unwrap(),
        "1b53c5e8138cf85261885e5efbd49452254ad6ad365603d05fc7776d5eee93c0"
    );
    let bytes = vec![0x01_u8; 8191];
    fs::write(&path, &bytes).unwrap();
    assert_eq!(
        checksum(&path).unwrap(),
        "4a9cdd5a3aae2fb93eef060ff6c7903abf74021ed059ad34d4de45d47d12bd57"
    );
    let bytes = vec![0x00_u8; 8192];
    fs::write(&path, &bytes).unwrap();
    assert_eq!(
        checksum(&path).unwrap(),
        "9f1dcbc35c350d6027f98be0f5c8b43b42ca52b7604459c0c42be3aa88913d47"
    );
}

#[test]
fn protocol_generation_preserves_deployed_parameter_hashes() {
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../../bfv/params/tests/fixtures/bfv_protocol.json"
    ))
    .unwrap();
    for vector in fixture["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|vector| vector["preset"].is_string())
    {
        let preset = BfvPreset::from_name(vector["preset"].as_str().unwrap()).unwrap();
        let material = PresetMaterial::new(preset).unwrap();
        assert_eq!(
            material.parameter_hash.to_string(),
            vector["parameterHash"].as_str().unwrap()
        );
    }
}

#[test]
fn trbfv_archives_serve_no_lbfv_circuits() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let lbfv_tree = root.join("circuits/bin/lbfv");
    let circuits = artifacts::discover(&root, &request()).unwrap();
    for preset in [
        BfvPreset::InsecureThreshold64,
        BfvPreset::SecureThreshold8192,
    ] {
        let selected: Vec<_> = circuits
            .iter()
            .filter(|circuit| crate::policy::enabled(circuit, preset))
            .collect();
        let leaked: Vec<_> = selected
            .iter()
            .filter(|circuit| circuit.path.starts_with(&lbfv_tree))
            .map(|circuit| format!("{}/{}", circuit.group, circuit.name))
            .collect();
        assert!(
            leaked.is_empty(),
            "{preset:?} serves l-BFV circuits: {leaked:?}"
        );
        assert!(selected
            .iter()
            .any(|circuit| circuit.group == "threshold" && circuit.name == "share_decryption"));
    }
}

#[test]
fn artifact_policy_preserves_lbfv_selection_and_zk_finalizers() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let circuits = artifacts::discover(&root, &request()).unwrap();
    let selected: Vec<_> = circuits
        .iter()
        .filter(|circuit| crate::policy::enabled(circuit, BfvPreset::SecureThreshold16384))
        .collect();
    assert!(selected
        .iter()
        .any(|circuit| circuit.name == "dkg_aggregator_v2"));
    assert!(selected
        .iter()
        .any(|circuit| circuit.name == "node_fold_chunked"));
    assert!(!selected
        .iter()
        .any(|circuit| circuit.name == "pk_aggregation" || circuit.name == "pk_generation"));
    assert!(selected
        .iter()
        .any(|circuit| circuit.group == "threshold" && circuit.name == "share_decryption"));
    assert!(!selected
        .iter()
        .any(|circuit| circuit.group == "dkg" && circuit.name == "share_decryption"));
    for name in ["sk_c2_chunk_finalize", "esm_c2_chunk_finalize"] {
        let circuit = circuits
            .iter()
            .find(|circuit| circuit.name == name)
            .unwrap();
        assert!(artifacts::variants(circuit)
            .iter()
            .any(|(variant, target, _)| *variant == "recursive" && *target == "noir-recursive"));
    }
    let mut micro = request();
    micro.preset = PresetSelection::Single(BfvProfile::SsSecure16384);
    micro.committee = CommitteeSelection::Single(CiphernodesCommitteeSize::Micro);
    assert_eq!(
        micro.selected_pairs(&root).unwrap(),
        vec![["secure-16384".to_string(), "micro".to_string()]]
    );
    let mut alias = request();
    alias.preset = "insecure-lbfv".parse().unwrap();
    assert_eq!(
        alias.selected_pairs(&root).unwrap(),
        request_for(BfvPreset::InsecureThreshold)
            .selected_pairs(&root)
            .unwrap()
    );
}

/// The CRS/URS rows are derived from the pinned seeds and never committed; the circuits open only
/// the row commitments in each `lbfv/mod.nr`. Re-derive them and require the committed values.
#[test]
fn derived_public_randomness_matches_the_committed_lbfv_row_commitments() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    for preset in [
        BfvPreset::InsecureThreshold,
        BfvPreset::SecureThreshold16384,
    ] {
        let material = PresetMaterial::new(preset).unwrap();
        let updates = crate::lbfv::public_randomness(&root, preset, &material.threshold).unwrap();
        // Only the commitments are produced: no CRS/URS table file.
        assert_eq!(updates.len(), 1, "{preset:?}");
        let (path, generated) = updates.into_iter().next().unwrap();
        assert!(path.ends_with("lbfv/mod.nr"), "{preset:?}");
        let committed = configuration::declarations(&fs::read_to_string(path).unwrap());
        let generated = configuration::declarations(&generated);
        for name in ["LBFV_CRS_ROW_COMMITMENTS", "LBFV_URS_ROW_COMMITMENTS"] {
            // Noir formatting can add trailing array commas.
            assert_eq!(
                compact(&generated[name]).replace(",]", "]"),
                compact(&committed[name]).replace(",]", "]"),
                "{preset:?} {name}"
            );
        }
    }
}

/// Known-answer test for the secure-16384 CRS and URS rows. The Noir circuits open these rows
/// against `LBFV_*_ROW_COMMITMENTS` with the bit width `PK_AGGREGATION_BIT_PK`, and secure-16384
/// has no end-to-end run. This test derives the rows straight from the pinned seeds, hashes the
/// first and last row of each with the Rust mirror of the in-circuit `DS_PK_AGGREGATION` hash at
/// the bit width the circuit configuration pins, and requires the committed Noir constants.
#[test]
fn secure_16384_row_commitments_match_the_in_circuit_hash_of_the_seeded_rows() {
    use e3_fhe_params::{lbfv_crs_seed, lbfv_urs_seed};
    use e3_polynomial::CrtPolynomial;
    use e3_polynomial_fhe::FromFhePolynomial;
    use e3_zk_witness::commitments::compute_pk_aggregation_component_commitment;
    use fhe::bfv::CommonRandomPolyVec;

    let preset = BfvPreset::SecureThreshold16384;
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let configs = root.join("circuits/lib/src/configs/secure_16384");
    let threshold =
        configuration::declarations(&fs::read_to_string(configs.join("threshold.nr")).unwrap());
    let bit: u32 = threshold["PK_AGGREGATION_BIT_PK"]
        .split(['=', ';'])
        .nth(1)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let params = PresetMaterial::new(preset).unwrap().threshold;
    assert_eq!(
        bit,
        e3_fhe_params::utils::compute_modulus_bit(&params),
        "the circuit's row bit width must be the parameters' modulus bit width"
    );

    let committed =
        configuration::declarations(&fs::read_to_string(configs.join("lbfv/mod.nr")).unwrap());
    let committed_rows = |name: &str| -> Vec<String> {
        committed[name]
            .split_once('=')
            .unwrap()
            .1
            .trim_end_matches(';')
            .trim()
            .trim_matches(['[', ']'])
            .split(',')
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
            .collect()
    };
    for (name, seed) in [
        ("LBFV_CRS_ROW_COMMITMENTS", lbfv_crs_seed(preset).unwrap()),
        ("LBFV_URS_ROW_COMMITMENTS", lbfv_urs_seed(preset).unwrap()),
    ] {
        let expected = committed_rows(name);
        let polys = CommonRandomPolyVec::from_seed(&params, seed)
            .unwrap()
            .to_polys();
        assert_eq!(
            polys.len(),
            expected.len(),
            "{name}: one commitment per row"
        );
        for index in [0, polys.len() - 1] {
            let mut row = CrtPolynomial::from_fhe_polynomial(&polys[index]);
            row.reverse();
            row.center(params.moduli()).unwrap();
            assert_eq!(
                compute_pk_aggregation_component_commitment(&row, bit).to_string(),
                expected[index],
                "{name}[{index}] differs from the hash of the seeded row"
            );
        }
    }
}

#[test]
fn shared_operation_material_serves_bounds_and_protocol_renderers() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    write(
        root,
        "scripts/circuits/build-pairs.json",
        fs::read(repo.join("scripts/circuits/build-pairs.json")).unwrap(),
    );
    artifacts::copy_tree(
        &repo.join("circuits/lib"),
        &root.join("circuits/lib"),
        &["target", "Prover.toml", "Witness.toml"],
    )
    .unwrap();
    let params = configuration::OperationParams::both().unwrap();
    // The same material renders bound updates and Solidity's deployed hashes.
    let material = params.get(BfvPreset::InsecureThreshold);
    let bounds = configuration::bound_updates(
        root,
        BfvPreset::InsecureThreshold,
        CiphernodesCommitteeSize::Minimum,
        material,
    )
    .unwrap();
    assert_eq!(bounds.len(), 2);
    let contract = crate::bindings::solidity(&params).unwrap();
    assert!(contract.contains(&format!(
        "{:#x}",
        e3_fhe_params::BfvProfile::SsSecure8192
            .crypto_config_id(CiphernodesCommitteeSize::Small)
            .unwrap()
    )));
    let selection = configuration::prepare_selection(
        root,
        BfvPreset::InsecureThreshold,
        CiphernodesCommitteeSize::Minimum,
        true,
    )
    .unwrap();
    let protocol = &selection
        .noir
        .iter()
        .find(|(path, _)| path.ends_with("configs/protocol.nr"))
        .unwrap()
        .1;
    let declarations = configuration::declarations(protocol);
    let width = declarations["MAX_MSG_NON_ZERO_COEFFS"]
        .split('=')
        .nth(1)
        .unwrap()
        .trim()
        .trim_end_matches(';')
        .parse::<usize>()
        .unwrap();
    assert_eq!(width, e3_zk_config::MAX_MSG_NON_ZERO_COEFFS);
    let width = regex::Regex::new(r"\bMESSAGE_COEFFS_COUNT\s*=\s*(\d+)\s*;")
        .unwrap()
        .captures(&contract)
        .unwrap()[1]
        .parse::<usize>()
        .unwrap();
    assert_eq!(width, e3_zk_config::MAX_MSG_NON_ZERO_COEFFS);
}

#[test]
fn deployment_selection_switches_only_names_and_is_idempotent_for_every_pair() {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let before =
        fs::read_to_string(repo.join("packages/interfold-contracts/scripts/utils.ts")).unwrap();
    for preset in crate::ARTIFACT_PRESETS {
        for committee in CiphernodesCommitteeSize::ALL {
            let selected = configuration::protocol_utils(&before, preset, committee).unwrap();
            assert!(selected.contains(&format!(
                "export const ACTIVE_BFV_PRESET: BfvArtifactPreset = \"{}\";",
                preset_name(preset)
            )));
            assert!(selected.contains(&format!(
                "export const ACTIVE_BFV_COMMITTEE: BfvCommittee = \"{committee}\";"
            )));
            assert_eq!(
                configuration::protocol_utils(&selected, preset, committee).unwrap(),
                selected
            );
        }
    }
}

#[test]
fn complete_preset_generation_preserves_each_existing_pair_statement() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let params = configuration::OperationParams::both().unwrap();
    for preset in crate::ARTIFACT_PRESETS {
        for committee in CiphernodesCommitteeSize::ALL {
            // `medium` serves only the trBFV presets.
            if !crate::committee_presets(committee)
                .iter()
                .any(|served| crate::tier(*served) == crate::tier(preset))
            {
                continue;
            }
            let original =
                configuration::bound_updates(&root, preset, committee, params.get(preset)).unwrap();
            for (path, full) in
                configuration::preset_updates(&root, preset, committee, params.get(preset)).unwrap()
            {
                // l-BFV public-randomness modules have no narrow owner; compare them with the
                // committed sources.
                let previous = &original
                    .iter()
                    .find(|(old, _)| *old == path)
                    .map(|(_, text)| text.clone())
                    .unwrap_or_else(|| fs::read_to_string(&path).unwrap());
                let normalized = |source: &str| {
                    configuration::declarations(source)
                        .into_iter()
                        .map(|(k, v)| (k, compact(&v).replace(",]", "]").replace(",)", ")")))
                        .collect::<std::collections::BTreeMap<_, _>>()
                };
                assert_eq!(
                    normalized(&full),
                    normalized(previous),
                    "{preset:?}/{committee}: full generation changed a circuit statement"
                );
            }
        }
    }
}

#[test]
fn ownership_checks_reject_new_consumer_copies_even_with_a_generated_header() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    write(
        root,
        "packages/new-consumer/value.ts",
        "export const width = CIRCUIT_DIMENSIONS.messageCoeffsCount;\n",
    );
    configuration::check_ownership(root).unwrap();
    for copy in [
        format!(
            "// Generated. Do not edit.\nexport const MESSAGE_COEFFS_COUNT = {};\n",
            e3_zk_config::MAX_MSG_NON_ZERO_COEFFS
        ),
        format!(
            "export const DOMAIN = {:?};\n",
            e3_fhe_params::INTERFOLD_BFV_VERSION
        ),
        format!(
            "export const SCHEME = {:?};\n",
            e3_fhe_params::BFV_ENCRYPTION_SCHEME
        ),
    ] {
        write(root, "packages/new-consumer/value.ts", copy);
        assert!(configuration::check_ownership(root)
            .unwrap_err()
            .to_string()
            .contains("new-consumer"));
    }
    write(
        root,
        "packages/new-consumer/value.ts",
        "export const width = CIRCUIT_DIMENSIONS.messageCoeffsCount;\n",
    );
    write(
        root,
        "packages/new-consumer/types/config.ts",
        format!(
            "export const MESSAGE_COEFFS_COUNT = {};\n",
            e3_zk_config::MAX_MSG_NON_ZERO_COEFFS
        ),
    );
    assert!(configuration::check_ownership(root)
        .unwrap_err()
        .to_string()
        .contains("types/config.ts"));
}

#[test]
fn full_source_checks_detect_stale_missing_and_wrong_alias_declarations_without_repair() {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    seed_sync_sources(&repo, root);
    for path in [
        "packages/interfold-contracts/scripts/utils.ts",
        "packages/interfold-contracts/contracts/lib/BfvProtocol.sol",
    ] {
        write(root, path, fs::read(repo.join(path)).unwrap());
    }
    configuration::check(root, &request()).expect("unmodified sources must pass");
    let threshold = root.join("circuits/lib/src/configs/insecure/threshold.nr");
    let original = fs::read_to_string(&threshold).unwrap();
    let declaration = configuration::declarations(&original)["USER_DATA_ENCRYPTION_BIT_U"].clone();
    for (replacement, expected) in [
        (
            "pub global USER_DATA_ENCRYPTION_BIT_U: u32 = 99;",
            "differs from generated configuration",
        ),
        ("", "Missing USER_DATA_ENCRYPTION_BIT_U"),
    ] {
        fs::write(&threshold, original.replace(&declaration, replacement)).unwrap();
        let before = snapshot(root);
        let error = configuration::check(root, &request())
            .unwrap_err()
            .to_string();
        assert!(error.contains(expected), "{error}");
        assert_eq!(snapshot(root), before);
        fs::write(&threshold, &original).unwrap();
    }
    configuration::check(root, &request()).expect("restored sources must pass");
    let dkg = root.join("circuits/lib/src/configs/insecure/dkg.nr");
    let original = fs::read_to_string(&dkg).unwrap();
    fs::write(
        &dkg,
        original.replace(
            "THRESHOLD_SHARE_DECRYPTION_BIT_SK as SHARE_DECRYPTION_BIT_AGG",
            "PK_AGGREGATION_BIT_PK as SHARE_DECRYPTION_BIT_AGG",
        ),
    )
    .unwrap();
    let before = snapshot(root);
    let error = configuration::check(root, &request())
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("DKG aggregate width must re-export THRESHOLD_SHARE_DECRYPTION_BIT_SK"),
        "{error}"
    );
    assert_eq!(snapshot(root), before);
}

pub(crate) fn seed_sync_sources(repo: &Path, root: &Path) {
    let staging = "crates/zk/build/src/synchronized_x3.rs";
    write(root, staging, fs::read(repo.join(staging)).unwrap());
    for path in [
        "circuits/lib",
        "circuits/bin/synchronized",
        "circuits/bin/synchronized_secure",
        "circuits/experiments/sync-prf-x3",
    ] {
        artifacts::copy_tree(
            &repo.join(path),
            &root.join(path),
            &["target", "Prover.toml", "Witness.toml"],
        )
        .unwrap();
    }
    write_pins(root);
}

#[cfg(unix)]
#[test]
fn successful_compiler_process_with_bug_diagnostic_is_not_accepted() {
    use std::os::unix::fs::PermissionsExt;
    let temp = tempfile::tempdir().unwrap();
    let compiler = temp.path().join("nargo");
    for stream in ["", ">&2"] {
        for message in ["bug: unconstrained output", "  bug: unconstrained output"] {
            fs::write(
                &compiler,
                format!("#!/bin/sh\nprintf '%s\\n' '{message}' {stream}\nexit 0\n"),
            )
            .unwrap();
            fs::set_permissions(&compiler, fs::Permissions::from_mode(0o755)).unwrap();
            assert!(run(Command::new(&compiler).arg("compile"))
                .unwrap_err()
                .to_string()
                .contains("bug diagnostic"));
        }
        for message in [
            "debug: compiled successfully",
            "warning: unused variable\n  12 | let label = \"bug: a string\";",
            "warning: unused variable\n  12 | // debug: trace input",
        ] {
            fs::write(
                &compiler,
                format!("#!/bin/sh\nprintf '%s\\n' '{message}' {stream}\nexit 0\n"),
            )
            .unwrap();
            assert!(
                run(Command::new(&compiler).arg("compile")).is_ok(),
                "{message}"
            );
        }
    }
    fs::write(&compiler, "#!/bin/sh\nprintf 'compiled'\n").unwrap();
    assert_eq!(
        run(Command::new(&compiler).arg("compile")).unwrap(),
        "compiled"
    );
}

#[test]
fn every_pair_replaces_whole_scalar_and_array_bound_declarations() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let params = configuration::OperationParams::both().unwrap();
    for preset in crate::ARTIFACT_PRESETS {
        for name in COMMITTEES {
            let committee = name.parse().unwrap();
            // `medium` serves only the trBFV presets.
            if !crate::committee_presets(committee)
                .iter()
                .any(|served| crate::tier(*served) == crate::tier(preset))
            {
                continue;
            }
            let material = params.get(preset);
            for (path, updated) in
                configuration::bound_updates(&root, preset, committee, material).unwrap()
            {
                let fresh = if path.ends_with("threshold.nr") {
                    e3_zk_config::threshold::pk_generation::Configs::new(
                        preset,
                        &material.threshold,
                        committee,
                    )
                    .unwrap()
                    .render()
                    .unwrap()
                } else {
                    e3_zk_config::dkg::share_computation::Configs::new(
                        preset,
                        &material.threshold,
                        committee,
                    )
                    .unwrap()
                    .render()
                    .unwrap()
                };
                let declarations = configuration::declarations(&updated);
                for (name, declaration) in configuration::declarations(&fresh) {
                    if (name.starts_with("PK_GENERATION_")
                        || name.starts_with("SHARE_COMPUTATION_"))
                        && !configuration::CHUNK_GLOBALS.contains(&name.as_str())
                    {
                        // Replacement keeps the formatter's optional trailing commas.
                        assert_eq!(
                            compact(declarations.get(&name).unwrap()).replace(",]", "]"),
                            compact(&declaration),
                            "{name}"
                        );
                    }
                }
            }
        }
    }
    assert!(configuration::replace_declarations(
        "pub global A: [Field; 2] =\n [1, 2];\n",
        "pub global A: [Field; 2] = [3, 4];\n",
        "A",
        &[],
        true
    )
    .unwrap()
    .contains("[3, 4]"));
    assert!(configuration::replace_declarations(
        "pub global A: u32 = 1;\npub global AB: u32 = 2;",
        "pub global A: u32 = 3;",
        "A",
        &[],
        true
    )
    .is_err());
}

#[test]
fn hydration_accepts_other_source_but_records_actual_artifact_identity() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let opts = request();
    let pair = root.join("dist/circuits/insecure-64/minimum");
    for marker in artifacts::dist_markers(&pair) {
        fs::create_dir_all(marker.parent().unwrap()).unwrap();
        fs::write(marker, b"marker").unwrap();
    }
    let stamp = artifacts::Stamp {
        preset: "insecure-64".into(),
        committee: "minimum".into(),
        source_hash: "published-source".into(),
        built_at: "published-time".into(),
    };
    write_json(&pair.join(".build-stamp.json"), &stamp).unwrap();
    for (group, name, workspace) in [
        ("dkg", "pk", true),
        ("recursive_aggregation", "nodes_fold", false),
    ] {
        write(
            root,
            &format!("circuits/bin/{group}/{name}/Nargo.toml"),
            format!("[package]\nname = \"{name}\"\ntype = \"bin\"\n"),
        );
        if workspace {
            write(
                root,
                &format!("circuits/bin/{group}/Nargo.toml"),
                format!("[workspace]\nmembers = [\"{name}\"]\n"),
            );
        }
        write(
            root,
            &format!("circuits/bin/{group}/{name}/target/stale.json"),
            "stale",
        );
        for variant in ["default", "recursive", "evm"] {
            for extension in ["json", "vk", "vk_hash"] {
                write(
                    &pair,
                    &format!("{variant}/{group}/{name}/{name}.{extension}"),
                    format!("{variant}-{extension}"),
                );
            }
        }
    }
    let accepted =
        artifacts::hydration_stamp(&pair, "insecure-64", "minimum", "current-source").unwrap();
    artifacts::hydrate(root, &pair, &opts, &accepted).unwrap();
    assert_eq!(
        fs::read_to_string(root.join("circuits/bin/dkg/target/pk.json")).unwrap(),
        "default-json"
    );
    for (suffix, value) in [
        ("vk", "evm-vk"),
        ("vk_recursive", "default-vk"),
        ("vk_noir", "recursive-vk"),
    ] {
        assert_eq!(
            fs::read_to_string(root.join(format!("circuits/bin/dkg/target/pk.{suffix}"))).unwrap(),
            value
        );
    }
    assert!(!root.join("circuits/bin/dkg/pk/target/stale.json").exists());
    assert!(!root
        .join("circuits/bin/recursive_aggregation/nodes_fold/target/stale.json")
        .exists());
    let active: serde_json::Value =
        serde_json::from_slice(&fs::read(root.join("circuits/bin/.active-preset.json")).unwrap())
            .unwrap();
    assert_eq!(active["sourceHash"], "published-source");
    assert_eq!(
        fs::read_to_string(pair.join(".build-stamp.json")).unwrap(),
        serde_json::to_string_pretty(&stamp).unwrap() + "\n"
    );
    assert!(artifacts::hydration_stamp(&pair, "secure-8192", "minimum", "current-source").is_err());
    let stamp_path = pair.join(".build-stamp.json");
    let unidentified = artifacts::Stamp {
        source_hash: String::new(),
        ..accepted
    };
    write_json(&stamp_path, &unidentified).unwrap();
    assert!(!artifacts::dist_current(&pair, "insecure-64", "minimum", None).unwrap());
    assert!(artifacts::hydration_stamp(&pair, "insecure-64", "minimum", "current-source").is_err());
    write_json(&stamp_path, &stamp).unwrap();
    // A published tree that predates an artifact the prover now requires is neither current nor
    // hydratable, whatever its stamp says.
    assert!(artifacts::dist_current(&pair, "insecure-64", "minimum", None).unwrap());
    fs::remove_file(pair.join("default/chonk/c3_chonk_app/c3_chonk_app.json")).unwrap();
    assert!(!artifacts::dist_current(&pair, "insecure-64", "minimum", None).unwrap());
    assert!(artifacts::hydration_stamp(&pair, "insecure-64", "minimum", "current-source").is_err());
}

/// `circuits/bin` is current only with every required artifact where hydration puts it: one missing
/// Chonk kernel key fails it, whatever the stamp says.
#[test]
fn bin_current_requires_every_required_artifact() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    write(
        root,
        "circuits/bin/chonk/Nargo.toml",
        "[workspace]\nmembers = [\"c3_chonk_app\"]\n",
    );
    write_json(
        &root.join("circuits/bin/.active-preset.json"),
        &artifacts::Stamp {
            preset: "insecure-64".into(),
            committee: "minimum".into(),
            source_hash: "source".into(),
            built_at: "time".into(),
        },
    )
    .unwrap();
    for marker in artifacts::bin_markers(root, "insecure-64").unwrap() {
        fs::create_dir_all(marker.parent().unwrap()).unwrap();
        fs::write(marker, b"marker").unwrap();
    }
    assert!(artifacts::bin_current(root, "insecure-64", "minimum", Some("source")).unwrap());
    assert!(!artifacts::bin_current(root, "insecure-64", "minimum", Some("other")).unwrap());
    fs::remove_file(root.join("circuits/bin/chonk/target/c3_chonk_hiding_kernel.vk_recursive"))
        .unwrap();
    assert!(!artifacts::bin_current(root, "insecure-64", "minimum", Some("source")).unwrap());
    // insecure-lbfv serves both paths: it requires every trBFV marker and the l-BFV circuits'.
    let trbfv = artifacts::bin_markers(root, "insecure-64").unwrap();
    let lbfv = artifacts::bin_markers(root, "insecure-lbfv").unwrap();
    assert!(trbfv.iter().all(|marker| lbfv.contains(marker)));
    assert!(lbfv.len() > trbfv.len());
}

/// Staging `circuits/bin` back into a pair reproduces the layout `hydrate` read it from: every
/// variant's VK and VK hash under its published name, the compiled program in every variant, and
/// both VK-tree anchors, the C6 one at a path no circuit has.
#[test]
fn staging_bin_reproduces_the_published_pair_layout() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let published = root.join("dist/circuits/insecure-64/minimum");
    write(
        root,
        "circuits/bin/dkg/Nargo.toml",
        "[workspace]\nmembers = [\"pk\"]\n",
    );
    let circuits = [("dkg", "pk"), ("recursive_aggregation", "nodes_fold")];
    for (group, name) in circuits {
        write(
            root,
            &format!("circuits/bin/{group}/{name}/Nargo.toml"),
            format!("[package]\nname = \"{name}\"\ntype = \"bin\"\n"),
        );
        for variant in ["default", "recursive", "evm"] {
            for extension in ["json", "vk", "vk_hash"] {
                write(
                    &published,
                    &format!("{variant}/{group}/{name}/{name}.{extension}"),
                    format!("{name}-{variant}-{extension}"),
                );
            }
        }
    }
    // The C6 tree anchor keeps the retired `c6_fold` path, which holds no circuit.
    let anchors = ["nodes_fold", "c6_fold"];
    for name in anchors {
        write(
            &published,
            &format!("default/recursive_aggregation/{name}/{name}.vk_tree_hash"),
            format!("{name}-anchor"),
        );
    }
    let stamp = artifacts::Stamp {
        preset: "insecure-64".into(),
        committee: "minimum".into(),
        source_hash: "source".into(),
        built_at: "time".into(),
    };
    artifacts::hydrate(root, &published, &request(), &stamp).unwrap();
    assert_eq!(
        fs::read_to_string(
            root.join("circuits/bin/recursive_aggregation/c6_fold/target/c6_fold.vk_tree_hash")
        )
        .unwrap(),
        "c6_fold-anchor"
    );

    let staged = root.join("staged/insecure-64/minimum");
    artifacts::stage_bin(root, &staged).unwrap();

    let read = |pair: &Path, path: String| fs::read_to_string(pair.join(path)).unwrap();
    for (group, name, variants) in [
        ("dkg", "pk", &["default", "recursive", "evm"][..]),
        ("recursive_aggregation", "nodes_fold", &["default"][..]),
    ] {
        for variant in variants {
            let file = |extension: &str| format!("{variant}/{group}/{name}/{name}.{extension}");
            for extension in ["vk", "vk_hash"] {
                assert_eq!(
                    read(&staged, file(extension)),
                    read(&published, file(extension)),
                    "{}",
                    file(extension)
                );
            }
            assert_eq!(
                read(&staged, file("json")),
                format!("{name}-default-json"),
                "{}",
                file("json")
            );
        }
    }
    assert!(!staged.join("evm/recursive_aggregation/nodes_fold").exists());
    for name in anchors {
        assert_eq!(
            read(
                &staged,
                format!("default/recursive_aggregation/{name}/{name}.vk_tree_hash")
            ),
            format!("{name}-anchor")
        );
    }
    assert!(!staged.join("default/dkg/pk/pk.vk_tree_hash").exists());
}

const VK_PATHS: &[(&str, &str, &str)] = &[
    ("recursive", "dkg", "sk_share_computation"),
    ("recursive", "dkg", "e_sm_share_computation"),
    ("default", "recursive_aggregation", "c3_chonk_accumulate"),
    ("default", "recursive_aggregation", "c3_chonk_tube"),
    ("recursive", "dkg", "share_encryption"),
    ("recursive", "dkg", "share_decryption"),
    ("recursive", "dkg", "pk"),
    ("recursive", "threshold", "pk_generation"),
    ("default", "recursive_aggregation", "c2ab_fold"),
    ("default", "recursive_aggregation", "c3ab_fold"),
    ("default", "recursive_aggregation", "c4ab_fold"),
    ("default", "recursive_aggregation", "nodes_fold"),
    ("default", "recursive_aggregation", "nodes_fold_kernel"),
    ("default", "recursive_aggregation", "node_fold"),
    ("default", "recursive_aggregation", "c6_chonk_root"),
    ("default", "recursive_aggregation", "c6_chonk_tube"),
    ("recursive", "threshold", "share_decryption"),
    ("default", "dkg", "sk_share_computation_chain"),
    ("default", "dkg", "sk_share_computation_chain_last"),
    ("default", "dkg", "e_sm_share_computation_chain"),
    ("default", "dkg", "e_sm_share_computation_chain_last"),
    ("default", "chonk", "c3_chonk_hiding_kernel"),
    ("default", "chonk", "c3_chonk_app"),
    ("default", "chonk", "c3_chonk_init_kernel"),
    ("default", "chonk", "c3_chonk_tail_kernel"),
    ("default", "chonk", "c6_chonk_hiding_kernel"),
    ("default", "chonk", "c6_chonk_app"),
    ("default", "chonk", "c6_chonk_init_kernel"),
    ("default", "chonk", "c6_chonk_tail_kernel"),
    ("default", "dkg", "share_decryption_limb_0"),
    ("default", "dkg", "share_decryption_limb_1"),
    ("default", "dkg", "share_decryption_limb_2"),
    ("recursive", "dkg", "share_encryption_chunked"),
    ("default", "chonk", "c3_chonk_app_chunked"),
];
pub(crate) fn seed_anchor_keys(pair: &Path) {
    for i in 0..VK_PATHS.len() {
        write(pair, &key_path(i), field_bytes(Fr::from((i + 1) as u64)));
    }
}
fn key_path(index: usize) -> String {
    let (variant, group, name) = VK_PATHS[index];
    format!("{variant}/{group}/{name}/{name}.vk_hash")
}
fn field_bytes(value: Fr) -> [u8; 32] {
    let repr = value.into_bigint().to_bytes_be();
    let mut out = [0; 32];
    out[32 - repr.len()..].copy_from_slice(&repr);
    out
}

#[test]
fn anchors_bind_all_descendants_in_circuit_order_and_reject_noncanonical_keys() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let keys: Vec<_> = (1..=VK_PATHS.len()).map(|i| Fr::from(i as u64)).collect();
    for (i, key) in keys.iter().enumerate() {
        write(root, &key_path(i), field_bytes(*key));
    }
    let c2 = compute_vk_hash(vec![
        keys[0],
        compute_vk_hash(vec![keys[17], keys[18]]),
        keys[1],
        compute_vk_hash(vec![keys[19], keys[20]]),
    ]);
    let c3_chain = compute_vk_hash(vec![
        keys[2], keys[3], keys[21], keys[4], keys[22], keys[23], keys[24],
    ]);
    let node = compute_vk_hash(vec![
        keys[6],
        keys[7],
        keys[8],
        c2,
        keys[9],
        compute_vk_hash(vec![c3_chain, c3_chain]),
        keys[10],
        {
            let limbs = compute_vk_hash(vec![keys[29], keys[30], keys[31]]);
            compute_vk_hash(vec![keys[5], limbs, keys[5], limbs])
        },
    ]);
    let expected = [
        (
            "nodes_fold",
            field_bytes(compute_vk_hash(vec![keys[11], keys[12], keys[13], node])),
        ),
        (
            "c6_fold",
            field_bytes(compute_vk_hash(vec![
                keys[14],
                compute_vk_hash(vec![
                    keys[15], keys[15], keys[25], keys[16], keys[26], keys[27], keys[28],
                ]),
            ])),
        ),
        // The l-BFV chain shares the trBFV chain's accumulator, tube and kernels.
        (
            "c3ab_fold_chunked",
            field_bytes(compute_vk_hash(vec![
                keys[2], keys[3], keys[21], keys[32], keys[33], keys[23], keys[24],
            ])),
        ),
    ];
    assert_eq!(vk_tree::hashes(root).unwrap(), expected[..2]);
    assert_eq!(vk_tree::anchors(root, "insecure-lbfv").unwrap(), expected);
    assert_eq!(
        vk_tree::anchors(root, "insecure-64").unwrap(),
        expected[..2]
    );
    assert_eq!(
        vk_tree::anchors(root, "secure-16384").unwrap(),
        expected[1..]
    );
    for (i, key) in keys.iter().enumerate() {
        // Keys 14..=16 and 25..=28 are the C6 chain, 32 and 33 only the l-BFV C3 chain's;
        // every other key is under the node fold.
        let c6 = (14..=16).contains(&i) || (25..=28).contains(&i);
        let lbfv_c3 = [2, 3, 21, 23, 24, 32, 33].contains(&i);
        write(root, &key_path(i), field_bytes(Fr::from(99_u64)));
        // A trBFV-only pair has the first two anchors; insecure-lbfv adds the l-BFV C3 chain's.
        for preset in ["insecure-64", "insecure-lbfv"] {
            let changed = vk_tree::anchors(root, preset).unwrap();
            for (anchor, binds) in [!c6 && i < 32, c6, lbfv_c3]
                .into_iter()
                .enumerate()
                .take(changed.len())
            {
                assert_eq!(
                    changed[anchor].1 != expected[anchor].1,
                    binds,
                    "{} under {} of {preset}",
                    key_path(i),
                    expected[anchor].0
                );
            }
        }
        write(root, &key_path(i), field_bytes(*key));
    }
    write(root, &key_path(0), [0xff; 32]);
    assert!(vk_tree::hashes(root)
        .unwrap_err()
        .to_string()
        .contains("canonical range"));
    write(root, &key_path(0), [0; 31]);
    assert!(vk_tree::hashes(root)
        .unwrap_err()
        .to_string()
        .contains("expected 32 bytes"));
    fs::remove_file(root.join(key_path(0))).unwrap();
    assert!(vk_tree::hashes(root).is_err());
}

#[test]
fn partial_build_removes_anchors_and_manifests_cover_complete_anchors() {
    for (preset, profile, anchors) in [
        (
            "insecure-64",
            BfvProfile::SsInsecure64,
            &["nodes_fold", "c6_fold"][..],
        ),
        (
            "insecure-lbfv",
            BfvProfile::SsInsecureLbfv,
            &["nodes_fold", "c6_fold", "c3ab_fold_chunked"][..],
        ),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let pair = root.join(format!("dist/circuits/{preset}/minimum"));
        seed_anchor_keys(&pair);
        artifacts::refresh_anchors(root, &pair, true, profile).unwrap();
        artifacts::checksums(&root.join("dist/circuits")).unwrap();
        let manifest: serde_json::Value =
            serde_json::from_slice(&fs::read(root.join("dist/circuits/checksums.json")).unwrap())
                .unwrap();
        for name in anchors {
            let relative = format!(
                "{preset}/minimum/default/recursive_aggregation/{name}/{name}.vk_tree_hash"
            );
            let digest = checksum(&root.join("dist/circuits").join(&relative)).unwrap();
            assert_eq!(manifest["files"][&relative], digest, "{preset}");
        }
        artifacts::refresh_anchors(root, &pair, false, profile).unwrap();
        for name in anchors {
            assert!(!pair
                .join(format!(
                    "default/recursive_aggregation/{name}/{name}.vk_tree_hash"
                ))
                .exists());
            assert!(!root
                .join(format!(
                    "circuits/bin/recursive_aggregation/{name}/target/{name}.vk_tree_hash"
                ))
                .exists());
        }
    }
}
