// SPDX-License-Identifier: LGPL-3.0-only

//! First DKG proof for a new committee, before any request route exists. Addresses and signers
//! belong to this off-chain rehearsal. Only public proof material is exported.

use super::*;
use alloy::{
    primitives::{Address, Bytes, B256},
    signers::local::PrivateKeySigner,
};
use e3_events::{
    synchronized_dkg_roster_hash, E3id, Proof, SignedSynchronizedDkgAttestation,
    SynchronizedDkgAttestationPayload, SynchronizedDkgContext, SynchronizedDkgProofPublished,
    SynchronizedDkgProofRole, SynchronizedProofContext,
};
use e3_zk_config::{synchronized::public_signals::PublicSignals, CircuitVariant};
use e3_zk_prover::{
    synchronized::{provenance::*, publication::*},
    BBPath, ZkBackend, ZkProver,
};
use e3_zk_witness::{
    synchronized::provenance::{dealer_batch, Child},
    threshold::pk_aggregation::PkAggregationCircuitData,
};
use std::{collections::HashMap, time::Instant};

fn timed<T>(name: &str, prove: impl FnOnce() -> Result<T>) -> Result<T> {
    let start = Instant::now();
    let result = prove().with_context(|| name.to_owned())?;
    eprintln!("{name}: {:.3}s", start.elapsed().as_secs_f64());
    Ok(result)
}

// Keep the signed public envelope across the simulated peer boundary.
fn signed_join(
    directory: &Path,
    id: &E3id,
    context: &SynchronizedProofContext,
    role: SynchronizedDkgProofRole,
    proof: Proof,
    signer: &PrivateKeySigner,
    expected: Address,
) -> Result<Proof> {
    let signed =
        SynchronizedDkgProofPublished::sign(id.clone(), context.clone(), role, proof, signer)?;
    let envelope = bincode::serialize(&signed)?;
    let received: SynchronizedDkgProofPublished = bincode::deserialize(&envelope)?;
    ensure!(received.e3_id == *id && received.context == *context && received.role == role);
    ensure!(received.recover_address()? == expected);
    fs::write(
        directory.join(format!(
            "{}-{}.bin",
            role.circuit().as_str(),
            context.party_id
        )),
        envelope,
    )?;
    Ok(received.proof)
}

#[test]
#[ignore = "real signed DKG proof graph; requires pinned nargo/bb and installed JS dependencies"]
fn signed_publication_candidate() -> Result<()> {
    use CircuitName::*;
    let profile = std::env::var("E3_SYNC_CANDIDATE_PROFILE")
        .unwrap_or_else(|_| PROFILE.name().into())
        .parse::<BfvProfile>()?;
    let committee = std::env::var("E3_SYNC_CANDIDATE_COMMITTEE")
        .unwrap_or_else(|_| "minimum".into())
        .parse::<CiphernodesCommitteeSize>()?;
    let cfg = Configs::for_profile(profile, committee)?;
    let values = committee.values();
    let roster: Vec<u32> = std::iter::once(0)
        .chain((values.n - values.h + 1) as u32..values.n as u32)
        .collect();
    let mut signers: Vec<_> = (0..values.n).map(|_| PrivateKeySigner::random()).collect();
    signers.sort_by_key(|signer| signer.address());
    let addresses: Vec<_> = signers.iter().map(|signer| signer.address()).collect();
    let id = E3id::new("2597", 31337);
    let config_id = profile.definition_crypto_config_id(committee)?;
    let setup = e3_committee_hash::DkgSetupContext {
        interfold_address: Address::repeat_byte(0x11),
        committee_hash: e3_committee_hash::hash_committee_addresses(&addresses),
        crypto_config_id: config_id,
    };
    let context = |party_id| SynchronizedProofContext {
        setup: setup.clone(),
        party_id,
    };
    let binding = setup.binding(id.chain_id(), id.clone().try_into()?);
    let work = tempfile::tempdir()?;
    let export = std::env::var_os("E3_SYNC_CANDIDATE_DKG_EXPORT")
        .map(PathBuf::from)
        .unwrap_or_else(|| work.path().join("export"));
    fs::create_dir(&export).context("DKG export must be a new directory")?;
    let export = export.canonicalize()?;
    let joins = export.join("signed-joins");
    fs::create_dir(&joins)?;
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()?;
    let bb = check_tools(&root)?;
    let artifacts = work.path().join("artifacts");
    let namespace = profile.definition_artifacts_dir(committee)?;
    let dest = artifacts.join(&namespace);
    fs::create_dir_all(dest.parent().unwrap())?;
    let manifest = e3_zk_build::compile_candidate(
        &root,
        e3_zk_build::Operation::DkgCandidate,
        profile,
        committee,
        &bb,
        &dest,
    )?;
    fs::write(
        export.join("source-build.json"),
        serde_json::to_vec_pretty(&manifest)?,
    )?;
    let prover = ZkProver::new(&ZkBackend::new(
        BBPath::Custom(bb),
        artifacts,
        work.path().join("prover"),
    ));

    let mut leaves = HashMap::new();
    let mut transport = BTreeMap::new();
    let mut openings = BTreeMap::new();
    let fixture = Fixture::generate(cfg.clone(), binding, &roster, |owner, leaf| {
        if leaf.role == PkGeneration && !roster.contains(&owner) {
            return Ok(());
        }
        let label = if let Some((dealer, recipient, limb)) = leaf.transport_slot {
            if dealer == recipient {
                return Ok(());
            }
            format!("c3-{dealer}-{recipient}-{limb}")
        } else {
            format!("{}-{owner}", leaf.role.as_str())
        };
        let proof = timed(&label, || {
            provenance::prove_in(&prover, &namespace, leaf.role, &leaf.inputs, &label)
        })?;
        let decoded = PublicSignals::decode(&cfg, leaf.role, &proof.public_signals)?;
        let expected: Vec<_> = leaf.outputs.iter().map(provenance::field).collect();
        ensure!(
            decoded.fields().ends_with(&expected),
            "{label} differs from native commitments"
        );
        if let Some(slot) = leaf.transport_slot {
            ensure!(transport.insert(slot, proof).is_none());
        } else {
            if leaf.role == DkgShareDecryption {
                openings.insert(owner, (expected[0], expected[1]));
            }
            ensure!(leaves.insert((leaf.role, owner), proof).is_none());
        }
        Ok(())
    })?;
    let shares: Vec<_> = roster
        .iter()
        .map(|&id| fixture.threshold_shares[id as usize].clone())
        .collect();
    drop(fixture);
    let data = PkAggregationCircuitData {
        pk0_shares: shares
            .iter()
            .map(|share| CrtPolynomial::from_fhe_polynomial(share.p0_share()))
            .collect(),
        public_key: PublicKey::from_shares(shares)?,
    };
    let l = cfg.threshold.moduli().len();
    ensure!(transport.len() == roster.len() * (values.n - 1) * l);
    let mut nodes = Vec::new();
    for &dealer in &roster {
        let local = context(dealer);
        let mut c3 = Vec::new();
        for recipient in (0..values.n as u32).filter(|&id| id != dealer) {
            for limb in 0..l {
                c3.push(
                    transport
                        .remove(&(dealer, recipient, limb))
                        .context("missing C3")?,
                );
            }
        }
        let join = DealerJoin {
            c1: &leaves[&(PkGeneration, dealer)],
            c2: &leaves[&(SkShareComputation, dealer)],
            c3: &c3,
        };
        let label = format!("dealer-{dealer}");
        let proof = timed(&label, || {
            let proof = prove_dealer(&prover, &cfg, &local, &id, &join, &label)?;
            ensure!(prover.verify_fold_proof(&proof, &label, dealer.into(), &namespace)?);
            Ok(proof)
        })?;
        nodes.push(signed_join(
            &joins,
            &id,
            &local,
            SynchronizedDkgProofRole::Dealer,
            proof,
            &signers[dealer as usize],
            addresses[dealer as usize],
        )?);
    }
    let batch = dealer_batch(
        &cfg,
        binding,
        &roster,
        &nodes
            .iter()
            .map(|p| Child {
                circuit: p.circuit,
                proof: &p.data,
                public_signals: &p.public_signals,
            })
            .collect::<Vec<_>>(),
    )?;
    let threshold_keys: Vec<_> = prepare_c5(&cfg, &data)?
        .expected_threshold_pk_commitments
        .iter()
        .map(provenance::field)
        .collect();
    let mut recipients = Vec::new();
    for &owner in &roster {
        let local = context(owner);
        let join = RecipientJoin {
            dealer_ids: &roster,
            c0: &leaves[&(PkBfv, owner)],
            own_c2: &leaves[&(SkShareComputation, owner)],
            c4: &leaves[&(DkgShareDecryption, owner)],
            nodes: &nodes,
        };
        let (sk_commitment, key_bundle) = openings[&owner];
        let expected = ExpectedSetup {
            dealers: &roster,
            threshold_keys: &threshold_keys,
            dealer_batch: batch,
            sk_commitment,
            key_bundle,
        };
        let label = format!("recipient-{owner}");
        let proof = timed(&label, || {
            let proof = prove_recipient(&prover, &cfg, &local, &id, &join, &label)?;
            verify_recipient(&prover, &cfg, &local, &id, &expected, &proof, &label)?
                .context("recipient proof rejected")?;
            Ok(proof)
        })?;
        recipients.push(signed_join(
            &joins,
            &id,
            &local,
            SynchronizedDkgProofRole::Recipient,
            proof,
            &signers[owner as usize],
            addresses[owner as usize],
        )?);
    }
    let c5 = timed("c5", || {
        let proof = prove_c5(&prover, &cfg, &data, "c5")?;
        ensure!(prover.verify_fold_proof(&proof, "c5", 0, &namespace)?);
        Ok(proof)
    })?;
    let (sk, bundles): (Vec<_>, Vec<_>) = roster.iter().map(|id| openings[id]).unzip();
    let join = PublicationJoin {
        dealers: &roster,
        recipients: &recipients,
        c5: &c5,
    };
    let expected = ExpectedPublication {
        dealers: &roster,
        threshold_keys: &threshold_keys,
        dealer_batch: batch,
        sk_commitments: &sk,
        key_bundles: &bundles,
        public_key: &data.public_key,
    };
    let (proof, verified) = timed("publication", || {
        let proof = prove_publication(
            &prover,
            &cfg,
            &context(roster[0]),
            &id,
            &join,
            "publication",
        )?;
        let verified = verify_publication(
            &prover,
            &cfg,
            &context(roster[0]),
            &id,
            &expected,
            &proof,
            "publication",
        )?
        .context("publication proof rejected")?;
        Ok((proof, verified))
    })?;
    let signing_domain = SynchronizedDkgContext {
        registry: Address::repeat_byte(0x22),
        verifying_contract: Address::repeat_byte(0x33),
        crypto_config_id: config_id.0,
    };
    let mut consents = Vec::new();
    for &party_id in &roster {
        let (sk_agg_commit, key_bundle_commit) = openings[&party_id];
        let consent = SignedSynchronizedDkgAttestation::sign(
            SynchronizedDkgAttestationPayload {
                e3_id: id.clone(),
                context: signing_domain,
                setup_binding: setup.hash(id.chain_id(), id.clone().try_into()?).0,
                roster_hash: synchronized_dkg_roster_hash(&roster),
                dealer_batch: batch,
                pk_commitment: verified.pk_commitment(),
                party_id,
                sk_agg_commit,
                key_bundle_commit,
            },
            &signers[party_id as usize],
        )?;
        ensure!(consent.recover_address()? == addresses[party_id as usize]);
        consents.push(consent);
    }
    let public = PublicSignals::decode(&cfg, DkgAggregator, &proof.public_signals)?;
    let solidity = prover
        .circuits_dir(CircuitVariant::Evm, &namespace)
        .join(DkgAggregator.dir_path())
        .join("SynchronizedHonk.sol");
    fs::copy(solidity, export.join("DkgHonk.sol"))?;
    fs::write(
        export.join("publication.json"),
        serde_json::to_vec_pretty(&json!({
            "scope": "off-chain-signed-dkg", "crypto_config_id": config_id, "committee": addresses,
            "interfold": setup.interfold_address, "dealers": roster, "consents": consents,
            "proof": Bytes::copy_from_slice(&proof.data), "public_inputs": public.fields().iter().map(|f| B256::from(*f)).collect::<Vec<_>>(),
        }))?,
    )?;
    Ok(())
}
