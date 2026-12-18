// SPDX-License-Identifier: LGPL-3.0-only

//! One CLI request on a private Anvil chain with fixture randomness, compute and DA.
//! Committee slots, signing contexts, public-key chunks and proof receipts come from the chain.

use super::super::{
    assertions::check_finalization,
    scenario::Preset,
    zk_fixture::{setup_test_zk_backend, verified_request_archive},
};
use super::TimeoutEnvGuard;
use alloy::{
    node_bindings::{Anvil, AnvilInstance},
    primitives::{keccak256, Address, Bytes, B256, U256},
    providers::{ext::AnvilApi, DynProvider, Provider, ProviderBuilder},
    rpc::types::{Filter, Log, TransactionReceipt},
    signers::local::PrivateKeySigner,
    sol,
    sol_types::{SolEvent, SolValue},
};
use anyhow::{ensure, Context, Result};
use e3_ciphernode_builder::{CiphernodeBuilder, CiphernodeHandle};
use e3_ciphernode_config::NetworkProfile;
use e3_committee::CiphernodesCommitteeSize::Minimum;
use e3_crypto::Cipher;
use e3_event_system::EventSystem;
use e3_events::{prelude::*, E3id, EventType, InterfoldEventData, StoreKeys};
use e3_evm::ICiphernodeRegistry;
use e3_evm_config::{
    ChainConfig, Contract, ContractAddresses, DataAvailabilityConfig, DataAvailabilityMode,
};
use e3_fhe_params::{decode_bfv_params_arc, BfvProfile};
use e3_multithread::Multithread;
use e3_sdk::evm::contracts::{E3Stage, Interfold};
use e3_test_support::{derive_shared_rng, with_tracing, BenchmarkInstant};
use fhe::bfv::Ciphertext;
use fhe_traits::{DeserializeParametrized, Serialize};
use serde_json::Value;
use std::{collections::HashSet, fs, path::Path, process::Stdio, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::{Child, Command},
    time::{sleep, timeout},
};

sol! {
    #[sol(rpc)]
    interface Routes {
        function setDecryptionVerifier(bytes32 scheme, address next) external;
        function getDecryptionVerifier(bytes32 scheme) external view returns (address);
    }
}

pub const CHAIN_ID: u64 = 31337;
const POLL: Duration = Duration::from_millis(200);

async fn start_node(
    builder: CiphernodeBuilder,
    signer: PrivateKeySigner,
    cipher: &Cipher,
    config: &ChainConfig,
    work: &Path,
    peers: &mut Vec<String>,
) -> Result<CiphernodeHandle> {
    let directory = work.join(signer.address().to_string());
    fs::create_dir(&directory)?;
    let (log, kv) = (directory.join("log"), directory.join("kv"));
    // Seed the same encrypted wallet pair the node CLI creates, before opening the fresh stores.
    let mut key = signer.to_bytes().to_vec();
    let network_key =
        libp2p::identity::Keypair::ed25519_from_bytes(key.clone())?.try_into_ed25519()?;
    EventSystem::persisted(log.clone(), kv.clone())
        .store()?
        .write_batch_sync([
            (StoreKeys::eth_private_key(), cipher.encrypt_data(&mut key)?),
            (
                StoreKeys::libp2p_keypair(),
                cipher.encrypt_data(&mut network_key.to_bytes().to_vec())?,
            ),
        ])
        .await?;
    let port = std::net::UdpSocket::bind(("127.0.0.1", 0))?
        .local_addr()?
        .port();
    let node = builder
        .with_persistence(&log, &kv)
        .with_chains(std::slice::from_ref(config))
        .with_signer(signer)
        .with_network(NetworkProfile::local(), peers.clone(), port)
        .build()
        .await?;
    peers.push(format!(
        "/ip4/127.0.0.1/udp/{port}/quic-v1/p2p/{}",
        node.peer_id
    ));
    Ok(node)
}

async fn hardhat(
    root: &Path,
    work: &Path,
    rpc: &str,
    profile: BfvProfile,
    args: &[&str],
) -> Result<String> {
    let out = Command::new("pnpm")
        .current_dir(root.join("packages/interfold-contracts"))
        .args([
            "exec",
            "hardhat",
            "--config",
            "hardhat.benchmark.config.ts",
            "--network",
            "benchmark",
        ])
        .args(args)
        .env("E3_BENCHMARK_RPC", rpc)
        .env("E3_BENCHMARK_PROFILE", profile.name())
        .env("E3_BENCHMARK_DEPLOYMENTS", work.join("deployments.json"))
        .env("E3_BENCHMARK_IGNITION", work.join("ignition"))
        .kill_on_drop(true)
        .output()
        .await?;
    ensure!(
        out.status.success(),
        "Hardhat {args:?}: {}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(String::from_utf8(out.stdout)?)
}

async fn mock_da(root: &Path, work: &Path) -> Result<(Child, DataAvailabilityConfig)> {
    let port = std::net::TcpListener::bind(("127.0.0.1", 0))?
        .local_addr()?
        .port();
    let mut child = Command::new("node")
        .arg(root.join("tests/integration/lib/mock-data-availability.mjs"))
        .env("DATA_AVAILABILITY_DIRECTORY", work)
        .env("PORT", port.to_string())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let stdout = child.stdout.take().context("DA stdout missing")?;
    let ready = timeout(
        Duration::from_secs(15),
        BufReader::new(stdout).lines().next_line(),
    )
    .await??;
    ensure!(ready.is_some(), "DA fixture exited before listening");
    Ok((
        child,
        DataAvailabilityConfig {
            mode: DataAvailabilityMode::MockHttp,
            rpc_url: format!("http://127.0.0.1:{port}/availability"),
        },
    ))
}

async fn receipt(provider: &DynProvider, tx: B256) -> Result<TransactionReceipt> {
    let receipt = provider
        .get_transaction_receipt(tx)
        .await?
        .context("missing mined receipt")?;
    ensure!(receipt.status(), "transaction {tx} reverted");
    Ok(receipt)
}

/// Observe the matching mined event without including node indexing or post-receipt assertions in the clock.
async fn until_log<E: SolEvent>(
    provider: &DynProvider,
    address: Address,
    id: U256,
    mut from: u64,
    mut accept: impl FnMut(&E) -> bool,
) -> Result<(E, Log)> {
    let filter = Filter::new()
        .address(address)
        .event_signature(E::SIGNATURE_HASH)
        .topic1(B256::from(id));
    loop {
        let head = provider.get_block_number().await?;
        if head >= from {
            for log in provider
                .get_logs(&filter.clone().from_block(from).to_block(head))
                .await?
            {
                let event = log.log_decode::<E>()?.inner.data;
                if accept(&event) {
                    return Ok((event, log));
                }
            }
            from = head + 1;
        }
        sleep(POLL).await;
    }
}

pub struct Observations {
    pub profile: BfvProfile,
    pub artifact_stamp: Value,
    pub controller: Address,
    pub registry: Address,
    pub fold_attestation: Address,
    pub rotated_to: Address,
    pub requested: Interfold::E3Requested,
    pub committee: Vec<Address>,
    pub commitment: B256,
    pub invoked: BenchmarkInstant,
    pub submitted: Option<BenchmarkInstant>,
    pub key_at: BenchmarkInstant,
    pub ciphertext_at: BenchmarkInstant,
    pub plaintext_at: BenchmarkInstant,
    pub request: TransactionReceipt,
    pub dkg: TransactionReceipt,
    pub last_chunk_tx: B256,
    pub ciphertext: TransactionReceipt,
    pub plaintext: TransactionReceipt,
}

pub struct FinalState {
    pub e3: Interfold::E3,
    pub stage: u8,
    pub current_default: Address,
    pub anchored_parties: Vec<U256>,
}

impl Observations {
    pub async fn final_state(&self, provider: &DynProvider) -> Result<FinalState> {
        let id = self.requested.e3Id;
        let lifecycle = Interfold::new(self.controller, provider);
        let routes = Routes::new(self.controller, provider);
        let registry = ICiphernodeRegistry::new(self.registry, provider);
        Ok(FinalState {
            e3: lifecycle.getE3(id).call().await?,
            stage: lifecycle.getE3Stage(id).call().await?,
            current_default: routes
                .getDecryptionVerifier(self.requested.e3.encryptionSchemeId)
                .call()
                .await?,
            anchored_parties: registry.getDkgAnchors(id).call().await?.partyIds,
        })
    }
}

/// Keep the private chain alive for the benchmark's post-receipt verifier estimates.
pub async fn observe() -> Result<(AnvilInstance, DynProvider, Observations)> {
    let _tracing = with_tracing("info");
    let preset = Preset::from_mode(&std::env::var("BENCHMARK_MODE")?)?;
    let _timeouts = TimeoutEnvGuard::set(preset.collection_timeouts_secs(false));
    let profile = match preset {
        Preset::Insecure => BfvProfile::SsInsecure64,
        Preset::Secure => BfvProfile::SsSecure8192,
        Preset::InsecureLbfv | Preset::Secure16384 => {
            anyhow::bail!("the request-to-plaintext benchmark runs only the trBFV presets")
        }
    };
    let jobs: usize = std::env::var("BENCHMARK_MULTITHREAD_JOBS")?.parse()?;
    ensure!(jobs > 0);
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let work = tempfile::tempdir()?;
    let archive =
        std::env::var_os("E3_BENCHMARK_REQUEST_ARCHIVE").context("missing selected SS archive")?;
    let selected = serde_json::from_str(&std::env::var("E3_BENCHMARK_ARCHIVE_STAMP")?)?;
    let preset = profile.threshold_preset();
    let (backend, _artifacts) =
        setup_test_zk_backend(preset, Minimum, Some(Path::new(&archive))).await?;
    let artifact_stamp = verified_request_archive(
        &backend.circuits_dir,
        &preset.artifacts_dir(),
        Minimum.as_str(),
        &selected,
    )?;
    let anvil = Anvil::new().prague().chain_id(CHAIN_ID).try_spawn()?;
    let rpc = format!("http://127.0.0.1:{}", anvil.port());
    let signer = |i: usize| PrivateKeySigner::from_slice(&anvil.keys()[i].to_bytes());
    let provider = ProviderBuilder::new()
        .wallet(signer(0)?)
        .connect_http(anvil.endpoint_url())
        .erased();
    hardhat(
        &root,
        work.path(),
        &rpc,
        profile,
        &["run", "--no-compile", "scripts/deploySsBenchmark.ts"],
    )
    .await?;
    let deployments: Value =
        serde_json::from_slice(&fs::read(work.path().join("deployments.json"))?)?;
    let address = |name: &str| -> Result<Address> {
        Ok(serde_json::from_value(
            deployments["benchmark"][name]["address"].clone(),
        )?)
    };
    let contract =
        |name: &str| -> Result<Contract> { Ok(Contract::AddressOnly(address(name)?.to_string())) };
    let controller = address("Interfold")?;
    let registry = address("CiphernodeRegistryOwnable")?;
    let pk = address("BfvPkVerifier")?;
    let dec = address("BfvDecryptionVerifier")?;
    let future = address("MockDecryptionVerifier")?;
    let fold_attestation = address("DkgFoldAttestationVerifier")?;
    let (_http, da) = mock_da(&root, work.path()).await?;
    let config = ChainConfig {
        enabled: Some(true),
        name: "benchmark".into(),
        chain_id: Some(CHAIN_ID),
        rpc_url: anvil.ws_endpoint(),
        rpc_auth: Default::default(),
        contracts: ContractAddresses {
            interfold: contract("Interfold")?,
            ciphernode_registry: contract("CiphernodeRegistryOwnable")?,
            bonding_registry: contract("BondingRegistry")?,
            e3_program: None,
            fee_token: None,
            slashing_manager: Some(contract("SlashingManager")?),
            dkg_fold_attestation_verifier: Some(Contract::AddressOnly(
                fold_attestation.to_string(),
            )),
            faucet: None,
        },
        finalization_ms: Some(0),
        ingestion_confirmations: Some(0),
        rpc_poll_interval_ms: Some(250),
        rpc_log_range_blocks: None,
        data_availability: Some(da),
    };
    let pool = Multithread::create_taskpool(Multithread::get_max_threads_minus(2), jobs);
    let cipher = Arc::new(Cipher::from_password("private benchmark").await?);
    // The full nodes require a peer that can serve the chain's history during startup.
    let mut peers = Vec::new();
    let _seed = start_node(
        CiphernodeBuilder::bootstrap(derive_shared_rng(42, 1), cipher.clone()),
        signer(1)?,
        &cipher,
        &config,
        work.path(),
        &mut peers,
    )
    .await?;
    let mut nodes = Vec::new();
    for i in 2..5 {
        let builder = CiphernodeBuilder::full(
            derive_shared_rng(42, i as u64),
            cipher.clone(),
            backend.clone(),
        )
        .with_shared_taskpool(&pool)
        .with_multithread_concurrent_jobs(jobs);
        nodes.push(
            start_node(
                builder,
                signer(i)?,
                &cipher,
                &config,
                work.path(),
                &mut peers,
            )
            .await?,
        );
    }
    let confirmed_key = nodes[0].bus().wait_for(EventType::CommitteePublished);
    // Keep accelerated windows inside the nodes' clock-drift allowance even for a long proof.
    provider.anvil_set_block_timestamp_interval(1).await?;
    provider.evm_mine(None).await?;
    let now = provider
        .get_block_by_number(alloy::eips::BlockNumberOrTag::Latest)
        .await?
        .context("missing chain head")?
        .header
        .timestamp;
    let invoked = BenchmarkInstant::now();
    let stdout = hardhat(
        &root,
        work.path(),
        &rpc,
        profile,
        &[
            "committee:new",
            "--committee-size",
            "0",
            "--profile",
            profile.name(),
            "--input-window-start",
            &(now + 30).to_string(),
            "--input-window-end",
            &(now + 180).to_string(),
        ],
    )
    .await?;
    println!("{stdout}");
    let value = |prefix: &str| {
        stdout
            .lines()
            .find_map(|line| line.strip_prefix(prefix))
            .with_context(|| format!("committee:new omitted {prefix}"))
    };
    let submitted = invoked.child_hrtime(value("REQUEST_SUBMITTED_NS=").ok());
    let id: U256 = value("E3_ID=")?.parse()?;
    let request = receipt(&provider, value("REQUEST_TX=")?.parse()?).await?;
    let e3 = request
        .logs()
        .iter()
        .filter(|l| l.address() == controller)
        .find_map(|l| l.log_decode::<Interfold::E3Requested>().ok())
        .context("missing E3Requested")?
        .inner
        .data;
    ensure!(
        e3.e3Id == id
            && e3.cryptoConfigId == profile.crypto_config_id(Minimum)?
            && e3.e3.pkVerifier == pk
            && e3.e3.decryptionVerifier == dec
            && e3.e3.committeeSize == 0,
        "CLI request did not freeze the SS Minimum routes"
    );
    let from = request.block_number.context("unmined request")?;
    let routes = Routes::new(controller, &provider);
    ensure!(
        future != dec
            && routes
                .setDecryptionVerifier(e3.e3.encryptionSchemeId, future)
                .send()
                .await?
                .get_receipt()
                .await?
                .status()
    );
    let r = ICiphernodeRegistry::new(registry, &provider);
    let lifecycle = Interfold::new(controller, &provider);
    let mut ticket_holders = HashSet::new();
    timeout(
        Duration::from_secs(55),
        until_log::<ICiphernodeRegistry::TicketSubmitted>(
            &provider,
            registry,
            id,
            from,
            |ticket| {
                ticket_holders.insert(ticket.node);
                ticket_holders.len() == nodes.len()
            },
        ),
    )
    .await
    .context("three live nodes did not submit their tickets")??;
    let deadline: u64 = r.getCommitteeDeadline(id).call().await?.try_into()?;
    provider
        .anvil_set_next_block_timestamp(deadline + 1)
        .await?;
    provider.evm_mine(None).await?;
    if lifecycle.getE3Stage(id).call().await? == u8::from(E3Stage::Requested) {
        let finalized = r.finalizeCommittee(id).send().await;
        if let Ok(tx) = finalized {
            tx.get_receipt().await?;
        }
    }
    check_finalization(lifecycle.getE3Stage(id).call().await?)?;
    let mut committee = Vec::new();
    for slot in 0..Minimum.values().n {
        let member = r
            .canonicalCommitteeNodeAt(id, U256::from(slot))
            .call()
            .await?;
        ensure!(ticket_holders.remove(&member), "unknown canonical member");
        committee.push(member);
    }
    let (key_event, log) = timeout(
        Duration::from_secs(3600),
        until_log::<ICiphernodeRegistry::CommitteePublicKeyChunkPublished>(
            &provider,
            registry,
            id,
            from,
            |chunk| chunk.chunkIndex + 1 == chunk.chunkCount,
        ),
    )
    .await
    .context("no complete mined SS public key")??;
    let last_chunk = receipt(
        &provider,
        log.transaction_hash.context("missing chunk transaction")?,
    )
    .await?;
    let key_at = BenchmarkInstant::now();
    let InterfoldEventData::CommitteePublished(key) =
        timeout(Duration::from_secs(45), confirmed_key)
            .await??
            .into_data()
    else {
        unreachable!()
    };
    ensure!(
        key.e3_id == E3id::new(id.to_string(), CHAIN_ID)
            && keccak256(&key.public_key[..]) == key_event.candidateHash
    );
    let (proof_event, log) = until_log::<ICiphernodeRegistry::CommitteeProofPublished>(
        &provider,
        registry,
        id,
        from,
        |_| true,
    )
    .await?;
    ensure!(proof_event.pkCommitment == key_event.pkCommitment && proof_event.nodes == committee);
    let dkg = receipt(
        &provider,
        log.transaction_hash.context("missing DKG transaction")?,
    )
    .await?;

    let params = decode_bfv_params_arc(&lifecycle.paramSetRegistry(e3.e3.paramSet).call().await?)?;
    let encrypt = |n: u64| -> Result<Ciphertext> {
        let bytes = e3_bfv_client::bfv_encrypt(
            vec![n],
            key.public_key.to_vec(),
            params.degree(),
            params.plaintext(),
            params.moduli(),
        )?;
        Ok(Ciphertext::from_bytes(&bytes, &params)?)
    };
    let ct = (&encrypt(19)? + &encrypt(18)?).to_bytes();
    let hash = keccak256(&ct);
    let commitment: B256 = e3_bfv_client::compute_ct_commitment_with_params(&ct, &params)?.into();
    fs::write(work.path().join(hex::encode(hash)), &ct)?;
    provider
        .anvil_set_next_block_timestamp(e3.e3.inputWindow[1].try_into()?)
        .await?;
    provider.evm_mine(None).await?;
    let reference = Interfold::CiphertextOutputReference {
        contentHash: hash,
        ciphertextCommitment: commitment,
        computeProof: Bytes::from_static(&[1]),
        availabilityProof: ct.into(),
    };
    let ciphertext = lifecycle
        .publishCiphertextOutput(id, reference.abi_encode().into())
        .send()
        .await?
        .get_receipt()
        .await?;
    let ciphertext_at = BenchmarkInstant::now();
    ensure!(ciphertext.status());
    let (_, log) = timeout(
        Duration::from_secs(900),
        until_log::<Interfold::PlaintextOutputPublished>(
            &provider,
            controller,
            id,
            ciphertext.block_number.context("unmined ciphertext")?,
            |_| true,
        ),
    )
    .await
    .context("no SS plaintext receipt")??;
    let plaintext = receipt(
        &provider,
        log.transaction_hash
            .context("missing plaintext transaction")?,
    )
    .await?;
    let plaintext_at = BenchmarkInstant::now();
    let observations = Observations {
        profile,
        artifact_stamp,
        controller,
        registry,
        fold_attestation,
        rotated_to: future,
        requested: e3,
        committee,
        commitment,
        invoked,
        submitted,
        key_at,
        ciphertext_at,
        plaintext_at,
        request,
        dkg,
        last_chunk_tx: last_chunk.transaction_hash,
        ciphertext,
        plaintext,
    };
    Ok((anvil, provider, observations))
}
