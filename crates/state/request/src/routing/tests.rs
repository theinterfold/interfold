// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

use super::*;
use crate::{
    ContextRepositoryFactory, DkgFoldAttestationContextRepositoryFactory, E3ContextSnapshot,
    E3Meta, E3MetaExtension, MetaRepositoryFactory, RequestRouterCheckpoint,
    DKG_FOLD_ATTESTATION_CONTEXT_KEY, META_KEY,
};
use actix::Actor;
use async_trait::async_trait;
use e3_committee::CiphernodesCommitteeSize;
use e3_data::{InMemEventLog, InMemSequenceIndex, InMemStore, RepositoriesFactory};
use e3_events::{
    hlc_factory::HlcFactory, BusHandle, CiphernodeSelected, CommitteeFinalized,
    DkgFoldAttestationContext, DkgFoldAttestationContextEstablished, E3Failed, E3Requested,
    E3Stage, EffectsEnabled, EventBus, EventSource, EventStore, FailureReason, InterfoldEventData,
    Sequencer, SyncEffect, TestEvent, Unsequenced, DKG_FOLD_ATTESTATION_CONTEXT_SCHEMA_VERSION,
};
use e3_fhe_params::{
    bfv_crypto_config_id, encode_bfv_params, BfvProfile, LEGACY_BFV_CONFIG_VERSION,
};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

struct RecoveryExtension {
    hydrations: Arc<AtomicUsize>,
}

#[async_trait]
impl E3Extension for RecoveryExtension {
    fn on_event(&self, _: &mut E3Context, _: &InterfoldEvent) {}

    async fn hydrate(&self, _: &mut E3Context, _: &E3ContextSnapshot) -> Result<()> {
        self.hydrations.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

struct SelectionRecoveryExtension {
    selections: Arc<AtomicUsize>,
}

#[async_trait]
impl E3Extension for SelectionRecoveryExtension {
    fn on_event(&self, ctx: &mut E3Context, event: &InterfoldEvent) {
        if let InterfoldEventData::CiphernodeSelected(selection) = event.get_data() {
            let meta = ctx
                .get_dependency(META_KEY)
                .expect("hydrated request metadata");
            assert_eq!(selection.params_profile, meta.params_profile);
            assert_eq!(selection.crypto_config_id, meta.crypto_config_id);
            self.selections.fetch_add(1, Ordering::SeqCst);
        }
    }

    async fn hydrate(&self, _: &mut E3Context, _: &E3ContextSnapshot) -> Result<()> {
        Ok(())
    }
}

fn test_bus() -> BusHandle {
    let event_bus = EventBus::<InterfoldEvent>::default().start();
    let store = EventStore::new(InMemSequenceIndex::new(), InMemEventLog::new())
        .expect("in-memory EventStore")
        .start();
    let sequencer =
        Sequencer::new_with_flush(&event_bus, store.clone().recipient(), store.recipient()).start();
    BusHandle::new(event_bus, sequencer, HlcFactory::new()).enable("router-recovery-test")
}

fn request_configuration(
    e3_id: E3id,
    profile: BfvProfile,
    committee: CiphernodesCommitteeSize,
) -> E3Requested {
    let (params, _) = profile.build_pair().unwrap();
    let shape = committee.values();
    E3Requested {
        e3_id,
        threshold_m: shape.threshold,
        threshold_n: shape.n,
        params_profile: profile,
        crypto_config_id: profile.crypto_config_id(committee).unwrap().into(),
        params: e3_utils::ArcBytes::from_bytes(&encode_bfv_params(&params)),
        ..Default::default()
    }
}

fn recovered_selection(request: &E3Requested) -> CiphernodeSelected {
    CiphernodeSelected {
        e3_id: request.e3_id.clone(),
        threshold_m: request.threshold_m,
        threshold_n: request.threshold_n,
        seed: request.seed,
        params_profile: request.params_profile,
        crypto_config_id: request.crypto_config_id,
        params: request.params.clone(),
        error_size: request.error_size.clone(),
        ..Default::default()
    }
}

#[actix::test]
async fn hydration_rejects_inconsistent_request_configuration_before_starting_recipients(
) -> Result<()> {
    let e3_id = E3id::new("12", 31337);
    let request = request_configuration(
        e3_id.clone(),
        BfvProfile::SsInsecure64,
        CiphernodesCommitteeSize::Minimum,
    );
    let valid = E3Meta::from(&request);
    let mut unknown_id = valid.clone();
    unknown_id.crypto_config_id = [0; 32];
    let mut historical_id = valid.clone();
    historical_id.crypto_config_id =
        bfv_crypto_config_id(&valid.params, LEGACY_BFV_CONFIG_VERSION).into();
    let mut another_profile = valid.clone();
    another_profile.params_profile = BfvProfile::SsSecure8192;
    let mut another_committee = valid.clone();
    another_committee.crypto_config_id = BfvProfile::SsInsecure64
        .crypto_config_id(CiphernodesCommitteeSize::Micro)?
        .into();
    // sync-insecure-64 shares the insecure slot and the minimum committee, so its ID resolves.
    let mut same_slot_profile = valid.clone();
    same_slot_profile.crypto_config_id = BfvProfile::SyncDecInsecure64
        .crypto_config_id(CiphernodesCommitteeSize::Minimum)?
        .into();
    let mut unknown_committee = valid.clone();
    unknown_committee.threshold_m += 1;
    let mut different_params = valid.clone();
    different_params.params =
        e3_utils::ArcBytes::from_bytes(&[&valid.params[..], &[0; 32]].concat());

    for (name, meta, admitted) in [
        ("valid", valid, true),
        ("unknown ID", unknown_id, false),
        ("historical ID", historical_id, false),
        ("another profile", another_profile, false),
        ("another committee", another_committee, false),
        ("same-slot profile ID", same_slot_profile, false),
        ("unknown committee", unknown_committee, false),
        ("different parameter bytes", different_params, false),
    ] {
        let store = DataStore::from_in_mem(&InMemStore::new(false).start());
        let repositories = store.repositories();
        let context = repositories.router().repositories().context(&e3_id);
        context
            .repositories()
            .meta(&e3_id)
            .write_sync(&meta)
            .await?;
        context
            .write_sync(&E3ContextSnapshot {
                e3_id: e3_id.clone(),
                recipients: Vec::new(),
                dependencies: vec!["meta".into()],
            })
            .await?;
        repositories
            .request_router_checkpoint()
            .write_sync(&RequestRouterCheckpoint {
                contexts: vec![e3_id.clone()],
                ..Default::default()
            })
            .await?;
        let hydrations = Arc::new(AtomicUsize::new(0));
        let result = E3Router::builder(&test_bus(), store)
            .with(Box::new(RecoveryExtension {
                hydrations: hydrations.clone(),
            }))
            .build()
            .await;
        if admitted {
            assert!(result.is_ok(), "{name}: {result:?}");
        } else {
            let error = result.expect_err(name);
            assert!(
                format!("{error:#}").contains(&e3_id.to_string()),
                "{name}: {error:#}"
            );
        }
        assert_eq!(
            hydrations.load(Ordering::SeqCst),
            usize::from(admitted),
            "{name}"
        );
        assert_eq!(
            context.repositories().meta(&e3_id).read().await?,
            Some(meta),
            "{name}"
        );
    }
    Ok(())
}

#[actix::test]
async fn mid_e3_context_and_completed_set_survive_hydration() -> Result<()> {
    let active = E3id::new("7", 31337);
    let complete = E3id::new("6", 31337);
    let store = DataStore::from_in_mem(&InMemStore::new(false).start());
    let repositories = store.repositories();
    let router_store = repositories.router();
    router_store
        .repositories()
        .context(&active)
        .write_sync(&E3ContextSnapshot {
            e3_id: active.clone(),
            recipients: vec!["threshold_keyshare".into()],
            dependencies: vec!["meta".into()],
        })
        .await?;

    let hydrations = Arc::new(AtomicUsize::new(0));
    let recovery_store = repositories.request_router_checkpoint();
    let params = E3RouterParams {
        extensions: Arc::new(vec![Box::new(RecoveryExtension {
            hydrations: hydrations.clone(),
        })]),
        bus: test_bus(),
        store: router_store,
        replay_cursors: HashMap::new(),
        recovery_store,
        recovered_selections: Vec::new(),
        teardown_grace: Duration::ZERO,
        complete_on_restart: HashSet::new(),
        fail_on_restart: HashMap::new(),
    };
    let recovered = E3Router::from_snapshot(
        params,
        E3RouterSnapshot {
            contexts: vec![active.clone()],
            completed: HashSet::from([complete.clone()]),
        },
    )
    .await?;

    assert!(recovered.contexts.contains_key(&active));
    assert!(recovered.completed.contains(&complete));
    assert_eq!(hydrations.load(Ordering::SeqCst), 1);

    let roundtrip = recovered.snapshot()?;
    assert_eq!(roundtrip.contexts, vec![active]);
    assert_eq!(roundtrip.completed, HashSet::from([complete]));
    Ok(())
}

#[actix::test]
async fn hydration_fails_when_an_active_context_snapshot_is_missing() -> Result<()> {
    let missing = E3id::new("8", 31337);
    let store = DataStore::from_in_mem(&InMemStore::new(false).start());
    let repositories = store.repositories();
    let router_store = repositories.router();
    let recovery_store = repositories.request_router_checkpoint();
    let params = E3RouterParams {
        extensions: Arc::new(vec![E3MetaExtension::create()]),
        bus: test_bus(),
        store: router_store,
        replay_cursors: HashMap::new(),
        recovery_store,
        recovered_selections: Vec::new(),
        teardown_grace: Duration::ZERO,
        complete_on_restart: HashSet::new(),
        fail_on_restart: HashMap::new(),
    };

    let error = match E3Router::from_snapshot(
        params,
        E3RouterSnapshot {
            contexts: vec![missing.clone()],
            completed: HashSet::new(),
        },
    )
    .await
    {
        std::result::Result::Ok(_) => panic!("missing active context must fail startup"),
        Err(error) => error,
    };

    assert!(error.to_string().contains(&format!("E3 {missing}")));
    Ok(())
}

#[actix::test]
async fn recovery_is_direct_and_uses_one_checkpoint() -> Result<()> {
    let recovered_e3 = E3id::new("9", 31337);
    let live_e3 = E3id::new("10", 31337);
    let aggregate_id = AggregateId::from_chain_id(Some(31337));
    let store = DataStore::from_in_mem(&InMemStore::new(false).start());
    let repositories = store.repositories();
    let saved_request = request_configuration(
        recovered_e3.clone(),
        BfvProfile::SsSecure8192,
        CiphernodesCommitteeSize::Minimum,
    );
    let live_request = request_configuration(
        live_e3.clone(),
        saved_request.params_profile,
        CiphernodesCommitteeSize::Micro,
    );
    let context_repositories = repositories
        .router()
        .repositories()
        .context(&recovered_e3)
        .repositories();
    context_repositories
        .meta(&recovered_e3)
        .write_sync(&E3Meta::from(&saved_request))
        .await?;
    repositories
        .router()
        .repositories()
        .context(&recovered_e3)
        .write_sync(&E3ContextSnapshot {
            e3_id: recovered_e3.clone(),
            recipients: Vec::new(),
            dependencies: vec!["meta".into()],
        })
        .await?;
    let recovery_store = repositories.request_router_checkpoint();
    recovery_store
        .write_sync(&RequestRouterCheckpoint {
            contexts: vec![recovered_e3.clone()],
            completed: HashSet::new(),
            replay_cursors: HashMap::from([(aggregate_id, 12)]),
        })
        .await?;

    let conflicting_request = request_configuration(
        recovered_e3.clone(),
        BfvProfile::SsInsecure64,
        CiphernodesCommitteeSize::Minimum,
    );
    E3Router::builder(&test_bus(), store)
        .with_recovered_selections(vec![recovered_selection(&conflicting_request)])
        .build()
        .await
        .expect_err("a recovered selection must agree with the hydrated request configuration");

    let selections = Arc::new(AtomicUsize::new(0));
    let router = E3RouterBuilder {
        bus: test_bus(),
        extensions: vec![
            E3MetaExtension::create(),
            Box::new(SelectionRecoveryExtension {
                selections: selections.clone(),
            }),
        ],
        recovered_selections: vec![recovered_selection(&saved_request)],
        recovery_store: recovery_store.clone(),
        store: repositories.router(),
        teardown_grace: Duration::ZERO,
        complete_on_restart: HashSet::new(),
        fail_on_restart: HashMap::new(),
    }
    .build()
    .await?;

    assert_eq!(selections.load(Ordering::SeqCst), 0);
    router
        .send(
            InterfoldEvent::<Unsequenced>::test_event("sync-effect")
                .data(SyncEffect::new())
                .seq(13)
                .build(),
        )
        .await?;
    assert_eq!(selections.load(Ordering::SeqCst), 1);

    router
        .send(
            InterfoldEvent::<Unsequenced>::test_event("request")
                .data(live_request.clone())
                .seq(14)
                .build(),
        )
        .await?;

    let checkpoint = recovery_store
        .read()
        .await?
        .expect("canonical checkpoint must exist");
    assert_eq!(checkpoint.replay_cursors.get(&aggregate_id), Some(&14));
    assert_eq!(
        checkpoint.contexts.into_iter().collect::<HashSet<_>>(),
        HashSet::from([recovered_e3, live_e3.clone()])
    );
    assert_eq!(selections.load(Ordering::SeqCst), 1);
    let live_meta = repositories
        .router()
        .repositories()
        .context(&live_e3)
        .repositories()
        .meta(&live_e3)
        .read()
        .await?
        .unwrap();
    assert_eq!(live_meta.params_profile, saved_request.params_profile);
    assert_eq!(live_meta.crypto_config_id, live_request.crypto_config_id);
    Ok(())
}

#[actix::test]
async fn disabled_profile_rejects_live_and_restored_contexts() -> Result<()> {
    let e3_id = E3id::new("11", 31337);
    let request = E3Requested {
        e3_id: e3_id.clone(),
        params_profile: e3_fhe_params::BfvProfile::SyncDecInsecure64,
        crypto_config_id: [42; 32],
        ..Default::default()
    };
    let flags = EffectFlags::default();
    let store = DataStore::from_in_mem(&InMemStore::new(false).start());
    let repositories = store.repositories();
    let bus = test_bus();
    let router = E3Router::builder(&bus, store.clone())
        .with(E3MetaExtension::create())
        .with(Box::new(EffectsFlagExtension {
            flags: flags.clone(),
        }))
        .build()
        .await?;
    send_in_order(
        &router,
        vec![
            (request.clone().into(), 1),
            (
                CiphernodeSelected {
                    e3_id: e3_id.clone(),
                    params_profile: request.params_profile,
                    crypto_config_id: request.crypto_config_id,
                    ..Default::default()
                }
                .into(),
                2,
            ),
        ],
    )
    .await?;
    assert!(flags.lock().unwrap().is_empty());
    assert!(repositories
        .request_router_checkpoint()
        .read()
        .await?
        .unwrap()
        .contexts
        .is_empty());

    let context = repositories.router().repositories().context(&e3_id);
    let meta = E3Meta::from(&request);
    assert_eq!(
        meta.share_enc_preset()?,
        e3_fhe_params::BfvPreset::InsecureSyncDkg64,
        "disabled synchronized definitions must resolve their own transport, never SS"
    );
    context
        .repositories()
        .meta(&e3_id)
        .write_sync(&meta)
        .await?;
    context
        .write_sync(&E3ContextSnapshot {
            e3_id: e3_id.clone(),
            recipients: Vec::new(),
            dependencies: vec!["meta".into()],
        })
        .await?;
    repositories
        .request_router_checkpoint()
        .write_sync(&RequestRouterCheckpoint {
            contexts: vec![e3_id],
            ..Default::default()
        })
        .await?;
    let error = E3Router::builder(&bus, store)
        .with(E3MetaExtension::create())
        .build()
        .await
        .expect_err("disabled profile must fail hydration");
    assert!(format!("{error:#}").contains("disabled"));
    Ok(())
}

/// For each restored context: whether it completes on restart, and its request profile.
type Restored = Arc<std::sync::Mutex<Vec<(bool, Option<BfvProfile>)>>>;

/// Records each restored context after its metadata hydrates.
struct RestoredMetaProbe {
    restored: Restored,
}

#[async_trait]
impl E3Extension for RestoredMetaProbe {
    fn on_event(&self, _: &mut E3Context, _: &InterfoldEvent) {}

    async fn hydrate(&self, ctx: &mut E3Context, _: &E3ContextSnapshot) -> Result<()> {
        let profile = ctx.get_dependency(META_KEY).map(|meta| meta.params_profile);
        self.restored
            .lock()
            .unwrap()
            .push((ctx.completes_on_restart(), profile));
        Ok(())
    }
}

#[actix::test]
async fn finished_contexts_of_a_disabled_profile_complete_on_restart() -> Result<()> {
    let e3_id = E3id::new("31", 31337);
    // A later release can disable a profile while a node still holds contexts of its E3s.
    let retired = BfvProfile::SyncDecSecure8192;
    assert!(!retired.admission_enabled());
    let meta = E3Meta::from(&request_configuration(
        e3_id.clone(),
        retired,
        CiphernodesCommitteeSize::Minimum,
    ));
    let mut another_id = meta.clone();
    another_id.crypto_config_id = BfvProfile::SyncDecX3Secure8192
        .crypto_config_id(CiphernodesCommitteeSize::Minimum)?
        .0;
    let finished = HashSet::from([e3_id.clone()]);
    let kept_failure = HashMap::from([(e3_id.clone(), E3Stage::CiphertextReady)]);
    let mut cases = vec![
        (
            "finished",
            meta.clone(),
            finished.clone(),
            HashMap::new(),
            None,
        ),
        (
            "active",
            meta.clone(),
            HashSet::new(),
            HashMap::new(),
            Some("disabled"),
        ),
        (
            "finished with mismatched parameters",
            E3Meta {
                params: e3_utils::ArcBytes::from_bytes(&[]),
                ..meta.clone()
            },
            finished.clone(),
            HashMap::new(),
            Some("parameter bytes do not match"),
        ),
        (
            "failed with accusation work",
            meta,
            HashSet::new(),
            kept_failure,
            Some("disabled"),
        ),
        (
            "finished with another ID",
            another_id,
            finished.clone(),
            HashMap::new(),
            Some("does not match profile"),
        ),
    ];
    // Secure x3 request IDs from the pre-replacement fixture at 150c13218. The two
    // fixed sets still identify their original statements. Never relabel a saved
    // Small or Medium request as a masked attempt zero, even during teardown.
    use CiphernodesCommitteeSize::{Medium, Micro, Minimum, Small};
    for (size, id, compatible) in [
        (
            Minimum,
            alloy::primitives::b256!(
                "9cfffbd64cf89e384815add80f320a782a62ff0f4989ca5bd95b5ff89bdda633"
            ),
            true,
        ),
        (
            Micro,
            alloy::primitives::b256!(
                "3d0ef7f9d79ddec7b1f88c5d501c0ffd0947f2687c509da9ca9ca6cc1332a971"
            ),
            true,
        ),
        (
            Small,
            alloy::primitives::b256!(
                "c835ca94333a5a6ccee677940e640c0ae85d4250f2849e553164ee554a4faca6"
            ),
            false,
        ),
        (
            Medium,
            alloy::primitives::b256!(
                "0cc4c2a54f461f5aeebdbef45541c3bcd2d4b7c18a7551a72f19e8a36b38fe57"
            ),
            false,
        ),
    ] {
        let mut old = request_configuration(e3_id.clone(), BfvProfile::SyncDecX3Secure8192, size);
        old.crypto_config_id = id.0;
        cases.push((
            size.as_str(),
            E3Meta::from(&old),
            finished.clone(),
            HashMap::new(),
            (!compatible).then_some("does not match profile"),
        ));
    }
    for (name, meta, complete_on_restart, fail_on_restart, error) in cases {
        let store = DataStore::from_in_mem(&InMemStore::new(false).start());
        let repositories = store.repositories();
        let context = repositories.router().repositories().context(&e3_id);
        context
            .repositories()
            .meta(&e3_id)
            .write_sync(&meta)
            .await?;
        context
            .write_sync(&E3ContextSnapshot {
                e3_id: e3_id.clone(),
                recipients: Vec::new(),
                dependencies: vec!["meta".into()],
            })
            .await?;
        let checkpoints = repositories.request_router_checkpoint();
        checkpoints
            .write_sync(&RequestRouterCheckpoint {
                contexts: vec![e3_id.clone()],
                ..Default::default()
            })
            .await?;
        let restored = Restored::default();
        let bus = test_bus();
        let result = E3Router::builder(&bus, store)
            .with(Box::new(RestoredMetaProbe {
                restored: restored.clone(),
            }))
            .with_complete_on_restart(complete_on_restart)
            .with_fail_on_restart(fail_on_restart)
            .build()
            .await;
        if let Some(expected) = error {
            let error = format!("{:#}", result.expect_err(name));
            assert!(
                error.contains(&e3_id.to_string()) && error.contains(expected),
                "{name}: {error}"
            );
            assert!(restored.lock().unwrap().is_empty(), "{name}");
            continue;
        }
        let router = result?;
        // The context hydrates with its metadata, so the other extensions can restore it.
        assert_eq!(
            *restored.lock().unwrap(),
            vec![(true, Some(meta.params_profile))]
        );
        send_in_order(&router, vec![(EffectsEnabled::new().into(), 1)]).await?;
        bus.flush_event_pipeline().await?;
        let completed = async {
            loop {
                let checkpoint = checkpoints.read().await?.unwrap_or_default();
                if checkpoint.completed.contains(&e3_id) {
                    return Ok(checkpoint);
                }
                actix::clock::sleep(Duration::from_millis(10)).await;
            }
        };
        let checkpoint = actix::clock::timeout(Duration::from_secs(5), completed).await??;
        assert!(checkpoint.contexts.is_empty(), "{name}");
    }
    Ok(())
}

#[actix::test]
async fn failed_contexts_are_torn_down_after_the_grace() -> Result<()> {
    let (live, restored) = (E3id::new("21", 31337), E3id::new("22", 31337));
    let store = DataStore::from_in_mem(&InMemStore::new(false).start());
    let checkpoints = store.repositories().request_router_checkpoint();
    let bus = test_bus();
    let router = E3Router::builder(&bus, store)
        .with_teardown_grace(Duration::from_millis(300))
        .with_complete_on_restart(HashSet::from([restored.clone()]))
        .build()
        .await?;
    let request = |e3_id: &E3id| E3Requested {
        e3_id: e3_id.clone(),
        ..Default::default()
    };
    let failed = E3Failed {
        e3_id: live.clone(),
        failed_at_stage: E3Stage::CommitteeFinalized,
        reason: FailureReason::DKGInvalidShares,
    };
    let events: [InterfoldEventData; 4] = [
        request(&live).into(),
        request(&restored).into(),
        failed.into(),
        EffectsEnabled::new().into(),
    ];
    for (seq, data) in (1u64..).zip(events) {
        let event = InterfoldEvent::<Unsequenced>::test_event("event")
            .data(data)
            .seq(seq);
        router.send(event.build()).await?;
    }
    // A slashable failure keeps its context for the grace.
    assert!(checkpoints
        .read()
        .await?
        .expect("checkpoint")
        .contexts
        .contains(&live));

    actix::clock::sleep(Duration::from_millis(600)).await;
    bus.flush_event_pipeline().await?;
    let checkpoint = checkpoints.read().await?.expect("checkpoint");
    assert!(checkpoint.contexts.is_empty());
    assert!(checkpoint.completed.contains(&live) && checkpoint.completed.contains(&restored));
    Ok(())
}

/// Records which E3 contexts received `EffectsEnabled`.
struct EffectsProbe {
    e3_id: E3id,
    enabled: Arc<std::sync::Mutex<Vec<E3id>>>,
}

impl Actor for EffectsProbe {
    type Context = actix::Context<Self>;
}

impl Handler<InterfoldEvent> for EffectsProbe {
    type Result = ();

    fn handle(&mut self, msg: InterfoldEvent, _: &mut Self::Context) {
        if matches!(msg.get_data(), InterfoldEventData::EffectsEnabled(_)) {
            self.enabled.lock().unwrap().push(self.e3_id.clone());
        }
    }
}

struct EffectsProbeExtension {
    enabled: Arc<std::sync::Mutex<Vec<E3id>>>,
}

#[async_trait]
impl E3Extension for EffectsProbeExtension {
    fn on_event(&self, ctx: &mut E3Context, event: &InterfoldEvent) {
        if let InterfoldEventData::E3Requested(data) = event.get_data() {
            let probe = EffectsProbe {
                e3_id: data.e3_id.clone(),
                enabled: self.enabled.clone(),
            };
            ctx.set_event_recipient("effects_probe", Some(probe.start().recipient()));
        }
    }

    async fn hydrate(&self, _: &mut E3Context, _: &E3ContextSnapshot) -> Result<()> {
        Ok(())
    }
}

#[actix::test]
async fn finished_contexts_complete_without_resuming_work() -> Result<()> {
    let (active, finished) = (E3id::new("23", 31337), E3id::new("24", 31337));
    let enabled = Arc::new(std::sync::Mutex::new(Vec::new()));
    let store = DataStore::from_in_mem(&InMemStore::new(false).start());
    let checkpoints = store.repositories().request_router_checkpoint();
    let bus = test_bus();
    let router = E3Router::builder(&bus, store)
        .with(Box::new(EffectsProbeExtension {
            enabled: enabled.clone(),
        }))
        .with_complete_on_restart(HashSet::from([finished.clone()]))
        .build()
        .await?;
    let events: [InterfoldEventData; 3] = [
        E3Requested {
            e3_id: active.clone(),
            ..Default::default()
        }
        .into(),
        E3Requested {
            e3_id: finished.clone(),
            ..Default::default()
        }
        .into(),
        EffectsEnabled::new().into(),
    ];
    for (seq, data) in (1u64..).zip(events) {
        let event = InterfoldEvent::<Unsequenced>::test_event("event")
            .data(data)
            .seq(seq);
        router.send(event.build()).await?;
    }
    bus.flush_event_pipeline().await?;
    actix::clock::sleep(Duration::from_millis(100)).await;

    assert_eq!(*enabled.lock().unwrap(), vec![active.clone()]);
    let checkpoint = checkpoints.read().await?.expect("checkpoint");
    assert_eq!(checkpoint.contexts, vec![active]);
    assert!(checkpoint.completed.contains(&finished));
    Ok(())
}

/// What one probe saw: its E3, the event, and the event's aggregate and sequence.
type Seen = Arc<std::sync::Mutex<Vec<(E3id, &'static str, AggregateId, u64)>>>;

/// Records, per E3 context, the events of a restart in the order they arrive.
struct RestartProbe {
    e3_id: E3id,
    seen: Seen,
}

impl Actor for RestartProbe {
    type Context = actix::Context<Self>;
}

impl Handler<InterfoldEvent> for RestartProbe {
    type Result = ();

    fn handle(&mut self, msg: InterfoldEvent, _: &mut Self::Context) {
        let label = match msg.get_data() {
            InterfoldEventData::E3StageChanged(data) if data.new_stage == E3Stage::Failed => {
                "failed"
            }
            InterfoldEventData::EffectsEnabled(_) => "effects",
            InterfoldEventData::CiphernodeSelected(_) => "selected",
            InterfoldEventData::CommitteeFinalized(_) => "committee",
            _ => return,
        };
        self.seen
            .lock()
            .unwrap()
            .push((self.e3_id.clone(), label, msg.aggregate_id(), msg.seq()));
    }
}

fn start_probe(ctx: &mut E3Context, key: &str, e3_id: &E3id, seen: &Seen) {
    let probe = RestartProbe {
        e3_id: e3_id.clone(),
        seen: seen.clone(),
    };
    ctx.set_event_recipient(key, Some(probe.start().recipient()));
}

/// The labels that `e3_id`'s probes saw, in order.
fn seen_by(seen: &Seen, e3_id: &E3id) -> Vec<&'static str> {
    seen.lock()
        .unwrap()
        .iter()
        .filter(|(id, ..)| id == e3_id)
        .map(|(_, label, ..)| *label)
        .collect()
}

struct RestartProbeExtension {
    seen: Seen,
}

#[async_trait]
impl E3Extension for RestartProbeExtension {
    fn on_event(&self, ctx: &mut E3Context, event: &InterfoldEvent) {
        if let InterfoldEventData::E3Requested(data) = event.get_data() {
            start_probe(ctx, "restart_probe", &data.e3_id, &self.seen);
        }
    }

    async fn hydrate(&self, _: &mut E3Context, _: &E3ContextSnapshot) -> Result<()> {
        Ok(())
    }
}

/// Declares a protocol actor at the request and starts it at the node's selection or at the
/// committee, like a keyshare.
struct LateActorExtension {
    seen: Seen,
}

#[async_trait]
impl E3Extension for LateActorExtension {
    fn on_event(&self, ctx: &mut E3Context, event: &InterfoldEvent) {
        match event.get_data() {
            InterfoldEventData::E3Requested(_) => ctx.set_event_recipient("late_actor", None),
            InterfoldEventData::CiphernodeSelected(data) => {
                start_probe(ctx, "late_actor", &data.e3_id, &self.seen)
            }
            InterfoldEventData::CommitteeFinalized(data) => {
                start_probe(ctx, "late_actor", &data.e3_id, &self.seen)
            }
            _ => {}
        }
    }

    /// A restored context declares the actor, as when the actor has no snapshot yet.
    async fn hydrate(&self, ctx: &mut E3Context, _: &E3ContextSnapshot) -> Result<()> {
        ctx.set_event_recipient("late_actor", None);
        Ok(())
    }
}

async fn send_in_order(
    router: &Addr<E3Router>,
    events: Vec<(InterfoldEventData, u64)>,
) -> Result<()> {
    for (data, seq) in events {
        let event = InterfoldEvent::<Unsequenced>::test_event("event")
            .data(data)
            .seq(seq);
        router.send(event.build()).await?;
    }
    Ok(())
}

#[actix::test]
async fn failed_contexts_end_their_work_before_effects_resume() -> Result<()> {
    let (active, failed) = (E3id::new("25", 31337), E3id::new("26", 31337));
    let seen = Seen::default();
    let store = DataStore::from_in_mem(&InMemStore::new(false).start());
    let checkpoints = store.repositories().request_router_checkpoint();
    let bus = test_bus();
    let router = E3Router::builder(&bus, store)
        .with(Box::new(RestartProbeExtension { seen: seen.clone() }))
        .with_fail_on_restart(HashMap::from([(
            failed.clone(),
            E3Stage::CommitteeFinalized,
        )]))
        .build()
        .await?;
    // The E3's aggregate is far ahead of the aggregate of `EffectsEnabled`.
    send_in_order(
        &router,
        vec![
            (
                E3Requested {
                    e3_id: active.clone(),
                    ..Default::default()
                }
                .into(),
                1,
            ),
            (
                E3Requested {
                    e3_id: failed.clone(),
                    ..Default::default()
                }
                .into(),
                1000,
            ),
            (EffectsEnabled::new().into(), 10),
        ],
    )
    .await?;
    bus.flush_event_pipeline().await?;
    actix::clock::sleep(Duration::from_millis(100)).await;

    // The failed context learns of the failure first, and keeps its context for accusation or
    // slashing work, so it also gets `EffectsEnabled`.
    assert_eq!(seen_by(&seen, &failed), vec!["failed", "effects"]);
    assert_eq!(seen_by(&seen, &active), vec!["effects"]);
    // The failure is in the E3's aggregate at the router's cursor of it, so the actors' cleanup
    // writes are not older than their state.
    let failure = seen
        .lock()
        .unwrap()
        .iter()
        .find(|(_, label, ..)| *label == "failed")
        .cloned()
        .unwrap();
    assert_eq!(
        (failure.2, failure.3),
        (AggregateId::from_chain_id(Some(31337)), 1000)
    );
    let checkpoint = checkpoints.read().await?.expect("checkpoint");
    assert!(checkpoint.contexts.contains(&failed));
    assert!(!checkpoint.completed.contains(&failed));
    Ok(())
}

#[actix::test]
async fn a_failed_context_starts_no_protocol_actor_and_a_later_one_learns_of_the_failure_first(
) -> Result<()> {
    let (active, failed) = (E3id::new("27", 31337), E3id::new("28", 31337));
    let aggregate_id = AggregateId::from_chain_id(Some(31337));
    let seen = Seen::default();
    let store = DataStore::from_in_mem(&InMemStore::new(false).start());
    let repositories = store.repositories();
    let requests = [&active, &failed].map(|e3_id| {
        request_configuration(
            e3_id.clone(),
            BfvProfile::SsInsecure64,
            CiphernodesCommitteeSize::Minimum,
        )
    });
    for request in &requests {
        let e3_id = &request.e3_id;
        repositories
            .router()
            .repositories()
            .context(e3_id)
            .repositories()
            .meta(e3_id)
            .write_sync(&E3Meta::from(request))
            .await?;
        repositories
            .router()
            .repositories()
            .context(e3_id)
            .write_sync(&E3ContextSnapshot {
                e3_id: e3_id.clone(),
                recipients: Vec::new(),
                dependencies: vec!["meta".into()],
            })
            .await?;
    }
    let recovery_store = repositories.request_router_checkpoint();
    recovery_store
        .write_sync(&RequestRouterCheckpoint {
            contexts: vec![active.clone(), failed.clone()],
            completed: HashSet::new(),
            replay_cursors: HashMap::from([(aggregate_id, 12)]),
        })
        .await?;
    let bus = test_bus();
    // Both restored contexts have a local committee, and neither has its protocol actor yet.
    let router = E3RouterBuilder {
        bus: bus.clone(),
        extensions: vec![
            E3MetaExtension::create(),
            Box::new(LateActorExtension { seen: seen.clone() }),
        ],
        recovered_selections: requests.iter().map(recovered_selection).collect(),
        recovery_store,
        store: repositories.router(),
        teardown_grace: Duration::ZERO,
        complete_on_restart: HashSet::new(),
        fail_on_restart: HashMap::from([(failed.clone(), E3Stage::CommitteeFinalized)]),
    }
    .build()
    .await?;
    let committee = CommitteeFinalized {
        e3_id: failed.clone(),
        committee: vec![],
        scores: vec![],
        chain_id: 31337,
    };
    send_in_order(
        &router,
        vec![
            (EffectsEnabled::new().into(), 13),
            (SyncEffect::new().into(), 14),
            (committee.into(), 15),
        ],
    )
    .await?;
    bus.flush_event_pipeline().await?;
    actix::clock::sleep(Duration::from_millis(100)).await;

    // The recovered selection starts the active E3's actor only. The failed E3's actor, started
    // later by another event, gets the failure before that event.
    assert_eq!(seen_by(&seen, &active), vec!["selected"]);
    assert_eq!(seen_by(&seen, &failed), vec!["failed", "committee"]);
    Ok(())
}

/// A failed E3 that keeps its context for accusation or slashing work starts no protocol actor from
/// its recovered selection, but recovery still fails when that selection disagrees with the saved
/// request metadata or the context has no metadata.
#[actix::test]
async fn the_recovered_selection_of_a_failed_e3_must_agree_with_its_metadata() -> Result<()> {
    let failed = E3id::new("43", 31337);
    let saved_request = request_configuration(
        failed.clone(),
        BfvProfile::SsSecure8192,
        CiphernodesCommitteeSize::Minimum,
    );
    let conflicting_request = request_configuration(
        failed.clone(),
        BfvProfile::SsInsecure64,
        CiphernodesCommitteeSize::Minimum,
    );
    let saved_meta = E3Meta::from(&saved_request);

    for (name, saved, selected, error) in [
        ("consistent", Some(&saved_meta), &saved_request, None),
        (
            "conflicting",
            Some(&saved_meta),
            &conflicting_request,
            Some("disagrees with request metadata"),
        ),
        (
            "missing metadata",
            None,
            &saved_request,
            Some("request metadata is missing"),
        ),
    ] {
        let store = DataStore::from_in_mem(&InMemStore::new(false).start());
        let repositories = store.repositories();
        let context = repositories.router().repositories().context(&failed);
        let mut dependencies = Vec::new();
        if let Some(meta) = saved {
            context
                .repositories()
                .meta(&failed)
                .write_sync(meta)
                .await?;
            dependencies.push("meta".into());
        }
        context
            .write_sync(&E3ContextSnapshot {
                e3_id: failed.clone(),
                recipients: Vec::new(),
                dependencies,
            })
            .await?;
        repositories
            .request_router_checkpoint()
            .write_sync(&RequestRouterCheckpoint {
                contexts: vec![failed.clone()],
                ..Default::default()
            })
            .await?;
        let result = E3Router::builder(&test_bus(), store)
            .with_recovered_selections(vec![recovered_selection(selected)])
            .with_fail_on_restart(HashMap::from([(
                failed.clone(),
                E3Stage::CommitteeFinalized,
            )]))
            .build()
            .await;
        match error {
            None => assert!(result.is_ok(), "{name}: {result:?}"),
            Some(expected) => {
                let error = format!("{:#}", result.expect_err(name));
                assert!(
                    error.contains(expected) && error.contains(&failed.to_string()),
                    "{name}: {error}"
                );
            }
        }
        assert_eq!(
            context.repositories().meta(&failed).read().await?,
            saved.cloned(),
            "{name}"
        );
    }
    Ok(())
}

/// Restores a protocol actor from its snapshot, as a keyshare with saved state.
struct RestoredActorExtension {
    seen: Seen,
}

#[async_trait]
impl E3Extension for RestoredActorExtension {
    fn on_event(&self, _: &mut E3Context, _: &InterfoldEvent) {}

    async fn hydrate(&self, ctx: &mut E3Context, snapshot: &E3ContextSnapshot) -> Result<()> {
        start_probe(ctx, "restored_actor", &snapshot.e3_id, &self.seen);
        Ok(())
    }
}

#[actix::test]
async fn a_restored_actor_of_a_failed_e3_learns_of_the_failure_before_replay() -> Result<()> {
    let (active, failed) = (E3id::new("29", 31337), E3id::new("30", 31337));
    let aggregate_id = AggregateId::from_chain_id(Some(31337));
    let seen = Seen::default();
    let store = DataStore::from_in_mem(&InMemStore::new(false).start());
    let repositories = store.repositories();
    for e3_id in [&active, &failed] {
        repositories
            .router()
            .repositories()
            .context(e3_id)
            .write_sync(&E3ContextSnapshot {
                e3_id: e3_id.clone(),
                recipients: Vec::new(),
                dependencies: Vec::new(),
            })
            .await?;
    }
    let recovery_store = repositories.request_router_checkpoint();
    recovery_store
        .write_sync(&RequestRouterCheckpoint {
            contexts: vec![active.clone(), failed.clone()],
            completed: HashSet::new(),
            replay_cursors: HashMap::from([(aggregate_id, 12)]),
        })
        .await?;
    let bus = test_bus();
    let router = E3RouterBuilder {
        bus: bus.clone(),
        extensions: vec![Box::new(RestoredActorExtension { seen: seen.clone() })],
        recovered_selections: Vec::new(),
        recovery_store,
        store: repositories.router(),
        teardown_grace: Duration::ZERO,
        complete_on_restart: HashSet::new(),
        fail_on_restart: HashMap::from([(failed.clone(), E3Stage::CommitteeFinalized)]),
    }
    .build()
    .await?;
    // Replay delivers logged events, such as the selections, before effects resume.
    let selection = |e3_id: &E3id| CiphernodeSelected {
        e3_id: e3_id.clone(),
        ..Default::default()
    };
    let committee = CommitteeFinalized {
        e3_id: failed.clone(),
        committee: vec![],
        scores: vec![],
        chain_id: 31337,
    };
    send_in_order(
        &router,
        vec![
            (committee.into(), 13),
            (selection(&failed).into(), 14),
            (selection(&active).into(), 15),
            (EffectsEnabled::new().into(), 16),
        ],
    )
    .await?;
    bus.flush_event_pipeline().await?;
    actix::clock::sleep(Duration::from_millis(100)).await;

    // The failed E3's actor learns of the failure before any replayed event, and never gets the
    // selection.
    assert_eq!(
        seen_by(&seen, &failed),
        vec!["failed", "committee", "effects"]
    );
    assert_eq!(seen_by(&seen, &active), vec!["selected", "effects"]);
    Ok(())
}

#[actix::test]
async fn request_time_attestation_contexts_survive_router_snapshots() -> Result<()> {
    let old_e3 = E3id::new("41", 1);
    let new_e3 = E3id::new("42", 1);
    let missing_context_e3 = E3id::new("40", 1);
    let old_context = DkgFoldAttestationContext {
        registry: "0x1111111111111111111111111111111111111111".parse()?,
        verifying_contract: "0x1212121212121212121212121212121212121212".parse()?,
    };
    let new_context = DkgFoldAttestationContext {
        registry: "0x2121212121212121212121212121212121212121".parse()?,
        verifying_contract: "0x2222222222222222222222222222222222222222".parse()?,
    };
    let repositories = DataStore::from_in_mem(&InMemStore::new(false).start()).repositories();
    let router_store = repositories.router();
    let context_repositories = router_store.repositories();

    for (e3_id, context) in [(old_e3.clone(), old_context), (new_e3.clone(), new_context)] {
        context_repositories
            .context(&e3_id)
            .repositories()
            .dkg_fold_attestation_context(&e3_id)
            .write_sync(&DkgFoldAttestationContextEstablished {
                schema_version: DKG_FOLD_ATTESTATION_CONTEXT_SCHEMA_VERSION,
                e3_id,
                context,
            })
            .await?;
    }
    context_repositories
        .context(&old_e3)
        .write_sync(&E3ContextSnapshot {
            e3_id: old_e3.clone(),
            recipients: Vec::new(),
            dependencies: vec!["dkg_fold_attestation_context".into()],
        })
        .await?;
    router_store
        .write_sync(&E3RouterSnapshot {
            contexts: vec![missing_context_e3.clone()],
            completed: HashSet::new(),
        })
        .await?;
    repositories
        .request_router_checkpoint()
        .write_sync(&RequestRouterCheckpoint {
            contexts: vec![old_e3.clone(), new_e3.clone()],
            completed: HashSet::new(),
            replay_cursors: HashMap::new(),
        })
        .await?;

    let restored = load_dkg_fold_attestation_contexts(&repositories).await?;
    assert_eq!(restored.get(&old_e3), Some(&old_context));
    assert_eq!(restored.get(&new_e3), Some(&new_context));
    assert!(!restored.contains_key(&missing_context_e3));

    let extensions: Arc<Vec<Box<dyn E3Extension>>> = Arc::new(vec![E3MetaExtension::create()]);
    let recovery_store = repositories.request_router_checkpoint();
    let recovered = E3Router::from_snapshot(
        E3RouterParams {
            extensions,
            bus: test_bus(),
            store: router_store,
            replay_cursors: HashMap::new(),
            recovery_store,
            recovered_selections: Vec::new(),
            teardown_grace: Duration::ZERO,
            complete_on_restart: HashSet::new(),
            fail_on_restart: HashMap::new(),
        },
        E3RouterSnapshot {
            contexts: vec![old_e3.clone()],
            completed: HashSet::new(),
        },
    )
    .await?;
    assert!(recovered.contexts.contains_key(&old_e3));
    assert_eq!(
        recovered
            .contexts
            .get(&old_e3)
            .and_then(|context| context.get_dependency(DKG_FOLD_ATTESTATION_CONTEXT_KEY)),
        Some(&old_context)
    );
    Ok(())
}

#[path = "buffer_tests.rs"]
mod buffer_tests;

type Inputs = Arc<std::sync::Mutex<Vec<(String, u64)>>>;

/// Records the test events, requests and selections that reach one recipient, with their seq.
struct InputProbe {
    seen: Inputs,
}

impl Actor for InputProbe {
    type Context = actix::Context<Self>;
}

impl Handler<InterfoldEvent> for InputProbe {
    type Result = ();

    fn handle(&mut self, msg: InterfoldEvent, _: &mut Self::Context) {
        let label = match msg.get_data() {
            InterfoldEventData::E3Requested(_) => "requested".to_owned(),
            InterfoldEventData::CiphernodeSelected(_) => "selected".to_owned(),
            InterfoldEventData::TestEvent(data) => data.msg.clone(),
            _ => return,
        };
        self.seen.lock().unwrap().push((label, msg.seq()));
    }
}

/// Starts one recipient at the request and declares another that starts at the node's selection,
/// like a keyshare.
struct InputProbeExtension {
    at_request: Inputs,
    at_selection: Inputs,
}

#[async_trait]
impl E3Extension for InputProbeExtension {
    fn on_event(&self, ctx: &mut E3Context, event: &InterfoldEvent) {
        match event.get_data() {
            InterfoldEventData::E3Requested(_) => {
                let probe = InputProbe {
                    seen: self.at_request.clone(),
                };
                ctx.set_event_recipient("at_request", Some(probe.start().recipient()));
                ctx.set_event_recipient("at_selection", None);
            }
            InterfoldEventData::CiphernodeSelected(_) => {
                let probe = InputProbe {
                    seen: self.at_selection.clone(),
                };
                ctx.set_event_recipient("at_selection", Some(probe.start().recipient()));
            }
            _ => {}
        }
    }

    async fn hydrate(&self, _: &mut E3Context, _: &E3ContextSnapshot) -> Result<()> {
        Ok(())
    }
}

fn peer_event(label: &str, e3_id: &E3id, seq: u64) -> InterfoldEvent {
    InterfoldEvent::<Unsequenced>::test_event(label)
        .e3_id(e3_id.clone())
        .seq(seq)
        .build()
        .with_source(EventSource::Net)
}

#[actix::test]
async fn peer_events_before_the_request_reach_its_recipients_after_it() -> Result<()> {
    let e3_id = E3id::new("40", 31337);
    let (at_request, at_selection) = (Inputs::default(), Inputs::default());
    let store = DataStore::from_in_mem(&InMemStore::new(false).start());
    let bus = test_bus();
    let router = E3Router::builder(&bus, store)
        .with(Box::new(InputProbeExtension {
            at_request: at_request.clone(),
            at_selection: at_selection.clone(),
        }))
        .build()
        .await?;

    // The chain reader lags: two peer events arrive before the node sees the request.
    router.send(peer_event("early-a", &e3_id, 5)).await?;
    router.send(peer_event("early-b", &e3_id, 6)).await?;
    send_in_order(
        &router,
        vec![(
            E3Requested {
                e3_id: e3_id.clone(),
                ..Default::default()
            }
            .into(),
            7,
        )],
    )
    .await?;
    router.send(peer_event("live", &e3_id, 8)).await?;
    send_in_order(
        &router,
        vec![(
            CiphernodeSelected {
                e3_id: e3_id.clone(),
                ..Default::default()
            }
            .into(),
            9,
        )],
    )
    .await?;
    bus.flush_event_pipeline().await?;
    actix::clock::sleep(Duration::from_millis(100)).await;

    // Each held event arrives once, after the request, in arrival order, and before later events.
    // The recipient that starts at the selection gets them from the deferred buffer.
    let expected = [
        ("requested", 7),
        ("early-a", 5),
        ("early-b", 6),
        ("live", 8),
        ("selected", 9),
    ]
    .map(|(label, seq)| (label.to_owned(), seq))
    .to_vec();
    assert_eq!(*at_request.lock().unwrap(), expected);
    assert_eq!(*at_selection.lock().unwrap(), expected);
    Ok(())
}

type EffectFlags = Arc<std::sync::Mutex<Vec<(E3id, bool)>>>;

/// Records whether effects run each time a context's extensions see an event.
struct EffectsFlagExtension {
    flags: EffectFlags,
}

#[async_trait]
impl E3Extension for EffectsFlagExtension {
    fn on_event(&self, ctx: &mut E3Context, _: &InterfoldEvent) {
        self.flags
            .lock()
            .unwrap()
            .push((ctx.e3_id.clone(), ctx.effects_enabled()));
    }

    async fn hydrate(&self, _: &mut E3Context, _: &E3ContextSnapshot) -> Result<()> {
        Ok(())
    }
}

#[actix::test]
async fn contexts_tell_extensions_whether_effects_run() -> Result<()> {
    let (replayed, live) = (E3id::new("41", 31337), E3id::new("42", 31337));
    let flags = EffectFlags::default();
    let store = DataStore::from_in_mem(&InMemStore::new(false).start());
    let bus = test_bus();
    let router = E3Router::builder(&bus, store)
        .with(Box::new(EffectsFlagExtension {
            flags: flags.clone(),
        }))
        .build()
        .await?;

    send_in_order(
        &router,
        vec![
            // Startup replay creates this context.
            (
                E3Requested {
                    e3_id: replayed.clone(),
                    ..Default::default()
                }
                .into(),
                1,
            ),
            (EffectsEnabled::new().into(), 2),
            (
                InterfoldEventData::TestEvent(
                    TestEvent::new("after", 0).with_e3_id(replayed.clone()),
                ),
                3,
            ),
            (
                E3Requested {
                    e3_id: live.clone(),
                    ..Default::default()
                }
                .into(),
                4,
            ),
        ],
    )
    .await?;

    assert_eq!(
        *flags.lock().unwrap(),
        vec![(replayed.clone(), false), (replayed, true), (live, true)]
    );
    Ok(())
}
