// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

use crate::{
    DkgTimingReader, ThresholdKeyshare, ThresholdKeyshareParams, ThresholdKeyshareRecoveryPayloads,
    ThresholdKeyshareRecoveryState, ThresholdKeyshareRepositoryFactory, ThresholdKeyshareState,
    THRESHOLD_KEYSHARE_RECOVERY_SCHEMA_VERSION,
};
use actix::Actor;
use alloy::primitives::Address;
use alloy::signers::local::PrivateKeySigner;
use anyhow::{anyhow, ensure, Context, Result};
use async_trait::async_trait;
use e3_crypto::Cipher;
use e3_data::{AutoPersist, RepositoriesFactory};
use e3_events::{prelude::*, BusHandle, EType, InterfoldEvent, InterfoldEventData, TypedEvent};
use e3_request::{
    E3Context, E3ContextSnapshot, E3Extension, E3LifecycleRepositoryFactory, META_KEY,
};

use crate::KeyshareState;
use std::{collections::HashMap, sync::Arc};

pub struct ThresholdKeyshareExtension {
    runtime: Option<e3_zk_prover::synchronized::fixed_set::DecryptionRuntime>,
    bus: BusHandle,
    cipher: Arc<Cipher>,
    address: String,
    interfold_addresses: HashMap<u64, Address>,
    dkg_timing_reader: DkgTimingReader,
    signer: PrivateKeySigner,
    canonical_keys: crate::canonical_key::CanonicalPublicKeys,
    c4_history: Option<actix::Recipient<e3_events::EventStoreQueryBy<e3_events::SeqAgg>>>,
}

impl ThresholdKeyshareExtension {
    pub fn create(
        bus: &BusHandle,
        cipher: &Arc<Cipher>,
        address: &str,
        interfold_addresses: HashMap<u64, Address>,
        dkg_timing_reader: DkgTimingReader,
        signer: PrivateKeySigner,
        canonical_keys: crate::canonical_key::CanonicalPublicKeys,
    ) -> Box<Self> {
        Box::new(Self {
            runtime: None,
            c4_history: None,
            bus: bus.clone(),
            cipher: cipher.to_owned(),
            address: address.to_owned(),
            interfold_addresses,
            dkg_timing_reader,
            signer,
            canonical_keys,
        })
    }

    pub fn with_c4_history(
        mut self: Box<Self>,
        history: actix::Recipient<e3_events::EventStoreQueryBy<e3_events::SeqAgg>>,
    ) -> Box<Self> {
        self.c4_history = Some(history);
        self
    }

    pub fn with_decryption_runtime(
        mut self: Box<Self>,
        runtime: e3_zk_prover::synchronized::fixed_set::DecryptionRuntime,
    ) -> Box<Self> {
        self.runtime = Some(runtime);
        self
    }
}

const ERROR_KEYSHARE_META_MISSING: &str =
    "Could not create ThresholdKeyshare because the meta instance it depends on was not set on the context.";

#[async_trait]
impl E3Extension for ThresholdKeyshareExtension {
    fn on_event(&self, ctx: &mut E3Context, evt: &InterfoldEvent) {
        // if this is NOT a CiphernodeSelected event then ignore
        let InterfoldEventData::CiphernodeSelected(data) = evt.get_data() else {
            return;
        };

        if ctx.get_event_recipient("threshold_keyshare").is_some() {
            return;
        }

        let e3_id = data.clone().e3_id;
        let Some(interfold_address) = self.interfold_addresses.get(&e3_id.chain_id()).copied()
        else {
            self.bus.err(
                EType::KeyGeneration,
                anyhow!(
                    "Interfold address not configured for chain {}",
                    e3_id.chain_id()
                ),
            );
            return;
        };
        let party_id = data.clone().party_id;
        let Some(meta) = ctx.get_dependency(META_KEY) else {
            self.bus
                .err(EType::KeyGeneration, anyhow!(ERROR_KEYSHARE_META_MISSING));
            return;
        };
        if let Err(error) = meta.share_enc_preset() {
            self.bus.err(EType::KeyGeneration, error);
            return;
        }
        let lbfv_initial = if e3_fhe_params::supports_lbfv(data.params_profile.threshold_preset()) {
            match crate::LbfvGenerationStateV1::from_selection(
                data,
                interfold_address,
                self.signer.address(),
                e3_ciphernode_config::current_node_release().protocol_version,
            ) {
                Ok(state) => Some(state),
                Err(error) => {
                    self.bus.err(EType::KeyGeneration, error);
                    return;
                }
            }
        } else {
            None
        };
        let repo = ctx.repositories().threshold_keyshare(&e3_id);
        let container = repo.send(Some(ThresholdKeyshareState::new(
            e3_id.clone(),
            party_id,
            KeyshareState::Init,
            meta.threshold_m as u64,
            meta.threshold_n as u64,
            meta.params.clone(),
            self.address.clone(),
        )));
        let recovery = ctx
            .repositories()
            .threshold_keyshare_recovery(&e3_id)
            .send(Some(ThresholdKeyshareRecoveryState {
                ciphernode_selected: Some(TypedEvent::new(data.clone(), evt.get_ctx().clone())),
                last_ec: Some(evt.get_ctx().clone()),
                ..Default::default()
            }));
        let lbfv_repo = ctx
            .repositories()
            .threshold_keyshare_lbfv_generation(&e3_id);
        let lbfv_generation = lbfv_repo.send(lbfv_initial);
        let recovery_payloads = ThresholdKeyshareRecoveryPayloads::new(
            ctx.repositories()
                .threshold_keyshare_recovery_payloads(&e3_id),
        );

        // New container with None
        ctx.set_event_recipient(
            "threshold_keyshare",
            Some(
                ThresholdKeyshare::new(ThresholdKeyshareParams {
                    bus: self.bus.clone(),
                    cipher: self.cipher.clone(),
                    state: container,
                    params_profile: meta.params_profile,
                    interfold_address,
                    recovery,
                    lbfv_generation,
                    recovery_payloads,
                    bfv_key: ctx.repositories().threshold_keyshare_bfv_key(&e3_id),
                    dkg_timing_reader: self.dkg_timing_reader.clone(),
                    signer: self.signer.clone(),
                    // Replay of a selection that the restored context lacks starts the keyshare
                    // before `EffectsEnabled`; it then waits like a restored keyshare.
                    effects_enabled: ctx.effects_enabled(),
                })
                .with_canonical_keys(self.canonical_keys.clone())
                .with_c4_history(self.c4_history.clone())
                .with_decryption_runtime(self.runtime.clone())
                .start()
                .into(),
            ),
        );
    }

    async fn hydrate(&self, ctx: &mut E3Context, snapshot: &E3ContextSnapshot) -> Result<()> {
        // No keyshare on the snapshot -> bail
        if !snapshot.contains("threshold_keyshare") {
            return Ok(());
        };
        // Get the saved state as a persistable
        let state = ctx
            .repositories()
            .threshold_keyshare(&snapshot.e3_id)
            .load()
            .await?;

        // No Snapshot returned from the state -> bail
        if !state.has() {
            return Ok(());
        };
        let recovery = ctx
            .repositories()
            .threshold_keyshare_recovery(&snapshot.e3_id)
            .load()
            .await?;
        ensure!(
            recovery.has(),
            "threshold-keyshare for E3 {} has no restart recovery record",
            snapshot.e3_id
        );
        let lbfv_generation = ctx
            .repositories()
            .threshold_keyshare_lbfv_generation(&snapshot.e3_id)
            .load()
            .await?;
        ensure!(
            recovery.get().is_some_and(|value| {
                value.schema_version == THRESHOLD_KEYSHARE_RECOVERY_SCHEMA_VERSION
            }),
            "unsupported threshold-keyshare recovery schema for E3 {}",
            snapshot.e3_id
        );
        let recovery_value = recovery
            .get()
            .context("threshold-keyshare recovery record disappeared during hydration")?;
        let recovery_payloads = ThresholdKeyshareRecoveryPayloads::load(
            ctx.repositories()
                .threshold_keyshare_recovery_payloads(&snapshot.e3_id),
            &recovery_value,
        )
        .await?;

        // Validate the persisted profile before starting the DKG actor.
        let Some(meta) = ctx.get_dependency(META_KEY) else {
            return Err(anyhow!(ERROR_KEYSHARE_META_MISSING));
        };
        meta.share_enc_preset()?;
        if e3_fhe_params::supports_lbfv(meta.params_profile.threshold_preset()) {
            let lbfv_state = lbfv_generation.get().ok_or_else(|| {
                anyhow!(
                    "l-BFV threshold-keyshare for E3 {} has no generation record",
                    snapshot.e3_id
                )
            })?;
            lbfv_state.validate_loaded()?;
            ensure!(
                lbfv_state.expected_signer()? == self.signer.address(),
                "persisted l-BFV party slot for E3 {} does not match the node signer",
                snapshot.e3_id
            );
        }
        let interfold_address = self
            .interfold_addresses
            .get(&snapshot.e3_id.chain_id())
            .copied()
            .ok_or_else(|| {
                anyhow!(
                    "Interfold address not configured for chain {}",
                    snapshot.e3_id.chain_id()
                )
            })?;

        // Construct from snapshot
        let mut actor = ThresholdKeyshare::new(ThresholdKeyshareParams {
            bus: self.bus.clone(),
            cipher: self.cipher.clone(),
            state,
            params_profile: meta.params_profile,
            interfold_address,
            recovery,
            lbfv_generation,
            recovery_payloads,
            bfv_key: ctx
                .repositories()
                .threshold_keyshare_bfv_key(&snapshot.e3_id),
            dkg_timing_reader: self.dkg_timing_reader.clone(),
            signer: self.signer.clone(),
            effects_enabled: false,
        })
        .with_canonical_keys(self.canonical_keys.clone())
        .with_c4_history(self.c4_history.clone())
        .with_decryption_runtime(self.runtime.clone());
        // The lifecycle projection is node-wide, outside the per-E3 context scope.
        if let Some(stage) = ctx
            .repositories()
            .store
            .base("")
            .repositories()
            .e3_lifecycle()
            .read()
            .await?
            .and_then(|stages| stages.get(&snapshot.e3_id).cloned())
        {
            actor.observe_canonical_stage(&snapshot.e3_id, &stage);
        }

        // send to context
        ctx.set_event_recipient("threshold_keyshare", Some(actor.start().into()));

        Ok(())
    }
}
