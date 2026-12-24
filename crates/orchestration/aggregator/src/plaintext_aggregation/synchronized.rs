// SPDX-License-Identifier: LGPL-3.0-only

//! Synchronized plaintext recipient. The journal is the durable input queue on every committee
//! node; cursor advancement follows verification, so a local verifier failure can retry.
use actix::prelude::*;
use anyhow::{ensure, Result};
use e3_data::{DataStore, DurableIntent};
use e3_events::{
    prelude::*, AggregationInputsReady, AggregationPhase, BusHandle, DecryptionshareCreated,
    E3Stage, E3id, EventSource, EventStoreQueryBy, InterfoldEvent, InterfoldEventData as Data,
    PlaintextAggregated, SeqAgg, SynchronizedDecryptionRelay,
};
use e3_request::canonical_key::{AttemptDelivery, CanonicalPublicKeys, SynchronizedDecryptionPlan};
use e3_task_pool::{scoped_task_group, TaskTimeouts};
use e3_utils::ArcBytes;
use e3_zk_prover::synchronized::fixed_set::{
    reconstruct, verify_contribution, verify_saved_result, DecryptionRuntime,
};
use std::{collections::BTreeMap, ops::RangeInclusive, time::Duration};

type VerifiedRows = BTreeMap<u64, (u64, DecryptionshareCreated)>;

#[derive(Clone, Default)]
struct PendingSets {
    rows: BTreeMap<u32, VerifiedRows>,
    evidence: BTreeMap<u32, AttemptDelivery>,
    relayed: std::collections::HashSet<e3_events::DecryptionVote>,
    relayed_proofs: std::collections::HashSet<e3_events::DecryptionVote>,
}

struct Collection {
    bus: BusHandle,
    journal: Recipient<EventStoreQueryBy<SeqAgg>>,
    checkpoints: DataStore,
    keys: CanonicalPublicKeys,
    runtime: DecryptionRuntime,
}

impl Collection {
    async fn admit(
        &self,
        plans: Vec<SynchronizedDecryptionPlan>,
        ct: ArcBytes,
        deadline: u64,
        range: RangeInclusive<u64>,
        mut pending: PendingSets,
    ) -> Result<(PendingSets, Option<u64>, Option<u32>)> {
        let initial = &plans[0];
        let masked = initial.designated_mask().is_some();
        let winner_slot = DurableIntent::<u32>::new(self.checkpoints.scope("winner-v2"));
        let mut winner = if masked {
            winner_slot.restore().await?
        } else {
            None
        };
        let mut retry = None;
        let mut pins = BTreeMap::new();
        for plan in &plans {
            let k = plan.attempt().number;
            let root = if masked {
                self.checkpoints.scope(format!("attempt-v2-{k}"))
            } else {
                self.checkpoints.clone()
            };
            for &owner in plan.designated() {
                let slot = DurableIntent::<u64>::new(root.scope(format!("verified-{owner}")));
                pins.insert((k, u64::from(owner)), (slot.restore().await?, slot));
            }
        }
        let group = scoped_task_group(&self.runtime.task_scope, initial.e3_id());
        let through = *range.end();
        let mut pages = crate::history::E3HistoryPages::new(&self.journal, initial.e3_id(), range);
        while let Some(page) = pages.next().await? {
            for event in page {
                let seq = event.seq();
                let (k, bundle, commitment) = match event.into_data() {
                    Data::DecryptionshareCreated(bundle) if !masked => (0, bundle, None),
                    Data::SynchronizedDecryptionMessage(message) if masked => {
                        let k = message.vote.attempt;
                        let Some(plan) = plans.get(k as usize) else {
                            continue;
                        };
                        let evidence = pending.evidence.entry(k).or_default();
                        if evidence.observe(plan, &message).is_err() {
                            continue;
                        }
                        let (Some(bundle), e3_events::DecryptionStatement::Commitment(hash)) =
                            (message.bundle, message.vote.statement)
                        else {
                            continue;
                        };
                        if bundle.party_id != u64::from(message.vote.party_id)
                            || evidence.committed(plan.designated_position(message.vote.party_id)?)
                                != Some(hash)
                        {
                            continue;
                        }
                        (k, *bundle, Some(hash))
                    }
                    _ => continue,
                };
                let Some((saved, slot)) = pins.get(&(k, bundle.party_id)) else {
                    continue;
                };
                // Reopen only previously verified rows of other attempts for peer repair.
                // Recheck the exact journal body; a pin alone never authorizes a relay.
                let repair_only = winner.is_some_and(|selected| selected != k);
                if repair_only && *saved != Some(seq) {
                    continue;
                }
                let rows = pending.rows.entry(k).or_default();
                if rows.contains_key(&bundle.party_id) || saved.is_some_and(|s| s != seq) {
                    continue;
                }
                let plan = &plans[k as usize];
                let (plan, keys, ct, prover) = (
                    plan.clone(),
                    self.keys.clone(),
                    ct.clone(),
                    self.runtime.prover.clone(),
                );
                let job = plan.e3_id().to_string();
                self.runtime
                    .open_deadline(plan.e3_id(), Some(deadline))
                    .await?;
                let verified = self
                    .runtime
                    .pool
                    .spawn_in_group(
                        group.clone(),
                        "verify designated C6".into(),
                        TaskTimeouts::default(),
                        move || {
                            plan.check_authorized(&keys, &ct)?;
                            if let Some(hash) = commitment {
                                let [signed] = bundle.signed_decryption_proofs.as_slice() else { return Ok(None); };
                                let proof = &signed.payload.proof;
                                let cfg = e3_zk_config::synchronized::Configs::for_profile(plan.profile(), plan.committee())?;
                                let Ok(row) = e3_zk_config::synchronized::public_signals::PublicSignals::decode(
                                    &cfg, proof.circuit, &proof.public_signals) else { return Ok(None); };
                                if row.decryption_share_commitment() != Some(hash) { return Ok(None); }
                            }
                            Ok::<_, anyhow::Error>(
                                verify_contribution(&prover, &plan, &bundle, &job)?
                                    .then_some(bundle),
                            )
                        },
                    )
                    .await?;
                match verified {
                    Ok(Some(bundle)) => {
                        slot.record(&seq).await?;
                        if let Some(hash) = commitment {
                            pending.evidence.entry(k).or_default().record_verified(
                                &plans[k as usize],
                                bundle.party_id.try_into()?,
                                hash,
                            )?;
                        }
                        rows.insert(bundle.party_id, (seq, bundle));
                        if winner.is_none()
                            && rows.len() == initial.designated().len()
                            && (!masked || pending.evidence[&k].complete(&plans[k as usize]))
                        {
                            if masked {
                                winner_slot.record(&k).await?;
                            }
                            winner = Some(k);
                        }
                    }
                    Ok(None) if repair_only => {
                        tracing::warn!(seq, "discarding invalid C6 repair body");
                    }
                    Ok(None) => {
                        ensure!(saved.is_none(), "previously verified C6 no longer verifies")
                    }
                    Err(error) if winner == Some(k) => {
                        // Finish rechecking the pinned rows in journal order. Processing a
                        // later conflict now would turn it into a pre-completion conflict.
                        return Err(error.context("rechecking the winning C6 batch"));
                    }
                    Err(error) => {
                        // Retry inconclusive bodies without blocking a corrected later candidate.
                        retry.get_or_insert(seq);
                        tracing::warn!(%error,seq,"local C6 verification incomplete");
                    }
                }
            }
        }
        ensure!(
            pages.reached_end(),
            "history ended before the observed contribution sequence"
        );
        self.runtime
            .open_deadline(initial.e3_id(), Some(deadline))
            .await?;
        if masked {
            let (_, ec) = self
                .keys
                .synchronized_opening(initial.e3_id())
                .ok_or_else(|| anyhow::anyhow!("synchronized ciphertext retired"))?;
            for plan in &plans {
                plan.check_authorized(&self.keys, &ct)?;
                let k = plan.attempt().number;
                let delivery = pending.evidence.entry(k).or_default();
                for (mut header, attach) in delivery.repairs() {
                    let sent = if attach {
                        &mut pending.relayed_proofs
                    } else {
                        &mut pending.relayed
                    };
                    if !sent.insert(header.vote.clone()) {
                        continue;
                    }
                    if attach {
                        let owner = u64::from(header.vote.party_id);
                        header.bundle = Some(Box::new(pending.rows[&k][&owner].1.clone()));
                    }
                    self.bus
                        .publish(SynchronizedDecryptionRelay(header), ec.clone())?;
                }
                delivery.checked_through = retry.map_or(through, |seq| seq - 1);
                self.keys
                    .record_synchronized_delivery(plan, delivery.clone());
            }
        }
        Ok((pending, retry, winner))
    }
}

pub struct FixedSetPlaintext {
    bus: BusHandle,
    id: E3id,
    keys: CanonicalPublicKeys,
    runtime: DecryptionRuntime,
    journal: Recipient<EventStoreQueryBy<SeqAgg>>,
    checkpoints: DataStore,
    active: bool,
    effects: bool,
    running: Option<SpawnHandle>,
    retry: Option<SpawnHandle>,
    failures: u32,
    ended: bool,
    published: bool,
    ready: bool,
    standby_waiting: bool,
    checked: u64,
    deadline: Option<u64>,
    rows: VerifiedRows,
    pending: PendingSets,
    winner: Option<u32>,
    scanned_attempts: usize,
}

impl FixedSetPlaintext {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        bus: BusHandle,
        id: E3id,
        keys: CanonicalPublicKeys,
        runtime: DecryptionRuntime,
        journal: Recipient<EventStoreQueryBy<SeqAgg>>,
        checkpoints: DataStore,
        active: bool,
        effects: bool,
    ) -> Self {
        Self {
            bus,
            id,
            keys,
            runtime,
            journal,
            checkpoints,
            active,
            effects,
            running: None,
            retry: None,
            failures: 0,
            ended: false,
            published: false,
            ready: false,
            standby_waiting: false,
            checked: 0,
            deadline: None,
            rows: BTreeMap::new(),
            pending: PendingSets::default(),
            winner: None,
            scanned_attempts: 0,
        }
    }

    fn drive(&mut self, ctx: &mut Context<Self>) -> Result<()> {
        if !self.effects
            || self.bus.is_shutting_down()
            || self.ended
            || self.running.is_some()
            || self.retry.is_some()
        {
            return Ok(());
        }
        let Some((first, through)) = self.keys.synchronized_candidates(&self.id) else {
            return Ok(());
        };
        let Some((ct, ec)) = self.keys.synchronized_opening(&self.id) else {
            return Ok(());
        };
        let Some(key) = self.keys.get(&self.id) else {
            return Ok(());
        };
        let plans = self
            .keys
            .synchronized_plans(&self.id, key.params_profile, &ct)?;
        let Some(plan) = plans.get(self.winner.unwrap_or(0) as usize).cloned() else {
            return Ok(());
        };
        if plans.len() != self.scanned_attempts {
            // A signed bundle can outrun the local confirmed registry log. Reconsider it
            // once its mask becomes authorized, without re-verifying pinned rows.
            self.checked = 0;
            self.scanned_attempts = plans.len();
        }
        let Some(deadline) = self.deadline else {
            let runtime = self.runtime.clone();
            let id = self.id.clone();
            self.running = Some(
                ctx.spawn(
                    async move { runtime.open_deadline(&id, None).await }
                        .into_actor(self)
                        .map(|result, actor, ctx| {
                            actor.running = None;
                            match result {
                                Ok(deadline) => {
                                    actor.deadline = Some(deadline);
                                    actor.wake(ctx);
                                }
                                Err(error) => actor.defer(ctx, error),
                            }
                        }),
                ),
            );
            return Ok(());
        };
        // The chain failure watch marks DecryptionTimeout. It starts from CiphertextReady,
        // independently of our role or readiness; promotion never creates another window.
        let pinned_count = plan.designated().len();
        let waiting = self.published || (self.standby_waiting && !self.active);
        if self.rows.len() < pinned_count || waiting {
            if self.checked >= through || (waiting && plan.designated_mask().is_none()) {
                return Ok(());
            }
            let range = first.max(self.checked + 1)..=through;
            let collection = Collection {
                bus: self.bus.clone(),
                journal: self.journal.clone(),
                keys: self.keys.clone(),
                checkpoints: self.checkpoints.clone(),
                runtime: self.runtime.clone(),
            };
            let pending = self.pending.clone();
            self.running = Some(
                ctx.spawn(
                    async move { collection.admit(plans, ct, deadline, range, pending).await }
                        .into_actor(self)
                        .map(move |result, actor, ctx| {
                            actor.running = None;
                            match result {
                                Ok((pending, retry, winner)) => {
                                    actor.winner = winner;
                                    if let Some(rows) = winner.and_then(|k| pending.rows.get(&k)) {
                                        // Keep the journal rows available for repair after
                                        // readiness, including on a demoted or standby node.
                                        actor.rows = rows.clone();
                                    }
                                    actor.pending = pending;
                                    actor.checked = retry.map_or(through, |seq| seq - 1);
                                    // A repair retry must neither block the winner nor spin
                                    // a waiting standby on an unavailable verifier.
                                    let can_finish = actor.rows.len() == pinned_count
                                        && !actor.published
                                        && (!actor.standby_waiting || actor.active);
                                    if retry.is_none() || can_finish {
                                        actor.failures = 0;
                                        actor.wake(ctx);
                                    } else {
                                        actor.back_off(ctx);
                                    }
                                }
                                Err(error) => actor.defer(ctx, error),
                            }
                        }),
                ),
            );
            return Ok(());
        }
        if !self.ready {
            self.bus.publish(
                AggregationInputsReady {
                    e3_id: self.id.clone(),
                    phase: AggregationPhase::Plaintext,
                },
                ec.clone(),
            )?;
            self.ready = true;
        }
        let owner = ctx.address().recipient::<StartNewBatch>();
        let start = self.started_slot();
        let output = DurableIntent::<PlaintextAggregated>::new(self.checkpoints.scope("result"));
        let (sequences, bundles): (Vec<_>, Vec<_>) = self.rows.values().cloned().unzip();
        let keys = self.keys.clone();
        let rt = self.runtime.clone();
        let group = scoped_task_group(&rt.task_scope, &self.id);
        let job = plan.e3_id().to_string();
        self.running = Some(
            ctx.spawn(
                async move {
                    rt.open_deadline(plan.e3_id(), Some(deadline)).await?;
                    plan.check_authorized(&keys, &ct)?;
                    if let Some(saved) = DurableIntent::<Vec<u64>>::new(start.clone())
                        .restore()
                        .await?
                    {
                        ensure!(
                            saved == sequences,
                            "recorded batch differs from admitted sequences"
                        );
                        // A previous insert may have succeeded without acknowledging its flush.
                        start.flush_sync().await?;
                    } else if !owner.send(StartNewBatch(sequences)).await?? {
                        return Ok(None);
                    }
                    let saved = output.restore().await?;
                    let current_plan = plan.clone();
                    let bytes = ct.clone();
                    let prover = rt.prover.clone();
                    let result = rt
                        .pool
                        .spawn_in_group(
                            group,
                            "synchronized reconstruction and final proof".into(),
                            TaskTimeouts::default(),
                            move || {
                                plan.check_authorized(&keys, &ct)?;
                                if let Some(saved) = saved {
                                    ensure!(
                                        verify_saved_result(
                                            &prover, &plan, &bundles, &saved, &job
                                        )?,
                                        "saved proof differs from admitted batch"
                                    );
                                    Ok(saved)
                                } else {
                                    reconstruct(&prover, &plan, &ct, &bundles, &job)
                                }
                            },
                        )
                        .await??;
                    output.record(&result).await?;
                    rt.open_deadline(current_plan.e3_id(), Some(deadline))
                        .await?;
                    Ok::<_, anyhow::Error>(Some((current_plan, bytes, result)))
                }
                .into_actor(self)
                .map(move |result, actor, ctx| {
                    actor.running = None;
                    match result {
                        Ok(Some((plan, ct, intent))) => {
                            if actor.bus.is_shutting_down() {
                                return;
                            }
                            let result = plan
                                .check_authorized(&actor.keys, &ct)
                                .and_then(|_| actor.bus.publish(intent, ec));
                            match result {
                                Ok(()) => {
                                    actor.published = true;
                                    actor.wake(ctx);
                                }
                                Err(error) => actor.defer(ctx, error),
                            }
                        }
                        Ok(None) if actor.active => actor.wake(ctx),
                        Ok(None) => {
                            actor.standby_waiting = true;
                            actor.wake(ctx);
                        }
                        Err(error) => actor.defer(ctx, error),
                    }
                }),
            ),
        );
        Ok(())
    }

    fn wake(&mut self, ctx: &mut Context<Self>) {
        if let Err(error) = self.drive(ctx) {
            self.defer(ctx, error);
        }
    }

    fn started_slot(&self) -> DataStore {
        self.checkpoints.scope("started")
    }

    fn defer(&mut self, ctx: &mut Context<Self>, error: anyhow::Error) {
        tracing::warn!(e3_id=%self.id, %error, "synchronized collection deferred");
        self.back_off(ctx);
    }

    fn back_off(&mut self, ctx: &mut Context<Self>) {
        self.failures = self.failures.saturating_add(1);
        let delay = e3_utils::backoff_delay(
            Duration::from_secs(2),
            self.failures,
            Duration::from_secs(60),
        );
        self.retry = Some(ctx.run_later(delay, |actor, ctx| {
            actor.retry = None;
            actor.wake(ctx);
        }));
    }

    fn retire(&mut self, ctx: &mut Context<Self>) {
        self.ended = true;
        if let Some(handle) = self.running.take() {
            ctx.cancel_future(handle);
        }
        let store = self.checkpoints.clone();
        ctx.wait(
            async move {
                // Include the slash: similarly named sibling scopes are not part of this E3.
                for key in store
                    .keys_with_prefix(store.scope("").scope_bytes().to_vec())
                    .await?
                {
                    store.base(key).remove_sync().await?;
                }
                Ok::<_, anyhow::Error>(())
            }
            .into_actor(self)
            .map(|result, actor, ctx| match result {
                Ok(()) => ctx.stop(),
                Err(error) => {
                    tracing::warn!(%error, e3_id=%actor.id, "retrying terminal plaintext cleanup");
                    ctx.run_later(Duration::from_secs(2), Self::retire);
                }
            }),
        );
    }
}

#[derive(Message)]
#[rtype(result = "Result<bool>")]
struct StartNewBatch(Vec<u64>);

impl Handler<StartNewBatch> for FixedSetPlaintext {
    type Result = AtomicResponse<Self, Result<bool>>;

    fn handle(&mut self, batch: StartNewBatch, _: &mut Context<Self>) -> Self::Result {
        if !self.active || self.ended || self.bus.is_shutting_down() {
            return AtomicResponse::new(Box::pin(actix::fut::ready(Ok(false))));
        }
        // Only the first checkpoint write excludes role changes; RPC and proving stay interruptible.
        let slot = DurableIntent::new(self.started_slot());
        AtomicResponse::new(Box::pin(
            async move {
                slot.record(&batch.0).await?;
                Ok(true)
            }
            .into_actor(self),
        ))
    }
}

impl Actor for FixedSetPlaintext {
    type Context = Context<Self>;
    fn started(&mut self, ctx: &mut Context<Self>) {
        if self.effects {
            self.wake(ctx);
            ctx.run_interval(Duration::from_secs(10), Self::wake);
        }
    }
}

impl Handler<InterfoldEvent> for FixedSetPlaintext {
    type Result = ();
    fn handle(&mut self, event: InterfoldEvent, ctx: &mut Context<Self>) {
        if event.get_e3_id().is_some_and(|id| id != self.id) {
            return;
        }
        match event.get_data() {
            Data::EffectsEnabled(_) if event.source() == EventSource::Local => {
                if !self.effects {
                    self.effects = true;
                    ctx.run_interval(Duration::from_secs(10), Self::wake);
                }
            }
            Data::AggregatorChanged(role)
                if event.source() == EventSource::Local && role.e3_id == self.id =>
            {
                self.active = role.is_aggregator;
                if self.active {
                    self.standby_waiting = false;
                }
            }
            Data::DecryptionshareCreated(b) if b.e3_id == self.id => (),
            Data::SynchronizedDecryptionMessage(_) | Data::EvmLogObserved(_) => (),
            // The router also delivers finalized failure directly as a Local stage before replay.
            Data::E3StageChanged(stage)
                if (event.source() == EventSource::Evm && stage.new_stage.is_terminal())
                    || (event.source() == EventSource::Local
                        && stage.new_stage == E3Stage::Failed) =>
            {
                self.retire(ctx);
                return;
            }
            Data::E3RequestComplete(_) if event.source() != EventSource::Net => {
                self.retire(ctx);
                return;
            }
            Data::E3Failed(_) if event.source() == EventSource::Evm => {
                self.retire(ctx);
                return;
            }
            Data::E3Failed(_) | Data::Shutdown(_) if event.source() != EventSource::Net => {
                ctx.stop();
                return;
            }
            Data::CiphertextOutputPublished(_) | Data::E3StageChanged(_) => (),
            _ => return,
        }
        self.wake(ctx);
    }
}

#[cfg(test)]
#[path = "tests/synchronized_role.rs"]
mod role_tests;
