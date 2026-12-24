// SPDX-License-Identifier: LGPL-3.0-only

use super::*;
use crate::synchronized::{ContributionStore, ContributionWorker, LocalContribution};
use e3_events::{DecryptionStatement, DecryptionshareCreated, ProofPayload};
use e3_request::canonical_key::SynchronizedDecryptionPlan;
use e3_zk_prover::synchronized::fixed_set::DecryptionRuntime;

impl ThresholdKeyshare {
    fn observed_authorization(&self, attempt: u32) -> bool {
        if attempt == 0 {
            self.live_opening
        } else {
            self.live_attempt == Some(attempt)
        }
    }

    pub(in crate::actors::threshold_keyshare) fn observe_contribution_opening(
        &mut self,
        id: &E3id,
        ec: &EventContext<Sequenced>,
    ) {
        if self.effects_enabled
            && self.state.get().is_some_and(|state| state.e3_id == *id)
            && self.canonical_keys.first_live_opening(id).as_ref() == Some(ec)
        {
            self.live_opening = true;
        }
    }
    pub(in crate::actors::threshold_keyshare) fn drive_contribution(
        &mut self,
        ctx: &mut actix::Context<Self>,
    ) -> Result<()> {
        if self.params_profile.protocol() != e3_fhe_params::BfvDecryptionProtocol::Synchronized
            || !self.params_profile.admission_enabled()
        {
            return Ok(());
        }
        self.drive_contribution_definition(ctx)
    }

    pub(in crate::actors::threshold_keyshare) fn drive_contribution_definition(
        &mut self,
        ctx: &mut actix::Context<Self>,
    ) -> Result<()> {
        if !self.effects_enabled || self.ended || self.bus.is_shutting_down() {
            return Ok(());
        }
        let state = self.state.try_get()?;
        let KeyshareState::ReadyForDecryption(ready) = state.state else {
            return Ok(());
        };
        let keys = self.canonical_keys.clone();
        let Some((ct, ec)) = keys.synchronized_opening(&state.e3_id) else {
            return Ok(());
        };
        let plans = keys.synchronized_plans(&state.e3_id, self.params_profile, &ct)?;
        let Some(latest) = plans.last() else {
            return Ok(());
        };
        let owner = u32::try_from(state.party_id)?;
        if latest.roster_position(owner).is_err()
            || plans.iter().any(|plan| {
                keys.synchronized_delivery(plan)
                    .is_some_and(|d| d.complete(plan))
            })
        {
            return Ok(());
        }
        if self.synchronized_setup.is_none() {
            return Ok(());
        }
        let runtime = self
            .decryption_runtime
            .clone()
            .context("missing synchronized worker")?;
        let signer = self.signer.clone();
        if latest.designated_mask().is_some() {
            if !self.pending.delivery_waiting {
                self.pending.delivery_waiting = true;
                let checked = keys.watch_synchronized_delivery(latest, owner);
                ctx.spawn(checked.into_actor(self).map(|updated, actor, ctx| {
                    actor.pending.delivery_waiting = false;
                    if updated {
                        if let Err(error) = actor.drive_contribution_definition(ctx) {
                            tracing::warn!(%error, "synchronized contribution deferred after collector progress");
                        }
                    }
                }));
            }
            if self.ready_running.is_none() {
                self.drive_ready(ctx, latest, owner, &runtime)?;
            }
        }
        if self.contribution_running.is_some() {
            self.contribution_pending = true;
            return Ok(());
        }
        let newest = latest.attempt().number;
        let Some(plan) = plans.into_iter().rev().find(|p| {
            let k = p.attempt().number;
            p.designated().contains(&owner)
                && !self.contribution_delivered.contains(&k)
                && (!self.missing_allocations.contains(&k)
                    || (k == newest && self.observed_authorization(k)))
                && (!self.commitments_sent.contains(&k)
                    || keys
                        .synchronized_delivery(p)
                        .is_some_and(|d| d.commitments_complete(p)))
        }) else {
            return Ok(());
        };
        let attempt = plan.attempt().number;
        let intent = self
            .synchronized_setup
            .as_ref()
            .context("missing local setup")?;
        let store = ContributionStore::for_definition(
            &self.recovery_payloads.repositories(),
            plan.clone(),
            &intent.confirmed_setup(self.interfold_address, &keys, &self.cipher)?,
            signer.address(),
            &self.cipher,
        )?;
        let first = newest == attempt && self.observed_authorization(attempt);
        let reservation = self.live_reservation.clone();
        let bus = self.bus.clone();
        self.contribution_running = Some(
            ctx.spawn(
                async move {
                    let deadline = runtime.open_deadline(&state.e3_id, None).await?;
                    let current = || -> Result<()> {
                        anyhow::ensure!(!bus.is_shutting_down(), "node is stopping");
                        plan.check_authorized(&keys, &ct)
                    };
                    current()?;
                    if !store.has_allocation().await? {
                        if !first {
                            // A timer may see a projected attempt before its live mailbox delivery.
                            return Ok((plan, ct, None, false, ec));
                        }
                        plan.check_current(&keys, &ct)?;
                        reservation
                            .reserve_if_authorized(&store, &keys, true)
                            .await?;
                    }
                    let worker = ContributionWorker {
                        pool: runtime.pool.clone(),
                        task_scope: runtime.task_scope.clone(),
                        prover: runtime.prover.clone(),
                    };
                    let result = worker
                        .run_fenced(
                            &store,
                            &keys,
                            &ct,
                            &ready.sk_poly_sum,
                            Some((&runtime, deadline)),
                        )
                        .await?;
                    runtime.open_deadline(plan.e3_id(), Some(deadline)).await?;
                    current()?;
                    let bundle = match result {
                        LocalContribution::Commitment => None,
                        LocalContribution::Signed(bundle) => Some(bundle),
                        LocalContribution::ReadyToSign { share, proof } => {
                            let signed = SignedProofPayload::sign(
                                ProofPayload {
                                    e3_id: state.e3_id.clone(),
                                    proof_type: ProofType::C6ThresholdShareDecryption,
                                    proof,
                                },
                                &signer,
                            )?;
                            let bundle = DecryptionshareCreated {
                                e3_id: state.e3_id,
                                party_id: state.party_id,
                                node: signer.address().to_string(),
                                decryption_share: vec![share],
                                signed_decryption_proofs: vec![signed],
                            };
                            store.record_signed(&bundle).await?;
                            Some(bundle)
                        }
                    };
                    let released = bundle.is_some();
                    let publication: InterfoldEventData = if plan.designated_mask().is_some() {
                        let mut message = store.signed_commitment(&signer).await?;
                        message.bundle = bundle.map(Box::new);
                        message.into()
                    } else {
                        bundle.context("missing fixed-set proof")?.into()
                    };
                    runtime.open_deadline(plan.e3_id(), Some(deadline)).await?;
                    current()?;
                    Ok::<_, anyhow::Error>((plan, ct, Some(publication), released, ec))
                }
                .into_actor(self)
                .map(|result, actor, ctx| {
                    actor.contribution_running = None;
                    let pending = std::mem::take(&mut actor.contribution_pending);
                    if actor.ended || !actor.effects_enabled || actor.bus.is_shutting_down() {
                        return;
                    }
                    let result = result.and_then(|(plan, ct, publication, released, ec)| {
                        plan.check_authorized(&actor.canonical_keys, &ct)?;
                        let Some(publication) = publication else {
                            actor.missing_allocations.insert(plan.attempt().number);
                            // The live cause or another attempt may have arrived during I/O.
                            // Also give older saved allocations a chance to finish.
                            return actor.drive_contribution_definition(ctx);
                        };
                        actor.bus.publish(publication, ec)?;
                        if released {
                            actor.contribution_delivered.insert(plan.attempt().number);
                        } else {
                            actor.commitments_sent.insert(plan.attempt().number);
                        }
                        if pending {
                            return actor.drive_contribution_definition(ctx);
                        }
                        Ok(())
                    });
                    if let Err(error) = result {
                        tracing::warn!(%error, "retaining synchronized contribution for redrive");
                    }
                }),
            ),
        );
        Ok(())
    }

    fn drive_ready(
        &mut self,
        ctx: &mut actix::Context<Self>,
        plan: &SynchronizedDecryptionPlan,
        owner: u32,
        runtime: &DecryptionRuntime,
    ) -> Result<()> {
        let Some((_, timing, _)) = self.canonical_keys.synchronized_failover(plan) else {
            return Ok(());
        };
        let keys = self.canonical_keys.clone();
        let plan = plan.clone();
        let runtime = runtime.clone();
        self.ready_running = Some(
            ctx.spawn(
                async move {
                    let (deadline, now) = (runtime.timing)(plan.e3_id().clone()).await?;
                    anyhow::ensure!(
                        deadline == timing.deadline && now <= deadline,
                        "expired or changed decryption window"
                    );
                    Ok::<_, anyhow::Error>((plan, now))
                }
                .into_actor(self)
                .map(move |result, actor, _| {
                    actor.ready_running = None;
                    if actor.ended || !actor.effects_enabled || actor.bus.is_shutting_down() {
                        return;
                    }
                    let result = result.and_then(|(plan, now)| {
                        let Some((ct, ec)) = keys.synchronized_opening(plan.e3_id()) else {
                            return Ok(());
                        };
                        plan.check_current(&keys, &ct)?;
                        let Some((delivery, timing, active)) = keys.synchronized_failover(&plan)
                        else {
                            return Ok(());
                        };
                        let Some(ready) = delivery.ready(&plan, timing, now, active) else {
                            return Ok(());
                        };
                        let bit = 1u64 << plan.roster_position(owner)?;
                        let vote = plan.vote(owner, DecryptionStatement::Ready(ready));
                        if active & plan.attempt().eligible & !ready.removed & bit != 0
                            && actor.last_ready.as_ref() != Some(&vote)
                        {
                            let setup = actor
                                .synchronized_setup
                                .as_ref()
                                .context("missing local setup")?
                                .confirmed_setup(actor.interfold_address, &keys, &actor.cipher)?;
                            anyhow::ensure!(
                                setup.recipient() == owner
                                    && plan.roster_signer(owner)? == actor.signer.address(),
                                "wrong local READY signer"
                            );
                            let message = vote.clone().sign(
                                plan.authority().context.registry,
                                plan.scope(),
                                &actor.signer,
                            )?;
                            actor.bus.publish(message, ec.clone())?;
                            actor.last_ready = Some(vote);
                        }
                        if let Some(intent) =
                            delivery.certificate(&plan, timing, now, active, owner)
                        {
                            if actor.last_advance.as_ref() != Some(&intent) {
                                actor.bus.publish(intent.clone(), ec)?;
                                actor.last_advance = Some(intent);
                            }
                        }
                        Ok(())
                    });
                    if let Err(error) = result {
                        tracing::warn!(%error, "synchronized advance deferred");
                    }
                }),
            ),
        );
        Ok(())
    }
}
