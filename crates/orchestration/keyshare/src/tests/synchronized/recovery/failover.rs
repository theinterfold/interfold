// SPDX-License-Identifier: LGPL-3.0-only

//! The spare can vote, but cannot allocate until the production decoder and projection
//! have processed the mined successor.
use super::*;
use e3_events::{DecryptionStatement, DeliveryPhase};
use e3_evm::CiphernodeRegistrySolWriter;
use e3_request::canonical_key::SynchronizedDecryptionPlan;

async fn caught_up(keys: &CanonicalPublicKeys, plan: &SynchronizedDecryptionPlan) -> Result<()> {
    actix::clock::timeout(Duration::from_secs(30), async {
        while keys.synchronized_failover(plan).is_none() {
            actix::clock::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .context("standby did not finish checking the journal")
}

async fn commitments(
    local: &mut [Contributor],
    plan: &SynchronizedDecryptionPlan,
    bus: &BusHandle,
) -> Result<BTreeMap<u64, SynchronizedDecryptionMessage>> {
    let mut headers = BTreeMap::new();
    for member in local {
        let header = member.message().await?;
        plan.authenticate_vote(&header)?;
        ensure!(matches!(
            header.vote.statement,
            DecryptionStatement::Commitment(_)
        ));
        let received = bus.wait_for(EventType::SynchronizedDecryptionMessage);
        bus.publish_from_remote(
            header.clone(),
            10 + u128::from(member.owner),
            None,
            EventSource::Net,
        )?;
        received.await?;
        headers.insert(member.owner, header);
    }
    Ok(headers)
}

pub(super) async fn advance(
    chain: &Chain,
    registry: Address,
    keys: &CanonicalPublicKeys,
    bus: &BusHandle,
    id: &E3id,
    proposer: &PrivateKeySigner,
    members: &mut Vec<Contributor>,
) -> Result<BTreeMap<u64, SynchronizedDecryptionMessage>> {
    let profile = keys.get(id).context("missing key")?.params_profile;
    let (ct, _) = keys.synchronized_opening(id).context("missing opening")?;
    let current = || {
        keys.synchronized_decryption_definition(id, profile, std::slice::from_ref(&ct))?
            .context("missing plan")
    };
    let parent = current()?;
    let count = parent.designated().len();
    let present = count - if chain.proof_timeout { 3 } else { 1 };
    ensure!(
        parent.attempt().number == 0
            && parent
                .designated_position(members[present].owner as u32)
                .is_err()
    );
    // Five missing owners leave only nine possible signers. Inspect timeout on a
    // snapshot before letting the delayed commitments through on the original chain.
    let mut previous = commitments(&mut members[..count - 5], &parent, bus).await?;
    caught_up(keys, &parent).await?;
    let (delivery, timing, active) = keys.synchronized_failover(&parent).unwrap();
    let cutoff = timing.opened_at + timing.commitment_window + 1;
    ensure!(delivery.ready(&parent, timing, cutoff, active).is_none());
    let snapshot = chain.provider.anvil_snapshot().await?;
    chain
        .provider
        .anvil_set_next_block_timestamp(timing.deadline + 1)
        .await?;
    chain.provider.evm_mine(None).await?;
    let timeout = Checkpoint::new(chain.controller, &chain.provider)
        .failureCondition(id.clone().try_into()?)
        .call()
        .await?;
    ensure!(
        timeout.expired
            && FailureReason::try_from(timeout.reason)? == FailureReason::DecryptionTimeout
    );
    ensure!(chain.provider.anvil_revert(snapshot).await?);
    previous.extend(commitments(&mut members[count - 5..present], &parent, bus).await?);

    let writer = e3_evm::EthProvider::new(
        ProviderBuilder::new()
            .wallet(proposer.clone())
            .connect_http(chain.anvil.endpoint_url()),
    )
    .await?;
    let mut removed = parent.attempt().designated & !((1 << present) - 1);
    let mut at = cutoff;
    for phase in [DeliveryPhase::Commitment, DeliveryPhase::Proof] {
        let parent = current()?;
        caught_up(keys, &parent).await?;
        chain.provider.anvil_set_next_block_timestamp(at).await?;
        chain.provider.evm_mine(None).await?;
        let mut votes = Vec::new();
        for member in &mut members[..count] {
            let message = member.message().await?;
            parent.authenticate_vote(&message)?;
            ensure!(
                matches!(message.vote.statement, DecryptionStatement::Ready(r)
                if r.removed == removed && r.phase == phase)
            );
            votes.push(message);
        }
        for vote in votes {
            bus.publish_from_remote(vote, 40, None, EventSource::Net)?;
        }
        bus.flush_event_pipeline().await?;
        caught_up(keys, &parent).await?;
        let intent = members[0].bus.wait_for(EventType::SynchronizedAdvanceReady);
        members[0].actor.send(DriveDefinition).await??;
        let InterfoldEventData::SynchronizedAdvanceReady(intent) =
            actix::clock::timeout(Duration::from_secs(10), intent)
                .await??
                .into_data()
        else {
            unreachable!()
        };
        let receipt = CiphernodeRegistrySolWriter::advance_decryption_definition(
            writer.clone(),
            keys,
            &intent,
        )
        .await?
        .context("expected a mined replacement")?;
        ensure!(
            receipt.status() && current()? == parent,
            "receipt granted authority"
        );
        ensure!(CiphernodeRegistrySolWriter::advance_decryption_definition(
            writer.clone(),
            keys,
            &intent
        )
        .await?
        .is_none());
        let events = chain.decode(&receipt, registry).await?;
        ensure!(events.len() == 1);
        for event in events {
            bus.naked_dispatch(event)?;
        }
        bus.flush_event_pipeline().await?;
        let next = current()?;
        ensure!(
            next.attempt().number == parent.attempt().number + 1
                && next.attempt().designated == intent.designated
        );
        ensure!(parent.check_current(keys, &ct).is_err());
        parent.check_authorized(keys, &ct)?;
        ensure!(!keys.take_first_reservation(&parent, parent.designated()[count - 1]));
        ensure!(next
            .designated()
            .iter()
            .copied()
            .eq(members[..count].iter().map(|m| m.owner as u32)));
        let headers = commitments(&mut members[..count], &next, bus).await?;
        for (party, old) in previous {
            if let Some(header) = headers.get(&party) {
                ensure!(
                    old.vote.statement != header.vote.statement,
                    "reused parent contribution"
                );
            }
        }
        caught_up(keys, &next).await?;
        ensure!(keys
            .synchronized_delivery(&next)
            .unwrap()
            .commitments_complete(&next));
        eprintln!(
            "Mined replacement after {phase:?} timeout: {} gas",
            receipt.gas_used
        );
        if !chain.proof_timeout || phase == DeliveryPhase::Proof {
            return Ok(headers);
        }

        // The last signer committed but goes offline before releasing C6. The nine
        // real rows below cannot be mixed with any of the successor's contributions.
        let lost = members.remove(count - 1);
        removed = 1 << next.designated_position(lost.owner as u32)?;
        lost.stop().await?;
        for member in &mut members[..count - 1] {
            let mut message = headers[&member.owner].clone();
            message.bundle = Some(Box::new(member.release(&headers).await?));
            bus.publish_from_remote(
                message,
                60 + u128::from(member.owner),
                None,
                EventSource::Net,
            )?;
        }
        bus.flush_event_pipeline().await?;
        at = next.attempt().activated_at + timing.commitment_window + timing.proof_window + 1;
        previous = headers;
    }
    unreachable!()
}
