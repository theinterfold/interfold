// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! Carries out the machine's effects. Each effect stays in the outbox until it is done: a job, a
//! signature or a fetch once its result is journaled, a gossip once it is published, a submission
//! once the writer finished it, and any effect the machine no longer owes.

use crate::{
    notes::NoteFeed,
    runtime::{now, Event},
};
use alloy_primitives::keccak256;
use alloy_signer::SignerSync;
use alloy_signer_local::PrivateKeySigner;
use e3_blobs::BlobStore;
use e3_chain::{Account, Rpc, Writer};
use e3_data_availability::{DataAvailabilityReader, DataReference};
use e3_engine::{EffectKey, Pending};
use e3_jobs::{Attempt, Cancel, Hold, JobError, JobRunner};
use e3_p2p::{Network, NetworkError};
use e3_protocol::{
    node::{
        BlobFetch, Effect, Eligibility, EligibilityRead, Fetch, FetchFailed, Fetched, Input, Job,
        JobDone, Node, Owing, PeerMessage, Signed, Signing, Submission,
    },
    wire::Envelope,
    E3Id, UnixSecs,
};
use e3_utils::limited::Limited;
use std::{
    collections::BTreeMap,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    sync::{mpsc, watch, AcquireError, OwnedSemaphorePermit, Semaphore},
    task::{AbortHandle, JoinHandle},
};
use tracing::{debug, error, warn};

/// A wait between attempts that doubles up to a limit.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Backoff {
    wait: Duration,
    longest: Duration,
}

impl Backoff {
    /// A node that cannot start yet has nothing else to do.
    pub(crate) const STARTUP: Self = Self::new(1, 30);
    /// A failed job is this node's own: a key check near its cutoff cannot wait long.
    const JOB: Self = Self::new(5, 60);
    const SUBMISSION: Self = Self::new(30, 600);
    /// The decryption window that needs a ciphertext is short.
    const CIPHERTEXT: Self = Self::new(30, 60);

    const fn new(first: u64, longest: u64) -> Self {
        Self {
            wait: Duration::from_secs(first),
            longest: Duration::from_secs(longest),
        }
    }

    pub(crate) fn next(&mut self) -> Duration {
        let wait = self.wait;
        self.wait = (self.wait * 2).min(self.longest);
        wait
    }
}

/// A running job reports itself after this long, then at doubling intervals up to the last.
const FIRST_REPORT: Duration = Duration::from_secs(5 * 60);
const LONGEST_REPORT: Duration = Duration::from_secs(30 * 60);
/// At most one job-failure line goes out per this long.
const FAILURE_LOG: Duration = Duration::from_secs(30);

/// Places for one kind of job. A job holds its place until its blocking work has ended, so what
/// a cancelled job still runs counts, and a stop can wait for it.
#[derive(Clone)]
struct Slots {
    places: Arc<Semaphore>,
    total: u32,
}

impl Slots {
    fn new(total: usize) -> Self {
        let total = total.max(1);
        Self {
            places: Arc::new(Semaphore::new(total)),
            total: total as u32,
        }
    }

    /// Completes once no job holds a place.
    async fn idle(&self) {
        let _ = self.places.acquire_many(self.total).await;
    }

    /// The places a job of `hold` takes: one, or every one. Jobs take them in the order they ask,
    /// so one that needs every place is not passed over.
    async fn take(&self, hold: Hold) -> Result<OwnedSemaphorePermit, AcquireError> {
        let places = match hold {
            Hold::Place => 1,
            Hold::Pool => self.total,
        };
        self.places.clone().acquire_many_owned(places).await
    }

    /// Takes the places of a job the machine still owes when they come. Places that come at or
    /// after the job's time go back: the step that ends the job is on its way, unless a step moves
    /// that time, as a new window that waits for the same check does.
    async fn take_owed(
        &self,
        hold: Hold,
        until: &mut watch::Receiver<Option<UnixSecs>>,
    ) -> Option<OwnedSemaphorePermit> {
        loop {
            let places = self.take(hold).await.ok()?;
            if until.borrow_and_update().is_none_or(|until| now() < until) {
                return Some(places);
            }
            drop(places);
            until.changed().await.ok()?;
        }
    }
}

/// An effect under way.
struct Task {
    key: EffectKey,
    owing: Owing,
    handle: AbortHandle,
    job: Option<JobControl>,
}

/// What reaches a job from outside its task.
struct JobControl {
    /// Reaches its blocking work, which aborting the task cannot stop.
    cancel: Cancel,
    /// The time from which the machine no longer owes it, as of the last step.
    until: watch::Sender<Option<UnixSecs>>,
}

impl Task {
    fn stop(&self) {
        if let Some(job) = &self.job {
            job.cancel.cancel();
        }
        self.handle.abort();
    }
}

pub(crate) struct Effects<R, A, N, B> {
    pub(crate) rpc: Arc<R>,
    pub(crate) operator: PrivateKeySigner,
    pub(crate) blobs: B,
    pub(crate) jobs: Arc<JobRunner<B>>,
    pub(crate) writer: Arc<Writer<A, B>>,
    pub(crate) network: Arc<N>,
    pub(crate) availability: Arc<dyn DataAvailabilityReader>,
    pub(crate) events: mpsc::Sender<Event>,
    notes: NoteFeed,
    /// Places for jobs that check or compute: one waiting beyond them holds no blocking thread.
    job_slots: Slots,
    /// Places for jobs that make proofs, apart, so a check never waits behind an hour-long proof.
    /// These are the proof pool's places: a job whose proof is larger than one holds them all.
    proof_slots: Slots,
    job_failures: Arc<Limited>,
    tasks: BTreeMap<E3Id, Vec<Task>>,
}

/// What `Effects` is made of.
pub(crate) struct EffectParts<R, A, N, B> {
    pub(crate) rpc: Arc<R>,
    pub(crate) operator: PrivateKeySigner,
    pub(crate) blobs: B,
    pub(crate) jobs: Arc<JobRunner<B>>,
    pub(crate) writer: Arc<Writer<A, B>>,
    pub(crate) network: Arc<N>,
    pub(crate) availability: Arc<dyn DataAvailabilityReader>,
    pub(crate) events: mpsc::Sender<Event>,
    pub(crate) notes: NoteFeed,
    pub(crate) job_slots: usize,
    pub(crate) proof_slots: usize,
}

impl<R, A, N, B> Effects<R, A, N, B>
where
    R: Rpc + Send + Sync + 'static,
    A: Account + Send + Sync + 'static,
    N: Network,
    B: BlobStore,
{
    pub(crate) fn new(parts: EffectParts<R, A, N, B>) -> Self {
        Self {
            rpc: parts.rpc,
            operator: parts.operator,
            blobs: parts.blobs,
            jobs: parts.jobs,
            writer: parts.writer,
            network: parts.network,
            availability: parts.availability,
            events: parts.events,
            notes: parts.notes,
            job_slots: Slots::new(parts.job_slots),
            proof_slots: Slots::new(parts.proof_slots),
            job_failures: Arc::new(Limited::new(FAILURE_LOG)),
            tasks: BTreeMap::new(),
        }
    }

    /// Starts each effect; returns the events of the effects that finish at once.
    pub(crate) fn dispatch(&mut self, machine: &Node, pending: Vec<Pending<Effect>>) -> Vec<Event> {
        let mut now = Vec::new();
        for Pending { key, effect } in pending {
            debug!(effect = %crate::runtime::brief(&effect), "dispatching");
            let owing = effect.owing();
            // The step that made the effect can end what it is for, or commit just before its
            // window ends: work the machine no longer owes never starts.
            let until = machine.owed_until(&owing);
            if !machine.owes(&owing) || until.is_some_and(|until| crate::runtime::now() >= until) {
                now.push(Event::Done(key));
                continue;
            }
            let mut job_control = None;
            let handle = match effect {
                Effect::Sign(signing) => {
                    now.push(Event::Result(key, self.sign(signing)));
                    continue;
                }
                Effect::Note(note) => {
                    self.notes.record(crate::runtime::now(), note);
                    now.push(Event::Done(key));
                    continue;
                }
                Effect::Gossip(message) => self.gossip(key, message, until),
                Effect::Run(job) => {
                    let (cancel, (owed_until, until)) = (Cancel::default(), watch::channel(until));
                    job_control = Some(JobControl {
                        cancel: cancel.clone(),
                        until: owed_until,
                    });
                    self.run(key, job, cancel, until)
                }
                Effect::Submit(submission) => self.submit(key, submission, until),
                Effect::Fetch(fetch) => self.fetch(key, fetch),
                Effect::FetchBlobs(fetch) => self.fetch_blobs(key, fetch),
                Effect::ReadEligibility(read) => self.read_eligibility(key, read),
            };
            self.tasks.entry(owing.e3).or_default().push(Task {
                key,
                owing,
                handle: handle.abort_handle(),
                job: job_control,
            });
        }
        now
    }

    /// Stops the tasks the machine no longer owes, also those whose time passed before the step
    /// that ends them. Their effects are done. A job that waits for its place learns its time as
    /// a step moves it.
    pub(crate) fn stop_ended(&mut self, machine: &Node) -> Vec<EffectKey> {
        let (mut ended, now) = (Vec::new(), now());
        self.tasks.retain(|_, tasks| {
            tasks.retain(|task| {
                if task.handle.is_finished() {
                    return false;
                }
                let until = machine.owed_until(&task.owing);
                let owed = machine.owes(&task.owing) && until.is_none_or(|until| now < until);
                match (&task.job, owed) {
                    (_, false) => {
                        task.stop();
                        ended.push(task.key);
                    }
                    (Some(job), true) => {
                        job.until.send_if_modified(|owed_until| {
                            std::mem::replace(owed_until, until) != until
                        });
                    }
                    (None, true) => {}
                }
                owed
            });
            !tasks.is_empty()
        });
        ended
    }

    /// Stops all work for a shutdown. The effects stay in the outbox for the next start.
    pub(crate) fn stop_all(&mut self) {
        for task in self.tasks.values().flatten() {
            task.stop();
        }
    }

    /// Waits for the jobs [`Self::stop_all`] cancelled: a `bb` child ends at its next poll, and
    /// must not outlive the node. Work that cannot stop midway is left behind after `limit`.
    pub(crate) async fn stopped(&self, limit: Duration) {
        let idle = async {
            self.job_slots.idle().await;
            self.proof_slots.idle().await;
        };
        if tokio::time::timeout(limit, idle).await.is_err() {
            warn!("a job was still running when the node stopped");
        }
    }

    /// A submission whose calls cannot be built, for a blob the store cannot read now, is built
    /// again later. No transaction of it goes out from `until` on.
    fn submit(
        &self,
        key: EffectKey,
        submission: Submission,
        until: Option<UnixSecs>,
    ) -> JoinHandle<()> {
        let (writer, events) = (self.writer.clone(), self.events.clone());
        tokio::spawn(async move {
            let mut backoff = Backoff::SUBMISSION;
            loop {
                match writer.submit(&submission, until).await {
                    Ok(()) => {
                        let _ = events.send(Event::Done(key)).await;
                        return;
                    }
                    Err(failure) => error!(e3 = %submission.e3, %failure, "the submission failed"),
                }
                tokio::time::sleep(backoff.next()).await;
            }
        })
    }

    /// A job that fails, as for a full disk, runs again until it succeeds or the node no longer
    /// owes it. Its attempts after the first use less memory.
    fn run(
        &self,
        key: EffectKey,
        job: Job,
        cancel: Cancel,
        mut until: watch::Receiver<Option<UnixSecs>>,
    ) -> JoinHandle<()> {
        let slots = match job.work.proves() {
            true => self.proof_slots.clone(),
            false => self.job_slots.clone(),
        };
        let hold = self.jobs.hold(&job);
        let (jobs, events) = (self.jobs.clone(), self.events.clone());
        let failures = self.job_failures.clone();
        tokio::spawn(async move {
            let hold = match hold {
                Ok(hold) => hold,
                // It waits, without a place, until the node no longer owes it, which ends it as
                // any task, or a restart runs it again.
                Err(unfit) => {
                    error!(e3 = %job.e3, %unfit, "a job waits for more capacity");
                    return std::future::pending().await;
                }
            };
            let mut backoff = Backoff::JOB;
            for number in 0.. {
                let Some(slot) = slots.take_owed(hold, &mut until).await else {
                    return;
                };
                let attempt = Attempt {
                    number,
                    cancel: cancel.clone(),
                };
                let (runner, work) = (jobs.clone(), job.clone());
                let blocking = tokio::task::spawn_blocking(move || {
                    let _slot = slot;
                    runner.run(&work, &attempt)
                });
                let failure = match reporting(&job, blocking).await {
                    Ok(Ok(result)) => {
                        let done = Input::Job(JobDone { e3: job.e3, result });
                        let _ = events.send(Event::Result(key, done)).await;
                        return;
                    }
                    Ok(Err(JobError::Cancelled)) => return,
                    Ok(Err(failure)) => format!("{failure:#}"),
                    Err(panic) => format!("it panicked: {panic}"),
                };
                if let Some(held_back) = failures.pass() {
                    error!(e3 = %job.e3, attempt = number, held_back, %failure, "a job failed");
                }
                tokio::time::sleep(backoff.next()).await;
            }
        })
    }

    fn sign(&self, signing: Signing) -> Input {
        let signatures = signing
            .hashes
            .iter()
            .map(|hash| {
                let signature = self
                    .operator
                    .sign_hash_sync(hash)
                    .expect("a local key signs any hash");
                signature.as_bytes().to_vec().into()
            })
            .collect();
        Input::Signed(Signed {
            e3: signing.e3,
            purpose: signing.purpose,
            signatures,
        })
    }

    /// Publishes `message` until the network takes it, but not from `until` on: the network makes
    /// no attempt from then, and the effect ends then.
    fn gossip(
        &self,
        key: EffectKey,
        message: PeerMessage,
        until: Option<UnixSecs>,
    ) -> JoinHandle<()> {
        let sent_at = now();
        let signature = self
            .operator
            .sign_hash_sync(&Envelope::signing_hash(&message, sent_at))
            .expect("a local key signs any hash");
        let envelope = Envelope {
            message,
            sent_at,
            signature: signature.as_bytes().to_vec().into(),
        };
        let (network, events) = (self.network.clone(), self.events.clone());
        tokio::spawn(async move {
            let e3 = envelope.message.e3;
            let until = until.map(|until| UNIX_EPOCH + Duration::from_secs(until));
            let publish = network.publish(envelope, until);
            let published = match until {
                Some(until) => {
                    let left = until.duration_since(SystemTime::now()).unwrap_or_default();
                    tokio::time::timeout(left, publish).await.ok()
                }
                None => Some(publish.await),
            };
            // A message the network lost goes again under the re-send rule.
            match published {
                Some(Ok(())) => {}
                Some(Err(NetworkError::Late)) | None => {
                    debug!(%e3, "gossip stopped at the end of its window")
                }
                Some(Err(failure)) => warn!(%e3, %failure, "gossip failed"),
            }
            let _ = events.send(Event::Done(key)).await;
        })
    }

    fn fetch_blobs(&self, key: EffectKey, fetch: BlobFetch) -> JoinHandle<()> {
        let (network, events) = (self.network.clone(), self.events.clone());
        tokio::spawn(async move {
            let BlobFetch { message, attempt } = fetch;
            let result = match network.fetch(message.clone()).await {
                Ok(()) => Input::Peer(message),
                // The sender's re-send announces the message again.
                Err(failure) => {
                    debug!(e3 = %message.e3, %failure, "fetching a peer's blobs failed");
                    Input::FetchFailed(FetchFailed {
                        e3: message.e3,
                        sender: message.sender,
                        kind: message.body.kind(),
                        id: message.id(),
                        attempt,
                    })
                }
            };
            let _ = events.send(Event::Result(key, result)).await;
        })
    }

    /// Reads which operators may hold a seat until the machine stops waiting for the answer; a
    /// failed or late read answers that the node does not know.
    fn read_eligibility(&self, key: EffectKey, read: EligibilityRead) -> JoinHandle<()> {
        let (rpc, events) = (self.rpc.clone(), self.events.clone());
        tokio::spawn(async move {
            let limit = Duration::from_secs(read.by.saturating_sub(now()));
            let answer = tokio::time::timeout(limit, rpc.eligible(&read.operators, read.at)).await;
            let eligible = match answer {
                Ok(Ok(eligible)) => Some(eligible),
                Ok(Err(failure)) => {
                    warn!(e3 = %read.e3, %failure, "reading who may hold a seat failed");
                    None
                }
                Err(_) => {
                    warn!(e3 = %read.e3, "reading who may hold a seat took too long");
                    None
                }
            };
            let answer = Input::Eligibility(Eligibility {
                e3: read.e3,
                eligible,
            });
            let _ = events.send(Event::Result(key, answer)).await;
        })
    }

    fn fetch(&self, key: EffectKey, fetch: Fetch) -> JoinHandle<()> {
        let (availability, blobs, events) = (
            self.availability.clone(),
            self.blobs.clone(),
            self.events.clone(),
        );
        tokio::spawn(async move {
            let reference = DataReference {
                content_hash: fetch.data.hash.0,
                locator: fetch.data.locator.to_vec(),
            };
            let mut backoff = Backoff::CIPHERTEXT;
            loop {
                match availability.retrieve(&reference).await {
                    Ok(bytes) if keccak256(&bytes) == fetch.data.hash => {
                        match blobs.put(fetch.e3, &bytes) {
                            Ok(blob) => {
                                let fetched = Input::Fetched(Fetched { e3: fetch.e3, blob });
                                let _ = events.send(Event::Result(key, fetched)).await;
                                return;
                            }
                            Err(failure) => {
                                error!(e3 = %fetch.e3, %failure, "storing a ciphertext failed")
                            }
                        }
                    }
                    Ok(_) => warn!(e3 = %fetch.e3, "the availability layer sent other bytes"),
                    Err(failure) => {
                        warn!(e3 = %fetch.e3, %failure, "fetching the ciphertext failed")
                    }
                }
                tokio::time::sleep(backoff.next()).await;
            }
        })
    }
}

/// Waits for a job's blocking work, and says so while it takes long: a proof under the secure
/// parameters can run for hours.
async fn reporting<T>(job: &Job, mut work: JoinHandle<T>) -> Result<T, tokio::task::JoinError> {
    let started = Instant::now();
    let mut wait = FIRST_REPORT;
    loop {
        match tokio::time::timeout(wait, &mut work).await {
            Ok(result) => return result,
            Err(_) => {
                let elapsed = started.elapsed();
                warn!(e3 = %job.e3, work = job.work.name(), ?elapsed, "a job is still running");
                wait = (wait * 2).min(LONGEST_REPORT);
            }
        }
    }
}

#[cfg(test)]
mod slot_tests {
    use super::*;

    /// A stop waits for a job that still holds its place, and only for that.
    #[tokio::test]
    async fn slots_are_idle_once_every_job_has_let_go() {
        let slots = Slots::new(2);
        let held = slots.places.clone().acquire_owned().await.unwrap();
        let waited = tokio::time::timeout(Duration::from_millis(20), slots.idle()).await;
        assert!(waited.is_err());
        drop(held);
        slots.idle().await;
    }

    /// A job whose proof is larger than a place runs alone: it waits for every place, and a job
    /// that asks after it waits behind it.
    #[tokio::test]
    async fn a_job_that_holds_the_pool_runs_alone() {
        let wait = Duration::from_millis(20);
        let slots = Slots::new(2);
        let first = slots.take(Hold::Place).await.unwrap();
        let pool = tokio::spawn({
            let slots = slots.clone();
            async move { slots.take(Hold::Pool).await.unwrap() }
        });
        tokio::time::sleep(wait).await;
        assert!(!pool.is_finished(), "a place is still held");
        let later = tokio::time::timeout(wait, slots.take(Hold::Place)).await;
        assert!(later.is_err(), "a later job waits behind the pool");
        drop(first);
        let pool = pool.await.unwrap();
        assert_eq!(slots.places.available_permits(), 0);
        drop(pool);
        let _place = slots.take(Hold::Place).await.unwrap();
    }

    /// A job whose time passed while it waited does not start on the place it gets: it gives the
    /// place back, and starts once a step moves its time, or ends with its task.
    #[tokio::test]
    async fn a_job_past_its_time_does_not_start_unless_a_step_moves_it() {
        let wait = Duration::from_millis(20);
        let slots = Slots::new(1);
        let job = |mut until: watch::Receiver<Option<UnixSecs>>| {
            let slots = slots.clone();
            tokio::spawn(async move { slots.take_owed(Hold::Place, &mut until).await.is_some() })
        };
        let (owed_until, until) = watch::channel(Some(now()));
        let moved = job(until);
        tokio::time::sleep(wait).await;
        assert!(!moved.is_finished(), "it does not start past its time");
        assert_eq!(
            slots.places.available_permits(),
            1,
            "it gives its place back"
        );
        owed_until.send_replace(Some(now() + 600));
        assert!(moved.await.unwrap(), "a step that moves its time starts it");

        let (owed_until, until) = watch::channel(Some(now()));
        let ended = job(until);
        tokio::time::sleep(wait).await;
        drop(owed_until);
        assert!(!ended.await.unwrap(), "it ends with its task");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_backoff_doubles_up_to_its_limit() {
        let mut backoff = Backoff::new(5, 12);
        let waits: Vec<u64> = (0..4).map(|_| backoff.next().as_secs()).collect();
        assert_eq!(waits, [5, 10, 12, 12]);
    }

    /// A failed key check has to retry well inside the key cutoff.
    #[test]
    fn jobs_retry_within_a_minute() {
        let mut backoff = Backoff::JOB;
        assert_eq!(backoff.next(), Duration::from_secs(5));
        for _ in 0..8 {
            assert!(backoff.next() <= Duration::from_secs(60));
        }
    }
}
