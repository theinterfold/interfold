// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! Which blob to ask which peer for next. Reads run a few at a time: no peer gets more than its
//! share of them, and the sender with the fewest running goes next, so one member's message cannot
//! starve another's. A blob's bytes count only while its read runs. A fetch no caller waits for
//! any more starts no read. Each caller's window is judged by the clock at the moment of each
//! decision about it, never by a time read earlier.

use crate::{NetworkError, Until};
use alloy_primitives::{Address, B256};
use e3_protocol::{
    node::{PeerMessage, MAX_MESSAGE_BLOBS},
    BlobRef, E3Id, UnixSecs,
};
use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    hash::Hash,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::oneshot;

pub(crate) type Done = oneshot::Sender<Result<(), NetworkError>>;

/// The wall clock a caller's window is judged by.
pub(crate) type Clock = fn() -> SystemTime;

/// A caller of a fetch, which wants its answer until it goes away or until its time. Every
/// decision about it reads the clock with its window held, so a window that closes meanwhile
/// closes after the decision. One dropped unanswered, as when the driver stops, answers that the
/// node stopped, or that its time came.
pub(crate) struct Waiter {
    done: Option<Done>,
    until: Until,
    clock: Clock,
}

/// Whether a window that ends at `until` has closed by `now`.
fn closed(until: &Option<UnixSecs>, now: SystemTime) -> bool {
    until.is_some_and(|until| now >= UNIX_EPOCH + Duration::from_secs(until))
}

impl Waiter {
    pub(crate) fn new(done: Done, until: Until) -> Self {
        Self::with_clock(done, until, SystemTime::now)
    }

    fn with_clock(done: Done, until: Until, clock: Clock) -> Self {
        Self {
            done: Some(done),
            until,
            clock,
        }
    }

    /// Runs `act` while the caller still waits, with its window held: it is there, and its window
    /// is open now.
    fn while_waiting<R>(&self, act: impl FnOnce() -> R) -> Option<R> {
        let window = self.until.borrow();
        let there = self.done.as_ref().is_some_and(|done| !done.is_closed());
        (there && !closed(&window, (self.clock)())).then(act)
    }

    /// Answers how the fetch ended, or that its end came too late for the caller.
    pub(crate) fn answer(mut self, outcome: Result<(), NetworkError>) {
        self.send(outcome);
    }

    fn send(&mut self, outcome: Result<(), NetworkError>) {
        let Some(done) = self.done.take() else {
            return;
        };
        let window = self.until.borrow();
        let _ = done.send(if closed(&window, (self.clock)()) {
            Err(NetworkError::Late)
        } else {
            outcome
        });
    }
}

impl Drop for Waiter {
    fn drop(&mut self) {
        self.send(Err(NetworkError::Stopped));
    }
}

const MAX_ACTIVE: usize = 8;
/// A node asks one peer for no more than this at once, and serves a member no more than this.
pub(crate) const MAX_ACTIVE_PER_PEER: usize = 2;
const MAX_ACTIVE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_WAITING: usize = 4_096;
/// No honest message names more: a dealer's shares for one member are the largest.
const MAX_BLOBS: usize = MAX_MESSAGE_BLOBS;
const MAX_MESSAGE_BYTES: u64 = 512 * 1024 * 1024;
/// A fetch that long in the queue ends, and the sender's re-send starts another.
const LONGEST_FETCH: Duration = Duration::from_secs(10 * 60);

/// One read to start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Read<P> {
    pub(crate) ticket: u64,
    pub(crate) e3: E3Id,
    pub(crate) hash: B256,
    pub(crate) peer: P,
}

/// What the driver asks the fetcher to take on.
pub(crate) struct Wanted<P> {
    pub(crate) message: PeerMessage,
    pub(crate) missing: Vec<BlobRef>,
    pub(crate) peers: Vec<P>,
}

struct Fetch<P> {
    id: B256,
    e3: E3Id,
    sender: Address,
    peers: Vec<P>,
    /// Each blob with no read running, and the peer to ask for it next.
    waiting: VecDeque<(BlobRef, usize)>,
    /// The blobs not stored yet.
    outstanding: usize,
    waiters: Vec<Waiter>,
    started: Instant,
}

struct Ticket<P> {
    fetch: u64,
    sender: Address,
    blob: BlobRef,
    peer_index: usize,
    peer: P,
}

pub(crate) struct Fetcher<P> {
    fetches: BTreeMap<u64, Fetch<P>>,
    of_message: HashMap<B256, u64>,
    tickets: HashMap<u64, Ticket<P>>,
    next_fetch: u64,
    next_ticket: u64,
    active_bytes: u64,
    per_peer: HashMap<P, usize>,
    per_sender: HashMap<Address, usize>,
}

impl<P> Default for Fetcher<P> {
    fn default() -> Self {
        Self {
            fetches: BTreeMap::new(),
            of_message: HashMap::new(),
            tickets: HashMap::new(),
            next_fetch: 0,
            next_ticket: 0,
            active_bytes: 0,
            per_peer: HashMap::new(),
            per_sender: HashMap::new(),
        }
    }
}

impl<P: Copy + Eq + Hash> Fetcher<P> {
    /// Answers `waiter` too when the fetch of message `id` is on its way; otherwise gives it back.
    pub(crate) fn join(&mut self, id: &B256, waiter: Waiter) -> Option<Waiter> {
        let Some(fetch) = self
            .of_message
            .get(id)
            .and_then(|f| self.fetches.get_mut(f))
        else {
            return Some(waiter);
        };
        fetch.waiters.push(waiter);
        None
    }

    /// Takes on `wanted`, or answers `waiter` that the node cannot now.
    pub(crate) fn add(&mut self, wanted: Wanted<P>, waiter: Waiter, now: Instant) {
        let bytes = wanted
            .missing
            .iter()
            .fold(0u64, |sum, blob| sum.saturating_add(blob.len));
        if self.fetches.len() >= MAX_WAITING
            || wanted.missing.len() > MAX_BLOBS
            || bytes > MAX_MESSAGE_BYTES
        {
            waiter.answer(Err(NetworkError::Busy));
            return;
        }
        let fetch = self.next_fetch;
        self.next_fetch += 1;
        let id = wanted.message.id();
        self.of_message.insert(id, fetch);
        self.fetches.insert(
            fetch,
            Fetch {
                id,
                e3: wanted.message.e3,
                sender: wanted.message.sender,
                peers: wanted.peers,
                outstanding: wanted.missing.len(),
                waiting: wanted.missing.into_iter().map(|blob| (blob, 0)).collect(),
                waiters: vec![waiter],
                started: now,
            },
        );
    }

    /// Starts reads with `send` while there is room, each while a caller of its fetch still
    /// waits, with that caller's window held until `send` returns. Returns each started read's
    /// ticket with what `send` gave; the read runs until `stored` or `failed` names it. A read no
    /// caller waits for any more ends its fetch as late, and its place goes to the next read.
    pub(crate) fn start_reads<R>(&mut self, mut send: impl FnMut(&Read<P>) -> R) -> Vec<(u64, R)> {
        self.drop_unwanted();
        let mut started = Vec::new();
        while self.tickets.len() < MAX_ACTIVE {
            let Some((number, read)) = self.reserve() else {
                break;
            };
            let request = self.fetches.get(&number).and_then(|fetch| {
                fetch
                    .waiters
                    .iter()
                    .find_map(|waiter| waiter.while_waiting(|| send(&read)))
            });
            match request {
                Some(request) => started.push((read.ticket, request)),
                None => {
                    self.release(read.ticket);
                    self.settle(number, Err(NetworkError::Late));
                }
            }
        }
        started
    }

    /// Takes a place for the next blob to read: the fetch it is for, and the read.
    fn reserve(&mut self) -> Option<(u64, Read<P>)> {
        let fetch = self.next_fetch_to_read()?;
        let state = self.fetches.get_mut(&fetch).expect("just chosen");
        let (blob, peer_index) = state.waiting.pop_front().expect("it has a waiting blob");
        let peer = state.peers[peer_index];
        let (e3, sender) = (state.e3, state.sender);
        let ticket = self.next_ticket;
        self.next_ticket += 1;
        self.active_bytes += blob.len;
        *self.per_peer.entry(peer).or_default() += 1;
        *self.per_sender.entry(sender).or_default() += 1;
        let running = Ticket {
            fetch,
            sender,
            blob,
            peer_index,
            peer,
        };
        self.tickets.insert(ticket, running);
        let read = Read {
            ticket,
            e3,
            hash: blob.hash,
            peer,
        };
        Some((fetch, read))
    }

    /// The fetch whose next blob can run, of the sender with the fewest reads running.
    fn next_fetch_to_read(&self) -> Option<u64> {
        self.fetches
            .iter()
            .filter(|(_, fetch)| {
                fetch.waiting.front().is_some_and(|(blob, peer_index)| {
                    let peer = fetch.peers[*peer_index];
                    self.active_bytes.saturating_add(blob.len) <= MAX_ACTIVE_BYTES
                        && self.per_peer.get(&peer).copied().unwrap_or_default()
                            < MAX_ACTIVE_PER_PEER
                })
            })
            .min_by_key(|(number, fetch)| {
                let running = self.per_sender.get(&fetch.sender).copied();
                (running.unwrap_or_default(), **number)
            })
            .map(|(number, _)| *number)
    }

    /// The blob a running read asks for, while its fetch is on its way.
    pub(crate) fn expected(&self, ticket: u64) -> Option<(E3Id, BlobRef)> {
        let running = self.tickets.get(&ticket)?;
        Some((self.fetches.get(&running.fetch)?.e3, running.blob))
    }

    fn release(&mut self, ticket: u64) -> Option<Ticket<P>> {
        let running = self.tickets.remove(&ticket)?;
        self.active_bytes -= running.blob.len;
        if let Some(count) = self.per_peer.get_mut(&running.peer) {
            *count -= 1;
            if *count == 0 {
                self.per_peer.remove(&running.peer);
            }
        }
        if let Some(count) = self.per_sender.get_mut(&running.sender) {
            *count -= 1;
            if *count == 0 {
                self.per_sender.remove(&running.sender);
            }
        }
        Some(running)
    }

    /// The read's blob is in the store.
    pub(crate) fn stored(&mut self, ticket: u64) {
        let Some(running) = self.release(ticket) else {
            return;
        };
        let Some(fetch) = self.fetches.get_mut(&running.fetch) else {
            return;
        };
        fetch.outstanding -= 1;
        if fetch.outstanding == 0 {
            self.settle(running.fetch, Ok(()));
        }
    }

    /// The read's peer could not give the blob: the next one gets its turn, or the fetch ends.
    pub(crate) fn failed(&mut self, ticket: u64) {
        let Some(running) = self.release(ticket) else {
            return;
        };
        let Some(fetch) = self.fetches.get_mut(&running.fetch) else {
            return;
        };
        let next = running.peer_index + 1;
        if next < fetch.peers.len() {
            fetch.waiting.push_front((running.blob, next));
        } else {
            self.settle(running.fetch, Err(NetworkError::Unavailable));
        }
    }

    /// Storing a blob failed, which no other peer can change.
    pub(crate) fn abort(&mut self, ticket: u64, failure: NetworkError) {
        if let Some(running) = self.release(ticket) {
            self.settle(running.fetch, Err(failure));
        }
    }

    /// Ends the fetches no caller waits for: each went away, or its time came, which it learns as
    /// `Late`. Reads still running keep their place.
    fn drop_unwanted(&mut self) {
        let mut unwanted = Vec::new();
        for (number, fetch) in &mut self.fetches {
            for waiter in std::mem::take(&mut fetch.waiters) {
                if waiter.while_waiting(|| ()).is_some() {
                    fetch.waiters.push(waiter);
                } else {
                    waiter.answer(Err(NetworkError::Late));
                }
            }
            if fetch.waiters.is_empty() {
                unwanted.push(*number);
            }
        }
        for number in unwanted {
            self.settle(number, Err(NetworkError::Late));
        }
    }

    /// Ends the fetches that have run too long.
    pub(crate) fn expire(&mut self, now: Instant) {
        let late: Vec<u64> = self
            .fetches
            .iter()
            .filter(|(_, fetch)| now.saturating_duration_since(fetch.started) >= LONGEST_FETCH)
            .map(|(number, _)| *number)
            .collect();
        for fetch in late {
            self.settle(fetch, Err(NetworkError::Unavailable));
        }
    }

    /// Ends fetch `number` with `outcome`, which each caller gets unless its own time has come.
    /// Reads still running keep their place: their bytes are still coming.
    fn settle(&mut self, number: u64, outcome: Result<(), NetworkError>) {
        let Some(fetch) = self.fetches.remove(&number) else {
            return;
        };
        self.of_message.remove(&fetch.id);
        for waiter in fetch.waiters {
            waiter.answer(outcome.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use e3_protocol::{
        dkg::DkgMessage,
        node::Body,
        testing::{address, e3},
    };
    use tokio::sync::{oneshot::Receiver, watch};

    /// A window with no end yet.
    fn open() -> Until {
        watch::channel(None).1
    }

    /// The time `secs` seconds into the Unix epoch.
    fn at(secs: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(secs)
    }

    const NOW: u64 = 1_000_000;

    thread_local! {
        static WALL: std::cell::Cell<u64> = const { std::cell::Cell::new(NOW) };
    }

    /// The test's wall clock: `NOW` until the test moves it.
    fn wall() -> SystemTime {
        at(WALL.with(std::cell::Cell::get))
    }

    fn set_wall(secs: u64) {
        WALL.with(|wall| wall.set(secs));
    }

    fn waiter(done: Done, until: Until) -> Waiter {
        Waiter::with_clock(done, until, wall)
    }

    /// Starts every read there is room for, as it is.
    fn start_all(fetcher: &mut Fetcher<u8>) -> Vec<Read<u8>> {
        let started = fetcher.start_reads(|read| *read);
        started.into_iter().map(|(_, read)| read).collect()
    }

    fn blob(n: u64, len: u64) -> BlobRef {
        BlobRef {
            hash: B256::from(alloy_primitives::U256::from(n)),
            len,
        }
    }

    /// A distinct message from `sender`, named by `n`.
    fn message(sender: u64, n: u8) -> PeerMessage {
        let member = alloy_primitives::Address::repeat_byte(n);
        PeerMessage {
            e3: e3(1),
            sender: address(sender),
            body: Body::Dkg(DkgMessage::Ready(vec![e3_protocol::dkg::Dealer {
                member,
                contribution: B256::ZERO,
            }])),
        }
    }

    fn add(
        fetcher: &mut Fetcher<u8>,
        sender: u64,
        n: u8,
        blobs: Vec<BlobRef>,
        peers: Vec<u8>,
    ) -> Receiver<Result<(), NetworkError>> {
        add_until(fetcher, sender, n, blobs, peers, open())
    }

    fn add_until(
        fetcher: &mut Fetcher<u8>,
        sender: u64,
        n: u8,
        blobs: Vec<BlobRef>,
        peers: Vec<u8>,
        until: Until,
    ) -> Receiver<Result<(), NetworkError>> {
        let (done, result) = oneshot::channel();
        let wanted = Wanted {
            message: message(sender, n),
            missing: blobs,
            peers,
        };
        fetcher.add(wanted, waiter(done, until), Instant::now());
        result
    }

    fn blobs(start: u64, count: u64) -> Vec<BlobRef> {
        (start..start + count).map(|n| blob(n, 10)).collect()
    }

    #[test]
    fn at_most_eight_reads_run_and_a_peer_gets_at_most_two() {
        let mut fetcher = Fetcher::default();
        let mut callers = vec![add(&mut fetcher, 1, 1, blobs(0, 20), vec![9])];
        assert_eq!(start_all(&mut fetcher).len(), MAX_ACTIVE_PER_PEER);
        for peer in 10..20 {
            callers.push(add(
                &mut fetcher,
                1,
                peer,
                blobs(100 + peer as u64 * 100, 20),
                vec![peer],
            ));
        }
        assert_eq!(
            start_all(&mut fetcher).len(),
            MAX_ACTIVE - MAX_ACTIVE_PER_PEER
        );
        assert!(start_all(&mut fetcher).is_empty());
    }

    /// A member with a lot to send cannot make the node read only its blobs.
    #[test]
    fn the_sender_with_the_fewest_reads_running_goes_next() {
        let mut fetcher = Fetcher::default();
        let _busy = add(&mut fetcher, 1, 1, blobs(0, 20), vec![1, 2, 3, 4]);
        let mut first = start_all(&mut fetcher);
        assert_eq!(first.len(), MAX_ACTIVE_PER_PEER);
        let _result = add(&mut fetcher, 2, 2, blobs(50, 1), vec![7]);
        let ticket = first.pop().unwrap().ticket;
        fetcher.stored(ticket);
        let next = start_all(&mut fetcher);
        assert_eq!(next[0].peer, 7, "the sender with none running goes first");
    }

    #[test]
    fn bytes_count_only_while_a_read_runs() {
        let mut fetcher: Fetcher<u8> = Fetcher::default();
        let big = MAX_ACTIVE_BYTES / 2 + 1;
        let (a, b) = (blob(1, big), blob(2, big));
        let _first = add(&mut fetcher, 1, 1, vec![a], vec![1]);
        let _second = add(&mut fetcher, 2, 2, vec![b], vec![2]);
        let reads = start_all(&mut fetcher);
        assert_eq!(reads.len(), 1, "both would pass the limit");
        fetcher.stored(reads[0].ticket);
        assert_eq!(start_all(&mut fetcher).len(), 1, "room came back");
    }

    #[tokio::test]
    async fn a_failed_read_asks_the_next_peer_then_ends_the_fetch() {
        let mut fetcher = Fetcher::default();
        let result = add(&mut fetcher, 1, 1, blobs(0, 1), vec![1, 2]);
        let first = start_all(&mut fetcher);
        assert_eq!(first[0].peer, 1);
        fetcher.failed(first[0].ticket);
        let second = start_all(&mut fetcher);
        assert_eq!(second[0].peer, 2);
        fetcher.failed(second[0].ticket);
        assert!(matches!(
            result.await.unwrap(),
            Err(NetworkError::Unavailable)
        ));
        assert!(start_all(&mut fetcher).is_empty());
    }

    #[tokio::test]
    async fn every_blob_stored_ends_the_fetch() {
        let mut fetcher = Fetcher::default();
        let result = add(&mut fetcher, 1, 1, blobs(0, 2), vec![1]);
        for read in start_all(&mut fetcher) {
            fetcher.stored(read.ticket);
        }
        result.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn another_caller_joins_a_fetch_on_its_way() {
        let mut fetcher: Fetcher<u8> = Fetcher::default();
        let first = add(&mut fetcher, 1, 1, blobs(0, 1), vec![1]);
        let (done, second) = oneshot::channel();
        let id = message(1, 1).id();
        assert!(fetcher.join(&id, waiter(done, open())).is_none());
        let reads = start_all(&mut fetcher);
        fetcher.stored(reads[0].ticket);
        first.await.unwrap().unwrap();
        second.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn a_fetch_too_long_in_the_queue_ends_and_frees_its_reads() {
        let mut fetcher = Fetcher::default();
        let started = Instant::now();
        let result = add(&mut fetcher, 1, 1, blobs(0, 1), vec![1]);
        let reads = start_all(&mut fetcher);
        fetcher.expire(started + LONGEST_FETCH + Duration::from_secs(1));
        assert!(matches!(
            result.await.unwrap(),
            Err(NetworkError::Unavailable)
        ));
        fetcher.stored(reads[0].ticket);
        let _next = add(&mut fetcher, 2, 2, blobs(10, 8), vec![1, 2, 3, 4]);
        assert_eq!(start_all(&mut fetcher).len(), MAX_ACTIVE_PER_PEER);
    }

    #[tokio::test]
    async fn a_message_that_names_too_much_is_refused() {
        let mut fetcher = Fetcher::default();
        for missing in [
            blobs(0, MAX_BLOBS as u64 + 1),
            vec![blob(1, MAX_MESSAGE_BYTES + 1)],
        ] {
            let (done, result) = oneshot::channel();
            let wanted = Wanted {
                message: message(1, 1),
                missing,
                peers: vec![1u8],
            };
            fetcher.add(wanted, waiter(done, open()), Instant::now());
            assert!(matches!(result.await.unwrap(), Err(NetworkError::Busy)));
        }
    }

    /// A fetch whose caller's time came while it waited for a read starts none, and its caller
    /// hears it ended late.
    #[tokio::test]
    async fn a_fetch_past_its_time_in_the_queue_starts_no_read() {
        let mut fetcher = Fetcher::default();
        let until = watch::channel(Some(NOW)).1;
        let late = add_until(&mut fetcher, 1, 1, blobs(0, 1), vec![1], until);
        assert!(start_all(&mut fetcher).is_empty());
        assert!(matches!(late.await.unwrap(), Err(NetworkError::Late)));
    }

    /// A fetch whose time comes between two peers does not ask the next one, while the read
    /// already running keeps its place until it ends.
    #[tokio::test]
    async fn a_fetch_past_its_time_asks_no_further_peer() {
        let mut fetcher = Fetcher::default();
        let until = watch::channel(Some(NOW + 60)).1;
        let result = add_until(&mut fetcher, 1, 1, blobs(0, 2), vec![1, 2], until);
        let reads = start_all(&mut fetcher);
        assert_eq!(reads.len(), 2);
        fetcher.failed(reads[0].ticket);
        set_wall(NOW + 60);
        assert!(start_all(&mut fetcher).is_empty());
        assert!(matches!(result.await.unwrap(), Err(NetworkError::Late)));
        assert_eq!(fetcher.tickets.len(), 1, "the running read keeps its place");
        fetcher.stored(reads[1].ticket);
        assert!(fetcher.tickets.is_empty());
    }

    /// A window that gets its end after the fetch started, as an early share's does when the
    /// ciphertext comes, ends the fetch at that end: a peer that fails then is followed by no other.
    #[tokio::test]
    async fn a_fetch_takes_the_end_its_window_gets_later() {
        let mut fetcher = Fetcher::default();
        let (end, until) = watch::channel(None);
        let result = add_until(&mut fetcher, 1, 1, blobs(0, 1), vec![1, 2], until);
        let reads = start_all(&mut fetcher);
        assert_eq!(reads.len(), 1);
        end.send_replace(Some(NOW + 60));
        fetcher.failed(reads[0].ticket);
        set_wall(NOW + 60);
        assert!(start_all(&mut fetcher).is_empty());
        assert!(matches!(result.await.unwrap(), Err(NetworkError::Late)));
    }

    /// Callers of one fetch each have their own window: the fetch's end, its blob or its last
    /// peer's failure, that comes after one's window and before the other's is late for the first
    /// and reaches the second as it is.
    #[tokio::test]
    async fn each_caller_of_a_fetch_hears_by_its_own_window() {
        for stored in [true, false] {
            set_wall(NOW);
            let mut fetcher = Fetcher::default();
            let later = add_until(
                &mut fetcher,
                1,
                1,
                blobs(0, 1),
                vec![1],
                watch::channel(Some(NOW + 60)).1,
            );
            let (done, earlier) = oneshot::channel();
            let joined = waiter(done, watch::channel(Some(NOW + 30)).1);
            assert!(fetcher.join(&message(1, 1).id(), joined).is_none());
            let reads = start_all(&mut fetcher);
            set_wall(NOW + 30);
            match stored {
                true => fetcher.stored(reads[0].ticket),
                false => fetcher.failed(reads[0].ticket),
            }
            let earlier = earlier.await.unwrap();
            assert!(matches!(earlier, Err(NetworkError::Late)), "{earlier:?}");
            match later.await.unwrap() {
                Ok(()) => assert!(stored),
                Err(failure) => {
                    assert!(
                        !stored && matches!(failure, NetworkError::Unavailable),
                        "{failure:?}"
                    )
                }
            }
        }
    }

    /// Time passes while reads start. A read whose caller's window closes meanwhile, by the clock
    /// alone, does not start, its caller hears it is late, and its place on the peer goes to the
    /// next read in the same pass.
    #[tokio::test]
    async fn a_read_whose_window_closes_while_reads_start_gives_its_place_to_the_next() {
        let mut fetcher = Fetcher::default();
        let _running = add(&mut fetcher, 1, 1, blobs(0, 2), vec![1]);
        let first = start_all(&mut fetcher);
        fetcher.stored(first[0].ticket);
        let _elsewhere = add(&mut fetcher, 2, 2, blobs(10, 1), vec![2]);
        let until = watch::channel(Some(NOW + 60)).1;
        let closing = add_until(&mut fetcher, 3, 3, blobs(20, 1), vec![1], until);
        let _next = add(&mut fetcher, 4, 4, blobs(30, 1), vec![1]);
        let started = fetcher.start_reads(|read| {
            if read.peer == 2 {
                set_wall(NOW + 60);
            }
            read.hash
        });
        let hashes: Vec<B256> = started.into_iter().map(|(_, hash)| hash).collect();
        assert_eq!(hashes, [blob(10, 10).hash, blob(30, 10).hash]);
        assert!(matches!(closing.await.unwrap(), Err(NetworkError::Late)));
    }

    /// A caller whose fetch the node drops unanswered, as when its driver stops, hears that the
    /// node stopped, or that its time came if its window closed first.
    #[tokio::test]
    async fn a_waiter_dropped_unanswered_answers_by_its_window() {
        let (done, open_caller) = oneshot::channel();
        drop(waiter(done, open()));
        let answer = open_caller.await.unwrap();
        assert!(matches!(answer, Err(NetworkError::Stopped)), "{answer:?}");
        let (done, closed_caller) = oneshot::channel();
        let mut fetcher = Fetcher::default();
        let wanted = Wanted {
            message: message(1, 1),
            missing: blobs(0, 1),
            peers: vec![1u8],
        };
        fetcher.add(
            wanted,
            waiter(done, watch::channel(Some(NOW + 60)).1),
            Instant::now(),
        );
        set_wall(NOW + 60);
        drop(fetcher);
        let answer = closed_caller.await.unwrap();
        assert!(matches!(answer, Err(NetworkError::Late)), "{answer:?}");
    }

    /// The node refusing a fetch reaches a caller whose window already closed as late, as every
    /// other answer does.
    #[tokio::test]
    async fn a_refusal_is_late_for_a_caller_whose_window_closed() {
        let mut fetcher = Fetcher::default();
        let (done, result) = oneshot::channel();
        let wanted = Wanted {
            message: message(1, 1),
            missing: vec![blob(1, MAX_MESSAGE_BYTES + 1)],
            peers: vec![1u8],
        };
        let until = watch::channel(Some(NOW)).1;
        fetcher.add(wanted, waiter(done, until), Instant::now());
        let result = result.await.unwrap();
        assert!(matches!(result, Err(NetworkError::Late)), "{result:?}");
    }

    /// A caller that went away, as when the node stopped owing the fetch, wants nothing.
    #[test]
    fn a_fetch_whose_caller_went_away_starts_no_read() {
        let mut fetcher = Fetcher::default();
        drop(add(&mut fetcher, 1, 1, blobs(0, 1), vec![1]));
        let waiting = add(&mut fetcher, 2, 2, blobs(10, 1), vec![2]);
        let reads = start_all(&mut fetcher);
        assert_eq!(reads.len(), 1);
        assert_eq!(reads[0].peer, 2);
        drop(waiting);
    }
}
