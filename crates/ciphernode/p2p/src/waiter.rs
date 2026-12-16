// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! A caller's window over a network call. Each decision about a caller is judged by the clock at
//! that moment, under its window, never by a time read earlier.

use crate::{NetworkError, Until};
use e3_protocol::UnixSecs;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::oneshot;

pub(crate) type Done = oneshot::Sender<Result<(), NetworkError>>;

/// The wall clock a caller's window is judged by.
pub(crate) type Clock = fn() -> SystemTime;

/// A caller of a network call, a publish or a fetch, which wants its answer until it goes away or
/// until its time. Every decision about it reads the clock with its window held, so a window that
/// closes meanwhile closes after the decision. One dropped unanswered, as when the driver stops,
/// answers that the node stopped, or that its time came.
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

    pub(crate) fn with_clock(done: Done, until: Until, clock: Clock) -> Self {
        Self {
            done: Some(done),
            until,
            clock,
        }
    }

    /// Runs `act` while the caller still waits, with its window held: it is there, and its window
    /// is open now.
    pub(crate) fn while_waiting<R>(&self, act: impl FnOnce() -> R) -> Option<R> {
        let window = self.until.borrow();
        let there = self.done.as_ref().is_some_and(|done| !done.is_closed());
        (there && !closed(&window, (self.clock)())).then(act)
    }

    /// Answers how the call ended, or that its end came too late for the caller.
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
