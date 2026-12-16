// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! One E3 at this node: its stage, its DKG from the committee's finalization, and its decryption
//! from the key's publication.

use crate::{
    accusation::{Accusations, Fault, Slashing, Verdict},
    decryption::{
        committee_hash, setup_binding, Decryption, DecryptionWorkResult, Handover, PublishedKey,
    },
    dkg::{AttestationContext, Dkg, DkgTiming, DkgWorkResult, KeyAnchors},
    node::{
        BlobFetch, Body, Check, Classified, CommitteeRequest, CommitteeSeed, CryptoParams, DataRef,
        Duty, DutyCall, Effect, FetchFailed, Kind, Note, Noted, Owing, PeerMessage, Protocol,
        Purpose, Scope, Serves, Stage, Submission, Transaction, WorkResult,
    },
    resend::Resend,
    BlobRef, E3Id, UnixSecs,
};
use alloy_primitives::{Address, Bytes, B256};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct E3 {
    id: E3Id,
    me: Address,
    pub stage: Stage,
    pub params: CryptoParams,
    /// The Interfold contract that holds the request.
    pub interfold: Address,
    pub attestation: AttestationContext,
    /// From the committee's finalization on; a node outside the committee ends the E3 instead.
    pub dkg: Option<Dkg>,
    /// From the key's publication on.
    pub decryption: Option<Decryption>,
    /// From the committee's finalization on, if the request snapshotted a slashing manager.
    accusations: Option<Accusations>,
    /// What the request snapshotted for slashing; unknown before the node saw the facts.
    slashing: Option<Slashing>,
    pub request: CommitteeRequest,
    selection: Selection,
    /// Checks of members' proofs this E3 waits for; one that fails can end in an accusation. A
    /// check leaves with its result or at its deadline, whichever comes first, so a result after
    /// that is stale.
    checks: BTreeSet<Check>,
    /// Who is on the committee now: the chain's list, less the members it expelled since.
    committee: BTreeSet<Address>,
    resend: Resend,
    /// The deadline of each stage whose failure this node watches, as the contract counts it.
    deadlines: BTreeMap<Stage, UnixSecs>,
    /// This node's turn to mark the E3 failed and to settle it: its party ID in the committee,
    /// before that its place among the request's eligible operators.
    slot: Option<u64>,
    /// How the chain ended the E3, once it did.
    end: Option<End>,
    /// How far this node got with each call it owes.
    calls: BTreeMap<Duty, Call>,
    /// The message in each sender's slot whose blobs this node fetches. Another message for that
    /// slot is dropped until this one is taken or counts for nothing, so a member makes the node
    /// download one message at a time of each kind, and of each accusation.
    fetching: BTreeMap<(Address, Kind), Fetching>,
}

/// One message whose blobs this node brings in, at most one try at a time. The slot holds while
/// the message would still be admitted, as far as its sender's signatures were: its scope is owed
/// and its handler still wants a message like it from its sender. Once it counts for nothing, the
/// slot frees for the sender's next message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Fetching {
    id: B256,
    attempt: u32,
    running: bool,
    message: PeerMessage,
}

/// Where this node is in the selection of the request's committee.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Selection {
    /// The registry has not accepted the request's randomness.
    Unseeded,
    /// The node ranks with the seed whenever its rank can change: at the seed, at the eligibility
    /// answer, and when its standing changes before the deadline.
    Seeded(CommitteeSeed),
    /// The node waits until `by` for the bonding registry to say which operators may hold a seat,
    /// then ranks with `seed`. A change in its standing ranks it without the answer meanwhile.
    Reading { seed: CommitteeSeed, by: UnixSecs },
    /// The node submitted its ticket. An eligibility read still out no longer matters: no rank
    /// changes a submitted ticket.
    Ticketed(Ticket),
    /// The answer came while the node was behind the chain: it ranks with it at the catch-up,
    /// against every fact the chain logged, such as an E3 that failed and gave a ticket back.
    Answered {
        seed: CommitteeSeed,
        eligible: Option<BTreeSet<Address>>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum End {
    Completed,
    Failed(Failure),
}

/// Why the node keeps an E3.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Keep {
    /// This node has not read the chain's completion or failure of the E3. The chain logs a failed
    /// stage apart from the failure, and the E3 waits here between the two.
    Live,
    /// An accusation window is open until then.
    Accusations(UnixSecs),
    /// Evidence still on its way can end in an accusation until it stops counting.
    Evidence(UnixSecs),
    /// This node settles the failed E3 in its turn, until the chain has settled it.
    Settlement,
    /// Accusations that expel no member can come, and be appealed, even after settlement, until
    /// governance releases the failed E3's slashing dependencies. They can need the committee's
    /// work and its blobs.
    Release,
    /// Accusations about the failed E3 can come until the manager stops taking slashes.
    Accusable(UnixSecs),
}

impl Keep {
    /// When the reason lapses by itself; a reason without a time waits for the chain.
    fn until(self) -> Option<UnixSecs> {
        match self {
            Keep::Accusations(at) | Keep::Evidence(at) | Keep::Accusable(at) => Some(at),
            Keep::Live | Keep::Settlement | Keep::Release => None,
        }
    }
}

/// The chain failed the E3.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Failure {
    at: UnixSecs,
    settled: bool,
    released: bool,
}

/// This node's ticket, its rank among the candidates, and the committee deadline.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Ticket {
    number: u64,
    rank: usize,
    deadline: UnixSecs,
}

/// What this node did at a duty so far.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Call {
    /// The stage and deadline the node last made the call for. A later stage, or a moved
    /// deadline, owes the call again.
    made: Option<(Stage, UnixSecs)>,
    /// The last turn the node found long past.
    late: Option<Late>,
}

/// A turn the node found long past, because it was not running when the turn came. The turns for
/// its deadline count from when the node found it, whatever the stage: the contract sets the DKG
/// deadline to the committee deadline plus the DKG window, the moment the request's watch waits
/// for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Late {
    deadline: UnixSecs,
    found: UnixSecs,
}

/// Nodes that can make the same call take turns, 30 seconds apart from one second after its
/// deadline, because any of them can stay silent; the contract takes the first call. Places past
/// the twentieth share its turn, so every node keeps one, at a bounded delay.
const TURN: UnixSecs = 30;
const TURNS: u64 = 20;

/// A node this far past its turn was not running: others likely restarted with it, and without
/// the turn order they would all call at once.
const LONG_PAST: UnixSecs = TURN;

fn turn(start: UnixSecs, place: u64) -> UnixSecs {
    start + 1 + TURN * place.min(TURNS - 1)
}

impl E3 {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        id: E3Id,
        me: Address,
        params: CryptoParams,
        interfold: Address,
        attestation: AttestationContext,
        request: CommitteeRequest,
        committee_deadline: UnixSecs,
        slot: Option<u64>,
        slashing: Option<Slashing>,
    ) -> Self {
        Self {
            id,
            me,
            stage: Stage::Requested,
            params,
            interfold,
            attestation,
            dkg: None,
            decryption: None,
            accusations: None,
            slashing,
            request,
            selection: Selection::Unseeded,
            checks: BTreeSet::new(),
            committee: BTreeSet::new(),
            resend: Resend::default(),
            deadlines: BTreeMap::from([(Stage::Requested, committee_deadline)]),
            slot,
            end: None,
            calls: BTreeMap::new(),
            fetching: BTreeMap::new(),
        }
    }

    /// The registry accepted the randomness, so tickets are due by `committee_deadline`. Ticket
    /// holders finalize the committee after it, and `finalizeCommittee` fails one short of its
    /// threshold. If no ticket holder acts, the contract fails a committee that met its threshold
    /// only after the DKG window too, so the watch waits that long.
    pub(crate) fn seeded(&mut self, seed: CommitteeSeed) {
        let deadline = seed.deadline + self.request.dkg_window;
        self.deadlines.insert(Stage::Requested, deadline);
        if let Selection::Unseeded | Selection::Seeded(_) = &self.selection {
            self.selection = Selection::Seeded(seed);
        }
    }

    /// The chain moved the E3 to `stage`, unless it already moved it past.
    pub(crate) fn advance(&mut self, stage: Stage) {
        self.stage = self.stage.max(stage);
    }

    /// A stage the chain reached, with the deadline after which the contract fails it.
    fn reach(&mut self, stage: Stage, deadline: UnixSecs) {
        self.advance(stage);
        self.deadlines.insert(stage, deadline);
    }

    pub(crate) fn failed(&mut self, at: UnixSecs) {
        self.advance(Stage::Failed);
        if !matches!(self.end, Some(End::Failed(_))) {
            self.end = Some(End::Failed(Failure {
                at,
                settled: false,
                released: false,
            }));
        }
    }

    pub(crate) fn settled(&mut self) {
        if let Some(End::Failed(failure)) = &mut self.end {
            failure.settled = true;
        }
    }

    pub(crate) fn released(&mut self) {
        if let Some(End::Failed(failure)) = &mut self.end {
            failure.released = true;
        }
    }

    /// The chain completed the E3. The node keeps it while accusation work remains: open windows,
    /// or evidence still on its way.
    pub(crate) fn complete(&mut self) {
        self.end = Some(End::Completed);
        self.advance(Stage::Complete);
    }

    /// Why the node keeps the E3.
    fn keeps(&self) -> Vec<Keep> {
        let mut keeps = Vec::new();
        match self.end {
            None => keeps.push(Keep::Live),
            Some(End::Completed) => {
                let accusations = self.accusations.as_ref().and_then(Accusations::closes_at);
                keeps.extend(accusations.map(Keep::Accusations));
                let evidence = self.reporting_ends().and(self.evidence_until());
                keeps.extend(evidence.map(Keep::Evidence));
            }
            Some(End::Failed(failure)) => {
                if self.slot.is_some() && !failure.settled {
                    keeps.push(Keep::Settlement);
                }
                if self.has_work() && !failure.released {
                    keeps.push(Keep::Release);
                }
                let accusable = self.reporting_ends().unwrap_or(failure.at);
                keeps.push(Keep::Accusable(accusable.max(failure.at)));
            }
        }
        keeps
    }

    /// When the node lets the E3 go: when the last reason to keep it lapses. A reason that waits
    /// for the chain keeps it with no end.
    pub(crate) fn ends_at(&self) -> Option<UnixSecs> {
        let mut keeps = self.keeps().into_iter();
        keeps.try_fold(0, |end, keep| Some(end.max(keep.until()?)))
    }

    /// What this node would give up for this E3 if its state were deleted, in words for an
    /// operator about to do that.
    pub fn owes(&self) -> Vec<&'static str> {
        let mut owed = Vec::new();
        if self.dkg.is_some() || self.decryption.is_some() {
            owed.push("its key share");
        }
        if self.accuses() {
            owed.push("an open accusation window");
        }
        for keep in self.keeps() {
            match keep {
                Keep::Settlement => owed.push("settling the failed E3 on chain"),
                Keep::Release => {
                    owed.push("the work a late accusation may need, until governance releases it")
                }
                Keep::Live | Keep::Accusations(_) | Keep::Evidence(_) | Keep::Accusable(_) => {}
            }
        }
        owed
    }

    /// Whether the E3 still has DKG, decryption or accusation work, which the blobs of the E3
    /// serve.
    pub fn has_work(&self) -> bool {
        self.dkg.is_some() || self.decryption.is_some() || self.accuses()
    }

    /// Whether an accusation's window is still open.
    pub(crate) fn accuses(&self) -> bool {
        self.accusations.as_ref().is_some_and(Accusations::running)
    }

    pub(crate) fn finalize(
        &mut self,
        now: UnixSecs,
        members: Vec<Address>,
        timing: DkgTiming,
    ) -> Vec<Effect> {
        self.reach(Stage::CommitteeFinalized, timing.deadline);
        self.committee = members.iter().copied().collect();
        self.slot = members
            .iter()
            .position(|member| *member == self.me)
            .map(|party| party as u64);
        // A synchronized E3 accuses no one: a failed check only leaves the sender's slot empty.
        let accuses = self.params.protocol == Protocol::SecretShared;
        self.accusations = self.slashing.filter(|_| accuses).map(|slashing| {
            let members = members.clone();
            Accusations::new(self.id, self.me, self.params, members, slashing)
        });
        let binding = (self.params.protocol == Protocol::Synchronized).then(|| {
            setup_binding(
                self.id,
                self.interfold,
                committee_hash(&members),
                self.params.config,
            )
        });
        let (dkg, effects) = Dkg::start(
            self.id,
            self.me,
            members,
            self.params,
            timing,
            self.attestation,
            binding,
            now,
        );
        self.dkg = Some(dkg);
        self.sent(now, effects)
    }

    /// The chain's key, committee order, and roster are the authority for decryption. This node's
    /// DKG supplies its sealed decryption key only if it summed that key over the same roster;
    /// shares from a key over another roster would not combine. A synchronized key's authority
    /// must also repeat the setup this node's recipient join fixed, and the key commitment the one
    /// it aggregated: a share under another setup would open this node's key to it. A key
    /// published under the other protocol than the request's starts no decryption: the contracts
    /// route each request to one.
    pub(crate) fn key_published(
        &mut self,
        committee: Vec<Address>,
        roster: Vec<Address>,
        commitment: B256,
        compute_deadline: UnixSecs,
        anchors: KeyAnchors,
    ) {
        self.reach(Stage::KeyPublished, compute_deadline);
        let Some(dkg) = &mut self.dkg else {
            return;
        };
        if anchors.protocol() != self.params.protocol {
            return;
        }
        dkg.key_published();
        let same_roster = dkg.roster_members().as_ref() == Some(&roster);
        let own_setup = match &anchors {
            KeyAnchors::SecretShared(_) => true,
            KeyAnchors::Synchronized(authority) => dkg.repeats_own_setup(authority, commitment),
        };
        let key = dkg.decryption_key().filter(|_| same_roster && own_setup);
        let handover = Handover {
            roster,
            key,
            // The E3 records every expulsion; a DKG that failed here stopped recording them.
            expelled: dkg
                .members()
                .iter()
                .filter(|member| !self.committee.contains(*member))
                .copied()
                .collect(),
            convicted: self
                .accusations
                .as_ref()
                .map(|accusations| accusations.convicted().clone())
                .unwrap_or_default(),
        };
        let published = PublishedKey {
            interfold: self.interfold,
            committee,
            commitment,
            anchors,
        };
        let members = dkg.members().to_vec();
        self.decryption = Some(Decryption::new(
            self.id,
            self.me,
            members,
            self.params,
            handover,
            published,
        ));
    }

    pub(crate) fn ciphertext_ready(
        &mut self,
        now: UnixSecs,
        ciphertext: DataRef,
        commitment: B256,
        deadline: UnixSecs,
    ) -> Vec<Effect> {
        self.reach(Stage::CiphertextReady, deadline);
        let effects = match self.decryption_mut() {
            Some(decryption) => decryption.ciphertext_ready(ciphertext, commitment, deadline),
            None => Vec::new(),
        };
        self.sent(now, effects)
    }

    pub(crate) fn fetched(&mut self, now: UnixSecs, blob: BlobRef) -> Vec<Effect> {
        let effects = match self.decryption_mut() {
            Some(decryption) => decryption.ciphertext_fetched(now, blob),
            None => Vec::new(),
        };
        self.sent(now, effects)
    }

    /// Whether the node starts to wait for which operators may hold a seat: it ranks with `seed`
    /// once it knows, or at `by` without knowing. A wait under way goes on as it was.
    pub(crate) fn await_eligibility(&mut self, seed: CommitteeSeed, by: UnixSecs) -> bool {
        let waits = matches!(&self.selection, Selection::Unseeded | Selection::Seeded(_));
        if waits {
            self.selection = Selection::Reading { seed, by };
        }
        waits
    }

    /// The seed to rank with now that the answer came, unless the node took a ticket without it.
    pub(crate) fn answered(&mut self) -> Option<CommitteeSeed> {
        let Selection::Reading { seed, .. } = self.selection else {
            return None;
        };
        self.selection = Selection::Seeded(seed);
        Some(seed)
    }

    /// Keeps the answer that came while the node is behind the chain, for the catch-up.
    pub(crate) fn hold_answer(&mut self, eligible: Option<BTreeSet<Address>>) {
        if let Selection::Reading { seed, .. } = self.selection {
            self.selection = Selection::Answered { seed, eligible };
        }
    }

    /// The seed and the answer to rank with at the catch-up, if an answer waited for it.
    pub(crate) fn held_answer(&mut self) -> Option<(CommitteeSeed, Option<BTreeSet<Address>>)> {
        let Selection::Answered { seed, eligible } = &self.selection else {
            return None;
        };
        let held = (*seed, eligible.clone());
        self.selection = Selection::Seeded(*seed);
        Some(held)
    }

    /// The seed to rank with once the answer is late.
    pub(crate) fn unanswered(&mut self, now: UnixSecs) -> Option<CommitteeSeed> {
        let Selection::Reading { seed, by } = self.selection else {
            return None;
        };
        if by > now {
            return None;
        }
        self.selection = Selection::Seeded(seed);
        Some(seed)
    }

    /// Whether this node takes part in the E3: it holds a ticket, or a seat on the committee.
    pub(crate) fn takes_part(&self) -> bool {
        self.has_ticket() || self.dkg.is_some()
    }

    pub(crate) fn has_ticket(&self) -> bool {
        matches!(self.selection, Selection::Ticketed(_))
    }

    /// The request's seed while this node holds no ticket, to rank with when its standing changes.
    pub(crate) fn seed_without_ticket(&self) -> Option<CommitteeSeed> {
        match &self.selection {
            Selection::Seeded(seed)
            | Selection::Reading { seed, .. }
            | Selection::Answered { seed, .. } => Some(*seed),
            Selection::Unseeded | Selection::Ticketed(_) => None,
        }
    }

    pub(crate) fn check_started(&mut self, check: Check) {
        self.checks.insert(check);
    }

    /// Whether this E3 still waits for `check`.
    pub(crate) fn waits_for(&self, check: &Check) -> bool {
        self.checks.contains(check)
    }

    /// The time from which this E3 no longer waits for `check`. A check whose verdict can accuse
    /// lives until the slashing manager stops taking slashes about the E3, however the E3 ends; a
    /// check of an accused proof, until the last window that waits for it closes, which is no
    /// later. A check whose verdict cannot accuse lives until the verdict stops counting.
    pub(crate) fn check_until(&self, check: &Check) -> Option<UnixSecs> {
        let accusations = self.accusations.as_ref().filter(|open| open.enabled());
        match (check, accusations) {
            (Check::Accused(proof_type, proof), Some(accusations)) => {
                Some(accusations.waits_until(*proof_type, proof))
            }
            (_, Some(accusations)) => Some(accusations.reporting_ends()),
            (
                Check::Key(_) | Check::Shares(_) | Check::DecryptionKey(_) | Check::Keyshare(_),
                None,
            ) => self.dkg.as_ref().map(|dkg| dkg.counts_until(check)),
            (Check::DecryptionShares(_), None) => self.decryption_window_end(),
            (Check::Accused(..), None) => None,
        }
    }

    /// The time from which the slashing manager takes no slash about the E3, if this node accuses
    /// for it.
    fn reporting_ends(&self) -> Option<UnixSecs> {
        let accusations = self.accusations.as_ref().filter(|open| open.enabled());
        accusations.map(Accusations::reporting_ends)
    }

    /// The checks whose deadline passed end unanswered.
    fn pass_check_deadlines(&mut self, now: UnixSecs) {
        let ended: Vec<Check> = self
            .checks
            .iter()
            .filter(|check| self.check_until(check).is_some_and(|until| now >= until))
            .cloned()
            .collect();
        for check in ended {
            self.checks.remove(&check);
        }
    }

    /// When the last evidence still on its way stops counting: a check of a member's proof, or the
    /// proof of an accusation, also one whose fetch failed and waits for its re-send.
    fn evidence_until(&self) -> Option<UnixSecs> {
        let checks = self
            .checks
            .iter()
            .filter_map(|check| self.check_until(check));
        let fetches = self
            .fetching
            .iter()
            .filter(|((_, kind), _)| matches!(kind, Kind::Accusation(_)))
            .filter_map(|(_, fetching)| self.scope_until(fetching.message.body.scope()));
        checks.chain(fetches).max()
    }

    /// Whether the work `scope` covers still runs here, whatever the time.
    fn scope_runs(&self, scope: Scope) -> bool {
        match scope {
            Scope::Held | Scope::Record | Scope::Ballot(_) => true,
            Scope::Live => self.running(),
            Scope::Dkg | Scope::Keys => self.running() && self.dkg_running(),
            Scope::Decryption => self.running() && self.decryption_running(),
        }
    }

    /// The time from which `scope` is no longer owed, as far as this node knows it now.
    fn scope_until(&self, scope: Scope) -> Option<UnixSecs> {
        match scope {
            Scope::Dkg => self.dkg.as_ref().map(Dkg::deadline),
            Scope::Keys => self.dkg.as_ref().map(Dkg::key_cutoff),
            Scope::Decryption => self.decryption_window_end(),
            Scope::Ballot(ballot) => self
                .accusations
                .as_ref()
                .map(|accusations| accusations.closes(&ballot)),
            Scope::Live | Scope::Held | Scope::Record => None,
        }
    }

    /// Whether `scope` is owed at `now`: before any step that ends it has run.
    fn scope_owed(&self, now: UnixSecs, scope: Scope) -> bool {
        self.scope_runs(scope) && self.scope_until(scope).is_none_or(|until| now < until)
    }

    /// Whether the E3 still owes `owing`, whatever the time: the runtime holds it to
    /// [`Self::owed_until`].
    pub(crate) fn is_owed(&self, owing: &Owing) -> bool {
        self.scope_runs(owing.scope)
            && match &owing.serves {
                None => true,
                Some(Serves::Check(check)) => self.waits_for(check),
                Some(Serves::Fetch {
                    sender,
                    kind,
                    id,
                    attempt,
                }) => self
                    .fetching
                    .get(&(*sender, *kind))
                    .is_some_and(|fetching| fetching.id == *id && fetching.attempt == *attempt),
                Some(Serves::Slash { voters }) => self
                    .accusations
                    .as_ref()
                    .is_some_and(|cases| voters.iter().all(|voter| cases.is_member(*voter))),
                Some(Serves::Vote(ballot)) => self
                    .accusations
                    .as_ref()
                    .is_some_and(|cases| cases.own_vote_counts(ballot)),
                Some(Serves::Duty(duty, call)) => self.calls_for(*duty, *call),
            }
    }

    /// The time from which `owing` is no longer owed, whatever this node has seen since.
    pub(crate) fn owed_until(&self, owing: &Owing) -> Option<UnixSecs> {
        let check = match &owing.serves {
            Some(Serves::Check(check)) => self.check_until(check),
            Some(
                Serves::Fetch { .. } | Serves::Slash { .. } | Serves::Vote(_) | Serves::Duty(..),
            )
            | None => None,
        };
        self.scope_until(owing.scope).into_iter().chain(check).min()
    }

    pub(crate) fn submit_ticket(
        &mut self,
        number: u64,
        rank: usize,
        deadline: UnixSecs,
    ) -> Vec<Effect> {
        self.selection = Selection::Ticketed(Ticket {
            number,
            rank,
            deadline,
        });
        vec![self.submit(Transaction::SubmitTicket { ticket: number })]
    }

    /// Whether a message of `body`'s kind has its handler here yet; until then it waits in the
    /// hold.
    pub(crate) fn routes(&self, body: &Body) -> bool {
        match body {
            Body::Dkg(_) => self.dkg.is_some(),
            Body::Decryption(_) => self.decryption.is_some(),
            Body::Accusation(_) => self.accusations.is_some(),
        }
    }

    /// The E3's committee now; empty until the chain names one with this node on it.
    pub(crate) fn committee(&self) -> &BTreeSet<Address> {
        &self.committee
    }

    /// Whether this node takes `message` now; it can tell before it fetches any blob the message
    /// names. A message whose scope is no longer owed counts for nothing, even before the step
    /// that ends the scope has run.
    pub(crate) fn admits(&self, now: UnixSecs, message: &PeerMessage) -> bool {
        let sender = message.sender;
        self.scope_owed(now, message.body.scope())
            && match &message.body {
                Body::Dkg(body) => self
                    .dkg
                    .as_ref()
                    .is_some_and(|dkg| dkg.admits(sender, body)),
                Body::Decryption(body) => self
                    .decryption
                    .as_ref()
                    .is_some_and(|decryption| decryption.admits(sender, body)),
                Body::Accusation(body) => self
                    .accusations
                    .as_ref()
                    .is_some_and(|accusations| accusations.admits(now, sender, body)),
            }
    }

    /// Whether `message`, admitted or on its way, would still count here, whatever the time and
    /// its signatures: the work its scope covers runs, and its handler still wants a message like
    /// it from its sender. Its scope's end bounds it in time.
    fn wants(&self, message: &PeerMessage) -> bool {
        let sender = message.sender;
        self.scope_runs(message.body.scope())
            && match &message.body {
                Body::Dkg(body) => self.dkg.as_ref().is_some_and(|dkg| dkg.wants(sender, body)),
                Body::Decryption(_) => self
                    .decryption
                    .as_ref()
                    .is_some_and(|decryption| decryption.wants(sender)),
                Body::Accusation(body) => self
                    .accusations
                    .as_ref()
                    .is_some_and(|accusations| accusations.wants(sender, body)),
            }
    }

    /// Frees the slots whose message no longer counts at `now`, which the node does after every
    /// step: whatever ends what a message counts for, a deadline, a verdict, a roster or an
    /// expulsion, frees its slot in the same step. Between steps, only time ends a slot.
    pub(crate) fn free_fetches(&mut self, now: UnixSecs) {
        let fetching = std::mem::take(&mut self.fetching);
        self.fetching = fetching
            .into_iter()
            .filter(|(_, fetching)| {
                self.scope_owed(now, fetching.message.body.scope()) && self.wants(&fetching.message)
            })
            .collect();
    }

    /// What to do with `message`, which has its handler here. Each sender fills its own slot per
    /// kind, and per accusation, and a slot fetches only the first message it is offered, retrying
    /// it after a failure: what one sender makes this node download stays one message's blobs per
    /// slot at a time, and a fetch that fails holds up no other.
    pub(crate) fn classify(&self, now: UnixSecs, message: &PeerMessage) -> Classified {
        if !self.admits(now, message) {
            return Classified::Drop;
        }
        if message.blobs().is_empty() {
            return Classified::Deliver;
        }
        let slot = (message.sender, message.body.kind());
        let taken = self.fetching.get(&slot);
        match taken.filter(|fetching| self.scope_owed(now, fetching.message.body.scope())) {
            None => Classified::Fetch,
            Some(fetching) if fetching.id == message.id() && !fetching.running => Classified::Fetch,
            Some(_) => Classified::Drop,
        }
    }

    /// Starts a try at the blobs of `message`, which `classify` found it should fetch.
    pub(crate) fn start_fetch(&mut self, message: PeerMessage) -> Effect {
        let id = message.id();
        let slot = (message.sender, message.body.kind());
        let attempt = self
            .fetching
            .get(&slot)
            .filter(|fetching| fetching.id == id)
            .map_or(0, |fetching| fetching.attempt.saturating_add(1));
        let fetching = Fetching {
            id,
            attempt,
            running: true,
            message: message.clone(),
        };
        self.fetching.insert(slot, fetching);
        Effect::FetchBlobs(BlobFetch { message, attempt })
    }

    /// The try `failed` names is over; the sender's re-send of the message starts the next.
    pub(crate) fn fetch_failed(&mut self, failed: &FetchFailed) {
        if let Some(fetching) = self
            .fetching
            .get_mut(&(failed.sender, failed.kind))
            .filter(|fetching| fetching.id == failed.id && fetching.attempt == failed.attempt)
        {
            fetching.running = false;
        }
    }

    pub(crate) fn receive(&mut self, now: UnixSecs, message: PeerMessage) -> Vec<Effect> {
        let slot = (message.sender, message.body.kind());
        if self
            .fetching
            .get(&slot)
            .is_some_and(|fetching| fetching.id == message.id())
        {
            self.fetching.remove(&slot);
        }
        let effects = match message.body {
            Body::Dkg(body) => match self.dkg_mut() {
                Some(dkg) => dkg.receive(now, message.sender, body),
                None => Vec::new(),
            },
            Body::Decryption(body) => match self.decryption_mut() {
                Some(decryption) => decryption.receive(now, message.sender, body),
                None => Vec::new(),
            },
            Body::Accusation(body) => match &mut self.accusations {
                Some(accusations) => accusations.receive(now, message.sender, body),
                None => Vec::new(),
            },
        };
        self.bar_convicted_aggregators();
        self.sent(now, effects)
    }

    pub(crate) fn job_done(&mut self, now: UnixSecs, result: WorkResult) -> Vec<Effect> {
        // A check answers once: a verdict on one that already answered, or that ended unanswered
        // at its deadline, neither counts nor accuses.
        if let Some(check) = result.check() {
            if !self.checks.remove(&check) {
                return Vec::new();
            }
        }
        let fault = fault_of(&result);
        let mut effects = match result {
            WorkResult::Dkg(result) => match self.dkg_mut() {
                Some(dkg) => dkg.job_done(now, result),
                None => Vec::new(),
            },
            WorkResult::Decryption(result) => match self.decryption_mut() {
                Some(decryption) => decryption.job_done(now, result),
                None => Vec::new(),
            },
            WorkResult::Accusation(result) => match &mut self.accusations {
                Some(accusations) => accusations.verified(now, result),
                None => Vec::new(),
            },
        };
        if let Some((member, fault)) = fault {
            effects.push(Effect::Note(Note {
                e3: self.id,
                event: Noted::ProofFailed {
                    member,
                    proof_type: fault.proof_type,
                },
            }));
            effects.extend(self.accuse(now, member, fault));
        }
        self.bar_convicted_aggregators();
        self.sent(now, effects)
    }

    /// Accuse `member` of the signed proof it sent that `fault` names.
    fn accuse(&mut self, now: UnixSecs, member: Address, fault: Fault) -> Vec<Effect> {
        let signed = self
            .dkg
            .as_ref()
            .and_then(|dkg| dkg.signed_proof(member, fault.proof_type, &fault.proof))
            .or_else(|| {
                let decryption = self.decryption.as_ref()?;
                decryption.signed_proof(member, fault.proof_type, &fault.proof)
            });
        match (signed, &mut self.accusations) {
            (Some(signed), Some(accusations)) => {
                accusations.accuse(now, member, fault.proof_type, signed, fault.data_hash)
            }
            _ => Vec::new(),
        }
    }

    pub(crate) fn signed(
        &mut self,
        now: UnixSecs,
        purpose: Purpose,
        signatures: Vec<Bytes>,
    ) -> Vec<Effect> {
        let effects = match purpose {
            Purpose::Dkg(purpose) => match self.dkg_mut() {
                Some(dkg) => dkg.signed(now, purpose, signatures),
                None => Vec::new(),
            },
            Purpose::Decryption(purpose) => match self.decryption_mut() {
                Some(decryption) => decryption.signed(now, purpose, signatures),
                None => Vec::new(),
            },
            Purpose::Accusation(ballot) => match &mut self.accusations {
                Some(accusations) => accusations.signed(now, ballot, signatures),
                None => Vec::new(),
            },
        };
        self.bar_convicted_aggregators();
        self.sent(now, effects)
    }

    /// A member that H members found sending a failing proof takes no new aggregation turn of the
    /// E3, so it cannot hold a phase for its budget: the step's deadline pass hands its phases
    /// over. The chain expels it only if a slash that affects the committee executes.
    fn bar_convicted_aggregators(&mut self) {
        let convicted: Vec<Address> = match &self.accusations {
            Some(accusations) => accusations.convicted().iter().copied().collect(),
            None => return,
        };
        for member in convicted {
            if let Some(dkg) = self.dkg_mut() {
                dkg.convict(member);
            }
            if let Some(decryption) = self.decryption_mut() {
                decryption.convict(member);
            }
        }
    }

    pub(crate) fn expel(&mut self, now: UnixSecs, member: Address) -> Vec<Effect> {
        self.committee.remove(&member);
        let mut effects = Vec::new();
        if let Some(dkg) = self.dkg_mut() {
            effects.extend(dkg.expel(member));
        }
        if let Some(decryption) = self.decryption_mut() {
            decryption.expel(member);
        }
        if let Some(accusations) = &mut self.accusations {
            accusations.expel(now, member);
        }
        self.sent(now, effects)
    }

    /// The chain read to its head: the node hears its peers again from `now`.
    pub(crate) fn caught_up(&mut self, now: UnixSecs) {
        if let Some(dkg) = self.dkg_mut() {
            dkg.caught_up(now);
        }
    }

    pub(crate) fn pass_deadlines(&mut self, now: UnixSecs) -> Vec<Effect> {
        self.note_turns_long_past(now);
        self.pass_check_deadlines(now);
        let mut effects = Vec::new();
        for duty in Duty::ALL {
            let Some((stage, deadline, _)) = self.owed(duty) else {
                continue;
            };
            if self.due(duty).is_some_and(|due| now >= due) {
                self.calls.entry(duty).or_default().made = Some((stage, deadline));
                let call = DutyCall { stage, deadline };
                effects.push(self.submit(duty.transaction(call)));
            }
        }
        if let Some(dkg) = self.dkg_mut() {
            effects.extend(dkg.pass_deadlines(now));
        }
        if let Some(decryption) = self.decryption_mut() {
            effects.extend(decryption.pass_deadlines(now));
        }
        if let Some(accusations) = &mut self.accusations {
            effects.extend(accusations.pass_deadlines(now));
        }
        let mut effects = self.sent(now, effects);
        let mut resend = std::mem::take(&mut self.resend);
        let again = resend.due(now, |body, at| self.resends(body, at));
        self.resend = resend;
        effects.extend(again.into_iter().map(Effect::Gossip));
        effects
    }

    /// Whether a send of this node's message at `at` is still owed: its scope is, as for the
    /// message's first send, and this node's vote in an accusation's window can still count.
    fn resends(&self, body: &Body, at: UnixSecs) -> bool {
        self.scope_owed(at, body.scope())
            && match body {
                Body::Accusation(message) => self
                    .accusations
                    .as_ref()
                    .is_some_and(|accusations| accusations.own_vote_counts(&message.ballot())),
                Body::Dkg(_) | Body::Decryption(_) => true,
            }
    }

    pub(crate) fn next_deadline(&self) -> Option<UnixSecs> {
        let work = self.running().then(|| {
            let dkg = self.dkg.as_ref().and_then(Dkg::next_deadline);
            let decryption = self.decryption.as_ref().and_then(Decryption::next_deadline);
            let reading = match &self.selection {
                Selection::Reading { by, .. } => Some(*by),
                _ => None,
            };
            dkg.into_iter()
                .chain(decryption)
                .chain(self.due(Duty::Finalize))
                .chain(self.due(Duty::MarkFailed))
                .chain(reading)
                .min()
        });
        let resend = self.resend.next_deadline(|body, at| self.resends(body, at));
        let accusation_due = self
            .accusations
            .as_ref()
            .and_then(Accusations::next_deadline);
        let checks = self
            .checks
            .iter()
            .filter_map(|check| self.check_until(check));
        let fetches = self
            .fetching
            .values()
            .filter_map(|fetching| self.scope_until(fetching.message.body.scope()));
        [
            self.ends_at(),
            work.flatten(),
            resend,
            accusation_due,
            self.due(Duty::Settle),
            checks.min(),
            fetches.min(),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// The stage the E3 is in, and its deadline if this node watches it.
    fn watched(&self) -> Option<(Stage, UnixSecs)> {
        let deadline = self.deadlines.get(&self.stage)?;
        Some((self.stage, *deadline))
    }

    /// The call the chain waits for at `duty` that this node can make: the stage and deadline it
    /// is for, and the node's place among those that can make it.
    fn open(&self, duty: Duty) -> Option<(Stage, UnixSecs, u64)> {
        Some(match duty {
            Duty::Finalize => match &self.selection {
                Selection::Ticketed(ticket) if self.stage == Stage::Requested => {
                    (Stage::Requested, ticket.deadline, ticket.rank as u64)
                }
                _ => return None,
            },
            Duty::MarkFailed => {
                let (stage, deadline) = self.watched()?;
                (stage, deadline, self.slot?)
            }
            Duty::Settle => match self.end {
                Some(End::Failed(failure)) if !failure.settled => {
                    (Stage::Failed, failure.at, self.slot?)
                }
                _ => return None,
            },
        })
    }

    /// Whether the chain still waits for `call` at `duty`: the open call is for its stage and
    /// deadline. A call made for a stage the E3 has since left is not, though the next stage opens
    /// the same call again at its own deadline, and the node makes that one anew.
    fn calls_for(&self, duty: Duty, call: DutyCall) -> bool {
        self.open(duty)
            .is_some_and(|(stage, deadline, _)| DutyCall { stage, deadline } == call)
    }

    /// The call this node owes at `duty`: an open one it has not made yet for its stage and
    /// deadline.
    fn owed(&self, duty: Duty) -> Option<(Stage, UnixSecs, u64)> {
        let (stage, deadline, place) = self.open(duty)?;
        let made = self.calls.get(&duty).and_then(|call| call.made);
        (made != Some((stage, deadline))).then_some((stage, deadline, place))
    }

    /// When this node's turn at `duty` comes, if it owes the call.
    fn due(&self, duty: Duty) -> Option<UnixSecs> {
        let (_, deadline, place) = self.owed(duty)?;
        let late = self.calls.get(&duty).and_then(|call| call.late);
        let start = match late {
            Some(late) if late.deadline == deadline => late.found,
            _ => deadline,
        };
        Some(turn(start, place))
    }

    /// A turn found long past counts from now: the node was not running when it came.
    fn note_turns_long_past(&mut self, now: UnixSecs) {
        for duty in Duty::ALL {
            let (Some((_, deadline, _)), Some(due)) = (self.owed(duty), self.due(duty)) else {
                continue;
            };
            if now > due + LONG_PAST {
                let late = Late {
                    deadline,
                    found: now,
                };
                self.calls.entry(duty).or_default().late = Some(late);
            }
        }
    }

    fn submit(&self, transaction: Transaction) -> Effect {
        Effect::Submit(Submission {
            e3: self.id,
            transaction,
        })
    }

    /// Keep this node's messages for sending again while their work runs.
    fn sent(&mut self, now: UnixSecs, effects: Vec<Effect>) -> Vec<Effect> {
        for effect in &effects {
            if let Effect::Gossip(message) = effect {
                self.resend.record(now, message.clone());
            }
        }
        effects
    }

    /// The chain has neither failed nor completed the E3; after either, only accusation work
    /// remains.
    pub(crate) fn running(&self) -> bool {
        !matches!(self.stage, Stage::Failed | Stage::Complete)
    }

    /// Whether this node's DKG still wants its work.
    pub(crate) fn dkg_running(&self) -> bool {
        self.dkg.as_ref().is_some_and(Dkg::running)
    }

    /// Whether this node's decryption still wants its work: until it ends, at the latest at the
    /// decryption deadline.
    pub(crate) fn decryption_running(&self) -> bool {
        self.decryption.as_ref().is_some_and(Decryption::running)
    }

    /// When the decryption window ends, once the chain named the ciphertext.
    pub(crate) fn decryption_window_end(&self) -> Option<UnixSecs> {
        self.decryption.as_ref().and_then(Decryption::window_end)
    }

    /// The blobs of this node's decryption shares, each with the end of its window.
    pub(crate) fn own_share_windows(&self) -> impl Iterator<Item = (B256, UnixSecs)> + '_ {
        self.decryption
            .iter()
            .flat_map(Decryption::own_share_windows)
    }

    fn dkg_mut(&mut self) -> Option<&mut Dkg> {
        let running = self.running();
        self.dkg.as_mut().filter(|_| running)
    }

    fn decryption_mut(&mut self) -> Option<&mut Decryption> {
        let running = self.running();
        self.decryption.as_mut().filter(|_| running)
    }
}

/// The member and the failing proof that a check found, if any.
fn fault_of(result: &WorkResult) -> Option<(Address, Fault)> {
    let (member, verdict) = match result {
        WorkResult::Dkg(DkgWorkResult::EncryptionKeyChecked { sender, verdict }) => {
            (sender, verdict)
        }
        WorkResult::Dkg(DkgWorkResult::SharesChecked { dealer, verdict }) => (dealer, verdict),
        WorkResult::Dkg(DkgWorkResult::DecryptionKeyChecked { member, verdict })
        | WorkResult::Dkg(DkgWorkResult::KeyshareChecked { member, verdict })
        | WorkResult::Decryption(DecryptionWorkResult::SharesChecked { member, verdict }) => {
            (member, verdict)
        }
        _ => return None,
    };
    match verdict {
        Verdict::Fails(fault) => Some((*member, fault.clone())),
        Verdict::Valid | Verdict::Invalid => None,
    }
}
