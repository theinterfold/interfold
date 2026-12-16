// SPDX-License-Identifier: LGPL-3.0-only
//
// This file is provided WITHOUT ANY WARRANTY;
// without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.

//! One committee member's DKG for one E3: its encryption key (C0), the threshold shares it deals
//! and receives (C1-C3), the roster, its decryption key (C4), its keyshare and proof fold, and,
//! as the key aggregator, the committee key (C5) and its publication. A synchronized E3 replaces
//! the folds and attestations with joins and consents (`synchronized`).

mod aggregation;
mod attestation;
mod consent;
mod decryption_key;
mod fold;
mod keys;
mod roster;
mod shares;
mod synchronized;
mod timing;

pub use aggregation::roster_fold_step;
pub use attestation::{AttestationContext, FoldAttestation};
pub use consent::Consent;
pub use timing::DkgTiming;

use crate::{
    accusation::Verdict,
    node::{
        Body, Check, CryptoParams, Effect, Job, Note, Noted, PeerMessage, Protocol, Purpose,
        Signing, Work,
    },
    proof::{ProofType, SignedProof, ZkProof},
    BlobRef, E3Id, SealedRef, UnixSecs,
};
use aggregation::Aggregation;
use alloy_primitives::{keccak256, Address, Bytes, B256};
use decryption_key::DecryptionKeys;
use fold::OwnFold;
use keys::Keys;
use roster::Rosters;
use serde::{Deserialize, Serialize};
use shares::{Dealt, Shares};
use std::collections::{BTreeMap, BTreeSet};
use synchronized::Synchronized;

/// What committee members send each other during the DKG.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DkgMessage {
    /// A member's BFV encryption key (C0).
    EncryptionKey(KeyMessage),
    /// A dealer's threshold shares for one recipient, with the proofs the recipient checks.
    Shares(Box<SharesMessage>),
    /// The dealers whose shares the sender verified, the sender included, ascending by member.
    /// A member's later report contains its earlier one.
    Ready(Vec<Dealer>),
    /// The H dealers whose shares every member sums into its decryption key, ascending by member.
    Roster(Vec<Dealer>),
    /// A roster member's proofs that its decryption key sums the roster's shares (C4).
    DecryptionKey(DecryptionKeyMessage),
    /// A roster member's public-key share and its C1 proof, for the public-key aggregator.
    Keyshare(KeyshareMessage),
    /// A roster member's recursive fold of its own DKG proofs, for the public-key aggregator.
    NodeFold(NodeFoldMessage),
    /// A synchronized dealer's join of its own C1-C3 proofs, which every member's recipient join
    /// takes in. The sender's envelope authenticates it, and no contract checks it.
    Join(ZkProof),
    /// A synchronized roster member's recipient join and its consent, for the key aggregator.
    Setup(SetupMessage),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetupMessage {
    pub join: ZkProof,
    /// The member's EIP-712 [`Consent`] to the publication's rows, which the registry checks.
    pub consent: Bytes,
}

/// What a synchronized member's recipient join fixes: the setup the key's publication repeats,
/// and the member's own row of it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Setup {
    /// One threshold-key commitment per roster member, in roster order.
    pub threshold_keys: Vec<B256>,
    pub dealer_batch: B256,
    /// The commitment of the key the roster members' public-key shares sum to.
    pub pk_commitment: B256,
    pub row: SetupRow,
}

/// One roster member's row of a synchronized key's authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetupRow {
    pub sk_commitment: B256,
    pub key_bundle: B256,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnSetup {
    pub join: ZkProof,
    pub setup: Setup,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeFoldMessage {
    pub fold: NodeFold,
    /// The member's EIP-712 signature over the fold's commitments for its committee slot, which
    /// the fold-attestation verifier checks.
    pub attestation: Bytes,
}

/// A roster member's aggregate commitments as the DKG proof that the chain verified carries them,
/// and the registry stores them: the key commitments that member's C6 proofs must name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyAnchor {
    pub sk_agg_commit: B256,
    pub esm_agg_commit: B256,
}

/// What the chain's confirmed key fixes for the checks after it, by the protocol that published
/// it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyAnchors {
    /// Each roster member's aggregate commitments, from the proof's public inputs.
    SecretShared(BTreeMap<Address, KeyAnchor>),
    /// The synchronized publication's authority, which its proof's public inputs repeat.
    Synchronized(SynchronizedAuthority),
}

impl KeyAnchors {
    pub fn protocol(&self) -> Protocol {
        match self {
            Self::SecretShared(_) => Protocol::SecretShared,
            Self::Synchronized(_) => Protocol::Synchronized,
        }
    }

    /// A secret-shared roster member's commitments, which its C6 proofs must name.
    pub fn of(&self, member: &Address) -> Option<KeyAnchor> {
        match self {
            Self::SecretShared(anchors) => anchors.get(member).copied(),
            Self::Synchronized(_) => None,
        }
    }
}

/// A synchronized key's authority, as the registry stores it (version 1): the verifier and
/// configuration the request froze, the setup binding, and one row per roster member in ascending
/// committee slot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SynchronizedAuthority {
    pub verifier: Address,
    pub config: B256,
    pub setup_binding: B256,
    pub dealer_batch: B256,
    /// The roster members' committee slots, ascending.
    pub party_ids: Vec<u32>,
    pub threshold_keys: Vec<B256>,
    pub sk_commitments: Vec<B256>,
    pub key_bundles: Vec<B256>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeFold {
    pub proof: ZkProof,
    pub sk_agg_commit: B256,
    pub esm_agg_commit: B256,
}

/// What the key's publication call and its chunks need.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyPublication {
    pub commitment: B256,
    pub public_key: BlobRef,
    pub proof: ZkProof,
    pub authorization: Authorization,
    /// The block the committee was finalized in: no chunk of the key is older.
    pub finalized_block: u64,
}

/// What lets the registry take the key, by protocol.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Authorization {
    /// `publishCommittee`: one fold attestation per roster member, ascending by party ID.
    Fold(Vec<SignedAttestation>),
    /// `publishSynchronizedCommittee`: the roster's committee slots, ascending, its dealer batch,
    /// and each roster member's consent in the same order.
    Synchronized {
        dealer_batch: B256,
        party_ids: Vec<u32>,
        consents: Vec<Bytes>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedAttestation {
    pub party_id: u64,
    /// The member in the party's committee slot, which the verifier binds to it.
    pub node: Address,
    pub sk_agg_commit: B256,
    pub esm_agg_commit: B256,
    pub signature: Bytes,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecryptionKeyMessage {
    pub c4a: SignedProof,
    /// One proof per smudging-noise set.
    pub c4b: Vec<SignedProof>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyshareMessage {
    pub pk_share: BlobRef,
    pub c1: SignedProof,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyMessage {
    pub key: BlobRef,
    pub proof: SignedProof,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharesMessage {
    pub recipient: Address,
    pub pk_share: BlobRef,
    /// The dealer's secret-key and smudging-noise shares for the recipient, encrypted to the
    /// recipient's C0 key.
    pub shares: BlobRef,
    pub c2a: SignedProof,
    /// None for a synchronized dealer, which shares no smudging noise.
    pub c2b: Option<SignedProof>,
    /// One proof per threshold Shamir row.
    pub c3a: Vec<SignedProof>,
    pub c3b: Vec<SignedProof>,
}

/// A dealer's exact contribution, as Ready reports and rosters name it. It binds the public statements of the
/// dealer's C2 proofs, not their randomized proof bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Dealer {
    pub member: Address,
    pub contribution: B256,
}

impl Dealer {
    pub(crate) fn new(
        member: Address,
        pk_share: BlobRef,
        c2a: &ZkProof,
        c2b: Option<&ZkProof>,
    ) -> Self {
        let statement = |proof: &ZkProof| {
            keccak256(
                proof
                    .public_inputs
                    .iter()
                    .flat_map(|word| word.0)
                    .collect::<Vec<u8>>(),
            )
        };
        let statements = [Some(c2a), c2b].into_iter().flatten().map(statement);
        let bound: Vec<u8> = [pk_share.hash]
            .into_iter()
            .chain(statements)
            .flat_map(|word| word.0)
            .collect();
        Self {
            member,
            contribution: keccak256(bound),
        }
    }
}

impl DkgMessage {
    pub(crate) fn blobs(&self) -> Vec<BlobRef> {
        match self {
            Self::EncryptionKey(message) => vec![message.key, message.proof.proof.data],
            Self::Shares(message) => {
                let proofs = [Some(&message.c2a), message.c2b.as_ref()]
                    .into_iter()
                    .flatten()
                    .chain(&message.c3a)
                    .chain(&message.c3b)
                    .map(|signed| signed.proof.data);
                [message.pk_share, message.shares]
                    .into_iter()
                    .chain(proofs)
                    .collect()
            }
            Self::Ready(_) | Self::Roster(_) => Vec::new(),
            Self::DecryptionKey(message) => [&message.c4a]
                .into_iter()
                .chain(&message.c4b)
                .map(|signed| signed.proof.data)
                .collect(),
            Self::Keyshare(message) => vec![message.pk_share, message.c1.proof.data],
            Self::NodeFold(message) => vec![message.fold.proof.data],
            Self::Join(join) => vec![join.data],
            Self::Setup(message) => vec![message.join.data],
        }
    }
}

/// Work the DKG asks the job runner for. Jobs that need party IDs get the committee: a member's
/// party ID is its index there.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DkgWork {
    /// This node's BFV keypair and its C0 proof. The secret key stays sealed in the job runner's
    /// blob store; the DKG only holds its reference.
    MakeEncryptionKey,
    /// Check a member's key blob against the key commitment in its C0 proof, and the proof.
    CheckEncryptionKey {
        sender: Address,
        key: BlobRef,
        proof: ZkProof,
    },
    /// This node's threshold shares and their C1-C3 proofs. Every member in `keys` gets its
    /// encrypted shares. Every other member's slot but the dealer's own is encrypted under
    /// `own_key` and proved, and that member never receives it.
    MakeShares {
        dealer: Address,
        committee: Vec<Address>,
        own_key: BlobRef,
        keys: BTreeMap<Address, BlobRef>,
    },
    /// Check what `dealer` sent this node: decrypt the shares with this node's secret key and
    /// check them against their C2 and C3 proofs. Each C3 must name this node's key, as this
    /// node's C0 proof `own_key` commits to it.
    CheckShares {
        dealer: Address,
        committee: Vec<Address>,
        secret: SealedRef,
        own_key: ZkProof,
        message: Box<SharesMessage>,
    },
    /// This node's decryption key, the sum of the roster dealers' shares for it, and its C4
    /// proofs. `shares` holds the encrypted shares of every roster dealer but this node, which
    /// uses `own_share`; `c2` holds every roster dealer's C2 proofs, which C4 binds, and for a
    /// synchronized member outside the roster also its own, whose keys its C4 opens.
    MakeDecryptionKey {
        member: Address,
        committee: Vec<Address>,
        roster: Vec<Address>,
        secret: SealedRef,
        own_share: SealedRef,
        shares: BTreeMap<Address, BlobRef>,
        c2: BTreeMap<Address, DealerC2>,
    },
    /// Check a roster member's C4 proofs against the roster dealers' C2 proofs.
    CheckDecryptionKey {
        member: Address,
        committee: Vec<Address>,
        roster: Vec<Address>,
        c2: BTreeMap<Address, DealerC2>,
        message: Box<DecryptionKeyMessage>,
    },
    /// Fold this node's DKG proofs into one recursive proof.
    FoldProofs {
        member: Address,
        committee: Vec<Address>,
        proofs: Box<DkgProofs>,
    },
    /// Check a roster member's C1 proof against its public-key share and, for a synchronized
    /// member, against its threshold-key commitment in this node's setup.
    CheckKeyshare {
        member: Address,
        committee: Vec<Address>,
        threshold_key: Option<B256>,
        keyshare: Box<KeyshareMessage>,
    },
    /// Fold the next roster members' proofs into the roster's accumulator: `folds` go into the
    /// slots from `first`, of `slots`, [`roster_fold_step`] of them. Slots follow the roster's
    /// order, as the final circuit requires.
    FoldRoster {
        first: u32,
        slots: usize,
        folds: Vec<ZkProof>,
        /// The fold of the slots before `first`; none for the first step.
        accumulator: Option<ZkProof>,
    },
    /// Sum the roster's public-key shares into the committee key, prove C5, and combine it with
    /// the roster's accumulator. Keyshares and folds come in roster order.
    AggregateKey {
        committee: Vec<Address>,
        roster: Vec<Address>,
        keyshares: Vec<KeyshareMessage>,
        folds: Vec<NodeFold>,
        accumulator: ZkProof,
    },
    /// A synchronized dealer's join of its own C1, C2 and C3 proofs, C3 by recipient.
    JoinDealer {
        member: Address,
        committee: Vec<Address>,
        c1: ZkProof,
        c2: ZkProof,
        c3: BTreeMap<Address, Vec<ZkProof>>,
    },
    /// Check a roster dealer's join against what it sent this node: its public-key share, its C2,
    /// and C3s to this node's key, whose C0 proof is `own_key`.
    CheckJoin {
        dealer: Address,
        committee: Vec<Address>,
        own_key: ZkProof,
        shares: Box<SharesMessage>,
        join: ZkProof,
    },
    /// This node's recipient join over its C0, C2 and C4 and the roster dealers' joins, in roster
    /// order, and the setup it fixes, with the commitment of the key the roster's public-key
    /// shares sum to.
    JoinRecipient {
        member: Address,
        committee: Vec<Address>,
        roster: Vec<Address>,
        c0: ZkProof,
        c2: ZkProof,
        c4: ZkProof,
        joins: Vec<ZkProof>,
        pk_shares: Vec<BlobRef>,
    },
    /// Check a roster member's recipient join against this node's setup; the member's own row is
    /// what the join proves.
    CheckSetup {
        member: Address,
        committee: Vec<Address>,
        roster: Vec<Address>,
        setup: Setup,
        join: ZkProof,
    },
    /// Sum the roster's public-key shares into the committee key, prove C5 and the publication
    /// over the roster members' recipient joins. All come in roster order; `member` is the key
    /// aggregator.
    PublishKey {
        member: Address,
        committee: Vec<Address>,
        roster: Vec<Address>,
        keyshares: Vec<KeyshareMessage>,
        joins: Vec<ZkProof>,
        setup: Setup,
        rows: Vec<SetupRow>,
    },
}

/// A dealer's C2 proofs, which every C4 over its shares binds; a synchronized dealer has no C2b.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DealerC2 {
    pub c2a: ZkProof,
    pub c2b: Option<ZkProof>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DkgWorkResult {
    EncryptionKeyMade(OwnKey),
    EncryptionKeyChecked {
        sender: Address,
        verdict: Verdict,
    },
    SharesMade(OwnShares),
    SharesChecked {
        dealer: Address,
        verdict: Verdict,
    },
    DecryptionKeyMade(OwnDecryptionKey),
    DecryptionKeyChecked {
        member: Address,
        verdict: Verdict,
    },
    ProofsFolded(NodeFold),
    KeyshareChecked {
        member: Address,
        verdict: Verdict,
    },
    RosterFolded {
        first: u32,
        accumulator: ZkProof,
    },
    KeyAggregated(AggregatedKey),
    DealerJoined(ZkProof),
    JoinChecked {
        dealer: Address,
        verdict: Verdict,
    },
    RecipientJoined(OwnSetup),
    /// The member's row, if its recipient join holds.
    SetupChecked {
        member: Address,
        row: Option<SetupRow>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AggregatedKey {
    pub public_key: BlobRef,
    pub commitment: B256,
    pub proof: ZkProof,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DkgSignature {
    EncryptionKeyProof,
    /// C1, C2a, C2b, then each delivered recipient's C3a and C3b proofs, recipients ascending.
    DealerProofs,
    /// C4a, then each C4b proof.
    DecryptionKeyProofs,
    FoldAttestation,
    /// A synchronized roster member's [`Consent`].
    Consent,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnKey {
    pub public: BlobRef,
    pub secret: SealedRef,
    pub proof: ZkProof,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnShares {
    pub pk_share: BlobRef,
    /// This node's own plaintext share rows, sealed in the job runner's blob store, for C4.
    pub own_share: SealedRef,
    pub c1: ZkProof,
    pub c2a: ZkProof,
    /// None for a synchronized dealer.
    pub c2b: Option<ZkProof>,
    /// Every other member's shares and their C3 proofs.
    pub recipients: BTreeMap<Address, RecipientShares>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnDecryptionKey {
    /// The summed secret-key and smudging-noise shares, sealed in the job runner's blob store,
    /// for decryption.
    pub key: SealedRef,
    pub c4a: ZkProof,
    pub c4b: Vec<ZkProof>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecipientShares {
    /// None for a member without a valid key: C3 still proves its slot, encrypted under the
    /// dealer's own key, and the member receives nothing.
    pub shares: Option<BlobRef>,
    /// One proof per share row.
    pub c3a: Vec<ZkProof>,
    pub c3b: Vec<ZkProof>,
}

/// A member's own DKG proofs, which its node fold combines.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DkgProofs {
    pub c0: ZkProof,
    pub c1: ZkProof,
    pub c2a: ZkProof,
    pub c2b: ZkProof,
    /// Every other member's C3a proofs, one per share row.
    pub c3a: BTreeMap<Address, Vec<ZkProof>>,
    /// Every other member's C3b proofs, one per share row.
    pub c3b: BTreeMap<Address, Vec<ZkProof>>,
    pub c4a: ZkProof,
    /// One proof per smudging-noise set.
    pub c4b: Vec<ZkProof>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DkgFailure {
    /// The committee was finalized after the key cutoff, so this node's key could not count.
    StartedAfterKeyCutoff,
    /// Fewer than H valid keys, this node's included, by the key cutoff.
    TooFewKeys,
    /// The chain expelled this node from the committee.
    Expelled,
    /// The chain expelled a roster member before the key was published. The key needs every
    /// roster dealer, so the DKG cannot finish.
    RosterMemberExpelled,
    /// T or fewer roster members have a valid decryption key, too few to ever decrypt.
    TooFewValidDecryptionKeys,
    /// The canonical DKG deadline passed.
    DeadlinePassed,
}

/// This node's own progress. Peers' inputs are kept apart, because they arrive whatever this node
/// has reached.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Phase {
    MakingKey,
    SigningKey(OwnKey),
    CollectingKeys(OwnKey),
    MakingShares(OwnKey),
    SigningShares(OwnKey, Box<OwnShares>),
    /// Shares sent: collecting shares, Ready reports, and a roster.
    Dealt(OwnKey, Box<Dealt>),
    MakingDecryptionKey(Box<Dealt>),
    SigningDecryptionKey(Box<Dealt>, Box<OwnDecryptionKey>),
    /// C4 sent: the keyshare waits for every other roster member's C4 verdict.
    DecryptionKeySent(Box<Dealt>),
    KeyshareSent,
    /// Outside the roster: this node only checks the roster members' C4 proofs.
    Observing,
    Failed(DkgFailure),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Dkg {
    e3: E3Id,
    me: Address,
    /// The finalized committee, ascending by address; a party's ID is its index.
    members: Vec<Address>,
    params: CryptoParams,
    timing: DkgTiming,
    attestation: AttestationContext,
    expelled: BTreeSet<Address>,
    keys: Keys,
    shares: Shares,
    /// The latest Ready report of each member, this node's included.
    ready: BTreeMap<Address, Vec<Dealer>>,
    rosters: Rosters,
    decryption_keys: DecryptionKeys,
    fold: OwnFold,
    aggregation: Aggregation,
    phase: Phase,
    /// This node's sealed decryption key, once made. The chain's key over the same roster needs it
    /// even when this node's DKG failed locally, as when the deadline passes before the node reads
    /// the key's publication.
    sealed_key: Option<SealedRef>,
    /// The chain published the committee key: the DKG is over.
    published: bool,
    /// A synchronized E3's joins and setups; none for a secret-shared one.
    synchronized: Option<Synchronized>,
}

impl Dkg {
    /// `binding` is a synchronized E3's setup binding, which every one of its statements and
    /// consents names; none for a secret-shared E3.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn start(
        e3: E3Id,
        me: Address,
        members: Vec<Address>,
        params: CryptoParams,
        timing: DkgTiming,
        attestation: AttestationContext,
        binding: Option<B256>,
        now: UnixSecs,
    ) -> (Self, Vec<Effect>) {
        let mut dkg = Self {
            e3,
            me,
            members,
            params,
            timing,
            attestation,
            expelled: BTreeSet::new(),
            keys: Keys::default(),
            shares: Shares::default(),
            ready: BTreeMap::new(),
            rosters: Rosters::default(),
            decryption_keys: DecryptionKeys::default(),
            fold: OwnFold::NotStarted,
            aggregation: Aggregation::default(),
            phase: Phase::MakingKey,
            sealed_key: None,
            published: false,
            synchronized: binding.map(Synchronized::new),
        };
        if now >= timing.key_cutoff() {
            let noted = dkg.fail(DkgFailure::StartedAfterKeyCutoff, Vec::new());
            return (dkg, vec![noted]);
        }
        let make = dkg.run(DkgWork::MakeEncryptionKey);
        (dkg, vec![make])
    }

    pub fn valid_keys(&self) -> &BTreeSet<Address> {
        &self.keys.valid
    }

    pub fn keys_collected(&self) -> bool {
        self.running() && !self.collecting_keys()
    }

    pub fn ready(&self, member: &Address) -> Option<&[Dealer]> {
        self.ready.get(member).map(Vec::as_slice)
    }

    pub fn failure(&self) -> Option<DkgFailure> {
        match self.phase {
            Phase::Failed(failure) => Some(failure),
            _ => None,
        }
    }

    pub fn published(&self) -> bool {
        self.published
    }

    pub(crate) fn members(&self) -> &[Address] {
        &self.members
    }

    /// This node's sealed decryption key, once it sent its keyshare.
    pub(crate) fn decryption_key(&self) -> Option<SealedRef> {
        self.sealed_key
    }

    pub(crate) fn key_published(&mut self) {
        self.published = true;
    }

    pub(crate) fn receive(
        &mut self,
        now: UnixSecs,
        sender: Address,
        message: DkgMessage,
    ) -> Vec<Effect> {
        if !self.running() {
            return Vec::new();
        }
        let admitted = self.admits(sender, &message);
        let mut effects = match message {
            _ if !admitted => Vec::new(),
            DkgMessage::EncryptionKey(message) => self.receive_key(sender, message),
            DkgMessage::Shares(message) => self.receive_shares(sender, *message),
            DkgMessage::Ready(dealers) => vec![self.receive_ready(sender, dealers)],
            DkgMessage::Roster(dealers) => {
                self.receive_roster(sender, dealers);
                Vec::new()
            }
            DkgMessage::DecryptionKey(message) => self.receive_decryption_key(sender, message),
            DkgMessage::Keyshare(message) => {
                self.receive_keyshare(sender, message);
                Vec::new()
            }
            DkgMessage::NodeFold(message) => {
                self.receive_fold(sender, message);
                Vec::new()
            }
            DkgMessage::Join(join) => {
                self.receive_join(sender, join);
                Vec::new()
            }
            DkgMessage::Setup(message) => {
                self.receive_setup(sender, message);
                Vec::new()
            }
        };
        effects.extend(self.advance(now));
        effects
    }

    /// Whether this node takes `message` from `sender` now; it can tell before it fetches any blob
    /// the message names.
    pub(crate) fn admits(&self, sender: Address, message: &DkgMessage) -> bool {
        self.wants(sender, message) && self.sender_signed(sender, message)
    }

    /// Whether a message like `message` from `sender` still counts here, whatever its signatures:
    /// what a fetch of its blobs is for. A sender sends one message of each kind. Only a live
    /// member's count, but for a roster, which counts by its dealers' reports: no roster takes an
    /// expelled member, and expelling a roster member fails the DKG.
    pub(crate) fn wants(&self, sender: Address, message: &DkgMessage) -> bool {
        let roster = matches!(message, DkgMessage::Roster(_));
        self.running()
            && self.is_member(sender)
            && (roster || self.is_live(&sender))
            && match message {
                DkgMessage::EncryptionKey(_) => self.wants_key(sender),
                DkgMessage::Shares(_) => self.wants_shares(sender),
                DkgMessage::Ready(dealers) => self.admits_ready(sender, dealers),
                DkgMessage::Roster(dealers) => self.admits_roster(sender, dealers),
                DkgMessage::DecryptionKey(_) => self.wants_decryption_key(sender),
                DkgMessage::Keyshare(_) => self.wants_keyshare(sender),
                DkgMessage::NodeFold(_) => self.wants_fold(sender),
                DkgMessage::Join(_) => self.admits_join(sender),
                DkgMessage::Setup(_) => self.admits_setup(sender),
            }
    }

    /// Whether `sender` signed what `message` carries as its own.
    fn sender_signed(&self, sender: Address, message: &DkgMessage) -> bool {
        match message {
            DkgMessage::EncryptionKey(message) => {
                message
                    .proof
                    .is_signed_by(sender, self.e3, ProofType::C0PkBfv)
            }
            DkgMessage::Shares(message) => message.is_signed_by(sender, self.e3),
            DkgMessage::DecryptionKey(message) => message.is_signed_by(sender, self.e3),
            DkgMessage::Keyshare(message) => {
                message
                    .c1
                    .is_signed_by(sender, self.e3, ProofType::C1PkGeneration)
            }
            DkgMessage::NodeFold(message) => self.attests(sender, message),
            DkgMessage::Ready(_)
            | DkgMessage::Roster(_)
            | DkgMessage::Join(_)
            | DkgMessage::Setup(_) => true,
        }
    }

    pub(crate) fn job_done(&mut self, now: UnixSecs, result: DkgWorkResult) -> Vec<Effect> {
        if !self.running() {
            return Vec::new();
        }
        let mut effects = match result {
            DkgWorkResult::EncryptionKeyMade(own) => self.key_made(own),
            DkgWorkResult::EncryptionKeyChecked { sender, verdict } => {
                self.key_checked(sender, verdict.counts())
            }
            DkgWorkResult::SharesMade(made) => self.shares_made(made),
            DkgWorkResult::SharesChecked { dealer, verdict } => {
                self.shares_checked(dealer, verdict.counts())
            }
            DkgWorkResult::DecryptionKeyMade(made) => self.decryption_key_made(made),
            DkgWorkResult::DecryptionKeyChecked { member, verdict } => {
                self.decryption_key_checked(member, verdict.counts())
            }
            DkgWorkResult::ProofsFolded(fold) => self.proofs_folded(fold),
            DkgWorkResult::KeyshareChecked { member, verdict } => {
                self.keyshare_checked(member, verdict.counts());
                Vec::new()
            }
            DkgWorkResult::RosterFolded { first, accumulator } => {
                self.roster_folded(first, accumulator);
                Vec::new()
            }
            DkgWorkResult::KeyAggregated(key) => self.key_aggregated(key),
            DkgWorkResult::DealerJoined(join) => self.dealer_joined(join),
            DkgWorkResult::JoinChecked { dealer, verdict } => {
                self.join_checked(dealer, verdict.counts());
                Vec::new()
            }
            DkgWorkResult::RecipientJoined(own) => self.recipient_joined(own),
            DkgWorkResult::SetupChecked { member, row } => {
                self.setup_checked(member, row);
                Vec::new()
            }
        };
        effects.extend(self.advance(now));
        effects
    }

    pub(crate) fn signed(
        &mut self,
        now: UnixSecs,
        purpose: DkgSignature,
        signatures: Vec<Bytes>,
    ) -> Vec<Effect> {
        if !self.running() {
            return Vec::new();
        }
        let mut effects = match purpose {
            DkgSignature::EncryptionKeyProof => self.key_signed(signatures),
            DkgSignature::DealerProofs => self.shares_signed(signatures),
            DkgSignature::DecryptionKeyProofs => self.decryption_key_signed(signatures),
            DkgSignature::FoldAttestation => self.fold_signed(signatures),
            DkgSignature::Consent => self.consent_signed(signatures),
        };
        effects.extend(self.advance(now));
        effects
    }

    /// The chain expelled `member`. What its loss makes due, such as a handover from it, goes at
    /// the step's deadline pass.
    pub(crate) fn expel(&mut self, member: Address) -> Vec<Effect> {
        if !self.running() || !self.is_member(member) || !self.expelled.insert(member) {
            return Vec::new();
        }
        if member == self.me {
            return vec![self.fail(DkgFailure::Expelled, Vec::new())];
        }
        if self
            .roster()
            .is_some_and(|roster| roster.iter().any(|d| d.member == member))
        {
            return vec![self.fail(DkgFailure::RosterMemberExpelled, vec![member])];
        }
        let mut effects = self.close_keys_if_all_in();
        effects.extend(self.send_ready_if_due());
        effects
    }

    /// The chain read to its head: the node hears its peers again from `now`.
    pub(crate) fn caught_up(&mut self, now: UnixSecs) {
        self.listen_from(now);
    }

    /// H members found `member` sending a failing proof: it takes no new key aggregation turn, the
    /// next member takes over a key aggregation it leads at the step's deadline pass, and no roster
    /// this node chooses names it.
    pub(crate) fn convict(&mut self, member: Address) {
        self.convict_roster_member(member);
        self.convict_key_aggregator(member);
    }

    pub(crate) fn pass_deadlines(&mut self, now: UnixSecs) -> Vec<Effect> {
        if !self.running() {
            return Vec::new();
        }
        // A node that wakes past the deadline does nothing that was due before it.
        if now >= self.timing.deadline {
            let unready: Vec<Address> = self
                .members
                .iter()
                .filter(|member| self.is_live(member) && !self.ready.contains_key(*member))
                .copied()
                .collect();
            return vec![self.fail(DkgFailure::DeadlinePassed, unready)];
        }
        let mut effects = Vec::new();
        if self.collecting_keys() && now >= self.timing.key_cutoff() {
            effects.extend(self.close_keys_at_cutoff());
        }
        if !self.shares.checkpoint_passed && now >= self.timing.share_checkpoint() {
            self.shares.checkpoint_passed = true;
            effects.extend(self.send_ready_if_due());
        }
        effects.extend(self.pass_roster_deadlines(now));
        effects.extend(self.pass_c4_cutoff(now));
        effects.extend(self.pass_aggregation_deadlines(now));
        effects
    }

    /// The DKG stops here, and the operator can read why.
    fn fail(&mut self, failure: DkgFailure, missing: Vec<Address>) -> Effect {
        self.phase = Phase::Failed(failure);
        self.note(Noted::DkgFailed { failure, missing })
    }

    fn note(&self, event: Noted) -> Effect {
        Effect::Note(Note { e3: self.e3, event })
    }

    pub(crate) fn next_deadline(&self) -> Option<UnixSecs> {
        if !self.running() {
            return None;
        }
        let key_cutoff = self.collecting_keys().then(|| self.timing.key_cutoff());
        let checkpoint = (!self.shares.checkpoint_passed).then(|| self.timing.share_checkpoint());
        let c4_cutoff = (!self.decryption_keys.cutoff_passed).then(|| self.c4_cutoff());
        [
            key_cutoff,
            checkpoint,
            c4_cutoff,
            self.roster_deadline(),
            self.aggregation_deadline(),
            Some(self.timing.deadline),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// The canonical DKG deadline: the DKG fails here from then on, and none of its work leaves
    /// the node.
    pub(crate) fn deadline(&self) -> UnixSecs {
        self.timing.deadline
    }

    /// The key cutoff: key collection ends here, and a key counts for nothing from then on.
    pub(crate) fn key_cutoff(&self) -> UnixSecs {
        self.timing.key_cutoff()
    }

    /// The time from which `check`'s verdict no longer counts here: a key's at the key cutoff,
    /// any other's at the DKG deadline.
    pub(crate) fn counts_until(&self, check: &Check) -> UnixSecs {
        match check {
            Check::Key(_) => self.timing.key_cutoff(),
            _ => self.timing.deadline,
        }
    }

    /// Until the DKG fails or the chain publishes the key.
    pub(crate) fn running(&self) -> bool {
        !self.published && !matches!(self.phase, Phase::Failed(_))
    }

    /// Every input ends here, since any of them can complete a roster or an aggregation.
    fn advance(&mut self, now: UnixSecs) -> Vec<Effect> {
        let mut effects = self.advance_roster(now);
        effects.extend(self.advance_joins());
        effects.extend(self.advance_aggregation(now));
        effects
    }

    fn party_id(&self, member: Address) -> Option<u64> {
        let index = self.members.binary_search(&member).ok()?;
        Some(index as u64)
    }

    fn h(&self) -> usize {
        self.params.committee_size.values().h
    }

    fn t(&self) -> usize {
        self.params.committee_size.values().threshold
    }

    fn is_member(&self, address: Address) -> bool {
        self.members.binary_search(&address).is_ok()
    }

    fn is_live(&self, member: &Address) -> bool {
        !self.expelled.contains(member)
    }

    fn run(&self, work: DkgWork) -> Effect {
        Effect::Run(Job {
            e3: self.e3,
            params: self.params,
            binding: self.synchronized.as_ref().map(Synchronized::binding),
            work: Work::Dkg(work),
        })
    }

    fn sign(&self, purpose: DkgSignature, hashes: Vec<B256>) -> Effect {
        Effect::Sign(Signing {
            e3: self.e3,
            purpose: Purpose::Dkg(purpose),
            hashes,
        })
    }

    /// The proof that `member` signed as `proof_type` and sent this node, for an accusation of
    /// it: the signature must be for that type, or no peer takes the accusation.
    pub(crate) fn signed_proof(
        &self,
        member: Address,
        proof_type: ProofType,
        proof: &ZkProof,
    ) -> Option<SignedProof> {
        let key = self
            .keys
            .received
            .get(&member)
            .map(|key| (ProofType::C0PkBfv, &key.proof));
        let shares = self
            .shares
            .received
            .get(&member)
            .into_iter()
            .flat_map(SharesMessage::signed_proofs);
        let decryption_key = self
            .decryption_keys
            .received
            .get(&member)
            .into_iter()
            .flat_map(DecryptionKeyMessage::signed_proofs);
        let keyshare = self
            .aggregation
            .keyshares
            .get(&member)
            .map(|keyshare| (ProofType::C1PkGeneration, &keyshare.c1));
        key.into_iter()
            .chain(shares)
            .chain(decryption_key)
            .chain(keyshare)
            .find(|(signed_as, signed)| *signed_as == proof_type && signed.proof == *proof)
            .map(|(_, signed)| signed.clone())
    }

    fn gossip(&self, message: DkgMessage) -> Effect {
        Effect::Gossip(PeerMessage {
            e3: self.e3,
            sender: self.me,
            body: Body::Dkg(message),
        })
    }
}

#[cfg(test)]
pub(crate) mod tests;
