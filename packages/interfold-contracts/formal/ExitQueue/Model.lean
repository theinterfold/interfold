/-!
Executable model of `contracts/lib/ExitQueueLib.sol` for one operator.

Control flow, storage writes and checked arithmetic follow the Solidity in order, so the two can be
reviewed side by side. Amounts are natural numbers with explicit `uint256` checks. Array indices are
unbounded: a storage array cannot reach `2 ^ 256` entries.
-/
namespace ExitQueue

inductive Asset where
  | ticket
  | bond
  deriving DecidableEq, Repr

/-- One value per asset class. -/
structure Pair where
  ticket : Nat := 0
  bond : Nat := 0
  deriving DecidableEq, Repr

def Pair.get (p : Pair) : Asset → Nat
  | .ticket => p.ticket
  | .bond => p.bond

def Pair.set (p : Pair) (a : Asset) (v : Nat) : Pair :=
  match a with
  | .ticket => { p with ticket := v }
  | .bond => { p with bond := v }

/-- `ExitTranche`. -/
structure Tranche where
  unlock : Nat
  amt : Pair
  deriving DecidableEq, Repr

def Tranche.isLive (t : Tranche) : Bool := t.amt.ticket != 0 || t.amt.bond != 0

/-- The five `ExitQueueState` mappings, read at one operator. -/
structure Queue where
  items : List Tranche := []
  head : Pair := {}
  pending : Pair := {}
  live : Nat := 0
  deriving DecidableEq, Repr

inductive Revert where
  | panic
  | timestampOverflow
  | tooManyTranches
  deriving DecidableEq, Repr

abbrev M := Except Revert

def maxActiveTranches : Nat := 64

/-- Checked `uint256` addition. -/
def add (x y : Nat) : M Nat := if x + y < 2 ^ 256 then .ok (x + y) else .error .panic

/-- Checked `uint256` subtraction. -/
def sub (x y : Nat) : M Nat := if y ≤ x then .ok (x - y) else .error .panic

/-! ### `_advanceEmptyHeads` and `_pruneEmptyTail` -/

/-- Number of leading tranches holding none of asset `a`. -/
def leadingEmpty (a : Asset) : List Tranche → Nat
  | [] => 0
  | t :: ts => if t.amt.get a = 0 then leadingEmpty a ts + 1 else 0

def advanceHead (q : Queue) (a : Asset) : Nat :=
  q.head.get a + leadingEmpty a (q.items.drop (q.head.get a))

def advanceHeads (q : Queue) : Queue :=
  { q with head := ⟨advanceHead q .ticket, advanceHead q .bond⟩ }

/-- Pop from the tail while the last tranche is fully drained, at most `n` times. -/
def popDead : Nat → List Tranche → List Tranche
  | 0, l => l
  | n + 1, l =>
    match l.getLast? with
    | none => l
    | some t => if t.isLive then l else popDead n l.dropLast

def dropDeadTail (l : List Tranche) : List Tranche := popDead maxActiveTranches l

def pruneTail (q : Queue) : Queue :=
  let items := dropDeadTail q.items
  { q with items, head := ⟨min q.head.ticket items.length, min q.head.bond items.length⟩ }

/-! ### `queueAssetsForExit` -/

/-- The writes of `_mergeIntoTail` for one asset. -/
def mergeAsset (q : Queue) (a : Asset) (last : Nat) (t : Tranche) (amount : Nat) :
    M (Queue × Tranche) :=
  if amount = 0 then .ok (q, t)
  else do
    let v ← add (t.amt.get a) amount
    return ({ q with head := q.head.set a (min (q.head.get a) last) },
      { t with amt := t.amt.set a v })

/-- `_mergeIntoTail`; `none` is the Solidity `false`. -/
def mergeIntoTail (q : Queue) (unlock : Nat) (amount : Pair) : M (Option Queue) :=
  match q.items.getLast? with
  | none => .ok none
  | some t =>
    if t.isLive = false ∨ t.unlock ≠ unlock then .ok none
    else do
      let last := q.items.length - 1
      let (q, t) ← mergeAsset q .ticket last t amount.ticket
      let (q, t) ← mergeAsset q .bond last t amount.bond
      return some { q with items := q.items.dropLast ++ [t] }

def pushTranche (q : Queue) (unlock : Nat) (amount : Pair) : M Queue := do
  let span ← sub q.items.length (min q.head.ticket q.head.bond)
  if q.live < maxActiveTranches ∧ span < maxActiveTranches then
    let live ← add q.live 1
    return { q with items := q.items ++ [⟨unlock, amount⟩], live }
  else .error .tooManyTranches

def enqueue (q : Queue) (now delay : Nat) (amount : Pair) : M Queue :=
  if amount.ticket = 0 ∧ amount.bond = 0 then .ok q
  else if 2 ^ 64 ≤ now + delay then .error .timestampOverflow
  else do
    let q := pruneTail (advanceHeads q)
    let q ← match ← mergeIntoTail q (now + delay) amount with
      | some q => pure q
      | none => pushTranche q (now + delay) amount
    let ticket ← add q.pending.ticket amount.ticket
    let bond ← add q.pending.bond amount.bond
    return { q with pending := ⟨ticket, bond⟩ }

/-! ### `claimAssets` and `slashPendingAssets` -/

/-- `liveTrancheCount--` once a take has emptied the tranche for both assets. -/
def settleLive (live : Nat) (t : Tranche) : M Nat := if t.isLive then .ok live else sub live 1

structure Loop where
  items : List Tranche
  head : Nat
  live : Nat
  remaining : Nat
  taken : Nat

/-- The `for` loop of `_takeAssetsFromQueue`, over the tranches from index `i` on. `all` is
`includeLockedAssets`. -/
def takeLoop (a : Asset) (all : Bool) (now : Nat) :
    List Tranche → (i head live remaining taken : Nat) → M Loop
  | [], _, head, live, remaining, taken => .ok ⟨[], head, live, remaining, taken⟩
  | t :: ts, i, head, live, remaining, taken =>
    if t.amt.get a = 0 then do
      let r ← takeLoop a all now ts (i + 1) (if i = head then head + 1 else head) live remaining taken
      return { r with items := t :: r.items }
    else if all = false ∧ now < t.unlock then do
      let r ← takeLoop a all now ts (i + 1) head live remaining taken
      return { r with items := t :: r.items }
    else if remaining = 0 then .ok ⟨t :: ts, head, live, remaining, taken⟩
    else do
      let n := min remaining (t.amt.get a)
      let left ← sub (t.amt.get a) n
      let t := { t with amt := t.amt.set a left }
      let live ← settleLive live t
      let remaining ← sub remaining n
      let taken ← add taken n
      let r ← takeLoop a all now ts (i + 1) (if left = 0 ∧ i = head then head + 1 else head)
        live remaining taken
      return { r with items := t :: r.items }

/-- `_takeAssetsFromQueue` plus the caller's `pendingTotals` update. -/
def take (q : Queue) (a : Asset) (all : Bool) (now wanted : Nat) : M (Queue × Nat) :=
  if wanted = 0 then .ok (q, 0)
  else do
    let h := q.head.get a
    let r ← takeLoop a all now (q.items.drop h) h h q.live wanted 0
    let q := pruneTail (advanceHeads
      { q with items := q.items.take h ++ r.items, head := q.head.set a r.head, live := r.live })
    let pending ← sub (q.pending.get a) r.taken
    return ({ q with pending := q.pending.set a pending }, r.taken)

/-- `slashPendingAssets`. With `all = false` this is also `claimAssets`. -/
def takeBoth (q : Queue) (all : Bool) (now : Nat) (wanted : Pair) : M (Queue × Pair) := do
  let (q, ticket) ← take q .ticket all now wanted.ticket
  let (q, bond) ← take q .bond all now wanted.bond
  return (q, ⟨ticket, bond⟩)

def claim (q : Queue) (now : Nat) (wanted : Pair) : M (Queue × Pair) := takeBoth q false now wanted

def slash (q : Queue) (all : Bool) (now : Nat) (wanted : Pair) : M (Queue × Pair) :=
  takeBoth q all now wanted

/-! ### `previewClaimableAmounts` -/

/-- Amount of `a` that a take may reach: every tranche, or only the unlocked ones. -/
def reachable (a : Asset) (all : Bool) (now : Nat) : List Tranche → Nat
  | [] => 0
  | t :: ts =>
    (if all = false ∧ now < t.unlock then 0 else t.amt.get a) + reachable a all now ts

/-- The Solidity scans once from the lower head and filters by each head; per asset that is a scan
from the asset's own head. -/
def preview (q : Queue) (now : Nat) : Pair :=
  ⟨reachable .ticket false now (q.items.drop q.head.ticket),
   reachable .bond false now (q.items.drop q.head.bond)⟩

end ExitQueue
