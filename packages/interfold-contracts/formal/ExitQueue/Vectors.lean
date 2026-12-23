import ExitQueue.Model

/-!
Prints call sequences and the model's result after each call. `test/Registry/ExitQueueModel.spec.ts`
replays them against the compiled library. The sequences are pseudo-random with a fixed seed.
-/
namespace ExitQueue.Vectors

abbrev Rand := StateM Nat

/-- A value in `[0, n)`. -/
def next (n : Nat) : Rand Nat := do
  let s := (← get) * 6364136223846793005 + 1442695040888963407
  set (s % 2 ^ 64)
  return s % 2 ^ 64 / 2 ^ 32 % n

inductive Call where
  | queue (delay : Nat)
  | claim
  | slash (all : Bool)

/-- How a sequence picks its calls. -/
structure Profile where
  steps : Nat
  /-- Queue this many times out of ten. -/
  queueWeight : Nat
  maxAmount : Nat
  maxDelay : Nat
  /-- Round unlock times up to a multiple of this, so that calls merge. -/
  grid : Nat := 1
  /-- Occasionally use amounts and delays that overflow. -/
  extreme : Bool := false

def amount (p : Profile) : Rand Nat := do
  if (← next 3) = 0 then return 0
  if p.extreme && (← next 8) = 0 then return 2 ^ 256 - 1 - (← next 3)
  return 1 + (← next p.maxAmount)

def step (p : Profile) (now : Nat) : Rand (Call × Pair) := do
  let pick ← next 10
  let amt : Pair := ⟨← amount p, ← amount p⟩
  if pick < p.queueWeight then
    if p.extreme && (← next 10) = 0 then return (.queue (2 ^ 64 - 1), amt)
    let unlock := now + (← next p.maxDelay)
    return (.queue ((unlock + p.grid - 1) / p.grid * p.grid - now), amt)
  let kind ← next 4
  return (if kind < 2 then .claim else .slash (kind = 2), amt)

def pairJson (p : Pair) : String := s!"[\"{p.ticket}\", \"{p.bond}\"]"

def trancheJson (t : Tranche) : String := s!"[\"{t.unlock}\", \"{t.amt.ticket}\", \"{t.amt.bond}\"]"

def revertName : Revert → String
  | .panic => "Panic"
  | .timestampOverflow => "TimestampOverflow"
  | .tooManyTranches => "TooManyTranches"

/-- Make one call. Returns the new queue and the JSON for the call and its result. -/
def record (q : Queue) (now : Nat) (call : Call) (amt : Pair) (showItems : Bool) : Queue × String :=
  let (name, extra, result) := match call with
    | .queue delay => ("queue", s!", \"delay\": \"{delay}\"",
        (fun q => (q, (⟨0, 0⟩ : Pair))) <$> enqueue q now delay amt)
    | .claim => ("claim", "", claim q now amt)
    | .slash all => ("slash", s!", \"all\": {all}", slash q all now amt)
  let (q, expected) := match result with
    | .error e => (q, s!"\"revert\": \"{revertName e}\"")
    | .ok (q, paid) =>
      let items := if showItems then
        s!", \"items\": [{", ".intercalate (q.items.map trancheJson)}]" else ""
      (q, s!"\"paid\": {pairJson paid}, \"head\": {pairJson q.head}, " ++
        s!"\"pending\": {pairJson q.pending}, \"preview\": {pairJson (preview q now)}, " ++
        s!"\"live\": {q.live}, \"length\": {q.items.length}{items}")
  (q, s!"\{\"op\": \"{name}\", \"now\": {now}{extra}, \"amount\": {pairJson amt}, {expected}}")

def run (p : Profile) (start : Nat) : Rand (List String) := do
  let mut q : Queue := {}
  let mut now := start
  let mut out := []
  for i in [0:p.steps] do
    now := now + 1 + (← next 20)
    let (call, amt) ← step p now
    -- The full queue is large, so print it every tenth call and at the end.
    let (q', line) := record q now call amt (i % 10 = 9 || i + 1 = p.steps)
    q := q'
    out := line :: out
  return out.reverse

/-- Leaves more drained tranches than two calls can prune, then queues with the unlock time of a
drained tail, which must not merge. -/
def deepHistory (start : Nat) : List String := Id.run do
  let mut q : Queue := {}
  let mut now := start
  let mut out := []
  let delay := 100000
  for (queued, slashed) in [(64, 63), (63, 63), (63, 64)] do
    for _ in [0:queued] do
      now := now + 1
      let (q', line) := record q now (.queue delay) ⟨1, 0⟩ false
      q := q'
      out := line :: out
    now := now + 1
    let (q', line) := record q now (.slash true) ⟨slashed, 0⟩ false
    q := q'
    out := line :: out
  now := now + 1
  -- The next call prunes again before it looks at the tail.
  let tail := (pruneTail q).items.getLast?.map (·.unlock) |>.getD 0
  for (call, amt) in [(Call.queue (tail - now), (⟨5, 7⟩ : Pair)), (.slash true, ⟨5, 7⟩)] do
    let (q', line) := record q now call amt true
    q := q'
    out := line :: out
    now := now + 1
  return out.reverse

def profiles : List Profile := [
  { steps := 80, queueWeight := 5, maxAmount := 10, maxDelay := 200 },
  { steps := 80, queueWeight := 6, maxAmount := 30, maxDelay := 60, grid := 50 },
  { steps := 80, queueWeight := 4, maxAmount := 5, maxDelay := 10 },
  { steps := 120, queueWeight := 9, maxAmount := 4, maxDelay := 5000 },
  { steps := 80, queueWeight := 6, maxAmount := 20, maxDelay := 100, grid := 20, extreme := true }]

def all : Rand (List String) := do
  let mut start := 4000000000
  let mut out := []
  for p in profiles do
    out := s!"[\n{",\n".intercalate (← run p start)}\n]" :: out
    -- One chain replays every sequence, so time must keep increasing.
    start := start + 21 * p.steps
  out := s!"[\n{",\n".intercalate (deepHistory start)}\n]" :: out
  return out.reverse

end ExitQueue.Vectors

def main : IO Unit :=
  let (seqs, _) := ExitQueue.Vectors.all.run 20261223
  IO.println s!"[\n{",\n".intercalate seqs}\n]"
