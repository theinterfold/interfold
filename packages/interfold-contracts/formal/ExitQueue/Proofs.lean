import ExitQueue.Model

/-!
Proofs about the model in `ExitQueue.Model`.

`WF` is the storage invariant. The results to read are in the last section; the rest supports them.
-/
namespace ExitQueue

/-! ### Totals over a list of tranches -/

def total (a : Asset) : List Tranche → Nat
  | [] => 0
  | t :: ts => t.amt.get a + total a ts

def countLive : List Tranche → Nat
  | [] => 0
  | t :: ts => (if t.isLive then 1 else 0) + countLive ts

@[simp] theorem get_set_same (p : Pair) (a : Asset) (v : Nat) : (p.set a v).get a = v := by
  cases a <;> rfl

theorem get_set_ne (p : Pair) {a b : Asset} (v : Nat) (h : b ≠ a) : (p.set a v).get b = p.get b := by
  cases a <;> cases b <;> first | rfl | exact absurd rfl h

theorem isLive_iff (t : Tranche) : t.isLive = true ↔ ∃ a, t.amt.get a ≠ 0 := by
  constructor
  · intro h
    simp [Tranche.isLive] at h
    rcases h with h | h
    · exact ⟨.ticket, h⟩
    · exact ⟨.bond, h⟩
  · rintro ⟨a, h⟩
    cases a <;> simp_all [Tranche.isLive, Pair.get]

theorem amt_of_dead {t : Tranche} (h : t.isLive = false) (a : Asset) : t.amt.get a = 0 := by
  apply Classical.byContradiction
  intro hne
  have := (isLive_iff t).2 ⟨a, hne⟩
  simp_all

@[simp] theorem total_append (a : Asset) (l r : List Tranche) :
    total a (l ++ r) = total a l + total a r := by
  induction l with
  | nil => simp [total]
  | cons t ts ih => simp [total, ih]; omega

@[simp] theorem countLive_append (l r : List Tranche) :
    countLive (l ++ r) = countLive l + countLive r := by
  induction l with
  | nil => simp [countLive]
  | cons t ts ih => simp [countLive, ih]; omega

theorem total_eq_zero {a : Asset} {l : List Tranche} (h : ∀ t ∈ l, t.amt.get a = 0) :
    total a l = 0 := by
  induction l with
  | nil => rfl
  | cons t ts ih =>
    simp [total, h t (by simp), ih (fun x hx => h x (by simp [hx]))]

theorem countLive_eq_zero {l : List Tranche} (h : ∀ t ∈ l, t.isLive = false) : countLive l = 0 := by
  induction l with
  | nil => rfl
  | cons t ts ih =>
    simp [countLive, h t (by simp), ih (fun x hx => h x (by simp [hx]))]

/-- What asset `a` can see of a tranche. -/
def view (a : Asset) (t : Tranche) : Nat × Nat := (t.unlock, t.amt.get a)

theorem total_view {a : Asset} {l r : List Tranche} (h : l.map (view a) = r.map (view a)) :
    total a l = total a r := by
  induction l generalizing r with
  | nil => cases r <;> simp_all [total]
  | cons t ts ih =>
    cases r with
    | nil => simp at h
    | cons u us => simp [view] at h; simp [total, h.1.2, ih h.2]

theorem reachable_view {a : Asset} (all : Bool) (now : Nat) {l r : List Tranche}
    (h : l.map (view a) = r.map (view a)) : reachable a all now l = reachable a all now r := by
  induction l generalizing r with
  | nil => cases r <;> simp_all [reachable]
  | cons t ts ih =>
    cases r with
    | nil => simp at h
    | cons u us => simp [view] at h; simp [reachable, h.1.1, h.1.2, ih h.2]

theorem reachable_append (a : Asset) (all : Bool) (now : Nat) (l r : List Tranche) :
    reachable a all now (l ++ r) = reachable a all now l + reachable a all now r := by
  induction l with
  | nil => simp [reachable]
  | cons t ts ih => simp only [List.cons_append, reachable, ih]; omega

theorem reachable_all (a : Asset) (now : Nat) (l : List Tranche) :
    reachable a true now l = total a l := by
  induction l with
  | nil => rfl
  | cons t ts ih => simp [reachable, total, ih]

theorem reachable_le (a : Asset) (all : Bool) (now : Nat) (l : List Tranche) :
    reachable a all now l ≤ total a l := by
  induction l with
  | nil => simp [reachable, total]
  | cons t ts ih => simp only [reachable, total]; split <;> omega

/-! ### The invariant -/

/-- The part of the invariant that does not mention `pendingTotals`. -/
structure Shape (q : Queue) : Prop where
  /-- Nothing of an asset is left behind that asset's head. -/
  drained : ∀ a, ∀ t ∈ q.items.take (q.head.get a), t.amt.get a = 0
  headLe : ∀ a, q.head.get a ≤ q.items.length
  live : q.live = countLive q.items
  liveCap : q.live ≤ maxActiveTranches
  /-- Claim and slash scan at most `MAX_ACTIVE_TRANCHES` entries. -/
  span : q.items.length ≤ min q.head.ticket q.head.bond + maxActiveTranches

structure WF (q : Queue) : Prop extends Shape q where
  pending : ∀ a, q.pending.get a = total a q.items
  fits : ∀ a, q.pending.get a < 2 ^ 256

theorem min_le_get (p : Pair) (a : Asset) : min p.ticket p.bond ≤ p.get a := by
  cases a <;> simp [Pair.get] <;> omega

/-! ### Head advance and tail pruning -/

theorem leadingEmpty_le (a : Asset) (l : List Tranche) : leadingEmpty a l ≤ l.length := by
  induction l with
  | nil => simp [leadingEmpty]
  | cons t ts ih => simp only [leadingEmpty]; split <;> simp <;> omega

theorem leadingEmpty_spec (a : Asset) (l : List Tranche) :
    ∀ t ∈ l.take (leadingEmpty a l), t.amt.get a = 0 := by
  induction l with
  | nil => simp
  | cons t ts ih =>
    simp only [leadingEmpty]
    split
    · rename_i h
      intro x hx
      simp at hx
      rcases hx with rfl | hx
      · exact h
      · exact ih x hx
    · simp

theorem advanceHeads_get (q : Queue) (a : Asset) :
    (advanceHeads q).head.get a = q.head.get a + leadingEmpty a (q.items.drop (q.head.get a)) := by
  cases a <;> rfl

theorem advanceHeads_shape {q : Queue} (h : Shape q) : Shape (advanceHeads q) := by
  refine ⟨?_, ?_, h.live, h.liveCap, ?_⟩
  · intro a t ht
    rw [advanceHeads_get] at ht
    change t ∈ q.items.take _ at ht
    rw [List.take_add] at ht
    rcases List.mem_append.1 ht with ht | ht
    · exact h.drained a t ht
    · exact leadingEmpty_spec a _ t ht
  · intro a
    rw [advanceHeads_get]
    have h1 := leadingEmpty_le a (q.items.drop (q.head.get a))
    have h2 := h.headLe a
    rw [List.length_drop] at h1
    change _ ≤ q.items.length
    omega
  · have ht := advanceHeads_get q .ticket
    have hb := advanceHeads_get q .bond
    have := h.span
    simp only [Pair.get] at ht hb
    change q.items.length ≤ _
    omega

theorem popDead_spec (n : Nat) (l : List Tranche) :
    ∃ dead, l = popDead n l ++ dead ∧ (∀ t ∈ dead, t.isLive = false) ∧ dead.length ≤ n := by
  induction n generalizing l with
  | zero => exact ⟨[], by simp [popDead]⟩
  | succ n ih =>
    rcases List.eq_nil_or_concat l with rfl | ⟨init, t, rfl⟩
    · exact ⟨[], by simp [popDead]⟩
    · rw [List.concat_eq_append]
      cases hl : t.isLive
      · obtain ⟨dead, h1, h2, h3⟩ := ih init
        have hp : popDead (n + 1) (init ++ [t]) = popDead n init := by simp [popDead, hl]
        refine ⟨dead ++ [t], ?_, ?_, by simp; omega⟩
        · rw [hp, ← List.append_assoc, ← h1]
        · intro x hx
          rcases List.mem_append.1 hx with hx | hx
          · exact h2 x hx
          · rw [List.mem_singleton.1 hx]; exact hl
      · exact ⟨[], by simp [popDead, hl]⟩

theorem dropDeadTail_spec (l : List Tranche) :
    ∃ dead, l = dropDeadTail l ++ dead ∧ ∀ t ∈ dead, t.isLive = false := by
  obtain ⟨dead, h1, h2, _⟩ := popDead_spec maxActiveTranches l
  exact ⟨dead, h1, h2⟩

theorem total_dropDeadTail (a : Asset) (l : List Tranche) : total a (dropDeadTail l) = total a l := by
  obtain ⟨dead, h1, h2⟩ := dropDeadTail_spec l
  have := congrArg (total a) h1
  rw [total_append, total_eq_zero (fun t ht => amt_of_dead (h2 t ht) a)] at this
  omega

theorem countLive_dropDeadTail (l : List Tranche) : countLive (dropDeadTail l) = countLive l := by
  obtain ⟨dead, h1, h2⟩ := dropDeadTail_spec l
  have := congrArg countLive h1
  rw [countLive_append, countLive_eq_zero h2] at this
  omega

theorem pruneTail_get (q : Queue) (a : Asset) :
    (pruneTail q).head.get a = min (q.head.get a) (dropDeadTail q.items).length := by
  cases a <;> rfl

theorem pruneTail_shape {q : Queue} (h : Shape q) : Shape (pruneTail q) := by
  obtain ⟨dead, h1, _⟩ := dropDeadTail_spec q.items
  have hlen := congrArg List.length h1
  rw [List.length_append] at hlen
  refine ⟨?_, ?_, ?_, h.liveCap, ?_⟩
  · intro a t ht
    rw [pruneTail_get] at ht
    change t ∈ (dropDeadTail q.items).take _ at ht
    apply h.drained a t
    rw [h1]
    have hk : min (q.head.get a) (dropDeadTail q.items).length ≤ q.head.get a := Nat.min_le_left ..
    rw [List.take_append]
    apply List.mem_append_left
    exact (List.take_sublist_take_left hk).subset ht
  · intro a
    rw [pruneTail_get]
    exact Nat.min_le_right ..
  · change q.live = countLive (dropDeadTail q.items)
    rw [countLive_dropDeadTail, h.live]
  · have := h.span
    change (dropDeadTail q.items).length ≤
      min (min q.head.ticket (dropDeadTail q.items).length)
        (min q.head.bond (dropDeadTail q.items).length) + _
    omega

/-! ### The claim and slash loop -/

structure LoopSpec (a : Asset) (all : Bool) (now : Nat) (ts : List Tranche)
    (i head live remaining taken : Nat) (r : Loop) : Prop where
  taken : r.taken = taken + min remaining (reachable a all now ts)
  total : total a r.items + min remaining (reachable a all now ts) = total a ts
  live : r.live + countLive ts = live + countLive r.items
  liveLe : countLive r.items ≤ countLive ts
  length : r.items.length = ts.length
  other : ∀ b, b ≠ a → r.items.map (view b) = ts.map (view b)
  locked : all = false →
    r.items.filter (fun t => decide (now < t.unlock)) = ts.filter (fun t => decide (now < t.unlock))
  headGe : head ≤ r.head
  headLe : r.head ≤ max head (i + ts.length)
  stuck : head < i → r.head = head
  drained : ∀ t ∈ r.items.take (r.head - i), t.amt.get a = 0

/-- The loop never reverts when the live count covers the scanned tranches. -/
theorem takeLoop_spec (a : Asset) (all : Bool) (now : Nat) (ts : List Tranche) :
    ∀ i head live remaining taken, head ≤ i → countLive ts ≤ live → taken + remaining < 2 ^ 256 →
      ∃ r, takeLoop a all now ts i head live remaining taken = .ok r ∧
        LoopSpec a all now ts i head live remaining taken r := by
  induction ts with
  | nil =>
    intro i head live remaining taken hi _ _
    refine ⟨_, rfl, ?_⟩
    constructor <;> simp [reachable, total] <;> omega
  | cons t ts ih =>
    intro i head live remaining taken hi hlive hfit
    simp only [countLive] at hlive
    by_cases hz : t.amt.get a = 0
    · obtain ⟨r, hr, s⟩ := ih (i + 1) (if i = head then head + 1 else head) live remaining taken
        (by split <;> omega) (by omega) hfit
      refine ⟨{ r with items := t :: r.items }, by simp [takeLoop, hz, hr, bind, Except.bind, pure, Except.pure], ?_⟩
      have hre : reachable a all now (t :: ts) = reachable a all now ts := by simp [reachable, hz]
      have hG := s.headGe; have hL := s.headLe; have hS := s.stuck
      constructor
      · rw [hre]; exact s.taken
      · have := s.total; rw [hre]; simp only [total]; omega
      · have := s.live; simp only [countLive]; omega
      · have := s.liveLe; simp only [countLive]; omega
      · simp [s.length]
      · intro b hb; simp [s.other b hb]
      · intro h; simp only [List.filter_cons]; rw [s.locked h]
      · simp only; split at hG <;> omega
      · simp only [List.length_cons]; split at hL <;> omega
      · intro hlt
        have : ¬ i = head := by omega
        simp only [this, ite_false] at hS
        exact hS (by omega)
      · intro x hx
        simp only at hx
        by_cases hc : i = head
        · simp only [hc, ite_true] at hG
          have hk : r.head - i = (r.head - (i + 1)) + 1 := by omega
          rw [hk, List.take_succ_cons] at hx
          rcases List.mem_cons.1 hx with rfl | hx
          · exact hz
          · exact s.drained x hx
        · simp only [hc, ite_false] at hS
          have : r.head - i = 0 := by have := hS (by omega); omega
          simp [this] at hx
    · have hblocked : ∀ (t' : Tranche) (r : Loop) (l' : Nat), r.head = head →
          ∀ x ∈ (t' :: r.items).take (r.head - i), x.amt.get a = 0 := by
        intro t' r _ h x hx
        have : r.head - i = 0 := by omega
        simp [this] at hx
      by_cases hlk : all = false ∧ now < t.unlock
      · obtain ⟨r, hr, s⟩ := ih (i + 1) head live remaining taken (by omega) (by omega) hfit
        have hS := s.stuck (by omega)
        refine ⟨{ r with items := t :: r.items }, by
          simp only [takeLoop, hz, ite_false]
          rw [ite_eq_left hlk]
          simp only [hr, bind, Except.bind, pure, Except.pure], ?_⟩
        have hre : reachable a all now (t :: ts) = reachable a all now ts := by simp [reachable, hlk]
        constructor
        · rw [hre]; exact s.taken
        · have := s.total; rw [hre]; simp only [total]; omega
        · have := s.live; simp only [countLive]; omega
        · have := s.liveLe; simp only [countLive]; omega
        · simp [s.length]
        · intro b hb; simp [s.other b hb]
        · intro h; simp only [List.filter_cons]; rw [s.locked h]
        · simp only; omega
        · simp only; omega
        · intro _; exact hS
        · exact hblocked t r 0 hS
      · have hre : reachable a all now (t :: ts) = t.amt.get a + reachable a all now ts := by
          simp only [reachable, hlk, ite_false]
        by_cases hrem : remaining = 0
        · subst hrem
          refine ⟨⟨t :: ts, head, live, 0, taken⟩, by simp [takeLoop, hz, hlk], ?_⟩
          constructor <;> simp <;> try omega
          intro x hx
          have : head - i = 0 := by omega
          simp [this] at hx
        · -- The taking branch.
          have htl : t.isLive = true := (isLive_iff t).2 ⟨a, hz⟩
          simp only [htl, ite_true] at hlive
          let n := min remaining (t.amt.get a)
          let t' : Tranche := { t with amt := t.amt.set a (t.amt.get a - n) }
          let live' := if t'.isLive then live else live - 1
          have hn : n = min remaining (t.amt.get a) := rfl
          have hget : t'.amt.get a = t.amt.get a - n := get_set_same ..
          obtain ⟨r, hr, s⟩ := ih (i + 1)
            (if t.amt.get a - n = 0 ∧ i = head then head + 1 else head) live' (remaining - n) (taken + n)
            (by split <;> omega) (by simp only [live']; split <;> omega) (by omega)
          have hG := s.headGe; have hL := s.headLe; have hS := s.stuck
          have hlv : settleLive live t' = .ok live' := by
            simp only [settleLive, live']; split
            · rfl
            · simp only [sub]; rw [ite_eq_left (by omega)]
          refine ⟨{ r with items := t' :: r.items }, ?_, ?_⟩
          · have h1 : sub (t.amt.get a) n = .ok (t.amt.get a - n) := by
              simp only [sub]; rw [ite_eq_left (by omega)]
            have h2 : sub remaining n = .ok (remaining - n) := by
              simp only [sub]; rw [ite_eq_left (by omega)]
            have h3 : add taken n = .ok (taken + n) := by
              simp only [add]; rw [ite_eq_left (by omega)]
            simp only [takeLoop, hz, hlk, hrem, ite_false]
            simp only [n, t'] at h1 h2 h3 hr hlv
            simp only [h1, h2, h3, bind, Except.bind]
            rw [hlv]
            simp only [hr, pure, Except.pure]
            rfl
          · constructor
            · have := s.taken; rw [hre]; simp only; omega
            · have := s.total; rw [hre]; simp only [total]; rw [hget]; omega
            · have := s.live
              simp only [countLive, htl, ite_true]
              simp only [live'] at this
              split at this <;> rename_i hh <;> simp only [hh] <;> simp <;> omega
            · have := s.liveLe
              simp only [countLive, htl, ite_true]
              split <;> omega
            · simp [s.length]
            · intro b hb
              simp only [List.map_cons, s.other b hb]
              rw [show view b t' = view b t from by simp only [view]; rw [show t'.amt.get b = t.amt.get b from get_set_ne _ _ hb]]
            · intro h
              have hnl : ¬ now < t.unlock := fun hc => hlk ⟨h, hc⟩
              have hnl' : ¬ now < t'.unlock := hnl
              simp only [List.filter_cons, hnl, hnl', decide_false]
              simpa using s.locked h
            · simp only; split at hG <;> omega
            · simp only [List.length_cons]; split at hL <;> omega
            · intro hlt
              have : ¬ (t.amt.get a - n = 0 ∧ i = head) := by omega
              simp only [this, ite_false] at hS
              exact hS (by omega)
            · intro x hx
              simp only at hx
              by_cases hc : t.amt.get a - n = 0 ∧ i = head
              · simp only [hc, and_self, ite_true] at hG
                have hk : r.head - i = (r.head - (i + 1)) + 1 := by omega
                rw [hk, List.take_succ_cons] at hx
                rcases List.mem_cons.1 hx with rfl | hx
                · rw [hget]; exact hc.1
                · exact s.drained x hx
              · simp only [hc, ite_false] at hS
                exact hblocked t' r 0 (hS (by omega)) x hx

/-! ### `take`: one asset of a claim or slash -/

theorem get_self (p : Pair) (P : Asset → Nat → Prop) (ht : P .ticket p.ticket) (hb : P .bond p.bond) :
    ∀ a, P a (p.get a) := by
  intro a; cases a <;> assumption

/-- Amount of `a` in tranches that are still locked at `now`. -/
def lockedTotal (a : Asset) (now : Nat) (l : List Tranche) : Nat :=
  total a (l.filter (fun t => decide (now < t.unlock)))

theorem lockedTotal_append (a : Asset) (now : Nat) (l r : List Tranche) :
    lockedTotal a now (l ++ r) = lockedTotal a now l + lockedTotal a now r := by
  simp [lockedTotal]

theorem reachable_eq_zero {a : Asset} {all : Bool} {now : Nat} {l : List Tranche}
    (h : ∀ t ∈ l, t.amt.get a = 0) : reachable a all now l = 0 := by
  have := reachable_le a all now l
  rw [total_eq_zero h] at this
  omega

theorem lockedTotal_eq_zero {a : Asset} {now : Nat} {l : List Tranche}
    (h : ∀ t ∈ l, t.amt.get a = 0) : lockedTotal a now l = 0 :=
  total_eq_zero (fun t ht => h t (List.mem_filter.1 ht).1)

theorem reachable_dropDeadTail (a : Asset) (all : Bool) (now : Nat) (l : List Tranche) :
    reachable a all now (dropDeadTail l) = reachable a all now l := by
  obtain ⟨dead, h1, h2⟩ := dropDeadTail_spec l
  have := congrArg (reachable a all now) h1
  rw [reachable_append, reachable_eq_zero (fun t ht => amt_of_dead (h2 t ht) a)] at this
  omega

theorem lockedTotal_dropDeadTail (a : Asset) (now : Nat) (l : List Tranche) :
    lockedTotal a now (dropDeadTail l) = lockedTotal a now l := by
  obtain ⟨dead, h1, h2⟩ := dropDeadTail_spec l
  have := congrArg (lockedTotal a now) h1
  rw [lockedTotal_append, lockedTotal_eq_zero (fun t ht => amt_of_dead (h2 t ht) a)] at this
  omega

theorem min_get_le {p p' : Pair} (h : ∀ a, p.get a ≤ p'.get a) :
    min p.ticket p.bond ≤ min p'.ticket p'.bond := by
  have h1 := h .ticket
  have h2 := h .bond
  simp only [Pair.get] at h1 h2
  omega

structure TakeSpec (q : Queue) (a : Asset) (all : Bool) (now wanted : Nat) (q' : Queue) : Prop where
  wf : WF q'
  paid : q'.pending.get a + min wanted (reachable a all now q.items) = q.pending.get a
  other : ∀ b, b ≠ a → q'.pending.get b = q.pending.get b
  otherReachable : ∀ b, b ≠ a → ∀ all now, reachable b all now q'.items = reachable b all now q.items
  locked : all = false → ∀ b, lockedTotal b now q'.items = lockedTotal b now q.items

theorem take_spec {q : Queue} (h : WF q) (a : Asset) (all : Bool) (now wanted : Nat)
    (hw : wanted < 2 ^ 256) :
    ∃ q', take q a all now wanted = .ok (q', min wanted (reachable a all now q.items)) ∧
      TakeSpec q a all now wanted q' := by
  by_cases h0 : wanted = 0
  · subst h0
    exact ⟨q, by simp [take], h, by simp, fun _ _ => rfl, fun _ _ _ _ => rfl, fun _ _ => rfl⟩
  have hsplit : q.items = q.items.take (q.head.get a) ++ q.items.drop (q.head.get a) :=
    (List.take_append_drop ..).symm
  generalize hpre : q.items.take (q.head.get a) = pre at hsplit
  generalize hsuf : q.items.drop (q.head.get a) = suf at hsplit
  have hpre0 : ∀ t ∈ pre, t.amt.get a = 0 := hpre ▸ h.drained a
  have hprelen : pre.length = q.head.get a := by
    rw [← hpre, List.length_take]; have := h.headLe a; omega
  have hlive := h.live
  rw [hsplit, countLive_append] at hlive
  obtain ⟨r, hr, s⟩ := takeLoop_spec a all now suf (q.head.get a) (q.head.get a) q.live wanted 0
    (Nat.le_refl _) (by omega) (by omega)
  have hreach : reachable a all now q.items = reachable a all now suf := by
    rw [hsplit, reachable_append, reachable_eq_zero hpre0]; omega
  have htot : q.pending.get a = total a suf := by
    rw [h.pending, hsplit, total_append, total_eq_zero hpre0]; omega
  let q1 : Queue :=
    { q with items := pre ++ r.items, head := q.head.set a r.head, live := r.live }
  have hq1len : q1.items.length = q.items.length := by
    have := congrArg List.length hsplit
    simp only [q1, List.length_append, s.length] at this ⊢
    omega
  have hheadGe : ∀ b, q.head.get b ≤ q1.head.get b := by
    intro b
    by_cases hb : b = a
    · subst hb; simp only [q1, get_set_same]; exact s.headGe
    · simp only [q1, get_set_ne _ _ hb]; exact Nat.le_refl _
  have hs1 : Shape q1 := by
    refine ⟨?_, ?_, ?_, ?_, ?_⟩
    · intro b t ht
      by_cases hb : b = a
      · subst hb
        simp only [q1, get_set_same, List.take_append, hprelen] at ht
        rcases List.mem_append.1 ht with ht | ht
        · exact hpre0 t (List.mem_of_mem_take ht)
        · exact s.drained t ht
      · -- Asset `b` sees the same list before and after.
        simp only [q1, get_set_ne _ _ hb] at ht
        have hv : (pre ++ r.items).map (view b) = q.items.map (view b) := by
          rw [hsplit, List.map_append, List.map_append, s.other b hb]
        have hm : view b t ∈ (q.items.take (q.head.get b)).map (view b) := by
          rw [List.map_take, ← hv, ← List.map_take]
          exact List.mem_map_of_mem ht
        obtain ⟨u, hu, he⟩ := List.mem_map.1 hm
        have := h.drained b u hu
        simp only [view, Prod.mk.injEq] at he
        omega
    · intro b
      rw [hq1len]
      by_cases hb : b = a
      · subst hb
        simp only [q1, get_set_same]
        have h1 := s.headLe
        have h2 := congrArg List.length hsplit
        rw [List.length_append] at h2
        omega
      · simp only [q1, get_set_ne _ _ hb]; exact h.headLe b
    · have := s.live
      simp only [q1, countLive_append]
      omega
    · -- Taking cannot raise the live count.
      have h1 := h.liveCap
      have h2 := s.live
      have h3 : countLive r.items ≤ countLive suf := by
        exact s.liveLe
      simp only [q1]
      omega
    · rw [hq1len]
      have h1 := h.span
      have h2 := min_get_le hheadGe
      omega
  have hs2 := pruneTail_shape (advanceHeads_shape hs1)
  have hitems : (pruneTail (advanceHeads q1)).items = dropDeadTail (pre ++ r.items) := rfl
  have htotb : ∀ b, b ≠ a → total b (pre ++ r.items) = total b q.items := by
    intro b hb
    rw [hsplit, total_append, total_append, total_view (s.other b hb)]
  have hr1 := s.total
  have hr2 := s.taken
  refine ⟨{ pruneTail (advanceHeads q1) with
      pending := q.pending.set a (q.pending.get a - r.taken) }, ?_, ?_⟩
  · have hsub : sub (q.pending.get a) r.taken = .ok (q.pending.get a - r.taken) := by
      simp only [sub]; rw [ite_eq_left (by omega)]
    simp only [take, h0, ite_false, hsuf, hpre, hr, bind, Except.bind]
    have hp : (pruneTail (advanceHeads q1)).pending = q.pending := rfl
    simp only [q1] at hp ⊢
    simp only [hp, hsub, pure, Except.pure, hreach]
    rw [show min wanted (reachable a all now suf) = r.taken by omega]
  · refine ⟨⟨⟨hs2.drained, hs2.headLe, hs2.live, hs2.liveCap, hs2.span⟩, ?_, ?_⟩, ?_, ?_, ?_, ?_⟩
    · intro b
      simp only [hitems, total_dropDeadTail]
      by_cases hb : b = a
      · subst hb
        rw [get_set_same, total_append, total_eq_zero hpre0]
        omega
      · rw [get_set_ne _ _ hb, htotb b hb, h.pending]
    · intro b
      by_cases hb : b = a
      · subst hb
        have := h.fits b
        rw [get_set_same]; omega
      · simp only [get_set_ne _ _ hb]; exact h.fits b
    · simp only [get_set_same, hreach]; omega
    · intro b hb; exact get_set_ne _ _ hb
    · intro b hb all' now'
      simp only [hitems, reachable_dropDeadTail]
      rw [hsplit, reachable_append, reachable_append, reachable_view all' now' (s.other b hb)]
    · intro hall b
      simp only [hitems, lockedTotal_dropDeadTail]
      rw [hsplit, lockedTotal_append, lockedTotal_append]
      simp only [lockedTotal, s.locked hall]

/-! ### `enqueue` -/

structure MergeAsset (q : Queue) (a : Asset) (last : Nat) (t : Tranche) (amount : Nat)
    (q' : Queue) (t' : Tranche) : Prop where
  items : q'.items = q.items
  pending : q'.pending = q.pending
  live : q'.live = q.live
  unlock : t'.unlock = t.unlock
  amt : t'.amt.get a = t.amt.get a + amount
  amtOther : ∀ b, b ≠ a → t'.amt.get b = t.amt.get b
  head : q'.head.get a = if amount = 0 then q.head.get a else min (q.head.get a) last
  headOther : ∀ b, b ≠ a → q'.head.get b = q.head.get b

theorem mergeAsset_spec (q : Queue) (a : Asset) (last : Nat) (t : Tranche) (amount : Nat) :
    (∃ q' t', mergeAsset q a last t amount = .ok (q', t') ∧ MergeAsset q a last t amount q' t') ∨
      (mergeAsset q a last t amount = .error .panic ∧ 2 ^ 256 ≤ t.amt.get a + amount) := by
  by_cases h0 : amount = 0
  · subst h0
    exact .inl ⟨q, t, by simp [mergeAsset],
      ⟨rfl, rfl, rfl, rfl, rfl, fun _ _ => rfl, by simp, fun _ _ => rfl⟩⟩
  · by_cases hf : t.amt.get a + amount < 2 ^ 256
    · refine .inl ⟨_, _, by
        simp only [mergeAsset, h0, ite_false, add]
        rw [ite_eq_left hf]
        simp only [bind, Except.bind, pure, Except.pure]
        rfl, ?_⟩
      constructor <;> try rfl
      · simp
      · intro b hb; exact get_set_ne _ _ hb
      · simp [h0]
      · intro b hb; exact get_set_ne _ _ hb
    · refine .inr ⟨?_, by omega⟩
      simp only [mergeAsset, h0, ite_false, add]
      rw [ite_eq_right hf]
      simp only [bind, Except.bind]

/-- What appending or merging `amount` must achieve. -/
structure Added (q : Queue) (amount : Pair) (q' : Queue) : Prop where
  shape : Shape q'
  total : ∀ a, total a q'.items = total a q.items + amount.get a
  pending : q'.pending = q.pending

theorem mem_take_mono {α : Type _} {l : List α} {m n : Nat} (h : m ≤ n) {x : α}
    (hx : x ∈ l.take m) : x ∈ l.take n :=
  (List.take_sublist_take_left h).subset hx

theorem merged_shape {q q' : Queue} {init : List Tranche} {t t' : Tranche} (amount : Pair)
    (h : Shape q) (hi : q.items = init ++ [t]) (hl : t.isLive = true)
    (hq : q'.items = init ++ [t']) (hlive : q'.live = q.live) (hp : q'.pending = q.pending)
    (hamt : ∀ a, t'.amt.get a = t.amt.get a + amount.get a)
    (hhead : ∀ a, q'.head.get a =
      if amount.get a = 0 then q.head.get a else min (q.head.get a) init.length) :
    Added q amount q' := by
  have hlen : q.items.length = init.length + 1 := by rw [hi]; simp
  have hlen' : q'.items.length = init.length + 1 := by rw [hq]; simp
  have hl' : t'.isLive = true := by
    obtain ⟨a, ha⟩ := (isLive_iff t).1 hl
    exact (isLive_iff t').2 ⟨a, by rw [hamt]; omega⟩
  -- The live tail stops at least one head.
  obtain ⟨c, hc⟩ := (isLive_iff t).1 hl
  have hcle : q.head.get c ≤ init.length := by
    apply Classical.byContradiction
    intro hn
    refine hc (h.drained c t ?_)
    rw [List.take_of_length_le (by omega), hi]
    simp
  refine ⟨⟨?_, ?_, ?_, ?_, ?_⟩, ?_, hp⟩
  · intro a x hx
    have hold := h.drained a
    have hha := hhead a
    rw [hq] at hx
    by_cases hin : q'.head.get a ≤ init.length
    · rw [List.take_append_of_le_length hin] at hx
      apply hold x
      rw [hi, List.take_append]
      apply List.mem_append_left
      exact mem_take_mono (by split at hha <;> omega) hx
    · have ham : amount.get a = 0 := by
        apply Classical.byContradiction
        intro hne
        rw [ite_eq_right hne] at hha
        omega
      rw [ite_eq_left ham] at hha
      have hfull : q.items.take (q.head.get a) = init ++ [t] := by
        rw [List.take_of_length_le (by omega), hi]
      rw [hfull] at hold
      rcases List.mem_append.1 (List.mem_of_mem_take hx) with hx | hx
      · exact hold x (List.mem_append_left _ hx)
      · rw [List.mem_singleton.1 hx, hamt, ham, hold t (by simp)]
  · intro a
    have h1 := h.headLe a
    have h2 := hhead a
    split at h2 <;> omega
  · have h1 := h.live
    rw [hi, countLive_append] at h1
    rw [hlive, h1, hq, countLive_append]
    simp [countLive, hl, hl']
  · rw [hlive]; exact h.liveCap
  · have h1 := h.span
    have h2 := min_le_get q.head c
    have hge : ∀ a, min (q.head.get a) init.length ≤ q'.head.get a := by
      intro a; rw [hhead]; split <;> omega
    have h3 := hge .ticket
    have h4 := hge .bond
    simp only [Pair.get] at h3 h4
    omega
  · intro a
    rw [hq, hi, total_append, total_append]
    simp only [total, hamt]
    omega

theorem mergeIntoTail_spec {q : Queue} (h : Shape q) (unlock : Nat) (amount : Pair) :
    mergeIntoTail q unlock amount = .ok none ∨
    (∃ q', mergeIntoTail q unlock amount = .ok (some q') ∧ Added q amount q') ∨
    (mergeIntoTail q unlock amount = .error .panic ∧
      ∃ a, 2 ^ 256 ≤ total a q.items + amount.get a) := by
  rcases List.eq_nil_or_concat q.items with hnil | ⟨init, t, hi⟩
  · exact .inl (by simp [mergeIntoTail, hnil])
  rw [List.concat_eq_append] at hi
  have hlast : q.items.getLast? = some t := by rw [hi]; simp
  have hlen : q.items.length - 1 = init.length := by rw [hi]; simp
  have hdrop : q.items.dropLast = init := by rw [hi]; simp
  have hle : ∀ a, t.amt.get a ≤ total a q.items := by
    intro a; rw [hi, total_append]; simp only [total]; omega
  by_cases hc : t.isLive = false ∨ t.unlock ≠ unlock
  · exact .inl (by simp only [mergeIntoTail, hlast]; rw [ite_eq_left hc])
  have hl : t.isLive = true := by
    cases hh : t.isLive
    · exact absurd (.inl hh) hc
    · rfl
  simp only [mergeIntoTail, hlast]
  rw [ite_eq_right hc]
  simp only [hlen]
  rcases mergeAsset_spec q .ticket init.length t amount.ticket with ⟨q1, t1, he1, m1⟩ | ⟨he1, ho⟩
  · rcases mergeAsset_spec q1 .bond init.length t1 amount.bond with ⟨q2, t2, he2, m2⟩ | ⟨he2, ho⟩
    · refine .inr (.inl ⟨{ q2 with items := q2.items.dropLast ++ [t2] }, ?_, ?_⟩)
      · simp only [he1, he2, bind, Except.bind, pure, Except.pure]
      · refine merged_shape (t := t) (t' := t2) (init := init) amount h hi hl ?_ ?_ ?_ ?_ ?_
        · simp only [m2.items, m1.items, hdrop]
        · simp only [m2.live, m1.live]
        · simp only [m2.pending, m1.pending]
        · intro a
          cases a
          · rw [m2.amtOther _ (by decide), m1.amt]; rfl
          · rw [m2.amt, m1.amtOther _ (by decide)]; rfl
        · intro a
          cases a
          · rw [show ({ q2 with items := q2.items.dropLast ++ [t2] } : Queue).head = q2.head from rfl,
              m2.headOther _ (by decide), m1.head]; rfl
          · rw [show ({ q2 with items := q2.items.dropLast ++ [t2] } : Queue).head = q2.head from rfl,
              m2.head, m1.headOther _ (by decide)]; rfl
    · refine .inr (.inr ⟨by simp only [he1, he2, bind, Except.bind], .bond, ?_⟩)
      rw [m1.amtOther _ (by decide)] at ho
      have := hle .bond
      simp only [Pair.get] at ho this ⊢
      omega
  · refine .inr (.inr ⟨by simp only [he1, bind, Except.bind], .ticket, ?_⟩)
    have := hle .ticket
    simp only [Pair.get] at ho this ⊢
    omega

/-- The cap that makes `pushTranche` revert. -/
def Full (q : Queue) : Prop :=
  maxActiveTranches ≤ q.live ∨ maxActiveTranches ≤ q.items.length - min q.head.ticket q.head.bond

theorem pushTranche_spec {q : Queue} (h : Shape q) (unlock : Nat) (amount : Pair)
    (ha : ¬ (amount.ticket = 0 ∧ amount.bond = 0)) :
    (∃ q', pushTranche q unlock amount = .ok q' ∧ Added q amount q') ∨
    (pushTranche q unlock amount = .error .tooManyTranches ∧ Full q) := by
  have hmin : min q.head.ticket q.head.bond ≤ q.items.length :=
    Nat.le_trans (min_le_get q.head .ticket) (h.headLe .ticket)
  have hs : sub q.items.length (min q.head.ticket q.head.bond) =
      .ok (q.items.length - min q.head.ticket q.head.bond) := by
    simp only [sub]; rw [ite_eq_left hmin]
  by_cases hc : q.live < maxActiveTranches ∧
      q.items.length - min q.head.ticket q.head.bond < maxActiveTranches
  · have hadd : add q.live 1 = .ok (q.live + 1) := by
      have := hc.1
      simp only [maxActiveTranches] at this
      simp only [add]; rw [ite_eq_left (by omega)]
    refine .inl ⟨{ q with items := q.items ++ [⟨unlock, amount⟩], live := q.live + 1 }, ?_, ?_⟩
    · simp only [pushTranche, hs, bind, Except.bind]
      rw [ite_eq_left hc]
      simp only [hadd, pure, Except.pure]
    · have hl : (⟨unlock, amount⟩ : Tranche).isLive = true := by
        simp only [Tranche.isLive, Bool.or_eq_true, bne_iff_ne]
        omega
      refine ⟨⟨?_, ?_, ?_, ?_, ?_⟩, ?_, rfl⟩
      · intro a t ht
        change t ∈ (q.items ++ _).take (q.head.get a) at ht
        rw [List.take_append_of_le_length (h.headLe a)] at ht
        exact h.drained a t ht
      · intro a
        have := h.headLe a
        simp only [List.length_append, List.length_cons, List.length_nil]
        omega
      · simp only [countLive_append, countLive, hl, ite_true, h.live]
      · have := hc.1; simp only; omega
      · have := hc.2
        simp only [List.length_append, List.length_cons, List.length_nil]
        omega
      · intro a; simp [total]
  · refine .inr ⟨?_, ?_⟩
    · simp only [pushTranche, hs, bind, Except.bind]
      rw [ite_eq_right hc]
    · simp only [Full]; omega

/-! ### Main results -/

theorem wf_empty : WF {} := by
  refine ⟨⟨?_, ?_, rfl, by simp [maxActiveTranches], by simp⟩, ?_, ?_⟩
  · intro a t ht; simp at ht
  · intro a; cases a <;> simp [Pair.get]
  · intro a; cases a <;> rfl
  · intro a; cases a <;> simp [Pair.get]

/-- Queueing either credits exactly the requested amounts and keeps the invariant, or reverts for
one of three stated reasons. -/
theorem enqueue_spec {q : Queue} (h : WF q) (now delay : Nat) (amount : Pair) :
    (∃ q', enqueue q now delay amount = .ok q' ∧ WF q' ∧
      ∀ a, q'.pending.get a = q.pending.get a + amount.get a) ∨
    (enqueue q now delay amount = .error .timestampOverflow ∧ 2 ^ 64 ≤ now + delay) ∨
    (enqueue q now delay amount = .error .tooManyTranches ∧ Full (pruneTail (advanceHeads q))) ∨
    (enqueue q now delay amount = .error .panic ∧
      ∃ a, 2 ^ 256 ≤ q.pending.get a + amount.get a) := by
  by_cases h0 : amount.ticket = 0 ∧ amount.bond = 0
  · refine .inl ⟨q, by simp only [enqueue]; rw [ite_eq_left h0], h, ?_⟩
    intro a; cases a <;> simp [Pair.get, h0]
  by_cases ht : 2 ^ 64 ≤ now + delay
  · refine .inr (.inl ⟨?_, ht⟩)
    simp only [enqueue]; rw [ite_eq_right h0, ite_eq_left ht]
  have hs := pruneTail_shape (advanceHeads_shape h.toShape)
  have htot : ∀ a, total a (pruneTail (advanceHeads q)).items = q.pending.get a := by
    intro a; rw [h.pending]; exact total_dropDeadTail a q.items
  have hp : (pruneTail (advanceHeads q)).pending = q.pending := rfl
  generalize hq0 : pruneTail (advanceHeads q) = q0 at hs htot hp
  have hstart : enqueue q now delay amount = (do
      let q ← match ← mergeIntoTail q0 (now + delay) amount with
        | some q => pure q
        | none => pushTranche q0 (now + delay) amount
      let ticket ← add q.pending.ticket amount.ticket
      let bond ← add q.pending.bond amount.bond
      return { q with pending := ⟨ticket, bond⟩ }) := by
    simp only [enqueue]; rw [ite_eq_right h0, ite_eq_right ht, hq0]
    rfl
  -- Both ways of storing the amount end in the same two checked additions.
  have finish : ∀ q1, Added q0 amount q1 →
      (∃ q', (do
          let ticket ← add q1.pending.ticket amount.ticket
          let bond ← add q1.pending.bond amount.bond
          return ({ q1 with pending := ⟨ticket, bond⟩ } : Queue) : M Queue) = .ok q' ∧ WF q' ∧
        ∀ a, q'.pending.get a = q.pending.get a + amount.get a) ∨
      ((do
          let ticket ← add q1.pending.ticket amount.ticket
          let bond ← add q1.pending.bond amount.bond
          return ({ q1 with pending := ⟨ticket, bond⟩ } : Queue) : M Queue) = .error .panic ∧
        ∃ a, 2 ^ 256 ≤ q.pending.get a + amount.get a) := by
    intro q1 s
    rw [s.pending, hp]
    by_cases hft : q.pending.ticket + amount.ticket < 2 ^ 256
    · have h1 : add q.pending.ticket amount.ticket = .ok (q.pending.ticket + amount.ticket) := by
        simp only [add]; rw [ite_eq_left hft]
      by_cases hfb : q.pending.bond + amount.bond < 2 ^ 256
      · have h2 : add q.pending.bond amount.bond = .ok (q.pending.bond + amount.bond) := by
          simp only [add]; rw [ite_eq_left hfb]
        refine .inl ⟨{ q1 with
          pending := ⟨q.pending.ticket + amount.ticket, q.pending.bond + amount.bond⟩ },
          by simp only [h1, h2, bind, Except.bind, pure, Except.pure], ⟨⟨s.shape.drained,
            s.shape.headLe, s.shape.live, s.shape.liveCap, s.shape.span⟩, ?_, ?_⟩, ?_⟩
        · intro a
          simp only [s.total, htot]
          cases a <;> rfl
        · intro a; cases a <;> assumption
        · intro a; cases a <;> rfl
      · refine .inr ⟨?_, .bond, by simp only [Pair.get]; omega⟩
        have h2 : add q.pending.bond amount.bond = .error .panic := by
          simp only [add]; rw [ite_eq_right hfb]
        simp only [h1, h2, bind, Except.bind]
    · refine .inr ⟨?_, .ticket, by simp only [Pair.get]; omega⟩
      have h1 : add q.pending.ticket amount.ticket = .error .panic := by
        simp only [add]; rw [ite_eq_right hft]
      simp only [h1, bind, Except.bind]
  rw [hstart]
  rcases mergeIntoTail_spec hs (now + delay) amount with hm | ⟨q1, hm, s⟩ | ⟨hm, a, ho⟩
  · rcases pushTranche_spec hs (now + delay) amount h0 with ⟨q1, hpu, s⟩ | ⟨hpu, hf⟩
    · have hf := finish q1 s
      simp only [bind, Except.bind] at hf
      simp only [hm, hpu, bind, Except.bind]
      rcases hf with hf | hf
      · exact .inl hf
      · exact .inr (.inr (.inr hf))
    · refine .inr (.inr (.inl ⟨by simp only [hm, hpu, bind, Except.bind], hf⟩))
  · have hf := finish q1 s
    simp only [bind, Except.bind] at hf
    simp only [hm, bind, Except.bind, pure, Except.pure] at hf ⊢
    rcases hf with hf | hf
    · exact .inl hf
    · exact .inr (.inr (.inr hf))
  · refine .inr (.inr (.inr ⟨by simp only [hm, bind, Except.bind], a, ?_⟩))
    rw [htot] at ho; exact ho

/-- Claims and slashes never revert, pay exactly the smaller of the request and what is reachable,
and debit exactly what they pay. Without `includeLockedAssets`, locked amounts are untouched. -/
theorem takeBoth_spec {q : Queue} (h : WF q) (all : Bool) (now : Nat) (wanted : Pair)
    (hw : ∀ a, wanted.get a < 2 ^ 256) :
    ∃ q' paid, takeBoth q all now wanted = .ok (q', paid) ∧ WF q' ∧
      (∀ a, paid.get a = min (wanted.get a) (reachable a all now q.items)) ∧
      (∀ a, q'.pending.get a + paid.get a = q.pending.get a) ∧
      (all = false → ∀ a, lockedTotal a now q'.items = lockedTotal a now q.items) := by
  obtain ⟨q1, he1, s1⟩ := take_spec h .ticket all now wanted.ticket (hw .ticket)
  obtain ⟨q2, he2, s2⟩ := take_spec s1.wf .bond all now wanted.bond (hw .bond)
  have hrb := s1.otherReachable .bond (by decide) all now
  refine ⟨q2, ⟨min wanted.ticket (reachable .ticket all now q.items),
    min wanted.bond (reachable .bond all now q1.items)⟩, ?_, s2.wf, ?_, ?_, ?_⟩
  · simp only [takeBoth, he1, he2, bind, Except.bind, pure, Except.pure]
  · intro a; cases a
    · rfl
    · simp only [Pair.get, hrb]
  · intro a; cases a
    · have h1 := s1.paid
      have h2 := s2.other .ticket (by decide)
      simp only [Pair.get] at h1 h2 ⊢
      omega
    · have h1 := s1.other .bond (by decide)
      have h2 := s2.paid
      simp only [Pair.get] at h1 h2 ⊢
      omega
  · intro hall a
    rw [s2.locked hall, s1.locked hall]

/-- A slash that includes locked assets always takes the full `min(requested, pending)`. This is the
equality `BondingRegistry` requires after each call. -/
theorem slash_exact {q : Queue} (h : WF q) (now : Nat) (wanted : Pair)
    (hw : ∀ a, wanted.get a < 2 ^ 256) :
    ∃ q' paid, slash q true now wanted = .ok (q', paid) ∧
      ∀ a, paid.get a = min (wanted.get a) (q.pending.get a) := by
  obtain ⟨q', paid, he, _, hp, _⟩ := takeBoth_spec h true now wanted hw
  refine ⟨q', paid, he, ?_⟩
  intro a; rw [hp, reachable_all, h.pending]

/-- `previewClaimableAmounts` is exactly what an unbounded claim pays. -/
theorem preview_exact {q : Queue} (h : WF q) (now : Nat) (a : Asset) :
    (preview q now).get a = reachable a false now q.items := by
  have hsplit := (List.take_append_drop (q.head.get a) q.items).symm
  have : reachable a false now q.items = reachable a false now (q.items.drop (q.head.get a)) := by
    rw [hsplit, reachable_append, reachable_eq_zero (h.drained a), ← hsplit]; omega
  rw [this]
  cases a <;> rfl

/-- For each asset, a claim, slash or preview visits at most `MAX_ACTIVE_TRANCHES` tranches. -/
theorem scan_bounded {q : Queue} (h : WF q) (a : Asset) :
    (q.items.drop (q.head.get a)).length ≤ maxActiveTranches := by
  have h1 := h.span
  have h2 := min_le_get q.head a
  rw [List.length_drop]
  omega

/-- One call to `_pruneEmptyTail` pops at most `MAX_ACTIVE_TRANCHES` tranches, however many drained
ones are stored. A claim or slash makes one such call per asset. -/
theorem prune_bounded (q : Queue) :
    q.items.length ≤ (pruneTail q).items.length + maxActiveTranches := by
  obtain ⟨dead, h1, _, h3⟩ := popDead_spec maxActiveTranches q.items
  have := congrArg List.length h1
  rw [List.length_append] at this
  change _ ≤ (popDead maxActiveTranches q.items).length + _
  omega

/-! ### Every history -/

inductive Op where
  | enqueue (now delay : Nat) (amount : Pair)
  | claim (now : Nat) (wanted : Pair)
  | slash (all : Bool) (now : Nat) (wanted : Pair)

/-- The queue and running totals of what entered and left it. -/
structure Ledger where
  q : Queue := {}
  queued : Pair := {}
  claimed : Pair := {}
  slashed : Pair := {}

def Pair.plus (x y : Pair) : Pair := ⟨x.ticket + y.ticket, x.bond + y.bond⟩

/-- Ledgers reachable from an empty queue. A reverted call changes nothing, so only successful calls
appear. Timestamps are arbitrary: no result depends on them increasing. -/
inductive Reach : Ledger → Prop where
  | init : Reach {}
  | enqueue {s : Ledger} {q' : Queue} {now delay : Nat} {amount : Pair} :
      Reach s → ExitQueue.enqueue s.q now delay amount = .ok q' →
      Reach { s with q := q', queued := s.queued.plus amount }
  | claim {s : Ledger} {q' : Queue} {now : Nat} {wanted paid : Pair} :
      Reach s → (∀ a, wanted.get a < 2 ^ 256) → ExitQueue.claim s.q now wanted = .ok (q', paid) →
      Reach { s with q := q', claimed := s.claimed.plus paid }
  | slash {s : Ledger} {q' : Queue} {all : Bool} {now : Nat} {wanted paid : Pair} :
      Reach s → (∀ a, wanted.get a < 2 ^ 256) → ExitQueue.slash s.q all now wanted = .ok (q', paid) →
      Reach { s with q := q', slashed := s.slashed.plus paid }

theorem plus_get (x y : Pair) (a : Asset) : (x.plus y).get a = x.get a + y.get a := by
  cases a <;> rfl

/-- After any sequence of calls the invariant holds, and every unit ever queued has been claimed
once, slashed once, or is still pending. -/
theorem conservation {s : Ledger} (h : Reach s) :
    WF s.q ∧ ∀ a, s.queued.get a = s.claimed.get a + s.slashed.get a + s.q.pending.get a := by
  induction h with
  | init => exact ⟨wf_empty, by intro a; cases a <;> rfl⟩
  | enqueue _ he ih =>
    obtain ⟨hwf, hc⟩ := ih
    rename_i now delay amount _
    rcases enqueue_spec hwf now delay amount with ⟨q1, h1, h2, h3⟩ | ⟨h1, _⟩ | ⟨h1, _⟩ | ⟨h1, _⟩
    · rw [h1] at he
      cases he
      refine ⟨h2, ?_⟩
      intro a
      have := hc a
      simp only [plus_get, h3]
      omega
    all_goals rw [h1] at he; cases he
  | claim _ hw he ih =>
    obtain ⟨hwf, hc⟩ := ih
    rename_i now wanted _ _
    obtain ⟨q1, p1, h1, h2, _, h3, _⟩ := takeBoth_spec hwf false now wanted hw
    rw [ExitQueue.claim, h1] at he
    cases he
    refine ⟨h2, ?_⟩
    intro a
    have := hc a
    have := h3 a
    simp only [plus_get]
    omega
  | slash _ hw he ih =>
    obtain ⟨hwf, hc⟩ := ih
    rename_i all now wanted _ _
    obtain ⟨q1, p1, h1, h2, _, h3, _⟩ := takeBoth_spec hwf all now wanted hw
    rw [ExitQueue.slash, h1] at he
    cases he
    refine ⟨h2, ?_⟩
    intro a
    have := hc a
    have := h3 a
    simp only [plus_get]
    omega

end ExitQueue
