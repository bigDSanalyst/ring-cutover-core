import RingCutover.PolicyGraph

/-!
`scripts/cutover_gate.py` (acceptance, sequence consumption, exit codes) and
`scripts/epoch-flip.sh` (two sequential patches, barrier, a third patch if there are names, rollback with read-back).

Hashing and ML-DSA-87 are abstracted to Boolean outcomes per artifact or signature. The
arithmetic, ordering and counting around them is modelled on the actual values. Times are in
microseconds, because Python's `datetime` has no smaller step.
-/

namespace RingCutover

/-! ## Acceptance -/

structure Check where
  id : String
  passed : Bool
  /-- `[run]` evidence, as opposed to `[manual]`. -/
  run : Bool
  artifactOk : Bool

structure Sig where
  approver : String
  key : String
  valid : Bool

structure Env where
  now : Int
  minQuorum : Int
  maxTtlMinutes : Int
  /-- Pinned `approver -> public key hash` pairs. -/
  trusted : List (Prod String String)

structure Record where
  schemaVersion : Int
  ringKnown : Bool
  target : Option Epoch
  seq : Int
  expires : Int
  manifestHashOk : Bool
  /-- `scripts_sha384` fits the gate, the validator and the flip script that are about to run. -/
  scriptsHashOk : Bool
  manifests : Live
  degraded : Nat
  checks : List Check
  sigs : List Sig

def evidenceOk (checks : List Check) : Bool :=
  checks.all (fun c => c.passed && (!c.run || c.artifactOk)) && checks.any (fun c => c.run) &&
  decide (checks.map Check.id).Nodup

def sigsOk (env : Env) (sigs : List Sig) : Bool :=
  !env.trusted.isEmpty && decide (env.trusted.map Prod.snd).Nodup &&
  sigs.all (fun s => s.valid && env.trusted.contains (s.approver, s.key)) &&
  decide (sigs.map Sig.approver).Nodup && decide (sigs.map Sig.key).Nodup

def accepts (env : Env) (lastSeq : Nat) (r : Record) : Bool :=
  r.schemaVersion == 1 && decide (2 <= env.minQuorum) && decide (1 <= env.maxTtlMinutes) &&
  decide (env.maxTtlMinutes <= 60) && r.ringKnown &&
  decide (1 <= r.seq) && decide ((lastSeq : Int) < r.seq) &&
  decide (env.now <= r.expires) && decide (r.expires - env.now <= env.maxTtlMinutes * 60000000) &&
  r.manifestHashOk && r.scriptsHashOk && r.degraded == 0 && evidenceOk r.checks &&
  sigsOk env r.sigs && decide (env.minQuorum <= r.sigs.length) &&
  r.target == some r.manifests.r0 && r.target == some r.manifests.r2

/-- A record in another format is refused, whatever its other fields say. -/
theorem accepts_schema (env : Env) (lastSeq : Nat) (r : Record)
    (h : accepts env lastSeq r = true) : r.schemaVersion = 1 := by
  simp only [accepts, Bool.and_eq_true, beq_iff_eq] at h
  grind

/-- Two-person rule: at least two signatures, each valid and pinned, by distinct
approvers with distinct keys. -/
theorem accepts_quorum (env : Env) (lastSeq : Nat) (r : Record)
    (h : accepts env lastSeq r = true) :
    2 <= r.sigs.length /\ (r.sigs.map Sig.key).Nodup /\ (r.sigs.map Sig.approver).Nodup /\
    forall s, List.Mem s r.sigs ->
      s.valid = true /\ List.Mem (s.approver, s.key) env.trusted := by
  simp only [accepts, sigsOk, Bool.and_eq_true, decide_eq_true_eq] at h
  refine And.intro (by omega) (And.intro (by grind) (And.intro (by grind) ?_))
  intro s hs
  have hall : r.sigs.all (fun s => s.valid && env.trusted.contains (s.approver, s.key)) = true := by
    grind
  have := List.all_eq_true.mp hall s hs
  simp only [Bool.and_eq_true, List.contains_iff_mem] at this
  exact this

/-- An accepted record is unexpired and at most one hour from expiry, whatever TTL is configured. -/
theorem accepts_fresh (env : Env) (lastSeq : Nat) (r : Record)
    (h : accepts env lastSeq r = true) :
    env.now <= r.expires /\ r.expires <= env.now + 3600000000 := by
  simp only [accepts, Bool.and_eq_true, decide_eq_true_eq] at h
  omega

theorem accepts_seq (env : Env) (lastSeq : Nat) (r : Record)
    (h : accepts env lastSeq r = true) : (lastSeq : Int) < r.seq := by
  simp only [accepts, Bool.and_eq_true, decide_eq_true_eq] at h
  omega

/-- The signed target is the epoch that both signed manifests pin. -/
theorem accepts_binds_epoch (env : Env) (lastSeq : Nat) (r : Record)
    (h : accepts env lastSeq r = true) :
    r.target = some r.manifests.r0 /\ r.manifests.coherent := by
  simp only [accepts, Bool.and_eq_true, beq_iff_eq] at h
  exact And.intro h.1.2 (Option.some.inj (h.1.2.symm.trans h.2))

/-- No degradation, every check passed, and some hashed `[run]` artifact exists. -/
theorem accepts_evidence (env : Env) (lastSeq : Nat) (r : Record)
    (h : accepts env lastSeq r = true) :
    r.degraded = 0 /\ (forall c, List.Mem c r.checks -> c.passed = true) /\
    Exists fun c => List.Mem c r.checks /\ c.run = true /\ c.artifactOk = true := by
  simp only [accepts, evidenceOk, Bool.and_eq_true, beq_iff_eq, List.all_eq_true,
    List.any_eq_true] at h
  have hdeg : r.degraded = 0 := by grind
  have hall : forall c, Membership.mem r.checks c ->
      c.passed = true /\ (!c.run || c.artifactOk) = true := by grind
  have hrun : Exists fun c => Membership.mem r.checks c /\ c.run = true := by grind
  refine And.intro hdeg (And.intro (fun c hc => (hall c hc).1) ?_)
  cases hrun with
  | intro c hc =>
    have := (hall c hc.1).2
    exact Exists.intro c (And.intro hc.1 (And.intro hc.2 (by simpa [hc.2] using this)))

/-! ## epoch-flip.sh -/

/-- One `kubectl patch`. A failed call does not say whether the API server applied the patch: it
may have been refused, or applied with the reply lost on the way back. -/
inductive Patch where
  | ok
  | refused
  | lost

def Patch.applied : Patch -> Bool
  | .refused => false
  | _ => true

def Patch.reported : Patch -> Bool
  | .ok => true
  | _ => false

/-- What the cluster does to one run of the script. -/
structure Faults where
  /-- Ready R4 pods, no drift, live policies on the old epoch, Cilium revisions readable. -/
  preflight : Bool
  /-- The script's own exit code when `preflight` is false; never 0. -/
  preflightExit : Nat
  patchR2 : Patch
  patchR0 : Patch
  barrier : Bool
  /-- For the names. It does not matter at a site without them. -/
  patchNames : Patch
  undoNames : Patch
  undoR0 : Patch
  undoR2 : Patch
  /-- The live specs can be read back after a rollback. -/
  readBack : Bool
  /-- After the barrier, everything still matches the signed manifests. -/
  noPostDrift : Bool

/-- Undo the names and both policies, then report `code` only if all are seen to be back on the old epoch.
Undoing what never changed is refused by the patch's `test` and leaves it as it is. -/
def rollback (old now : Live) (f : Faults) (code : Nat) : Prod Live Nat :=
  let l : Live := {
    r0 := if f.undoR0.applied then old.r0 else now.r0
    r2 := if f.undoR2.applied then old.r2 else now.r2
    names := if f.undoNames.applied then old.names else now.names }
  (l, if f.readBack && decide (l = old) then code else 6)

/-- All of it on this epoch. A flip does not decide whether the site gives the rings names. -/
def Live.on (l : Live) (e : Epoch) : Live := { r0 := e, r2 := e, names := l.names.map fun _ => e }

/-- Result: live epochs and the script's exit code. -/
def flip (l : Live) (target : Epoch) (f : Faults) : Prod Live Nat :=
  let one : Live := if f.patchR2.applied then { l with r2 := target } else l
  let two : Live := if f.patchR0.applied then { one with r0 := target } else one
  let three : Live := if f.patchNames.applied then { two with names := l.names.map fun _ => target } else two
  if !f.preflight then (l, max 1 f.preflightExit)
  else if !f.patchR2.reported then rollback l one f 4
  else if !f.patchR0.reported then rollback l two f 4
  else if !f.barrier then rollback l two f 5
  else if l.names.isSome && !f.patchNames.reported then rollback l three f 4
  else (three, if f.noPostDrift then 0 else 7)

theorem rollback_outcome (old now : Live) (f : Faults) (code : Nat) :
    (rollback old now f code).2 = 6 \/ rollback old now f code = (old, code) := by
  grind [rollback]

/-- The script ends in one of three ways: it admits not knowing, nothing changed, or everything changed. -/
theorem flip_outcome (l : Live) (target : Epoch) (f : Faults) :
    (flip l target f).2 = 6 \/
    ((flip l target f).1 = l /\ 1 <= (flip l target f).2 /\
      (flip l target f).2 <= max 5 f.preflightExit) \/
    ((flip l target f).1 = l.on target /\
      ((flip l target f).2 = 0 \/ (flip l target f).2 = 7)) := by
  have undone : forall now code, 1 <= code -> code <= 5 ->
      (rollback l now f code).2 = 6 \/
      ((rollback l now f code).1 = l /\ 1 <= (rollback l now f code).2 /\
        (rollback l now f code).2 <= max 5 f.preflightExit) := by
    intro now code h1 h5
    cases rollback_outcome l now f code with
    | inl h => exact Or.inl h
    | inr h => rw [h]; exact Or.inr (And.intro rfl (And.intro h1 (by omega)))
  have weaken : forall {a b c : Prop}, a \/ b -> a \/ b \/ c := by grind
  unfold flip
  cases f.preflight
  case false => exact Or.inr (Or.inl (And.intro rfl (by simp; omega)))
  cases h2 : f.patchR2
  case refused => exact weaken (undone _ 4 (by omega) (by omega))
  case lost => exact weaken (undone _ 4 (by omega) (by omega))
  cases h0 : f.patchR0
  case refused => exact weaken (undone _ 4 (by omega) (by omega))
  case lost => exact weaken (undone _ 4 (by omega) (by omega))
  cases f.barrier
  case false => exact weaken (undone _ 5 (by omega) (by omega))
  cases hl : l.names.isSome
  case false =>
    have hl : l.names = none := by simpa using hl
    cases f.patchNames <;> cases f.noPostDrift <;> simp [Patch.applied, Patch.reported, Live.on, hl]
  cases hn : f.patchNames
  case refused => exact weaken (undone _ 4 (by omega) (by omega))
  case lost => exact weaken (undone _ 4 (by omega) (by omega))
  cases f.noPostDrift <;> simp [Patch.applied, Patch.reported, Live.on]

/-! ## The gate as a transition system -/

/-- Exit code reported once the sequence number is consumed (`_post_consume_exit`). -/
def gateExit (flipExit : Nat) : Nat := if flipExit = 0 then 0 else min (20 + flipExit) 255

/-- A flip failure is never reported as success, "blocked" or "validator failed". -/
theorem gateExit_disjoint (n : Nat) (h : Not (n = 0)) : 21 <= gateExit n /\ gateExit n <= 255 := by
  simp only [gateExit, h, ite_false]
  omega

structure State where
  lastSeq : Nat
  live : Live
  deriving DecidableEq, Repr

structure Attempt where
  env : Env
  record : Record
  validatorOk : Bool
  execute : Bool
  faults : Faults

def step (s : State) (a : Attempt) : Prod State Nat :=
  if !accepts a.env s.lastSeq a.record then (s, 1)
  else if !a.validatorOk then (s, 2)
  else if !a.execute then (s, 0)
  else
    let r := flip s.live a.record.manifests.r0 a.faults
    ({ lastSeq := a.record.seq.toNat, live := r.1 }, gateExit r.2)

/-- `Run s codes s'`: any number of attempts, with the exit code of each. -/
inductive Run : State -> List Nat -> State -> Prop where
  | done (s : State) : Run s [] s
  | next {s s' : State} {codes : List Nat} (a : Attempt) (rest : Run (step s a).1 codes s') :
      Run s ((step s a).2 :: codes) s'

theorem step_seq_monotone (s : State) (a : Attempt) : s.lastSeq <= (step s a).1.lastSeq := by
  unfold step
  cases h : accepts a.env s.lastSeq a.record with
  | false => simp
  | true =>
    have := accepts_seq a.env s.lastSeq a.record h
    cases a.validatorOk <;> cases a.execute <;> simp
    omega

theorem run_seq_monotone {s s' : State} {codes : List Nat} (h : Run s codes s') :
    s.lastSeq <= s'.lastSeq := by
  induction h with
  | done _ => exact Nat.le_refl _
  | next a _ ih => exact Nat.le_trans (step_seq_monotone _ a) ih

/-- Nothing changes without an accepted record that fits both the manifests and the scripts in use. -/
theorem change_needs_signed_files (s : State) (a : Attempt) (h : Not ((step s a).1 = s)) :
    accepts a.env s.lastSeq a.record = true /\ a.record.manifestHashOk = true /\
    a.record.scriptsHashOk = true := by
  cases hacc : accepts a.env s.lastSeq a.record with
  | false => exact absurd (by simp [step, hacc]) h
  | true =>
    simp only [accepts, Bool.and_eq_true] at hacc
    grind

/-- Once an attempt reaches the flip, no record with that sequence number or a lower one is
ever accepted again: not after a failed flip, and not under another quorum, clock or TTL. -/
theorem replay_impossible (s s' : State) (a : Attempt) (codes : List Nat)
    (hacc : accepts a.env s.lastSeq a.record = true) (hval : a.validatorOk = true)
    (hexec : a.execute = true) (hrun : Run (step s a).1 codes s')
    (env : Env) (r : Record) (hle : r.seq <= a.record.seq) :
    accepts env s'.lastSeq r = false := by
  have hseq := accepts_seq a.env s.lastSeq a.record hacc
  have hmono := run_seq_monotone hrun
  simp only [step, hacc, hval, hexec, Bool.not_true, Bool.false_eq_true, ite_false] at hmono
  cases h : accepts env s'.lastSeq r with
  | false => rfl
  | true =>
    have := accepts_seq env s'.lastSeq r h
    omega

/-- What an operator may conclude from the exit code alone. Only 26 leaves it open. -/
theorem exit_code_determines_epochs (s : State) (a : Attempt) (hexec : a.execute = true)
    (h26 : Not ((step s a).2 = 26)) (hpre : a.faults.preflightExit <= 5) :
    (step s a).1.live =
      if (step s a).2 = 0 \/ (step s a).2 = 27 then s.live.on a.record.manifests.r0 else s.live := by
  revert h26
  unfold step
  cases accepts a.env s.lastSeq a.record <;> cases a.validatorOk <;> simp [hexec]
  have := flip_outcome s.live a.record.manifests.r0 a.faults
  grind [gateExit]

/-- R0 and R2 agree after any run that never reported 26. -/
theorem run_coherent {s s' : State} {codes : List Nat} (h : Run s codes s')
    (h26 : Not (List.Mem 26 codes)) (hs : s.live.coherent) : s'.live.coherent := by
  induction h with
  | done _ => exact hs
  | @next s _ codes a _ ih =>
    refine ih (fun hm => h26 (List.Mem.tail _ hm)) ?_
    have hne : Not ((step s a).2 = 26) := fun he => h26 (by rw [he]; exact List.Mem.head _)
    revert hne
    unfold step
    cases accepts a.env s.lastSeq a.record <;> cases a.validatorOk <;> cases a.execute <;>
      simp [hs]
    have := flip_outcome s.live a.record.manifests.r0 a.faults
    simp only [Live.coherent] at hs |-
    grind [gateExit, Live.on]

theorem Live.on_on (l : Live) (e e' : Epoch) : (l.on e).on e' = l.on e' := by
  simp only [Live.on]
  cases l.names <;> rfl

/-- The same with the names: if everything was on one epoch, it is so after any run that never reported 26. And no flip
gives names to a site without them or takes them away. -/
theorem run_keeps_names_on_the_live_epoch {s s' : State} {codes : List Nat} (h : Run s codes s')
    (h26 : Not (List.Mem 26 codes)) (hs : s.live = s.live.on s.live.r0) : s'.live = s.live.on s'.live.r0 := by
  induction h with
  | done _ => exact hs
  | @next s s' codes a _ ih =>
    have hone : (step s a).1.live = s.live.on (step s a).1.live.r0 := by
      have hne : Not ((step s a).2 = 26) := fun he => h26 (by rw [he]; exact List.Mem.head _)
      revert hne
      unfold step
      cases accepts a.env s.lastSeq a.record <;> cases a.validatorOk <;> cases a.execute <;> try exact fun _ => hs
      intro hne
      cases flip_outcome s.live a.record.manifests.r0 a.faults with
      | inl h => exact absurd (by simp [h, gateExit]) hne
      | inr h =>
        cases h with
        | inl h => simpa [h.1] using hs
        | inr h => simp [h.1, Live.on]
    rw [ih (fun hm => h26 (List.Mem.tail _ hm)) (by rw [hone, Live.on_on]; rfl), hone, Live.on_on]
    rfl

/-- The exception is real: if the undo of R2 fails, the two policies disagree. The air gap
theorems quantify over all `Live`, so they still hold there; `r4_single_epoch` does not. -/
theorem failed_rollback_splits_epochs :
    flip { r0 := .t, r2 := .t } .tPlus1
      { preflight := true, preflightExit := 0, patchR2 := .ok, patchR0 := .refused, barrier := true,
        patchNames := .ok, undoNames := .ok, undoR0 := .refused, undoR2 := .refused, readBack := true, noPostDrift := true }
      = ({ r0 := .t, r2 := .tPlus1 }, 6) := by
  decide

/-- The names, too, can stay behind: here, their patch was applied, but the reply was lost, and the way back is refused. -/
theorem failed_rollback_splits_names :
    flip { r0 := .t, r2 := .t, names := some .t } .tPlus1
      { preflight := true, preflightExit := 0, patchR2 := .ok, patchR0 := .ok, barrier := true,
        patchNames := .lost, undoNames := .refused, undoR0 := .ok, undoR2 := .ok, readBack := true, noPostDrift := true }
      = ({ r0 := .t, r2 := .t, names := some .tPlus1 }, 6) := by
  decide

/-! ## Non-vacuity -/

def sampleEnv : Env :=
  { now := 0, minQuorum := 2, maxTtlMinutes := 15,
    trusted := [("alice", "ka"), ("bob", "kb")] }

def sampleRecord : Record :=
  { schemaVersion := 1, ringKnown := true, target := some .tPlus1, seq := 1, expires := 600000000,
    manifestHashOk := true, scriptsHashOk := true, manifests := { r0 := .tPlus1, r2 := .tPlus1 }, degraded := 0,
    checks := [{ id := "c", passed := true, run := true, artifactOk := true }],
    sigs := [{ approver := "alice", key := "ka", valid := true },
             { approver := "bob", key := "kb", valid := true }] }

/-- The gate can accept, so the `accepts_*` theorems are not vacuous. -/
theorem gate_can_accept : accepts sampleEnv 0 sampleRecord = true := by decide

end RingCutover
