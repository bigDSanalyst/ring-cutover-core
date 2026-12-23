import RingCutover.PolicyGraph

/-!
`scripts/cutover_gate.py` (acceptance, sequence consumption, exit codes) and
`scripts/epoch-flip.sh` (two sequential patches, barrier, rollback).

Hashing and ML-DSA-87 are abstracted to Boolean outcomes per artifact or signature. The
arithmetic, ordering and counting around them is modelled on the actual values.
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

/-- Times are in seconds. -/
structure Record where
  ringKnown : Bool
  target : Option Epoch
  seq : Int
  expires : Int
  manifestHashOk : Bool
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
  decide (2 <= env.minQuorum) && decide (1 <= env.maxTtlMinutes) &&
  decide (env.maxTtlMinutes <= 60) && r.ringKnown &&
  decide (1 <= r.seq) && decide ((lastSeq : Int) < r.seq) &&
  decide (env.now <= r.expires) && decide (r.expires - env.now <= env.maxTtlMinutes * 60) &&
  r.manifestHashOk && r.degraded == 0 && evidenceOk r.checks &&
  sigsOk env r.sigs && decide (env.minQuorum <= r.sigs.length) &&
  r.target == some r.manifests.r0 && r.target == some r.manifests.r2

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
    env.now <= r.expires /\ r.expires <= env.now + 3600 := by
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

/-- What the cluster does to one run of the script. -/
structure Faults where
  /-- Ready R4 pods, no drift, live policies on the old epoch, Cilium revisions readable. -/
  preflight : Bool
  /-- The script's own exit code when `preflight` is false; never 0. -/
  preflightExit : Nat
  patchR2 : Bool
  patchR0 : Bool
  barrier : Bool
  undoR0 : Bool
  undoR2 : Bool
  /-- No cluster-wide policy appeared during the flip. -/
  noLateCcnp : Bool

/-- Result: live epochs and the script's exit code. -/
def flip (l : Live) (target : Epoch) (f : Faults) : Prod Live Nat :=
  let both : Live := { r0 := target, r2 := target }
  if !f.preflight then (l, max 1 f.preflightExit)
  else if !f.patchR2 then (l, 1)
  else if !f.patchR0 then
    if f.undoR2 then (l, 4) else ({ l with r2 := target }, 6)
  else if !f.barrier then
    ({ r0 := if f.undoR0 then l.r0 else target, r2 := if f.undoR2 then l.r2 else target },
      if f.undoR0 && f.undoR2 then 5 else 6)
  else (both, if f.noLateCcnp then 0 else 7)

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
      if (step s a).2 = 0 \/ (step s a).2 = 27
      then { r0 := a.record.manifests.r0, r2 := a.record.manifests.r0 } else s.live := by
  revert h26 hpre
  unfold step
  cases accepts a.env s.lastSeq a.record <;> cases a.validatorOk <;> simp [hexec]
  cases a.faults with
  | mk pre code p2 p0 bar u0 u2 late =>
    intro h26 (hpre : code <= 5)
    revert h26
    cases pre with
    | false =>
      have : code = 0 \/ code = 1 \/ code = 2 \/ code = 3 \/ code = 4 \/ code = 5 := by omega
      rcases this with h | h | h | h | h | h <;> subst h <;> simp [flip, gateExit]
    | true =>
      cases p2 <;> cases p0 <;> cases bar <;> cases u0 <;> cases u2 <;> cases late <;>
        simp [flip, gateExit]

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
    cases a.faults with
    | mk pre code p2 p0 bar u0 u2 late =>
      simp only [Live.coherent] at hs |-
      cases pre <;> cases p2 <;> cases p0 <;> cases bar <;> cases u0 <;> cases u2 <;>
        cases late <;> simp [flip, gateExit, hs]

/-- The exception is real: if the undo of R2 fails, the two policies disagree. The air gap
theorems quantify over all `Live`, so they still hold there; `r4_single_epoch` does not. -/
theorem failed_rollback_splits_epochs :
    flip { r0 := .t, r2 := .t } .tPlus1
      { preflight := true, preflightExit := 0, patchR2 := true, patchR0 := false, barrier := true,
        undoR0 := true, undoR2 := false, noLateCcnp := true }
      = ({ r0 := .t, r2 := .tPlus1 }, 6) := by
  decide

/-! ## Non-vacuity -/

def sampleEnv : Env :=
  { now := 0, minQuorum := 2, maxTtlMinutes := 15,
    trusted := [("alice", "ka"), ("bob", "kb")] }

def sampleRecord : Record :=
  { ringKnown := true, target := some .tPlus1, seq := 1, expires := 600, manifestHashOk := true,
    manifests := { r0 := .tPlus1, r2 := .tPlus1 }, degraded := 0,
    checks := [{ id := "c", passed := true, run := true, artifactOk := true }],
    sigs := [{ approver := "alice", key := "ka", valid := true },
             { approver := "bob", key := "kb", valid := true }] }

/-- The gate can accept, so the `accepts_*` theorems are not vacuous. -/
theorem gate_can_accept : accepts sampleEnv 0 sampleRecord = true := by decide

end RingCutover
