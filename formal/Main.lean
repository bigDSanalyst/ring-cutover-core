import RingCutover

/-!
Evaluator for the differential tests in `tests/test_formal.py`. It runs the definitions the
theorems are about, so the model cannot drift from the scripts and manifests unnoticed.

One tab-separated query per input line, one answer per output line. `-` stands for an absent
value; lists are comma-separated with colon-separated fields.
-/

open RingCutover

def parseRing (s : String) : Option Ring := Ring.all.find? fun r => r.ns == s

def parseEpoch (s : String) : Option Epoch :=
  [Epoch.t, Epoch.tPlus1].find? fun e => e.label == s

def parseBit : Char -> Option Bool
  | '1' => some true
  | '0' => some false
  | _ => none

def parseBits (s : String) : Option (List Bool) := s.toList.mapM parseBit

def parseBool (s : String) : Option Bool :=
  match parseBits s with
  | some [b] => some b
  | _ => none

def parsePatch : Char -> Option Patch
  | '1' => some .ok
  | '0' => some .refused
  | '?' => some .lost
  | _ => none

def parseLabel (s : String) : Option String := if s == "-" then none else some s

/-- Rows of `width` fields. -/
def parseRows (width : Nat) (s : String) : Option (List (List String)) :=
  if s == "-" then some []
  else (s.splitOn ",").mapM fun row =>
    let fields := row.splitOn ":"
    if fields.length = width then some fields else none

def parseTrusted (s : String) : Option (List (Prod String String)) := do
  (<- parseRows 2 s).mapM fun
    | [approver, key] => some (approver, key)
    | _ => none

def parseChecks (s : String) : Option (List Check) := do
  (<- parseRows 2 s).mapM fun
    | [id, bits] => do
      let [passed, run, artifactOk] <- parseBits bits | none
      some { id, passed, run, artifactOk }
    | _ => none

def parseSigs (s : String) : Option (List Sig) := do
  (<- parseRows 3 s).mapM fun
    | [approver, key, valid] => do some { approver, key, valid := (<- parseBool valid) }
    | _ => none

def showEdge (e : Edge) : String :=
  s!"{e.src.ns}:{e.dst.ns}:{e.port}:{e.auth}:{e.epochBound}"

def showEdges (es : List Edge) : String := ",".intercalate (es.map showEdge)

/-- Names joined by `+`. -/
def parseNames (s : String) : List String := if s == "-" then [] else s.splitOn "+"

/-- `privileged:hostPort:added:dropped:image`. The capabilities are names, and the image can contain colons. -/
def parseContainers (s : String) : Option (List Container) :=
  if s == "-" then some []
  else (s.splitOn ",").mapM fun row => do
    let privileged :: hostPort :: added :: dropped :: image := row.splitOn ":" | none
    some { privileged := (<- parseBool privileged), hostPort := (<- parseBool hostPort),
           addedCaps := parseNames added, droppedCaps := parseNames dropped, image := ":".intercalate image }

def parsePod : List String -> Option Pod
  | [ring, ringLabel, epochLabel, token, projected, imageVolumes, flags, containers, initContainers,
     ephemeralContainers] => do
    let [hostNetwork, hostPID, hostIPC, hostPath] <- parseBits flags | none
    let automountToken <- if token == "-" then some none else (parseBool token).map some
    some {
      ring := (<- parseRing ring), ringLabel := parseLabel ringLabel,
      epochLabel := parseLabel epochLabel, automountToken, projected := parseNames projected,
      imageVolumes := parseNames imageVolumes, hostNetwork, hostPID, hostIPC, hostPath,
      containers := (<- parseContainers containers), initContainers := (<- parseContainers initContainers),
      ephemeralContainers := (<- parseContainers ephemeralContainers) }
  | _ => none

/-- A new pod, or a pod after an update and then the same pod before it. The answer has one word per guard. -/
def evalAdmit (fields : List String) : Option String := do
  let pod <- parsePod (fields.take 10)
  let old <- if fields.length = 10 then some none else (parsePod (fields.drop 10)).map some
  some s!"{admits pod} {admitsCaps pod} {admitsImages old pod}"

/-- `oldAccount` is absent for a new Secret. -/
def evalSecret : List String -> Option String
  | [ring, type, account, oldAccount] => do
    let secret (account : String) : Secret := { name := "s", type, account }
    some s!"{admitsSecret (<- parseRing ring) ((parseLabel oldAccount).map secret) (secret account)}"
  | _ => none

/-- The labels `ring` and `epoch` of a pod, then those that a write brings along. -/
def evalRelabel : List String -> Option String
  | [ring, ringLabel, epochLabel, write, newRingLabel, newEpochLabel] => do
    let pod : Endpoint := {
      ring := (<- parseRing ring), ringLabel := parseLabel ringLabel, epochLabel := parseLabel epochLabel }
    let write <- match write with
      | "UPDATE" => some Relabel.update
      | "BIND" => some Relabel.bind
      | _ => none
    some s!"{admitsRelabel pod (write (parseLabel newRingLabel) (parseLabel newEpochLabel))}"
  | _ => none

/-- The first 17 fields of `STEP`: environment, stored sequence number and record. -/
def parseAttempt : List String -> Option (Prod Env (Prod Nat Record))
  | [lastSeq, minQuorum, maxTtl, now, schemaVersion, expires, ringKnown, target, seq, manifestHashOk, scriptsHashOk,
     manR0, manR2, degraded, trusted, checks, sigs] => do
    let env : Env := {
      now := (<- now.toInt?), minQuorum := (<- minQuorum.toInt?),
      maxTtlMinutes := (<- maxTtl.toInt?), trusted := (<- parseTrusted trusted) }
    let record : Record := {
      schemaVersion := (<- schemaVersion.toInt?), ringKnown := (<- parseBool ringKnown),
      target := parseEpoch target, seq := (<- seq.toInt?), expires := (<- expires.toInt?),
      manifestHashOk := (<- parseBool manifestHashOk), scriptsHashOk := (<- parseBool scriptsHashOk),
      manifests := { r0 := (<- parseEpoch manR0), r2 := (<- parseEpoch manR2) },
      degraded := (<- degraded.toNat?), checks := (<- parseChecks checks),
      sigs := (<- parseSigs sigs) }
    some (env, (<- lastSeq.toNat?), record)
  | _ => none

def evalAccepts (fields : List String) : Option String := do
  let (env, lastSeq, record) <- parseAttempt fields
  some s!"{accepts env lastSeq record}"

def evalStep (fields : List String) : Option String := do
  let (env, lastSeq, record) <- parseAttempt (fields.take 17)
  let [liveR0, liveR2, validatorOk, execute, conditions, patches, preflightExit] := fields.drop 17
    | none
  let [preflight, barrier, readBack, noPostDrift] <- parseBits conditions | none
  let [patchR2, patchR0, undoR0, undoR2] <- patches.toList.mapM parsePatch | none
  let state : State := { lastSeq, live := { r0 := (<- parseEpoch liveR0), r2 := (<- parseEpoch liveR2) } }
  let (next, code) := step state {
    env, record, validatorOk := (<- parseBool validatorOk), execute := (<- parseBool execute),
    faults := { preflight, preflightExit := (<- preflightExit.toNat?), patchR2, patchR0, barrier,
                undoR0, undoR2, readBack, noPostDrift } }
  some s!"{next.lastSeq}\t{next.live.r0.label}\t{next.live.r2.label}\t{code}"

def evalLine (line : String) : Option String :=
  match line.splitOn "\t" with
  | ["EGRESS"] => some (showEdges egress)
  | ["INGRESS"] => some (showEdges ingress)
  | "ADMIT" :: fields => evalAdmit fields
  | "SECRET" :: fields => evalSecret fields
  | "RELABEL" :: fields => evalRelabel fields
  | "ACCEPTS" :: fields => evalAccepts fields
  | "STEP" :: fields => evalStep fields
  | _ => none

/-- A malformed query aborts the run: it must never look like a verdict. -/
def main : IO Unit := do
  let input <- (<- IO.getStdin).readToEnd
  for line in input.splitOn "\n" do
    if line != "" then
      match evalLine line with
      | some answer => IO.println answer
      | none => throw (IO.userError s!"malformed query: {line}")
