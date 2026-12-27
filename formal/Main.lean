import RingCutover

/-!
Evaluator for the differential tests in `tests/test_formal.py` and `tests/test_apiserver.py`. It
runs the definitions the theorems are about, so the model cannot drift from the scripts, the
manifests and the API server unnoticed.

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

/-- `readOnly:driver`. A driver could contain colons. -/
def parseCsi (s : String) : Option (List (Prod String Bool)) :=
  (parseNames s).mapM fun row => do
    let readOnly :: driver := row.splitOn ":" | none
    some (":".intercalate driver, <- parseBool readOnly)

def parsePod : List String -> Option Pod
  | [ring, ringLabel, epochLabel, token, projected, imageVolumes, volumes, csiVolumes, flags, containers, initContainers,
     ephemeralContainers] => do
    let [hostNetwork, hostPID, hostIPC, hostPath] <- parseBits flags | none
    let automountToken <- if token == "-" then some none else (parseBool token).map some
    some {
      ring := (<- parseRing ring), ringLabel := parseLabel ringLabel,
      epochLabel := parseLabel epochLabel, automountToken, projected := parseNames projected,
      imageVolumes := parseNames imageVolumes, volumes := parseNames volumes, csiVolumes := (<- parseCsi csiVolumes),
      hostNetwork, hostPID, hostIPC, hostPath,
      containers := (<- parseContainers containers), initContainers := (<- parseContainers initContainers),
      ephemeralContainers := (<- parseContainers ephemeralContainers) }
  | _ => none

/-- A new pod, or a pod after an update and then the same pod before it. The answer has one word per guard. -/
def evalAdmit (fields : List String) : Option String := do
  let pod <- parsePod (fields.take 12)
  let old <- if fields.length = 12 then some none else (parsePod (fields.drop 12)).map some
  some s!"{admits pod} {admitsCaps pod} {admitsImages old pod} {admitsVolumes pod}"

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
  let [liveR0, liveR2, liveNames, validatorOk, execute, conditions, patches, preflightExit] := fields.drop 17
    | none
  let [preflight, barrier, readBack, noPostDrift] <- parseBits conditions | none
  let [patchR2, patchR0, patchNames, undoNames, undoR0, undoR2] <- patches.toList.mapM parsePatch | none
  let names <- if liveNames == "-" then some none else (parseEpoch liveNames).map some
  let state : State := { lastSeq, live := { r0 := (<- parseEpoch liveR0), r2 := (<- parseEpoch liveR2), names } }
  let (next, code) := step state {
    env, record, validatorOk := (<- parseBool validatorOk), execute := (<- parseBool execute),
    faults := { preflight, preflightExit := (<- preflightExit.toNat?), patchR2, patchR0, barrier,
                patchNames, undoNames, undoR0, undoR2, readBack, noPostDrift } }
  some s!"{next.lastSeq}\t{next.live.r0.label}\t{next.live.r2.label}\t{(next.live.names.map Epoch.label).getD "-"}\t{code}"

/-! ## The texts of the guard

A Kubernetes object stands on one line, as `line` in `tests/test_formal.py` writes it. One tab-separated field each:

    null    true    false    -12    'text    [2 (two values follow)    {1 (one name and its value follow)

In a text, a backslash, a newline and a tab are written `\\`, `\n` and `\t`.
-/

open Cel (Value Fields)

def unescape : List Char -> Option (List Char)
  | [] => some []
  | '\\' :: '\\' :: rest => (unescape rest).map ('\\' :: .)
  | '\\' :: 'n' :: rest => (unescape rest).map ('\n' :: .)
  | '\\' :: 't' :: rest => (unescape rest).map ('\t' :: .)
  | '\\' :: _ => none
  | c :: rest => (unescape rest).map (c :: .)

/-- Takes the names and values of an object from the stack. -/
def pairs : Nat -> List Value -> Option (Prod Fields (List Value))
  | 0, stack => some ([], stack)
  | n + 1, .str name :: value :: stack => do
    let (fields, stack) <- pairs n stack
    some ((name, value) :: fields, stack)
  | _, _ => none

/-- `stack` holds the values that come after this field, the nearest one on top. -/
def readField (field : String) (stack : List Value) : Option (List Value) :=
  match field.toList with
  | '\'' :: text => do some (.str (String.ofList (<- unescape text)) :: stack)
  | '[' :: count => do
    let n <- (String.ofList count).toNat?
    let (entries, rest) := stack.splitAt n
    if entries.length = n then some (.list entries :: rest) else none
  | '{' :: count => do
    let (fields, rest) <- pairs (<- (String.ofList count).toNat?) stack
    some (.map fields :: rest)
  | _ => match field with
    | "null" => some (.null :: stack)
    | "true" => some (.bool true :: stack)
    | "false" => some (.bool false :: stack)
    | _ => field.toInt?.map fun n => .int n :: stack

/-- Goes from the last field to the first. So whatever belongs to a list or an object has been read before its `[` or
`{`. -/
def readValue (fields : List String) : Option Value := do
  let [value] <- fields.foldrM readField [] | none
  some value

/-- The expressions of a policy, and without a name the names of all policies. -/
def evalGuard : List String -> Option String
  | [] => some ("\t".intercalate (Cel.guards.map Prod.fst))
  | [policy] => (Cel.guards.lookup policy).map ("\t".intercalate .)
  | _ => none

/-- `[texts, sets of variables]`. The answer has one word per text with one letter per set: `T`rue, `F`alse or an
`E`rror. It is `-` if the text is not in the part of CEL that `Cel.lean` defines. -/
def evalRun (fields : List String) : Option String := do
  let .list [texts, sets] <- readValue fields | none
  let sets <- Cel.list Cel.object sets
  some (" ".intercalate ((<- Cel.list Cel.str texts).map fun text => (Cel.parse text).elim "-" fun e =>
    String.ofList (sets.map fun vars => match Cel.eval vars e with
      | some (.bool true) => 'T'
      | some (.bool false) => 'F'
      | _ => 'E')))

/-- An entry of a site's list: namespace, storage class, driver and account. -/
def readEntry (entry : Value) : Option Entry := do
  let [ns, storageClass, driver, account] <- Cel.list Cel.str entry | none
  some { ring := (<- parseRing ns), storageClass, driver, account }

/-- The object before a write, `null` if it is new. -/
def readBefore {A : Type} (read : Value -> Option A) : Value -> Option (Option A)
  | .null => some none
  | old => (read old).map some

/-- `[entries, the claim before the write, the claim]` -/
def evalClaim (fields : List String) : Option String := do
  let .list [entries, old, new] <- readValue fields | none
  some s!"{admitsClaim (<- Cel.list readEntry entries) (<- readBefore Cel.readClaim old) (<- Cel.readClaim new)}"

/-- `[entries, who writes, the PersistentVolume before the write, the PersistentVolume]` -/
def evalVolume (fields : List String) : Option String := do
  let .list [entries, .str account, old, new] <- readValue fields | none
  some s!"{admitsVolume (<- Cel.list readEntry entries) account (<- readBefore Cel.readPersistentVolume old)
    (<- Cel.readPersistentVolume new)}"

/-- `[entries, texts of ring-claim-guard, texts of ring-volume-guard]`: whether these texts mean the expressions that
the theorems are about. -/
def evalSite (fields : List String) : Option String := do
  let .list [entries, claims, volumes] <- readValue fields | none
  let entries <- Cel.list readEntry entries
  some s!"{(<- Cel.list Cel.str claims).map Cel.parse = [some (Cel.claimExpr entries), Cel.parse Cel.attributesRule] &&
    (<- Cel.list Cel.str volumes).map Cel.parse = [some (Cel.volumeExpr entries), Cel.parse Cel.mountOptionsRule]}"

def showBits (bits : List Bool) : String := String.ofList (bits.map fun b => if b then '1' else '0')

def showLabel (label : Option String) : String := label.getD "-"

/-- The inverse of `parseNames`. -/
def showNames (names : List String) : String := if names = [] then "-" else "+".intercalate names

def showContainer (c : Container) : String :=
  s!"{showBits [c.privileged]}:{showBits [c.hostPort]}:{showNames c.addedCaps}:{showNames c.droppedCaps}:{c.image}"

def showContainers (l : List Container) : String := if l.isEmpty then "-" else ",".intercalate (l.map showContainer)

/-- What the model gets to know about an object, for a pod, a Secret or labels as in the queries `ADMIT`, `SECRET` and
`RELABEL`. -/
def evalRead : List String -> Option String
  | "pod" :: fields => do
    let pod <- Cel.readPod (<- readValue fields)
    some ("\t".intercalate [
      pod.ring.ns, showLabel pod.ringLabel, showLabel pod.epochLabel,
      (pod.automountToken.map fun b => showBits [b]).getD "-", showNames pod.projected, showNames pod.imageVolumes,
      showNames pod.volumes, showNames (pod.csiVolumes.map fun (driver, readOnly) => s!"{showBits [readOnly]}:{driver}"),
      showBits [pod.hostNetwork, pod.hostPID, pod.hostIPC, pod.hostPath], showContainers pod.containers, showContainers pod.initContainers,
      showContainers pod.ephemeralContainers])
  | "secret" :: fields => do
    let (ring, secret) <- Cel.readSecret (<- readValue fields)
    some s!"{ring.ns}\t{secret.type}\t{secret.account}"
  | "labels" :: fields => do
    let (ring, epoch) <- Cel.readLabels (<- readValue fields)
    some s!"{showLabel ring}\t{showLabel epoch}"
  | "claim" :: fields => do
    let claim <- Cel.readClaim (<- readValue fields)
    some s!"{claim.ring.ns}\t{showLabel claim.storageClass}\t{showBits [claim.copied]}\t{showLabel claim.attributesClass}"
  | "volume" :: fields => do
    let volume <- Cel.readPersistentVolume (<- readValue fields)
    some ("\t".intercalate [showLabel volume.claimNamespace, showLabel volume.storageClass, showLabel volume.driver,
      showNames volume.mountOptions])
  | _ => none

def evalLine (line : String) : Option String :=
  match line.splitOn "\t" with
  | ["EGRESS"] => some (showEdges egress)
  | ["INGRESS"] => some (showEdges ingress)
  | "ADMIT" :: fields => evalAdmit fields
  | "SECRET" :: fields => evalSecret fields
  | "RELABEL" :: fields => evalRelabel fields
  | "CLAIM" :: fields => evalClaim fields
  | "VOLUME" :: fields => evalVolume fields
  | "SITE" :: fields => evalSite fields
  | "ACCEPTS" :: fields => evalAccepts fields
  | "STEP" :: fields => evalStep fields
  | "GUARD" :: fields => evalGuard fields
  | "RUN" :: fields => evalRun fields
  | "READ" :: fields => evalRead fields
  | _ => none

/-- A malformed query aborts the run: it must never look like a verdict. -/
def main : IO Unit := do
  let input <- (<- IO.getStdin).readToEnd
  for line in input.splitOn "\n" do
    if line != "" then
      match evalLine line with
      | some answer => IO.println answer
      | none => throw (IO.userError s!"malformed query: {line}")
