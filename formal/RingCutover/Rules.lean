import RingCutover.Cel
import RingCutover.Storage

/-!
The expressions of the guard as they are deployed, and what they decide.

Each policy in `manifests/admission-ring-guard.yaml` lets a write through exactly if the model in `PolicyGraph.lean` and
`Storage.lean` admits it. `tests/test_formal.py` compares the texts here with the manifest.
-/

namespace RingCutover.Cel

/-! ## What the model knows about an object

`none`: Kubernetes has no such object. `tests/test_apiserver.py` checks that these functions can read whatever real API
servers make of random pods, Secrets, claims and PersistentVolumes, and that they read it as they should. -/

variable {A : Type}

def bool : Value -> Option Bool
  | .bool b => some b
  | _ => none

def int : Value -> Option Int
  | .int n => some n
  | _ => none

def str : Value -> Option String
  | .str s => some s
  | _ => none

def object : Value -> Option Fields
  | .map fields => some fields
  | _ => none

def list (read : Value -> Option A) : Value -> Option (List A)
  | .list l => l.mapM read
  | _ => none

/-- A field that has to be there. -/
def required (fields : Fields) (name : String) (read : Value -> Option A) : Option A := (fields.lookup name).bind read

/-- A field that may be missing, which means the same as `default`. -/
def optional (fields : Fields) (name : String) (default : A) (read : Value -> Option A) : Option A :=
  match fields.lookup name with
  | some v => read v
  | none => some default

/-- Whether a port is one of the host. -/
def readPort (port : Value) : Option Bool := do
  some ((<- optional (<- object port) "hostPort" 0 int) != 0)

def readContainer (container : Value) : Option Container := do
  let c <- object container
  let security <- optional c "securityContext" [] object
  let caps <- optional security "capabilities" [] object
  let ports <- optional c "ports" [] (list readPort)
  some {
    privileged := (<- optional security "privileged" false bool), hostPort := ports.any id,
    addedCaps := (<- optional caps "add" [] (list str)), droppedCaps := (<- optional caps "drop" [] (list str)),
    image := (<- required c "image" str) }

structure Volume where
  type : String
  hostPath : Bool
  projected : List String
  image : Option String
  csi : Option (Prod String Bool)

/-- The kind of a source of a projected volume. Kubernetes allows each source one kind, and drops any that it does not
know. -/
def readSource (source : Value) : Option String :=
  match object source with
  | some [] => some ""
  | some [(kind, _)] => some kind
  | _ => none

/-- Kubernetes writes `null` if there are no sources. -/
def readSources : Value -> Option (List String)
  | .null => some []
  | sources => list readSource sources

/-- The type of a volume, which is the name of its only field besides `name`. -/
def readType (volume : Fields) : Option String :=
  match volume.filter fun field => field.1 != "name" with
  | [] => some ""
  | [(type, _)] => some type
  | _ => none

/-- The driver of a `csi` volume, and whether the volume is read-only. -/
def readCsi (csi : Value) : Option (Option (Prod String Bool)) := do
  let csi <- object csi
  some (some (<- required csi "driver" str, <- optional csi "readOnly" false bool))

def readVolume (volume : Value) : Option Volume := do
  let v <- object volume
  let projected <- optional v "projected" [] object
  some {
    type := (<- readType v), hostPath := (v.lookup "hostPath").isSome, projected := (<- optional projected "sources" [] readSources),
    image := (<- optional v "image" none fun image => do some (<- required (<- object image) "reference" str)),
    csi := (<- optional v "csi" none readCsi) }

def readRing (ns : Value) : Option Ring := do
  let ns <- str ns
  Ring.all.find? fun ring => ring.ns == ns

/-- The value of a label. Kubernetes allows no `/` in it. -/
def readLabel : Value -> Option (Option String)
  | .str s => if s = "/" then none else some (some s)
  | _ => none

/-- The labels `ring` and `epoch` of an object. -/
def readLabels (object : Value) : Option (Prod (Option String) (Option String)) := do
  let labels <- optional (<- required (<- Cel.object object) "metadata" Cel.object) "labels" [] Cel.object
  some (<- optional labels "ring" none readLabel, <- optional labels "epoch" none readLabel)

def readPod (pod : Value) : Option Pod := do
  let labels <- readLabels pod
  let pod <- object pod
  let metadata <- required pod "metadata" object
  let spec <- required pod "spec" object
  let volumes <- optional spec "volumes" [] (list readVolume)
  some {
    ring := (<- required metadata "namespace" readRing), ringLabel := labels.1, epochLabel := labels.2,
    automountToken := (<- optional spec "automountServiceAccountToken" none fun v => (bool v).map some),
    projected := volumes.flatMap Volume.projected, imageVolumes := volumes.filterMap Volume.image,
    volumes := volumes.map Volume.type, csiVolumes := volumes.filterMap Volume.csi,
    hostNetwork := (<- optional spec "hostNetwork" false bool), hostPID := (<- optional spec "hostPID" false bool),
    hostIPC := (<- optional spec "hostIPC" false bool), hostPath := volumes.any Volume.hostPath,
    containers := (<- required spec "containers" (list readContainer)),
    initContainers := (<- optional spec "initContainers" [] (list readContainer)),
    ephemeralContainers := (<- optional spec "ephemeralContainers" [] (list readContainer)) }

def accountKey : String := "kubernetes.io/service-account.name"

/-- The account in the annotations of a Secret. Kubernetes accepts no Secret of `tokenType` without one. -/
def readAccount (type : String) (annotations : Fields) : Option String :=
  if type = tokenType then required annotations accountKey str else optional annotations accountKey "" str

/-- A Secret and its ring. -/
def readSecret (secret : Value) : Option (Prod Ring Secret) := do
  let secret <- object secret
  let metadata <- required secret "metadata" object
  let type <- required secret "type" str
  let annotations <- optional metadata "annotations" [] object
  some (<- required metadata "namespace" readRing,
    { name := (<- required metadata "name" str), type, account := (<- readAccount type annotations) })

/-- A name that may be missing. -/
def readName (v : Value) : Option (Option String) := (str v).map some

def readClaim (claim : Value) : Option Claim := do
  let claim <- object claim
  let metadata <- required claim "metadata" object
  let spec <- required claim "spec" object
  some {
    ring := (<- required metadata "namespace" readRing),
    storageClass := (<- optional spec "storageClassName" none readName),
    copied := (spec.lookup "dataSource").isSome || (spec.lookup "dataSourceRef").isSome,
    attributesClass := (<- optional spec "volumeAttributesClassName" none readName) }

/-- Kubernetes keeps no empty list of mount options. -/
def readOptions (options : Value) : Option (List String) :=
  (list str options).filter fun l => !l.isEmpty

def readPersistentVolume (volume : Value) : Option PersistentVolume := do
  let spec <- required (<- object volume) "spec" object
  let claimRef <- optional spec "claimRef" [] object
  some {
    claimNamespace := (<- optional claimRef "namespace" none readName),
    storageClass := (<- optional spec "storageClassName" none readName),
    driver := (<- optional spec "csi" none fun csi => do required (<- object csi) "driver" readName),
    mountOptions := (<- optional spec "mountOptions" [] readOptions) }

/-! ## The texts -/

open Lean in
def Expr.quote : Expr -> Term
  | .var x => Syntax.mkCApp ``Expr.var #[Quote.quote x]
  | .str s => Syntax.mkCApp ``Expr.str #[Quote.quote s]
  | .int n => Syntax.mkCApp ``Expr.int #[Quote.quote n]
  | .bool b => Syntax.mkCApp ``Expr.bool #[Quote.quote b]
  | .strings l => Syntax.mkCApp ``Expr.strings #[Quote.quote l]
  | .field e x => Syntax.mkCApp ``Expr.field #[e.quote, Quote.quote x]
  | .has e x => Syntax.mkCApp ``Expr.has #[e.quote, Quote.quote x]
  | .index e key => Syntax.mkCApp ``Expr.index #[e.quote, key.quote]
  | .isList e => Syntax.mkCApp ``Expr.isList #[e.quote]
  | .search e pattern => Syntax.mkCApp ``Expr.search #[e.quote, Quote.quote pattern]
  | .not e => Syntax.mkCApp ``Expr.not #[e.quote]
  | .eq a b => Syntax.mkCApp ``Expr.eq #[a.quote, b.quote]
  | .isIn a b => Syntax.mkCApp ``Expr.isIn #[a.quote, b.quote]
  | .and a b => Syntax.mkCApp ``Expr.and #[a.quote, b.quote]
  | .cond test yes no => Syntax.mkCApp ``Expr.cond #[test.quote, yes.quote, no.quote]
  | .all list x rule => Syntax.mkCApp ``Expr.all #[list.quote, Quote.quote x, rule.quote]

open Lean in
/-- `cel "text"` is the expression that the text means. -/
macro "cel " text:str : term => do
  let some e := parse text.getString | Macro.throwErrorAt text "not in the part of CEL that Cel.lean defines"
  pure e.quote

/-- `rule name := "text"` defines the text and has the kernel check which expression it means. -/
macro "rule " name:ident " := " text:str : command => `(
  def $name : String := $text
  theorem $(Lean.mkIdent (name.getId ++ `parsed)) : parse $name = some (cel $text) := by
    unfold $name parse
    rw [String.toList_ofList]
    decide +kernel)

rule ringRule :=
  "has(object.metadata.labels) && 'ring' in object.metadata.labels && ((object.metadata.namespace == \
   'ring0-identity' && object.metadata.labels['ring'] == 'r0-identity') || (object.metadata.namespace == \
   'ring1-store-ot' && object.metadata.labels['ring'] == 'r1-store-ot') || (object.metadata.namespace == \
   'ring2-inventory' && object.metadata.labels['ring'] == 'r2-inventory') || (object.metadata.namespace == \
   'ring3-pii' && object.metadata.labels['ring'] == 'r3-pii') || (object.metadata.namespace == 'ring4-edge' && \
   object.metadata.labels['ring'] == 'r4-edge'))"

rule epochRule :=
  "object.metadata.namespace == 'ring4-edge' ? (has(object.metadata.labels) && 'epoch' in object.metadata.labels && \
   object.metadata.labels['epoch'] in ['t', 't-plus-1']) : (!has(object.metadata.labels) || !('epoch' in \
   object.metadata.labels))"

rule tokenRule :=
  "object.metadata.namespace == 'ring0-identity' || (has(object.spec.automountServiceAccountToken) && \
   object.spec.automountServiceAccountToken == false && (!has(object.spec.volumes) || object.spec.volumes.all(v, \
   !has(v.projected) || !has(v.projected.sources) || type(v.projected.sources) != list || v.projected.sources.all(s, \
   has(s.secret) || has(s.configMap) || has(s.downwardAPI) || has(s.clusterTrustBundle)))))"

rule hostRule :=
  "!(has(object.spec.hostNetwork) && object.spec.hostNetwork) && !(has(object.spec.hostPID) && object.spec.hostPID) \
   && !(has(object.spec.hostIPC) && object.spec.hostIPC) && (!has(object.spec.volumes) || object.spec.volumes.all(v, \
   !has(v.hostPath))) && object.spec.containers.all(c, !has(c.securityContext) || !has(c.securityContext.privileged) \
   || !c.securityContext.privileged) && (!has(object.spec.initContainers) || object.spec.initContainers.all(c, \
   !has(c.securityContext) || !has(c.securityContext.privileged) || !c.securityContext.privileged)) && \
   (!has(object.spec.ephemeralContainers) || object.spec.ephemeralContainers.all(c, !has(c.securityContext) || \
   !has(c.securityContext.privileged) || !c.securityContext.privileged))"

rule portsAndCapsRule :=
  "object.spec.containers.all(c, (!has(c.ports) || c.ports.all(p, !has(p.hostPort) || p.hostPort == 0)) && \
   (!has(c.securityContext) || !has(c.securityContext.capabilities) || !has(c.securityContext.capabilities.add) || \
   c.securityContext.capabilities.add.all(n, !n.matches('[^A-Za-z_]') && \
   !n.matches('(?i)^(CAP_)?(ALL|SYS_ADMIN|NET_ADMIN|SYS_PTRACE)$')))) && (!has(object.spec.initContainers) || \
   object.spec.initContainers.all(c, (!has(c.ports) || c.ports.all(p, !has(p.hostPort) || p.hostPort == 0)) && \
   (!has(c.securityContext) || !has(c.securityContext.capabilities) || !has(c.securityContext.capabilities.add) || \
   c.securityContext.capabilities.add.all(n, !n.matches('[^A-Za-z_]') && \
   !n.matches('(?i)^(CAP_)?(ALL|SYS_ADMIN|NET_ADMIN|SYS_PTRACE)$'))))) && (!has(object.spec.ephemeralContainers) || \
   object.spec.ephemeralContainers.all(c, (!has(c.ports) || c.ports.all(p, !has(p.hostPort) || p.hostPort == 0)) && \
   (!has(c.securityContext) || !has(c.securityContext.capabilities) || !has(c.securityContext.capabilities.add) || \
   c.securityContext.capabilities.add.all(n, !n.matches('[^A-Za-z_]') && \
   !n.matches('(?i)^(CAP_)?(ALL|SYS_ADMIN|NET_ADMIN|SYS_PTRACE)$')))))"

rule secretRule :=
  "object.metadata.namespace == 'ring0-identity' || object.type != 'kubernetes.io/service-account-token' || \
   (request.operation == 'UPDATE' && object.metadata.annotations['kubernetes.io/service-account.name'] == \
   oldObject.metadata.annotations['kubernetes.io/service-account.name'])"

rule capsRule :=
  "object.metadata.namespace == 'ring0-identity' || (object.spec.containers.all(c, has(c.securityContext) && \
   has(c.securityContext.capabilities) && has(c.securityContext.capabilities.drop) && 'ALL' in \
   c.securityContext.capabilities.drop && (!has(c.securityContext.capabilities.add) || \
   c.securityContext.capabilities.add.all(n, n == 'NET_BIND_SERVICE'))) && (!has(object.spec.initContainers) || \
   object.spec.initContainers.all(c, has(c.securityContext) && has(c.securityContext.capabilities) && \
   has(c.securityContext.capabilities.drop) && 'ALL' in c.securityContext.capabilities.drop && \
   (!has(c.securityContext.capabilities.add) || c.securityContext.capabilities.add.all(n, n == \
   'NET_BIND_SERVICE')))) && (!has(object.spec.ephemeralContainers) || object.spec.ephemeralContainers.all(c, \
   has(c.securityContext) && has(c.securityContext.capabilities) && has(c.securityContext.capabilities.drop) && \
   'ALL' in c.securityContext.capabilities.drop && (!has(c.securityContext.capabilities.add) || \
   c.securityContext.capabilities.add.all(n, n == 'NET_BIND_SERVICE')))))"

rule imageRule :=
  "object.spec.containers.all(c, c.image.matches('@sha256:[0-9a-f]{64}$') || (request.operation == 'UPDATE' && \
   oldObject.spec.containers.exists(o, o.image == c.image))) && (!has(object.spec.initContainers) || \
   object.spec.initContainers.all(c, c.image.matches('@sha256:[0-9a-f]{64}$') || (request.operation == 'UPDATE' && \
   has(oldObject.spec.initContainers) && oldObject.spec.initContainers.exists(o, o.image == c.image)))) && \
   (!has(object.spec.ephemeralContainers) || object.spec.ephemeralContainers.all(c, \
   c.image.matches('@sha256:[0-9a-f]{64}$') || (request.operation == 'UPDATE' && \
   has(oldObject.spec.ephemeralContainers) && oldObject.spec.ephemeralContainers.exists(o, o.image == c.image)))) && \
   (request.operation == 'UPDATE' || !has(object.spec.volumes) || object.spec.volumes.all(v, !has(v.image) || \
   v.image.reference.matches('@sha256:[0-9a-f]{64}$')))"

rule relabelRule :=
  "['ring', 'epoch'].all(l, request.operation == 'CREATE' ? !has(object.metadata.labels) || !(l in \
   object.metadata.labels) : (has(object.metadata.labels) && l in object.metadata.labels ? object.metadata.labels[l] \
   : '/') == (has(oldObject.metadata.labels) && l in oldObject.metadata.labels ? oldObject.metadata.labels[l] : \
   '/'))"

rule podVolumeRule :=
  "!has(object.spec.volumes) || object.spec.volumes.all(v, has(v.configMap) || has(v.downwardAPI) || \
   has(v.emptyDir) || has(v.ephemeral) || has(v.image) || has(v.persistentVolumeClaim) || has(v.projected) || \
   has(v.secret) || (has(v.csi) && v.csi.driver == 'csi.spiffe.io' && has(v.csi.readOnly) && v.csi.readOnly))"

rule claimRule :=
  "request.operation == 'UPDATE'"

rule attributesRule :=
  "!has(object.spec.volumeAttributesClassName) || (request.operation == 'UPDATE' && \
   has(oldObject.spec.volumeAttributesClassName) && object.spec.volumeAttributesClassName == \
   oldObject.spec.volumeAttributesClassName)"

rule volumeRule :=
  "['ring0-identity', 'ring1-store-ot', 'ring2-inventory', 'ring3-pii', 'ring4-edge'].all(r, \
   (has(object.spec.claimRef) && has(object.spec.claimRef.namespace) && object.spec.claimRef.namespace == r) == \
   (request.operation == 'UPDATE' && has(oldObject.spec.claimRef) && has(oldObject.spec.claimRef.namespace) && \
   oldObject.spec.claimRef.namespace == r))"

rule mountOptionsRule :=
  "request.operation == 'CREATE' || !has(object.spec.claimRef) || !has(object.spec.claimRef.namespace) || \
   !(object.spec.claimRef.namespace in ['ring0-identity', 'ring1-store-ot', 'ring2-inventory', 'ring3-pii', \
   'ring4-edge']) || (has(object.spec.mountOptions) == has(oldObject.spec.mountOptions) && \
   (!has(object.spec.mountOptions) || object.spec.mountOptions == oldObject.spec.mountOptions))"

/-! ## The policies -/

/-- The expressions of each policy. -/
def guards : List (Prod String (List String)) := [
  ("ring-label-integrity-guard", [ringRule, epochRule, tokenRule, hostRule, portsAndCapsRule]),
  ("ring-secret-guard", [secretRule]),
  ("ring-capability-guard", [capsRule]),
  ("ring-image-guard", [imageRule]),
  ("ring-relabel-guard", [relabelRule]),
  ("ring-pod-volume-guard", [podVolumeRule]),
  ("ring-claim-guard", [claimRule, attributesRule]),
  ("ring-volume-guard", [volumeRule, mountOptionsRule])]

def isTrue : Option Value -> Bool
  | some (.bool true) => true
  | _ => false

/-- Whether a policy lets a write through: if each of its expressions says `true`. An error refuses the write, as
`failurePolicy: Fail` demands. -/
def passes (policy : String) (vars : Fields) : Bool :=
  (guards.lookup policy).any fun texts => texts.all fun text => isTrue (run text vars)

/-! ## The policies of a site that lists storage classes

Only the first expression of `ring-claim-guard` and of `ring-volume-guard` depends on the list. `validate-cnp.sh` writes the
same two as texts, and `tests/test_formal.py` compares them for random lists. -/

/-- `a || b` -/
abbrev Expr.or (a b : Expr) : Expr := .not (.and (.not a) (.not b))

/-- `first || second || third` and so on. -/
def anyOf (first : Expr) : List Expr -> Expr
  | [] => first
  | second :: rest => .or first (anyOf second rest)

def asked (m : Entry) : Expr :=
  .and (.eq (cel "object.metadata.namespace") (.str m.ring.ns))
    (.eq (cel "object.spec.storageClassName") (.str m.storageClass))

def made (m : Entry) : Expr :=
  .and (.eq (.var "r") (.str m.ring.ns)) (.and (.eq (cel "object.spec.storageClassName") (.str m.storageClass))
    (.and (.eq (cel "object.spec.csi.driver") (.str m.driver))
      (.eq (cel "request.userInfo.username") (.str m.account))))

def claimExpr (entries : List Entry) : Expr :=
  match entries with
  | [] => cel "request.operation == 'UPDATE'"
  | m :: rest => .or (cel "request.operation == 'UPDATE'") (.and (cel "has(object.spec.storageClassName)")
      (.and (anyOf (asked m) (rest.map asked))
        (cel "!has(object.spec.dataSource) && !has(object.spec.dataSourceRef)")))

/-- `object.spec.claimRef.namespace == r`, for the volume `o`. -/
def isForRing (o : Expr) : Expr :=
  let spec := o.field "spec"
  .and (.has spec "claimRef") (.and (.has (spec.field "claimRef") "namespace")
    (.eq ((spec.field "claimRef").field "namespace") (.var "r")))

def volumeExpr (entries : List Entry) : Expr :=
  let before := Expr.and (cel "request.operation == 'UPDATE'") (isForRing (cel "oldObject"))
  .all (cel "['ring0-identity', 'ring1-store-ot', 'ring2-inventory', 'ring3-pii', 'ring4-edge']") "r"
    (.eq (isForRing (cel "object")) (match entries with
      | [] => before
      | m :: rest => .or before (.and (cel "request.operation == 'CREATE'") (.and (cel "has(object.spec.csi)")
          (.and (cel "has(object.spec.storageClassName)") (anyOf (made m) (rest.map made)))))))

/-- Whether `ring-claim-guard` lets a write through at a site that lists these entries. -/
def passesClaim (entries : List Entry) (vars : Fields) : Bool :=
  isTrue (eval vars (claimExpr entries)) && isTrue (run attributesRule vars)

/-- Whether `ring-volume-guard` lets a write through at a site that lists these entries. -/
def passesVolume (entries : List Entry) (vars : Fields) : Bool :=
  isTrue (eval vars (volumeExpr entries)) && isTrue (run mountOptionsRule vars)

end RingCutover.Cel
