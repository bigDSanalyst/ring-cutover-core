/-!
Admission guard and dual-layer Cilium policy graph of `manifests/*.yaml`.

Labels are raw strings, as the API server sees them, so rogue values are inside the model.
The edge tables are data: `tests/test_formal.py` compares them row by row with the manifests.
-/

namespace RingCutover

inductive Ring where
  | r0 | r1 | r2 | r3 | r4
  deriving DecidableEq, Repr

inductive Epoch where
  | t | tPlus1
  deriving DecidableEq, Repr

namespace Ring

def all : List Ring := [r0, r1, r2, r3, r4]

/-- Value of the `ring` label. -/
def label : Ring -> String
  | r0 => "r0-identity"
  | r1 => "r1-store-ot"
  | r2 => "r2-inventory"
  | r3 => "r3-pii"
  | r4 => "r4-edge"

/-- Namespace that hosts the ring. -/
def ns : Ring -> String
  | r0 => "ring0-identity"
  | r1 => "ring1-store-ot"
  | r2 => "ring2-inventory"
  | r3 => "ring3-pii"
  | r4 => "ring4-edge"

theorem label_injective (a b : Ring) (h : a.label = b.label) : a = b := by
  cases a <;> cases b <;> simp_all [label]

end Ring

def Epoch.label : Epoch -> String
  | t => "t"
  | tPlus1 => "t-plus-1"

theorem Epoch.label_injective (a b : Epoch) (h : a.label = b.label) : a = b := by
  cases a <;> cases b <;> simp_all [label]

/-! ## Admission: `ring-label-integrity-guard`, one definition per CEL validation -/

/-- What the guards read from a container. Capability names are raw strings, as written in the pod. -/
structure Container where
  privileged : Bool
  hostPort : Bool
  addedCaps : List String
  droppedCaps : List String
  image : String

/-- `volumes` lists its volumes by type. `projected` lists the sources of its projected volumes by kind. Kubernetes allows
each volume one type and each source one kind. `imageVolumes` lists the images that it mounts as volumes, and `csiVolumes`
the driver of each `csi` volume and whether the volume is read-only. -/
structure Pod where
  ring : Ring
  ringLabel : Option String
  epochLabel : Option String
  automountToken : Option Bool
  projected : List String
  imageVolumes : List String
  volumes : List String
  csiVolumes : List (Prod String Bool)
  hostNetwork : Bool
  hostPID : Bool
  hostIPC : Bool
  hostPath : Bool
  containers : List Container
  initContainers : List Container
  ephemeralContainers : List Container

def Pod.allContainers (p : Pod) : List Container :=
  p.containers ++ p.initContainers ++ p.ephemeralContainers

def Pod.images (p : Pod) : List String := p.allContainers.map Container.image ++ p.imageVolumes

def admitRing (p : Pod) : Bool := p.ringLabel == some p.ring.label

def admitEpoch (p : Pod) : Bool :=
  if p.ring = .r4 then
    p.epochLabel == some Epoch.t.label || p.epochLabel == some Epoch.tPlus1.label
  else p.epochLabel == none

/-- The sources of a projected volume that show existing data. For the others, Kubernetes issues the pod something new:
a token or a certificate. -/
def harmlessSources : List String := ["secret", "configMap", "downwardAPI", "clusterTrustBundle"]

/-- R0 talks to the API server, so only its pods may hold a service account token. The guard names the harmless sources,
not the others, so it also refuses any kind that a later Kubernetes adds. -/
def admitToken (p : Pod) : Bool :=
  p.ring = .r0 || p.automountToken == some false && p.projected.all harmlessSources.contains

def admitHost (p : Pod) : Bool :=
  !p.hostNetwork && !p.hostPID && !p.hostIPC && !p.hostPath &&
  p.allContainers.all fun c => !c.privileged

def blockedCaps : List String := ["ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE"]

/-- Whether an upper-case name means `cap`. CRI-O and Docker accept the `CAP_` prefix, too. -/
def means (name : List Char) (cap : String) : Bool :=
  name == cap.toList || name == "CAP_".toList ++ cap.toList

def isCapChar (c : Char) : Bool := c.isAlpha || c == '_'

def admitCap (name : String) : Bool :=
  name.toList.all isCapChar && !blockedCaps.any (means (name.toList.map Char.toUpper))

/-- Applies to every ring, also to R0. -/
def admitPortsAndCaps (p : Pod) : Bool :=
  p.allContainers.all fun c => !c.hostPort && c.addedCaps.all admitCap

def admits (p : Pod) : Bool :=
  admitRing p && admitEpoch p && admitToken p && admitHost p && admitPortsAndCaps p

/-- Exact characterisation: not just what the guard forbids, but everything it admits. -/
theorem admits_iff (p : Pod) :
    admits p = true <->
      p.ringLabel = some p.ring.label /\
      (if p.ring = .r4 then Exists fun e : Epoch => p.epochLabel = some e.label
       else p.epochLabel = none) /\
      (p.ring = .r0 \/ p.automountToken = some false /\
        forall kind, List.Mem kind p.projected -> List.Mem kind harmlessSources) /\
      (p.hostNetwork = false /\ p.hostPID = false /\ p.hostIPC = false /\ p.hostPath = false) /\
      (forall c, List.Mem c p.allContainers -> c.privileged = false /\ c.hostPort = false /\
        forall name, List.Mem name c.addedCaps -> admitCap name = true) := by
  have epochs : (Exists fun e : Epoch => p.epochLabel = some e.label) <->
      p.epochLabel = some Epoch.t.label \/ p.epochLabel = some Epoch.tPlus1.label :=
    Iff.intro
      (fun h => by
        cases h with
        | intro e he => cases e <;> simp [he])
      (fun h => h.elim (fun h => Exists.intro .t h) (fun h => Exists.intro .tPlus1 h))
  have containers : (admitHost p && admitPortsAndCaps p) = true <->
      (p.hostNetwork = false /\ p.hostPID = false /\ p.hostIPC = false /\ p.hostPath = false) /\
      (forall c, List.Mem c p.allContainers -> c.privileged = false /\ c.hostPort = false /\
        forall name, List.Mem name c.addedCaps -> admitCap name = true) := by
    simp only [admitHost, admitPortsAndCaps, Bool.and_eq_true, List.all_eq_true, Bool.not_eq_true']
    exact Iff.intro
      (fun h => And.intro (by simp [h.1.1]) fun c hc => And.intro (h.1.2 c hc) (h.2 c hc))
      (fun h => And.intro (And.intro (by simp [h.1]) fun c hc => (h.2 c hc).1) fun c hc => (h.2 c hc).2)
  have projected : p.projected.all harmlessSources.contains = true <->
      forall kind, List.Mem kind p.projected -> List.Mem kind harmlessSources := by
    simp only [List.all_eq_true, List.contains_iff_mem]
    exact Iff.rfl
  rw [epochs, <- containers, <- projected]
  by_cases h4 : p.ring = .r4 <;> simp [admits, admitRing, admitEpoch, admitToken, h4, and_assoc]

/-- How an R0 pod gets its token, mounted by Kubernetes or projected explicitly, never matters. -/
theorem r0_token_exempt (p : Pod) (h : p.ring = .r0) (automount : Option Bool) (projected : List String) :
    admits { p with automountToken := automount, projected } = admits p := by
  simp [admits, admitRing, admitEpoch, admitToken, admitHost, admitPortsAndCaps, Pod.allContainers, h]

/-- No admitted pod gets a blocked capability, however its name is spelled. `upper` is the container
runtime's case mapping, and may do anything to letters outside ASCII: with Go's `strings.ToUpper`,
as in containerd, a dotless i becomes `I`. So `admitCap` refuses such letters. -/
theorem blocked_caps_unreachable (p : Pod) (h : admits p = true)
    (c : Container) (hc : List.Mem c p.allContainers) (name : String) (hn : List.Mem name c.addedCaps)
    (upper : Char -> Char) (hu : forall a, isCapChar a = true -> upper a = a.toUpper)
    (cap : String) (hcap : List.Mem cap blockedCaps) :
    means (name.toList.map upper) cap = false := by
  have hok := (((admits_iff p).mp h).2.2.2.2 c hc).2.2 name hn
  simp only [admitCap, Bool.and_eq_true, List.all_eq_true, Bool.not_eq_true'] at hok
  rw [List.map_congr_left fun a ha => hu a (hok.1 a ha)]
  exact Bool.eq_false_iff.mpr (List.any_eq_false.mp hok.2 cap hcap)

/-- Anti-spoofing: two admitted pods with the same ring label live in the same namespace. -/
theorem admitted_label_pins_ring (p q : Pod) (hp : admits p = true) (hq : admits q = true)
    (h : p.ringLabel = q.ringLabel) : p.ring = q.ring := by
  rw [((admits_iff p).mp hp).1, ((admits_iff q).mp hq).1] at h
  exact Ring.label_injective _ _ (Option.some.inj h)

/-! ## Admission: `ring-secret-guard` -/

/-- The type of Secret that Kubernetes fills with a service account token. -/
def tokenType : String := "kubernetes.io/service-account-token"

/-- `account` is the annotation `kubernetes.io/service-account.name`. Every Secret of `tokenType` has it. -/
structure Secret where
  name : String
  type : String
  account : String

/-- `old` is the Secret before an update; a new Secret has none. -/
def admitsSecret (ring : Ring) (old : Option Secret) (new : Secret) : Bool :=
  ring = .r0 || new.type != tokenType || old.any fun s => s.account == new.account

/-- A write to the Secrets of a namespace. Kubernetes does not let an update change the type. -/
inductive Write where
  | create (new : Secret)
  | update (name account : String)
  | delete (name : String)

def Write.apply (ring : Ring) (secrets : List Secret) : Write -> List Secret
  | .create new => if admitsSecret ring none new then new :: secrets else secrets
  | .update name account => secrets.map fun s =>
      if s.name == name && admitsSecret ring (some s) { s with account } then { s with account } else s
  | .delete name => secrets.filter fun s => s.name != name

/-- Outside R0, every token Secret was there from the start, with the same service account. -/
theorem no_new_token_secret (ring : Ring) (hr : Not (ring = .r0)) (writes : List Write)
    (start : List Secret) (s : Secret) (hs : List.Mem s (writes.foldl (Write.apply ring) start))
    (ht : s.type = tokenType) : List.Mem s start := by
  induction writes generalizing start with
  | nil => exact hs
  | cons w _ ih =>
    have h : Membership.mem (w.apply ring start) s := ih _ hs
    show Membership.mem start s
    clear ih hs
    cases w <;> grind [Write.apply, admitsSecret, cases Secret]

/-- Outside R0, Kubernetes gives no admitted pod a service account token or a certificate: it mounts none, projects none,
and keeps no token in a Secret of the pod's namespace, if there was none to begin with. -/
theorem no_token_outside_r0 (p : Pod) (h : admits p = true) (hr : Not (p.ring = .r0))
    (writes : List Write) (start : List Secret)
    (h0 : forall s, List.Mem s start -> Not (s.type = tokenType)) :
    p.automountToken = some false /\
    Not (List.Mem "serviceAccountToken" p.projected) /\ Not (List.Mem "podCertificate" p.projected) /\
    forall s, List.Mem s (writes.foldl (Write.apply p.ring) start) -> Not (s.type = tokenType) := by
  have ht := ((admits_iff p).mp h).2.2.1.resolve_left hr
  have absent (kind : String) (hk : harmlessSources.contains kind = false) : Not (List.Mem kind p.projected) :=
    fun hp => Bool.false_ne_true (hk.symm.trans (List.contains_iff_mem.mpr (ht.2 kind hp)))
  exact And.intro ht.1 (And.intro (absent _ (by decide)) (And.intro (absent _ (by decide)) fun s hs ht =>
    h0 s (no_new_token_secret p.ring hr writes start s hs ht) ht))

/-! ## Admission: `ring-capability-guard` -/

def admitsCaps (p : Pod) : Bool :=
  p.ring = .r0 || p.allContainers.all fun c =>
    c.droppedCaps.contains "ALL" && c.addedCaps.all (. == "NET_BIND_SERVICE")

/-- Whether containerd gives a container the capability `cap`. A privileged one gets them all. Any other one starts
with the runtime's `default` set, or with all of them if it adds `ALL`, or with none if it drops `ALL`. Then the names
it adds come on top, and the names it drops go. `upper` is the runtime's case mapping. -/
def Container.gets (c : Container) (default : List String) (upper : String -> String) (cap : String) : Bool :=
  let add := c.addedCaps.map upper
  let drop := c.droppedCaps.map upper
  c.privileged || !drop.contains cap &&
    (add.contains cap || !drop.contains "ALL" && (add.contains "ALL" || default.contains cap))

/-- Outside R0, no container of a pod that passes both guards gets any capability but `NET_BIND_SERVICE`. -/
theorem only_net_bind_outside_r0 (p : Pod) (h : admits p = true) (hc : admitsCaps p = true)
    (hr : Not (p.ring = .r0)) (c : Container) (hm : List.Mem c p.allContainers) (default : List String)
    (upper : String -> String) (hu : forall name, List.Mem name ["ALL", "NET_BIND_SERVICE"] -> upper name = name)
    (cap : String) (hg : c.gets default upper cap = true) : cap = "NET_BIND_SERVICE" := by
  have hp := (((admits_iff p).mp h).2.2.2.2 c hm).1
  simp only [admitsCaps, hr, decide_false, Bool.false_or, List.all_eq_true] at hc
  have hc := hc c hm
  have hall := hu "ALL" (.head _)
  have hnet := hu "NET_BIND_SERVICE" (.tail _ (.head _))
  simp only [Container.gets, hp] at hg
  grind

/-! ## Admission: `ring-image-guard` -/

def isHexDigit (c : Char) : Bool := c.isDigit || decide ('a' <= c) && decide (c <= 'f')

/-- The digest at the end of a reference to an image: 64 digits after `@sha256:`. -/
def digest (image : String) : Option (List Char) :=
  let start := image.toList.length - 64
  let hex := image.toList.drop start
  if "@sha256:".toList.isSuffixOf (image.toList.take start) && hex.all isHexDigit then some hex else none

def pinned (image : String) : Bool := (digest image).isSome

/-- `old` is the pod before an update; a new pod has none. An update may keep the images of the pod. It cannot change
a volume, so the guard looks at volumes only in a new pod. -/
def admitsImages (old : Option Pod) (new : Pod) : Bool :=
  [Pod.containers, Pod.initContainers, Pod.ephemeralContainers].all (fun group => (group new).all fun c =>
    pinned c.image || old.any fun p => (group p).any fun before => before.image == c.image) &&
  (old.isSome || new.imageVolumes.all pinned)

/-- The pod after an update, which has no effect if the guard refuses it. -/
def Pod.update (p new : Pod) : Pod :=
  if admitsImages (some p) new then { new with volumes := p.volumes, imageVolumes := p.imageVolumes, csiVolumes := p.csiVolumes } else p

/-- Updates bring only pinned images into a pod. Any others were there from the start. -/
theorem only_pinned_images_are_new (updates : List Pod) (p : Pod) (image : String)
    (h : List.Mem image (updates.foldl Pod.update p).images) :
    pinned image = true \/ List.Mem image p.images := by
  induction updates generalizing p with
  | nil => exact .inr h
  | cons new _ ih =>
    have h : pinned image = true \/ Membership.mem (p.update new).images image := ih _ h
    show pinned image = true \/ Membership.mem p.images image
    simp only [Pod.update, admitsImages, List.all_cons, List.all_nil, List.all_eq_true, Bool.and_eq_true] at h
    split at h <;> simp only [Pod.images, Pod.allContainers, List.mem_append, List.mem_map] at * <;> grind

/-- What a node gets for an image. The registry may answer anything, but if the reference names a digest, the node
takes only content that has it. -/
def pull {Content : Type} (sha256 : Content -> List Char) (registry : String -> Option Content) (image : String) :
    Option Content :=
  (registry image).filter fun content => (digest image).all (. == sha256 content)

/-- Whatever a registry serves: each image that a node pulls for a pod created under the guard has the digest that the
pod names, also after any updates. -/
theorem pulled_image_has_named_digest {Content : Type} (sha256 : Content -> List Char)
    (registry : String -> Option Content) (p : Pod) (h : admitsImages none p = true) (updates : List Pod)
    (image : String) (hi : List.Mem image (updates.foldl Pod.update p).images) (content : Content)
    (hc : pull sha256 registry image = some content) : digest image = some (sha256 content) := by
  have hi : pinned image = true \/ Membership.mem p.images image := only_pinned_images_are_new updates p image hi
  have hp : pinned image = true := by grind [Pod.images, Pod.allContainers, admitsImages]
  cases hd : digest image <;> simp_all [pinned, pull]

/-! ## Admission: `ring-relabel-guard` -/

/-- A pod as the network policies see it. -/
structure Endpoint where
  ring : Ring
  ringLabel : Option String
  epochLabel : Option String

/-- What a write brings along for the labels `ring` and `epoch`. An update, also through a subresource of the pod,
replaces them. A `Binding` overwrites those that it has itself. -/
inductive Relabel where
  | update (ring epoch : Option String)
  | bind (ring epoch : Option String)

def admitsRelabel (pod : Endpoint) : Relabel -> Bool
  | .update ring epoch => ring == pod.ringLabel && epoch == pod.epochLabel
  | .bind ring epoch => ring.isNone && epoch.isNone

/-- The pod after a write, which has no effect if the guard refuses it. -/
def Endpoint.relabel (pod : Endpoint) (write : Relabel) : Endpoint :=
  if admitsRelabel pod write then
    match write with
    | .update ring epoch => { pod with ringLabel := ring, epochLabel := epoch }
    | .bind ring epoch => { pod with ringLabel := ring <|> pod.ringLabel, epochLabel := epoch <|> pod.epochLabel }
  else pod

/-- A pod keeps both labels for life. -/
theorem labels_are_fixed (writes : List Relabel) (pod : Endpoint) : writes.foldl Endpoint.relabel pod = pod := by
  have h (write : Relabel) : pod.relabel write = pod := by
    simp only [Endpoint.relabel]
    split <;> cases write <;> simp_all [admitsRelabel]
  induction writes <;> simp_all

/-! ## Inter-ring flows: default-deny plus the CiliumNetworkPolicy allow rules -/

/-- One ring-to-ring allow rule. `auth` is `authentication.mode: required`;
`epochBound` says the peer selector also pins the live `epoch` label. -/
structure Edge where
  src : Ring
  dst : Ring
  port : Nat
  auth : Bool
  epochBound : Bool
  deriving DecidableEq, Repr

def egress : List Edge := [
  { src := .r1, dst := .r0, port := 8443, auth := true, epochBound := false },
  { src := .r2, dst := .r0, port := 8443, auth := true, epochBound := false },
  { src := .r2, dst := .r1, port := 8444, auth := true, epochBound := false },
  { src := .r2, dst := .r3, port := 9443, auth := true, epochBound := false },
  { src := .r3, dst := .r0, port := 8443, auth := true, epochBound := false },
  { src := .r3, dst := .r2, port := 9443, auth := true, epochBound := false },
  { src := .r4, dst := .r0, port := 8443, auth := true, epochBound := false },
  { src := .r4, dst := .r2, port := 8443, auth := true, epochBound := false }]

/-- The receiving side carries the same edges and binds R4 peers to the live epoch. -/
def ingress : List Edge := egress.map fun e => { e with epochBound := e.src = .r4 }

/-- Epoch pinned by `r0-allow-r4-edge` and `r2-allow-r4-edge`, and the one whose R4 pods get a name from SPIRE, if the site
gives the rings names. They are patched one after the other, so they can differ while a flip is in progress. -/
structure Live where
  r0 : Epoch
  r2 : Epoch
  names : Option Epoch := none
  deriving DecidableEq, Repr

def Live.at (l : Live) (dst : Ring) : Epoch := if dst = .r2 then l.r2 else l.r0

def Live.coherent (l : Live) : Prop := l.r0 = l.r2

def Endpoint.is (e : Endpoint) (r : Ring) : Bool := e.ring = r && e.ringLabel == some r.label

def Edge.permits (l : Live) (e : Edge) (src dst : Endpoint) (port : Nat) (authed : Bool) : Bool :=
  src.is e.src && dst.is e.dst && port == e.port && (!e.auth || authed) &&
  (!e.epochBound || src.epochLabel == some (l.at e.dst).label)

def flow (l : Live) (src dst : Endpoint) (port : Nat) (authed : Bool) : Bool :=
  egress.any (fun e => e.permits l src dst port authed) &&
  ingress.any (fun e => e.permits l src dst port authed)

/-- Every permitted flow is authenticated and is one of the ingress rows,
whatever epochs are live. All flow theorems below follow from this one. -/
theorem flow_sound (l : Live) (src dst : Endpoint) (port : Nat) (authed : Bool)
    (h : flow l src dst port authed = true) :
    authed = true /\
    Exists fun e : Edge => List.Mem e ingress /\ src.ring = e.src /\ dst.ring = e.dst /\
      port = e.port /\ (e.src = .r4 -> src.epochLabel = some (l.at e.dst).label) := by
  simp only [flow, Bool.and_eq_true, List.any_eq_true] at h
  have hrow : forall e : Edge, List.Mem e ingress ->
      e.auth = true /\ (e.src = .r4 -> e.epochBound = true) := by
    intro e he
    have hall : ingress.all (fun e => e.auth && (e.src != .r4 || e.epochBound)) = true := by decide
    have := List.all_eq_true.mp hall e he
    grind
  cases h.2 with
  | intro e he =>
    have hr := hrow e he.1
    have hp := he.2
    simp only [Edge.permits, Endpoint.is, Bool.and_eq_true, decide_eq_true_eq] at hp
    refine And.intro (by grind) (Exists.intro e (And.intro he.1 ?_))
    grind

def edge (a b : Ring) : Bool := ingress.any fun e => e.src = a && e.dst = b

theorem flow_edge (l : Live) (src dst : Endpoint) (port : Nat) (authed : Bool)
    (h : flow l src dst port authed = true) : edge src.ring dst.ring = true := by
  cases (flow_sound l src dst port authed h).2 with
  | intro e he =>
    exact List.any_eq_true.mpr (Exists.intro e (And.intro he.1 (by simp [he.2.1, he.2.2.1])))

/-- The complete ring graph. Every pair not listed is blocked at both layers. -/
theorem edge_iff (a b : Ring) :
    edge a b = true <->
      List.Mem (a, b)
        [(.r1, .r0), (.r2, .r0), (.r2, .r1), (.r2, .r3),
         (.r3, .r0), (.r3, .r2), (.r4, .r0), (.r4, .r2)] := by
  rw [show forall l : List (Prod Ring Ring), List.Mem (a, b) l <-> l.contains (a, b) = true from
    fun _ => List.contains_iff_mem.symm]
  cases a <;> cases b <;> decide

/-- OT air gap. It holds for all live epochs, so also halfway through a flip. -/
theorem r4_r1_airgap (l : Live) (src dst : Endpoint) (port : Nat) (authed : Bool)
    (hs : src.ring = .r4) (hd : dst.ring = .r1) : flow l src dst port authed = false := by
  cases h : flow l src dst port authed with
  | false => rfl
  | true =>
    have := flow_edge l src dst port authed h
    rw [hs, hd] at this
    exact absurd this (by decide)

theorem r1_ingress_only_r2_8444 (l : Live) (src dst : Endpoint) (port : Nat) (authed : Bool)
    (hd : dst.ring = .r1) (h : flow l src dst port authed = true) :
    src.ring = .r2 /\ port = 8444 /\ authed = true := by
  have hs := flow_sound l src dst port authed h
  have hrow : ingress.all (fun e => e.dst != .r1 || (e.src == .r2 && e.port == 8444)) = true := by
    decide
  cases hs.2 with
  | intro e he =>
    have := List.all_eq_true.mp hrow e he.1
    grind

/-- With coherent policies, every R4 pod that reaches any ring carries the one live epoch. -/
theorem r4_single_epoch (l : Live) (hl : l.coherent) (src dst : Endpoint) (port : Nat)
    (authed : Bool) (hs : src.ring = .r4) (h : flow l src dst port authed = true) :
    src.epochLabel = some l.r0.label := by
  cases (flow_sound l src dst port authed h).2 with
  | intro e he =>
    have hep := he.2.2.2.2 (by rw [<- he.2.1, hs])
    simp only [Live.at, Live.coherent] at hep hl
    rw [hep, <- hl]
    simp

/-- A completed flip cuts off every R4 pod that had access before it, whatever anyone writes to its labels. -/
theorem flip_revokes_old_epoch (l l' : Live) (hl : l.coherent) (hl' : l'.coherent)
    (hne : Not (l.r0 = l'.r0)) (src dst dst' : Endpoint) (port port' : Nat) (authed authed' : Bool)
    (hs : src.ring = .r4) (h : flow l src dst port authed = true) (writes : List Relabel) :
    flow l' (writes.foldl Endpoint.relabel src) dst' port' authed' = false := by
  rw [labels_are_fixed]
  cases h' : flow l' src dst' port' authed' with
  | false => rfl
  | true =>
    have h1 := r4_single_epoch l hl src dst port authed hs h
    have h2 := r4_single_epoch l' hl' src dst' port' authed' hs h'
    exact absurd (Epoch.label_injective _ _ (Option.some.inj (h1.symm.trans h2))) hne

/-! ## Multi-hop: R2 is a cut vertex in front of R1 -/

/-- `Walk x z path`: a walk along permitted edges; `path` lists the rings it visits. -/
inductive Walk : Ring -> Ring -> List Ring -> Prop where
  | stop (x : Ring) : Walk x x [x]
  | hop {x y z : Ring} {path : List Ring} (hxy : edge x y = true) (rest : Walk y z path) :
      Walk x z (x :: path)

theorem r2_cuts_r1 {x : Ring} {path : List Ring} (h : Walk x .r1 path) (hx : Not (x = .r1)) :
    List.Mem .r2 path := by
  generalize hz : Ring.r1 = z at h
  induction h with
  | stop _ => exact absurd hz.symm hx
  | @hop x y z path hxy _ ih =>
    by_cases hy : y = .r1
    case pos =>
      subst hy
      cases x <;> first | exact absurd hxy (by decide) | exact List.Mem.head _
    case neg => exact List.Mem.tail _ (ih hy hz)

/-! ## Non-vacuity: the policy is not safe merely because it blocks everything -/

def Ring.canonical (r : Ring) (epoch : Option Epoch := none) : Endpoint :=
  { ring := r, ringLabel := some r.label, epochLabel := epoch.map Epoch.label }

/-- Every listed edge really carries traffic between correctly labelled pods. -/
theorem every_edge_is_usable (l : Live) :
    ingress.all (fun e =>
      flow l (e.src.canonical (if e.src = .r4 then some (l.at e.dst) else none))
        e.dst.canonical e.port true) = true := by
  cases l with
  | mk a b names =>
    cases names with
    | none => cases a <;> cases b <;> decide
    | some e => cases a <;> cases b <;> cases e <;> decide

theorem r4_reaches_r1_through_r2 : Walk .r4 .r1 [.r4, .r2, .r1] :=
  .hop (by decide) (.hop (by decide) (.stop _))

end RingCutover
