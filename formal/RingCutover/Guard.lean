import RingCutover.CelLemmas

/-!
The proof that the deployed expressions in `Rules.lean` decide as the model in `PolicyGraph.lean` does.
-/

namespace RingCutover.Cel

variable {vars : Fields} {e : Expr} {v : Value}

open Lean in
/-- `h` says that a function of `Rules.lean` has read something. Names what each of its steps has read. -/
macro "steps " h:ident " with" names:(ppSpace colGt term:max)+ : tactic => do
  let steps <- names.mapM fun name => `(tactic|
    (have .intro _ (.intro $name after) := Option.bind_eq_some_iff.mp rest
     clear rest; have rest := after; clear after))
  `(tactic| (have rest := $h; clear $h; $[$steps]*; cases rest))

/-- The value of a missing field settles the rest. -/
macro "missing" : tactic => `(tactic| (intro h; subst h; simp_all [optional]))

/-! ## Containers -/

section
variable {c : Container}

theorem not_privileged (hc : readContainer v = some c) : Says (("c", v) :: vars)
    (cel "!has(c.securityContext) || !has(c.securityContext.privileged) || !c.securityContext.privileged")
    (!c.privileged) := by
  steps hc with hc hsecurity _ _ hp _ _ _
  exact says_unless_has (.here hc) hsecurity (by missing) fun h => says_unless_has h hp (by missing) fun h =>
    says_not h.bool

theorem no_host_port (hc : readContainer v = some c) : Says (("c", v) :: vars)
    (cel "!has(c.ports) || c.ports.all(p, !has(p.hostPort) || p.hostPort == 0)") (!c.hostPort) := by
  steps hc with hc _ _ hports _ _ _ _
  refine (says_every (.here hc) hports (ok := fun p => !p) fun v port hp => ?_).trans
    (by simp [List.not_any_eq_all_not])
  steps hp with hp hport
  exact says_unless_has (.here hp) hport (by missing) fun h => (says_eq_int h).trans (by simp [bne])

theorem admitted_caps (hc : readContainer v = some c) : Says (("c", v) :: vars)
    (cel "!has(c.securityContext) || !has(c.securityContext.capabilities) || \
      !has(c.securityContext.capabilities.add) || c.securityContext.capabilities.add.all(n, \
      !n.matches('[^A-Za-z_]') && !n.matches('(?i)^(CAP_)?(ALL|SYS_ADMIN|NET_ADMIN|SYS_PTRACE)$'))")
    (c.addedCaps.all admitCap) := by
  steps hc with hc hsecurity hcaps _ _ hadd _ _
  refine says_unless_has (.here hc) hsecurity (by missing) fun h => says_unless_has h hcaps (by missing) fun h =>
    says_every h hadd fun v name hn => ?_
  exact (says_and (says_not (says_search (.here hn) (no_other_character name))) fun h =>
    says_not (says_search (.here hn) (blocked_in_any_spelling name (by simpa using h)))).trans (by simp [admitCap])

theorem drops_all (hc : readContainer v = some c) : Says (("c", v) :: vars)
    (cel "has(c.securityContext) && has(c.securityContext.capabilities) && has(c.securityContext.capabilities.drop) && \
      'ALL' in c.securityContext.capabilities.drop && (!has(c.securityContext.capabilities.add) || \
      c.securityContext.capabilities.add.all(n, n == 'NET_BIND_SERVICE'))")
    (c.droppedCaps.contains "ALL" && c.addedCaps.all (. == "NET_BIND_SERVICE")) := by
  steps hc with hc hsecurity hcaps _ _ hadd hdrop _
  exact says_if_has (.here hc) hsecurity (by missing) fun h => says_if_has h hcaps (by missing) fun h =>
    says_if_has h hdrop (by missing) fun hd => says_and (says_in hd rfl) fun _ => says_every h hadd fun v name hn =>
      says_eq (.here hn) rfl

end

/-! ## Volumes -/

section
variable {volume : Volume}

theorem no_host_path (hv : readVolume v = some volume) :
    Says (("v", v) :: vars) (cel "!has(v.hostPath)") (!volume.hostPath) := by
  steps hv with hv _ _ _ _ _
  exact says_not (says_has (.here hv))

theorem harmless_source {kind : String} (hs : readSource v = some kind) : Says (("s", v) :: vars)
    (cel "has(s.secret) || has(s.configMap) || has(s.downwardAPI) || has(s.clusterTrustBundle)")
    (harmlessSources.contains kind) := by
  have .intro fields (.intro ho h) : Exists fun fields => object v = some fields /\
      forall name, Membership.mem harmlessSources name -> (fields.lookup name).isSome = (name == kind) := by
    unfold readSource at hs
    split at hs <;> cases hs
    case h_1 ho => exact .intro _ (.intro ho (by decide))
    case h_2 w ho => exact .intro _ (.intro ho fun name _ => by rw [List.lookup_cons]; cases name == kind <;> rfl)
  have has (name : String) (hn : Membership.mem harmlessSources name) :
      Says (("s", v) :: vars) (.has (.var "s") name) (name == kind) := by
    rw [<- h name hn]
    exact says_has (.here ho)
  refine (says_or (has _ (by decide)) fun _ => says_or (has _ (by decide)) fun _ => says_or (has _ (by decide)) fun _ =>
    has _ (by decide)).trans ?_
  simp only [harmlessSources, List.contains_cons, List.contains_nil, Bool.or_false, Bool.beq_comm (b := kind)]

theorem harmless_sources (hv : readVolume v = some volume) : Says (("v", v) :: vars)
    (cel "!has(v.projected) || !has(v.projected.sources) || type(v.projected.sources) != list || \
      v.projected.sources.all(s, has(s.secret) || has(s.configMap) || has(s.downwardAPI) || has(s.clusterTrustBundle))")
    (volume.projected.all harmlessSources.contains) := by
  steps hv with hv hprojected _ hsources _ _
  refine says_unless_has (.here hv) hprojected (by missing) fun h => says_unless_has h hsources (by missing) fun h => ?_
  have .intro sources (.intro hs hl) := h.exists_value
  cases sources
  case null => cases hl; exact says_or (q := true) (says_not (says_is_list hs)) fun h => by cases h
  case list => exact says_or (says_not (says_is_list hs)) fun _ => says_all (.mk hs hl) fun v kind => harmless_source
  all_goals cases hl

theorem pinned_volume (hv : readVolume v = some volume) : Says (("v", v) :: vars)
    (cel "!has(v.image) || v.image.reference.matches('@sha256:[0-9a-f]{64}$')") (volume.image.all pinned) := by
  steps hv with hv _ _ _ himage _
  refine says_unless_has (.here hv) himage (by missing) fun h => ?_
  have .intro _ (.intro hi h) := h.exists_value
  steps h with ho hr
  exact says_search ((Finds.mk hi ho).field hr) (digest_at_the_end _)

end

/-! ## Labels -/

/-- What expressions say about a label of the object `e`. `key` stands for the name of the label. -/
structure SaysLabel (vars : Fields) (e key : Expr) (label : Option String) : Prop where
  there : Says vars (.and (.has (.field e "metadata") "labels")
    (.isIn key (.field (.field e "metadata") "labels"))) label.isSome
  missing : Says vars (.or (.not (.has (.field e "metadata") "labels"))
    (.not (.isIn key (.field (.field e "metadata") "labels")))) label.isNone
  value : forall s, label = some s -> Finds vars (.index (.field (.field e "metadata") "labels") key) str s
  no_slash : Not (label = some "/")

theorem of_label {labels : Fields} {name : String} {label : Option String}
    (h : optional labels name none readLabel = some label) :
    labels.lookup name = label.map .str /\ Not (label = some "/") := by
  unfold optional at h
  split at h
  case h_1 v hv =>
    cases v <;> simp only [readLabel, reduceCtorEq] at h
    split at h <;> cases h
    exact .intro hv (by simp_all)
  case h_2 hv => cases h; exact .intro hv nofun

theorem says_label {metadata labels : Fields} {key : Expr} {name : String} {label : Option String}
    (hm : Finds vars (.field e "metadata") object metadata)
    (hlabels : optional metadata "labels" [] object = some labels)
    (hl : optional labels name none readLabel = some label) (hk : Finds vars key str name) :
    SaysLabel vars e key label := by
  have .intro hl hslash := of_label hl
  have none_there (h : labels = []) : label = none := by subst h; cases label <;> simp_all
  refine {
    there := ?_, missing := ?_, value := fun s hs => (hm.present hlabels fun h => ?_).index hk ?_, no_slash := hslash }
  . exact says_if_has hm hlabels (fun h => by rw [none_there h]; rfl) fun h =>
      (says_in_object h hk).trans (by rw [hl]; cases label <;> rfl)
  . exact says_unless_has hm hlabels (fun h => by rw [none_there h]; rfl) fun h =>
      (says_not (says_in_object h hk)).trans (by rw [hl]; cases label <;> rfl)
  . rw [none_there h] at hs; cases hs
  . rw [required, hl, hs]; rfl

section
variable {labels : Prod (Option String) (Option String)} {key : Expr}

theorem says_ring (h : Finds vars e readLabels labels) (hk : Finds vars key str "ring") :
    SaysLabel vars e key labels.1 := by
  have .intro v (.intro he h) := h.exists_value
  steps h with ho hm hlabels hring _
  exact says_label ((Finds.mk he ho).field hm) hlabels hring hk

theorem says_epoch (h : Finds vars e readLabels labels) (hk : Finds vars key str "epoch") :
    SaysLabel vars e key labels.2 := by
  have .intro v (.intro he h) := h.exists_value
  steps h with ho hm hlabels _ hepoch
  exact says_label ((Finds.mk he ho).field hm) hlabels hepoch hk

end

/-! ## Rules -/

theorem finds_ns {ring : Ring} (h : Finds vars e readRing ring) : Finds vars e str ring.ns := by
  have .intro v (.intro he h) := h.exists_value
  have .intro ns (.intro hs h) := Option.bind_eq_some_iff.mp h
  have h : ring.ns = ns := by simpa using List.find?_some h
  exact .mk he (by rw [hs, h])

section
variable {ring : Ring} {label : Option String} (hn : Finds vars (cel "object.metadata.namespace") str ring.ns)
include hn

theorem ring_rule (hl : SaysLabel vars (cel "object") (cel "'ring'") label) :
    run ringRule vars = some (.bool (label == some ring.label)) := by
  rw [run, ringRule.parsed, Option.bind_some, eval_and_assoc]
  cases label with
  | none => exact says_and (q := true) hl.there nofun
  | some s =>
    have one {ns name : String} := says_and (says_eq hn (rfl : Finds vars (.str ns) str ns)) fun _ =>
      says_eq (hl.value s rfl) (rfl : Finds vars (.str name) str name)
    refine (says_and hl.there fun _ => says_or one fun _ => says_or one fun _ => says_or one fun _ =>
      says_or one fun _ => one).trans ?_
    cases ring <;> simp [Ring.ns, Ring.label]

theorem epoch_rule (hl : SaysLabel vars (cel "object") (cel "'epoch'") label) : run epochRule vars = some (.bool (
    if ring = .r4 then label == some Epoch.t.label || label == some Epoch.tPlus1.label else label == none)) := by
  rw [run, epochRule.parsed, Option.bind_some]
  refine says_cond (says_eq hn rfl) (fun h => ?_) fun h => ?_
  . rw [ite_eq_left (by cases ring <;> simp_all [Ring.ns]), Says, eval_and_assoc]
    cases label with
    | none => exact says_and (q := true) hl.there nofun
    | some s => exact (says_and hl.there fun _ => says_in rfl (hl.value s rfl)).trans (by simp [Epoch.label]; rfl)
  . rw [ite_eq_right (by cases ring <;> simp_all [Ring.ns])]
    exact hl.missing.trans (by cases label <;> rfl)

end

section
variable {ring : Ring} {spec : Fields} {volumes : List Volume} {containers init ephemeral : List Container}
  (hs : Finds vars (cel "object.spec") object spec)
include hs

theorem token_rule {token : Option Bool} (hn : Finds vars (cel "object.metadata.namespace") str ring.ns)
    (ht : optional spec "automountServiceAccountToken" none (fun v => (bool v).map some) = some token)
    (hv : optional spec "volumes" [] (list readVolume) = some volumes) : run tokenRule vars = some (.bool (
      ring = .r0 || token == some false && (volumes.flatMap Volume.projected).all harmlessSources.contains)) := by
  rw [run, tokenRule.parsed, Option.bind_some]
  refine (says_or (says_eq hn rfl) fun _ => says_if_has hs ht (p := token == some false &&
    volumes.all fun v => v.projected.all harmlessSources.contains) (fun h => by rw [h]; rfl) fun h => ?_).trans ?_
  . have .intro v (.intro hvalue h) := h.exists_value
    have .intro b (.intro hb h) := Option.map_eq_some_iff.mp h
    subst h
    exact says_and (says_eq_bool (.mk hvalue hb)) fun _ => says_every hs hv fun _ _ => harmless_sources
  . cases ring <;> simp [Ring.ns, List.all_flatMap]

section
variable (hc : required spec "containers" (list readContainer) = some containers)
  (hi : optional spec "initContainers" [] (list readContainer) = some init)
  (he : optional spec "ephemeralContainers" [] (list readContainer) = some ephemeral)
include hc hi he

theorem host_rule {net pid ipc : Bool} (hnet : optional spec "hostNetwork" false bool = some net)
    (hpid : optional spec "hostPID" false bool = some pid) (hipc : optional spec "hostIPC" false bool = some ipc)
    (hv : optional spec "volumes" [] (list readVolume) = some volumes) : run hostRule vars = some (.bool (
      !net && !pid && !ipc && !volumes.any Volume.hostPath &&
        (containers ++ init ++ ephemeral).all fun c => !c.privileged)) := by
  rw [run, hostRule.parsed, Option.bind_some]
  have off {name : String} {value : Bool} (h : optional spec name false bool = some value) :=
    says_not (says_if_has hs h id fun h => h.bool)
  exact (says_and (off hnet) fun _ => says_and (off hpid) fun _ => says_and (off hipc) fun _ =>
    says_and (says_every hs hv fun _ _ => no_host_path) fun _ =>
    says_and (says_all (hs.field hc) fun _ _ => not_privileged) fun _ =>
    says_and (says_every hs hi fun _ _ => not_privileged) fun _ => says_every hs he fun _ _ => not_privileged).trans
      (by simp [List.not_any_eq_all_not, Bool.and_assoc])

theorem ports_and_caps_rule : run portsAndCapsRule vars = some (.bool (
    (containers ++ init ++ ephemeral).all fun c => !c.hostPort && c.addedCaps.all admitCap)) := by
  rw [run, portsAndCapsRule.parsed, Option.bind_some]
  have each {v : Value} {c : Container} (hc : readContainer v = some c) :=
    says_and (no_host_port (vars := vars) hc) fun _ => admitted_caps hc
  exact (says_and (says_all (hs.field hc) fun _ _ => each) fun _ => says_and (says_every hs hi fun _ _ => each) fun _ =>
    says_every hs he fun _ _ => each).trans (by simp only [List.all_append, Bool.and_assoc])

theorem caps_rule (hn : Finds vars (cel "object.metadata.namespace") str ring.ns) : run capsRule vars = some (.bool (
    ring = .r0 || (containers ++ init ++ ephemeral).all fun c =>
      c.droppedCaps.contains "ALL" && c.addedCaps.all (. == "NET_BIND_SERVICE"))) := by
  rw [run, capsRule.parsed, Option.bind_some]
  refine (says_or (says_eq hn rfl) fun _ => says_and (says_all (hs.field hc) fun _ _ => drops_all) fun _ =>
    says_and (says_every hs hi fun _ _ => drops_all) fun _ => says_every hs he fun _ _ => drops_all).trans ?_
  cases ring <;> simp only [List.all_append, Bool.and_assoc] <;> rfl

end
end

/-! ## Rules that also look at the object before the write -/

/-- What the API server gives the expressions for a write: the new object, the one before it (`null` if there is none),
and the operation. Whatever else `vars` holds does not matter. -/
structure Request (vars : Fields) (old : Option Value) (new : Value) : Prop where
  object : vars.lookup "object" = some new
  oldObject : vars.lookup "oldObject" = some (old.getD .null)
  operation : Finds vars (cel "request.operation") str (if old.isSome then "UPDATE" else "CREATE")

variable {old : Option Value} {new : Value}

/-- Within a loop over `x`. -/
theorem Request.under (h : Request vars old new) {x : String} (h1 : Not ("object" = x)) (h2 : Not ("oldObject" = x))
    (h3 : Not ("request" = x)) : Request ((x, v) :: vars) old new where
  object := by rw [List.lookup_cons, beq_false_of_ne h1]; exact h.object
  oldObject := by rw [List.lookup_cons, beq_false_of_ne h2]; exact h.oldObject
  operation := by
    have := h.operation
    simp only [Finds, eval, List.lookup_cons, beq_false_of_ne h3] at this |-
    exact this

theorem Request.update (h : Request vars old new) : Says vars (cel "request.operation == 'UPDATE'") old.isSome :=
  (says_eq h.operation rfl).trans (by cases old <;> rfl)

theorem Request.create (h : Request vars old new) : Says vars (cel "request.operation == 'CREATE'") (!old.isSome) :=
  (says_eq h.operation rfl).trans (by cases old <;> rfl)

theorem same_image {w : Value} {c o : Container} (hc : readContainer v = some c) (ho : readContainer w = some o) :
    Says (("o", w) :: ("c", v) :: vars) (cel "o.image == c.image") (o.image == c.image) := by
  steps hc with hc _ _ _ _ _ _ hcimage
  steps ho with ho _ _ _ _ _ _ hoimage
  exact says_eq ((Finds.here ho).field hoimage) ((Finds.var rfl hc).field hcimage)

theorem pinned_image {c : Container} (hc : readContainer v = some c) :
    Says (("c", v) :: vars) (cel "c.image.matches('@sha256:[0-9a-f]{64}$')") (pinned c.image) := by
  steps hc with hc _ _ _ _ _ _ himage
  exact says_search ((Finds.here hc).field himage) (digest_at_the_end _)

theorem read_old {A : Type} {read : Value -> Option A} {before : Option A} (h : old.mapM read = some before) :
    old = none /\ before = none \/
      Exists fun v => Exists fun a => old = some v /\ before = some a /\ read v = some a := by
  cases old with
  | none => cases h; exact .inl (.intro rfl rfl)
  | some v =>
    have .intro a (.intro ha h) := Option.map_eq_some_iff.mp h
    exact .inr (.intro v (.intro a (.intro rfl (.intro h.symm ha))))

/-- What `ring-image-guard` finds in the pod before an update. -/
theorem finds_old {pod : Value} {p : Pod} (h : Request vars (some pod) new) (hp : readPod pod = some p) :
    Exists fun spec => Finds vars (cel "oldObject.spec") object spec /\
      required spec "containers" (list readContainer) = some p.containers /\
      optional spec "initContainers" [] (list readContainer) = some p.initContainers /\
      optional spec "ephemeralContainers" [] (list readContainer) = some p.ephemeralContainers := by
  steps hp with _ hp _ hspec _ _ _ _ _ _ hc hi he
  exact .intro _ (.intro ((Finds.var h.oldObject hp).field hspec) (.intro hc (.intro hi he)))

/-- One container under `ring-image-guard`. `rest` compares it with the containers of the pod before. -/
theorem pinned_or_kept {c : Container} {p : Option Pod} {group : Pod -> List Container} {rest : Expr}
    (h : Request vars old new) (hp : old.mapM readPod = some p) (hc : readContainer v = some c)
    (hr : forall pod q, readPod pod = some q -> Request (("c", v) :: vars) (some pod) new ->
      Says (("c", v) :: vars) rest ((group q).any fun before => before.image == c.image)) :
    Says (("c", v) :: vars)
      (.or (cel "c.image.matches('@sha256:[0-9a-f]{64}$')") (.and (cel "request.operation == 'UPDATE'") rest))
      (pinned c.image || p.any fun p => (group p).any fun before => before.image == c.image) := by
  have h := h.under (v := v) (x := "c") (by decide) (by decide) (by decide)
  refine says_or (pinned_image hc) fun _ => ?_
  match read_old hp with
  | .inl (.intro h1 h2) => subst h1 h2; exact says_and (q := true) h.update nofun
  | .inr (.intro pod (.intro q (.intro h1 (.intro h2 hq)))) =>
    subst h1 h2; exact says_and h.update fun _ => hr pod q hq h

theorem image_rule {p : Option Pod} {spec : Fields} {volumes : List Volume} {containers init ephemeral : List Container}
    (h : Request vars old new) (hp : old.mapM readPod = some p) (hs : Finds vars (cel "object.spec") object spec)
    (hc : required spec "containers" (list readContainer) = some containers)
    (hi : optional spec "initContainers" [] (list readContainer) = some init)
    (he : optional spec "ephemeralContainers" [] (list readContainer) = some ephemeral)
    (hv : optional spec "volumes" [] (list readVolume) = some volumes) :
    run imageRule vars = some (.bool (
      (containers.all fun c => pinned c.image || p.any fun p => p.containers.any fun o => o.image == c.image) &&
      (init.all fun c => pinned c.image || p.any fun p => p.initContainers.any fun o => o.image == c.image) &&
      (ephemeral.all fun c => pinned c.image || p.any fun p => p.ephemeralContainers.any fun o => o.image == c.image) &&
      (old.isSome || (volumes.filterMap Volume.image).all pinned))) := by
  rw [run, imageRule.parsed, Option.bind_some]
  have each {v : Value} {c : Container} (group : Pod -> List Container) (hc : readContainer v = some c) {rest : Expr} :=
    pinned_or_kept (group := group) (rest := rest) h hp hc
  refine (says_and (says_all (hs.field hc) fun v c hc => each Pod.containers hc fun pod q hq h => ?_) fun _ =>
    says_and (says_every hs hi fun v c hc => each Pod.initContainers hc fun pod q hq h => ?_) fun _ =>
    says_and (says_every hs he fun v c hc => each Pod.ephemeralContainers hc fun pod q hq h => ?_) fun _ =>
    says_or h.update fun _ => says_every hs hv fun _ _ => pinned_volume).trans ?_
  . have .intro _ (.intro hs (.intro hl _)) := finds_old h hq
    exact says_any (hs.field hl) fun _ _ => same_image hc
  . have .intro _ (.intro hs (.intro _ (.intro hl _))) := finds_old h hq
    exact says_if_has hs hl (fun h => by rw [h]; rfl) fun h => says_any h fun _ _ => same_image hc
  . have .intro _ (.intro hs (.intro _ (.intro _ hl))) := finds_old h hq
    exact says_if_has hs hl (fun h => by rw [h]; rfl) fun h => says_any h fun _ _ => same_image hc
  . have (l : List Volume) : (l.filterMap Volume.image).all pinned = l.all fun v => v.image.all pinned := by
      induction l with
      | nil => rfl
      | cons v l ih => rw [List.all_cons, <- ih, List.filterMap_cons]; cases v.image <;> rfl
    simp only [this, Bool.and_assoc]

/-- The account of a token Secret. -/
theorem finds_account {secret : Prod Ring Secret} (h : Finds vars e readSecret secret)
    (ht : secret.2.type = tokenType) :
    Finds vars (.index (.field (.field e "metadata") "annotations") (.str accountKey)) str secret.2.account := by
  have .intro v (.intro he h) := h.exists_value
  steps h with ho hm _ hannotations _ _ haccount
  rw [readAccount, ite_eq_left ht] at haccount
  exact (((Finds.mk he ho).field hm).present hannotations fun h => by subst h; cases haccount).index rfl haccount

theorem secret_rule {ring : Ring} {s : Secret} {before : Option (Prod Ring Secret)} (h : Request vars old new)
    (hs : readSecret new = some (ring, s)) (hp : old.mapM readSecret = some before)
    (ht : forall q, before = some q -> q.2.type = s.type) :
    run secretRule vars = some (.bool (admitsSecret ring (before.map Prod.snd) s)) := by
  rw [run, secretRule.parsed, Option.bind_some, admitsSecret, Bool.or_assoc]
  have same_account (hs' : s.type = tokenType) : Says vars (cel "request.operation == 'UPDATE' && \
      object.metadata.annotations['kubernetes.io/service-account.name'] == \
      oldObject.metadata.annotations['kubernetes.io/service-account.name']")
      ((before.map Prod.snd).any fun q => q.account == s.account) := by
    match read_old hp with
    | .inl (.intro h1 h2) => subst h1 h2; exact says_and (q := true) h.update nofun
    | .inr (.intro secret (.intro q (.intro h1 (.intro h2 hq)))) =>
      subst h1 h2
      exact (says_and h.update fun _ => says_eq (finds_account (.var h.object hs) hs')
        (finds_account (.var h.oldObject hq) ((ht q rfl).trans hs'))).trans (by simp [Bool.beq_comm])
  steps hs with ho hm htype _ hring _ _
  have ho := Finds.var h.object ho
  refine (says_or (says_eq (finds_ns ((ho.field hm).field hring)) rfl) fun _ =>
    says_or (says_not (says_eq (ho.field htype) rfl)) fun hs => same_account (by simpa [tokenType] using hs)).trans ?_
  cases ring <;> rfl

/-- `['ring', 'epoch'].all(l, r)` -/
theorem says_both_labels {r : Expr} {ring epoch : Bool} (hr : Says (("l", .str "ring") :: vars) r ring)
    (he : Says (("l", .str "epoch") :: vars) r epoch) :
    Says vars (.all (cel "['ring', 'epoch']") "l" r) (ring && epoch) := by
  rw [Says, eval, eval]
  simp only [List.map, Option.bind_some, Value.entries, List.foldr, hr, he, both_bool, Bool.and_true]

theorem SaysLabel.or_slash {key : Expr} {label : Option String} (h : SaysLabel vars e key label) :
    Finds vars (.cond (.and (.has (.field e "metadata") "labels") (.isIn key (.field (.field e "metadata") "labels")))
      (.index (.field (.field e "metadata") "labels") key) (.str "/")) str (label.getD "/") := by
  have ht := h.there
  cases label <;> rw [Finds, eval, ht]
  . rfl
  . exact h.value _ rfl

theorem same_label {a b : Option String} (ha : Not (a = some "/")) (hb : Not (b = some "/")) :
    (a.getD "/" == b.getD "/") = (a == b) := by
  cases a <;> cases b <;> simp_all
  exact fun h => hb h.symm

section
variable {ring epoch : Option String} (hn : readLabels new = some (ring, epoch))
include hn

theorem relabel_rule_update {pod : Endpoint} {before : Value} (h : Request vars (some before) new)
    (hp : readLabels before = some (pod.ringLabel, pod.epochLabel)) :
    run relabelRule vars = some (.bool (admitsRelabel pod (.update ring epoch))) := by
  rw [run, relabelRule.parsed, Option.bind_some]
  have same {vars : Fields} {key : Expr} {a b : Option String} (ha : SaysLabel vars (cel "object") key a)
      (hb : SaysLabel vars (cel "oldObject") key b) :=
    (says_eq ha.or_slash hb.or_slash).trans (by rw [same_label ha.no_slash hb.no_slash])
  have h (name : String) := h.under (v := .str name) (x := "l") (by decide) (by decide) (by decide)
  exact says_both_labels
    (says_cond (h _).create nofun fun _ =>
      same (says_ring (.var (h _).object hn) (.here rfl)) (says_ring (.var (h _).oldObject hp) (.here rfl)))
    (says_cond (h _).create nofun fun _ =>
      same (says_epoch (.var (h _).object hn) (.here rfl)) (says_epoch (.var (h _).oldObject hp) (.here rfl)))

theorem relabel_rule_bind {pod : Endpoint} (h : Request vars none new) :
    run relabelRule vars = some (.bool (admitsRelabel pod (.bind ring epoch))) := by
  rw [run, relabelRule.parsed, Option.bind_some]
  have h (name : String) := h.under (v := .str name) (x := "l") (by decide) (by decide) (by decide)
  exact says_both_labels
    (says_cond (h _).create (fun _ => (says_ring (.var (h _).object hn) (.here rfl)).missing) nofun)
    (says_cond (h _).create (fun _ => (says_epoch (.var (h _).object hn) (.here rfl)).missing) nofun)

end

/-!
## The policies about pods, Secrets and labels

Whatever object someone writes: if the readers can read it, the policy lets the write through exactly if the model does.
-/

theorem isTrue_bool (b : Bool) : isTrue (some (.bool b)) = b := by cases b <;> rfl

theorem passes_eq {policy : String} {texts : List String} (hg : guards.lookup policy = some texts) :
    passes policy vars = texts.all fun text => isTrue (run text vars) := by
  rw [passes, hg, Option.any_some]

theorem passes_one {policy text : String} {b : Bool} (hg : guards.lookup policy = some [text])
    (h : run text vars = some (.bool b)) : passes policy vars = b := by
  rw [passes_eq hg, List.all_cons, List.all_nil, Bool.and_true, h, isTrue_bool]

/-- `ring-label-integrity-guard`, five expressions. -/
theorem label_integrity_guard {p : Pod} (h : Request vars old new) (hp : readPod new = some p) :
    passes "ring-label-integrity-guard" vars = admits p := by
  steps hp with hlabels ho hm hs hv hring ht hnet hpid hipc hc hi he
  have ho := Finds.var h.object ho
  have hn := finds_ns ((ho.field hm).field hring)
  have hs := ho.field hs
  have hlabels := Finds.var h.object hlabels
  rw [passes_eq (show guards.lookup _ = some [ringRule, epochRule, tokenRule, hostRule, portsAndCapsRule] by
      simp [guards]),
    List.all_cons, List.all_cons, List.all_cons, List.all_cons, List.all_cons, List.all_nil,
    ring_rule hn (says_ring hlabels rfl), epoch_rule hn (says_epoch hlabels rfl), token_rule hs hn ht hv,
    host_rule hs hc hi he hnet hpid hipc hv, ports_and_caps_rule hs hc hi he]
  simp only [isTrue_bool, Bool.and_true, admits, admitRing, admitEpoch, admitToken, admitHost, admitPortsAndCaps,
    Pod.allContainers, Bool.and_assoc]

/-- `ring-secret-guard`. Kubernetes does not let an update change the type of a Secret. -/
theorem secret_guard {ring : Ring} {s : Secret} {before : Option (Prod Ring Secret)} (h : Request vars old new)
    (hs : readSecret new = some (ring, s)) (hp : old.mapM readSecret = some before)
    (ht : forall q, before = some q -> q.2.type = s.type) :
    passes "ring-secret-guard" vars = admitsSecret ring (before.map Prod.snd) s :=
  passes_one (by simp [guards, List.lookup]) (secret_rule h hs hp ht)

/-- `ring-capability-guard` -/
theorem capability_guard {p : Pod} (h : Request vars old new) (hp : readPod new = some p) :
    passes "ring-capability-guard" vars = admitsCaps p := by
  steps hp with _ ho hm hs _ hring _ _ _ _ hc hi he
  have ho := Finds.var h.object ho
  exact passes_one (by simp [guards, List.lookup])
    (caps_rule (ho.field hs) hc hi he (finds_ns ((ho.field hm).field hring)))

/-- `ring-image-guard` -/
theorem image_guard {p : Pod} {before : Option Pod} (h : Request vars old new) (hp : readPod new = some p)
    (hb : old.mapM readPod = some before) : passes "ring-image-guard" vars = admitsImages before p := by
  have hsome : old.isSome = before.isSome := by
    match read_old hb with
    | .inl (.intro h1 h2) => rw [h1, h2]; rfl
    | .inr (.intro _ (.intro _ (.intro h1 (.intro h2 _)))) => rw [h1, h2]; rfl
  steps hp with _ ho _ hs hv _ _ _ _ _ hc hi he
  refine (passes_one (by simp [guards, List.lookup])
    (image_rule h hb ((Finds.var h.object ho).field hs) hc hi he hv)).trans ?_
  rw [hsome]
  simp only [admitsImages, List.all_cons, List.all_nil, Bool.and_true, Bool.and_assoc]

/-- `ring-relabel-guard` for an update of the pod, of its status or of its resources. -/
theorem relabel_guard_update {pod : Endpoint} {before : Value} {ring epoch : Option String}
    (h : Request vars (some before) new) (hn : readLabels new = some (ring, epoch))
    (hp : readLabels before = some (pod.ringLabel, pod.epochLabel)) :
    passes "ring-relabel-guard" vars = admitsRelabel pod (.update ring epoch) :=
  passes_one (by simp [guards, List.lookup]) (relabel_rule_update hn h hp)

/-- `ring-relabel-guard` for a `Binding`, whose labels the API server copies to the pod. -/
theorem relabel_guard_bind {pod : Endpoint} {ring epoch : Option String} (h : Request vars none new)
    (hn : readLabels new = some (ring, epoch)) :
    passes "ring-relabel-guard" vars = admitsRelabel pod (.bind ring epoch) :=
  passes_one (by simp [guards, List.lookup]) (relabel_rule_bind hn h)

end RingCutover.Cel
