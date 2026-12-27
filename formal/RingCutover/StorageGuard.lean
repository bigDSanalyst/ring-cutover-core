import RingCutover.Guard

/-!
The proof that the expressions about storage in `Rules.lean` decide as the model in `Storage.lean` does, for any list of
entries.
-/

namespace RingCutover.Cel

variable {vars : Fields} {e a b : Expr} {v : Value} {p q : Bool} {old : Option Value} {new : Value}

/-! ## Pods -/

theorem lookup_type {name : String} (hn : Not (name = "name")) (fields : Fields) :
    (fields.filter fun field => field.1 != "name").lookup name = fields.lookup name := by
  induction fields with
  | nil => rfl
  | cons field rest ih =>
    rw [List.filter_cons, List.lookup_cons]
    split
    . rw [List.lookup_cons, ih]
    . have : field.1 = "name" := by simp_all
      rw [ih, this, beq_false_of_ne hn]

theorem has_type {fields : Fields} {type name : String} (h : readType fields = some type)
    (hn : Membership.mem allowedVolumes name) : (fields.lookup name).isSome = (name == type) := by
  rw [<- lookup_type (by revert hn; revert name; decide)]
  unfold readType at h
  split at h <;> cases h
  case h_1 h => rw [h]; revert hn; revert name; decide
  case h_2 h => rw [h, List.lookup_cons]; cases name == type <;> rfl

/-- `csi` is empty for every volume of another type. -/
theorem type_csi {volume : Volume} (hv : readVolume v = some volume) : volume.csi.isSome = ("csi" == volume.type) := by
  steps hv with _ _ htype _ _ hcsi
  rw [<- has_type htype (by decide)]
  unfold optional at hcsi
  split at hcsi <;> rename_i h <;> rw [h]
  . steps hcsi with _ _ _
    rfl
  . rw [<- Option.some.inj hcsi]
    rfl

theorem name_socket {volume : Volume} (hv : readVolume v = some volume) : Says (("v", v) :: vars)
    (cel "has(v.csi) && v.csi.driver == 'csi.spiffe.io' && has(v.csi.readOnly) && v.csi.readOnly")
    (volume.csi == some nameSocket) := by
  steps hv with hv _ _ _ _ hcsi
  refine says_if_has (.here hv) hcsi (by missing) fun h => ?_
  have .intro _ (.intro he h) := h.exists_value
  steps h with ho hdriver hreadOnly
  refine (says_and (says_eq ((Finds.mk he ho).field hdriver) rfl) fun _ =>
    says_if_has (Finds.mk he ho) hreadOnly (by missing) fun h => h.bool).trans ?_
  show _ = some (Value.bool (_ == _ && _ == true))
  rw [beq_true]

theorem allowed_volume {volume : Volume} (hv : readVolume v = some volume) : Says (("v", v) :: vars)
    (cel "has(v.configMap) || has(v.downwardAPI) || has(v.emptyDir) || has(v.ephemeral) || has(v.image) || \
      has(v.persistentVolumeClaim) || has(v.projected) || has(v.secret) || (has(v.csi) && \
      v.csi.driver == 'csi.spiffe.io' && has(v.csi.readOnly) && v.csi.readOnly)")
    (allowedVolumes.contains volume.type && volume.csi.all (. == nameSocket)) := by
  have (name : String) (hn : Membership.mem allowedVolumes name) :
      Says (("v", v) :: vars) (.has (.var "v") name) (name == volume.type) := by
    steps hv with hv _ htype _ _ _
    exact (says_has (.here hv)).trans (by rw [has_type htype hn])
  refine (says_or (this _ (by decide)) fun _ => says_or (this _ (by decide)) fun _ =>
    says_or (this _ (by decide)) fun _ => says_or (this _ (by decide)) fun _ => says_or (this _ (by decide)) fun _ =>
    says_or (this _ (by decide)) fun _ => says_or (this _ (by decide)) fun _ => says_or (this _ (by decide)) fun _ =>
    name_socket hv).trans ?_
  have hcsi := type_csi hv
  rw [Bool.beq_comm] at hcsi
  simp only [allowedVolumes, List.contains_cons, List.contains_nil, Bool.or_false, Bool.beq_comm (b := volume.type), <- hcsi]
  cases h : volume.csi with
  | none => simp
  | some csi => rw [h] at hcsi; rw [eq_of_beq hcsi.symm]; simp

theorem each_volume (volumes : List Volume) :
    (volumes.all fun v => allowedVolumes.contains v.type && v.csi.all (. == nameSocket)) =
    ((volumes.map Volume.type).all allowedVolumes.contains && (volumes.filterMap Volume.csi).all (. == nameSocket)) := by
  induction volumes with
  | nil => rfl
  | cons v rest ih =>
    rw [List.all_cons, ih, List.map_cons, List.all_cons, List.filterMap_cons]
    cases v.csi <;> simp [Bool.and_assoc, Bool.and_left_comm]

/-- `ring-pod-volume-guard` -/
theorem pod_volume_guard {p : Pod} (h : Request vars old new) (hp : readPod new = some p) :
    passes "ring-pod-volume-guard" vars = admitsVolumes p := by
  steps hp with _ ho _ hs hv _ _ _ _ _ _ _ _
  refine passes_one (text := podVolumeRule) (by simp [guards, List.lookup]) ?_
  rw [run, podVolumeRule.parsed, Option.bind_some]
  refine (says_every ((Finds.var h.object ho).field hs) hv fun _ _ => allowed_volume).trans ?_
  rw [each_volume, admitsVolumes]

/-! ## Names and lists -/

theorem says_same (ha : Says vars a p) (hb : Says vars b q) : Says vars (.eq a b) (p == q) := by
  rw [Says, eval, ha, hb]; rfl

theorem finds_name {s : Option String} (h : Finds vars e readName s) :
    Exists fun t => s = some t /\ Finds vars e str t := by
  have .intro v (.intro he hr) := h.exists_value
  have .intro t (.intro ht hs) := Option.map_eq_some_iff.mp hr
  exact .intro t (.intro hs.symm (.mk he ht))

theorem says_eq_name {s : Option String} {t : String} {key : Expr} (h : Finds vars e readName s)
    (hk : Finds vars key str t) : Says vars (.eq e key) (s == some t) := by
  have .intro u (.intro hu h) := finds_name h
  rw [hu]
  exact (says_eq h hk).trans (by simp)

theorem says_any_of {B : Type} {expr : B -> Expr} {ok : B -> Bool} (h : forall m, Says vars (expr m) (ok m)) (m : B)
    (rest : List B) : Says vars (anyOf (expr m) (rest.map expr)) ((m :: rest).any ok) := by
  induction rest generalizing m with
  | nil => exact (h m).trans (by simp)
  | cons n rest ih => rw [List.any_cons]; exact says_or (h m) fun _ => ih n

theorem same_ring (r s : Ring) : (r.ns == s.ns) = decide (s = r) := by cases r <;> cases s <;> decide

/-! ## Claims -/

section
variable {entries : List Entry} {before : Option Claim} {c : Claim}

theorem claim_rule (h : Request vars old new) (hc : readClaim new = some c) (hb : old.mapM readClaim = some before) :
    eval vars (claimExpr entries) = some (.bool (before.isSome ||
      entries.any (fun m => m.ring = c.ring && c.storageClass == some m.storageClass) && !c.copied)) := by
  have same : old.isSome = before.isSome := by
    match read_old hb with
    | .inl (.intro h1 h2) => rw [h1, h2]; rfl
    | .inr (.intro _ (.intro _ (.intro h1 (.intro h2 _)))) => rw [h1, h2]; rfl
  rw [<- same]
  steps hc with ho hm hs hring hclass _
  have ho := Finds.var h.object ho
  have hn := finds_ns ((ho.field hm).field hring)
  have hs := ho.field hs
  match entries with
  | [] => exact h.update.trans (by simp)
  | m :: rest =>
    refine says_or h.update fun _ => says_if_has hs hclass (fun h => by rw [h]; simp) fun hclass => says_and
      (says_any_of (fun m => ?_) m rest) fun _ => ?_
    . exact (says_and (says_eq hn rfl) fun _ => says_eq_name hclass rfl).trans (by rw [same_ring])
    . exact (says_and (says_not (says_has hs)) fun _ => says_not (says_has hs)).trans (by simp)

theorem attributes_rule (h : Request vars old new) (hc : readClaim new = some c)
    (hb : old.mapM readClaim = some before) : run attributesRule vars = some (.bool (
      c.attributesClass.isNone || before.any fun b => b.attributesClass == c.attributesClass)) := by
  rw [run, attributesRule.parsed, Option.bind_some]
  steps hc with ho _ hs _ _ hattributes
  refine says_unless_has ((Finds.var h.object ho).field hs) hattributes (fun h => by rw [h]; rfl) fun ha => ?_
  have .intro name (.intro hname ha) := finds_name ha
  rw [hname]
  match read_old hb with
  | .inl (.intro h1 h2) => subst h1 h2; exact says_and (q := true) h.update nofun
  | .inr (.intro o (.intro b (.intro h1 (.intro h2 hq)))) =>
    subst h1 h2
    steps hq with ho _ hs _ _ hattributes
    refine says_and h.update fun _ => says_if_has ((Finds.var h.oldObject ho).field hs) hattributes
      (fun h => by rw [h]; rfl) fun hb => ?_
    have .intro other (.intro hother hb) := finds_name hb
    exact (says_eq ha hb).trans (by
      simp only [hother, Option.any_some, Option.some_beq_some, Bool.beq_comm (a := other)])

/-- `ring-claim-guard` at a site that lists these entries. -/
theorem claim_guard_of_site (h : Request vars old new) (hc : readClaim new = some c)
    (hb : old.mapM readClaim = some before) : passesClaim entries vars = admitsClaim entries before c := by
  rw [passesClaim, claim_rule h hc hb, attributes_rule h hc hb, isTrue_bool, isTrue_bool, admitsClaim]

/-- `ring-claim-guard` as shipped. -/
theorem claim_guard (h : Request vars old new) (hc : readClaim new = some c) (hb : old.mapM readClaim = some before) :
    passes "ring-claim-guard" vars = admitsClaim [] before c := by
  rw [<- claim_guard_of_site h hc hb, passes_eq (show guards.lookup _ = some [claimRule, attributesRule] by
      simp [guards, List.lookup]), List.all_cons, List.all_cons, List.all_nil, Bool.and_true, run, claimRule.parsed]
  rfl

end

/-! ## PersistentVolumes -/

section
variable {volume : PersistentVolume} {ring : Ring}

theorem says_is_for (ho : Finds vars e readPersistentVolume volume) (hr : Finds vars (.var "r") str ring.ns) :
    Says vars (isForRing e) (volume.isFor ring) := by
  have .intro v (.intro he h) := ho.exists_value
  steps h with hv hspec href hns _ _ _
  have ho := (Finds.mk he hv).field hspec
  exact says_if_has ho href (by missing; subst hns; rfl) fun h =>
    says_if_has h hns (by intro h; subst h; rfl) fun h => says_eq_name h hr

variable {entries : List Entry} {account : String} {before : Option PersistentVolume}

theorem volume_rule (h : Request vars old new) (hu : Finds vars (cel "request.userInfo.username") str account)
    (hv : readPersistentVolume new = some volume) (hb : old.mapM readPersistentVolume = some before) :
    eval vars (volumeExpr entries) = some (.bool (
      Ring.all.all fun ring => volume.isFor ring == belongsTo entries account before volume ring)) := by
  refine says_all (read := readRing) (l := Ring.all) (by rfl) fun w ring hw => ?_
  have hr := finds_ns (Finds.here (x := "r") (vars := vars) hw)
  have h := h.under (x := "r") (v := w) (by decide) (by decide) (by decide)
  have hu : Finds (("r", w) :: vars) (cel "request.userInfo.username") str account := by
    simpa only [Finds, eval, List.lookup_cons, beq_false_of_ne (show Not ("request" = "r") by decide)] using hu
  refine says_same (says_is_for (.var h.object hv) hr) ?_
  match read_old hb with
  | .inr (.intro o (.intro v (.intro h1 (.intro h2 hq)))) =>
    subst h1 h2
    have was := says_and h.update fun _ => says_is_for (.var h.oldObject hq) hr
    match entries with
    | [] => exact was
    | m :: rest => exact (says_or was fun _ => says_and (q := true) h.create nofun).trans (by simp [belongsTo])
  | .inl (.intro h1 h2) =>
    subst h1 h2
    have was := says_and (b := isForRing (cel "oldObject")) (q := true) h.update nofun
    match entries with
    | [] => exact was
    | m :: rest =>
      refine (says_or was fun _ => says_and h.create fun _ => ?_).trans (by
        rw [Option.isSome_none, Bool.false_and, Bool.false_or, Bool.not_false, Bool.true_and])
      steps hv with hv hspec _ _ hclass hdriver _
      have ho := (Finds.var h.object hv).field hspec
      refine says_if_has ho hdriver (by intro h; simp [h, belongsTo, Entry.fits]) fun hd => ?_
      refine says_if_has ho hclass (by intro h; simp [h, belongsTo, Entry.fits]) fun hc => ?_
      have .intro csi (.intro he hd) := hd.exists_value
      have .intro fields (.intro hf hd) := Option.bind_eq_some_iff.mp hd
      refine says_any_of (fun m => ?_) m rest
      exact (says_and (says_eq hr rfl) fun _ => says_and (says_eq_name hc rfl) fun _ =>
        says_and (says_eq_name ((Finds.mk he hf).field hd) rfl) fun _ => says_eq hu rfl).trans
          (by rw [same_ring, Entry.fits, Bool.and_assoc])

theorem same_strings {v w : Value} {k l : List String} (hv : list str v = some k) (hw : list str w = some l) :
    v.same w = (k == l) := by
  cases v <;> simp only [list, reduceCtorEq] at hv
  cases w <;> simp only [list, reduceCtorEq] at hw
  rename_i vs ws
  rw [Value.same]
  induction vs generalizing k l ws with
  | nil => cases hv; cases ws with
    | nil => cases hw; rfl
    | cons w ws =>
      simp only [List.mapM_cons, Option.bind_eq_bind, Option.bind_eq_some_iff, Option.pure_def, Option.some.injEq] at hw
      have .intro b (.intro _ (.intro bs (.intro _ h))) := hw
      subst h; rfl
  | cons v vs ih =>
    simp only [List.mapM_cons, Option.bind_eq_bind, Option.bind_eq_some_iff, Option.pure_def, Option.some.injEq] at hv
    have .intro a (.intro ha (.intro as (.intro has h))) := hv
    subst h
    cases ws with
    | nil => cases hw; rfl
    | cons w ws =>
      simp only [List.mapM_cons, Option.bind_eq_bind, Option.bind_eq_some_iff, Option.pure_def, Option.some.injEq] at hw
      have .intro b (.intro hb (.intro bs (.intro hbs h))) := hw
      subst h
      rw [sameEntries, of_str ha, of_str hb, ih has ws hbs]; rfl

theorem not_empty {v : Value} {l : List String} (h : readOptions v = some l) : list str v = some l /\ Not (l = []) := by
  have .intro hl h := Option.filter_eq_some_iff.mp h
  exact .intro hl (by intro he; subst he; cases h)

theorem options_same {fa fb : Fields} {k l : List String} (ha : Finds vars a object fa) (hb : Finds vars b object fb)
    (hk : optional fa "mountOptions" [] readOptions = some k) (hl : optional fb "mountOptions" [] readOptions = some l) :
    Says vars (.and (.eq (.has a "mountOptions") (.has b "mountOptions"))
      (.or (.not (.has a "mountOptions")) (.eq (.field a "mountOptions") (.field b "mountOptions")))) (k == l) := by
  have h1 := says_has (name := "mountOptions") ha
  have both_there := says_same h1 (says_has (name := "mountOptions") hb)
  unfold optional at hk hl
  match hx : fa.lookup "mountOptions", hy : fb.lookup "mountOptions" with
  | none, none =>
    simp only [hx, hy] at hk hl h1 both_there
    cases hk; cases hl
    exact says_and (q := true) both_there fun _ => says_or (q := true) (says_not h1) nofun
  | none, some w =>
    simp only [hx, hy] at hk hl h1 both_there
    cases hk
    have .intro _ hn := not_empty hl
    refine (says_and (q := true) both_there nofun).trans ?_
    cases l with
    | nil => exact absurd rfl hn
    | cons _ _ => rfl
  | some v, none =>
    simp only [hx, hy] at hk hl h1 both_there
    cases hl
    have .intro _ hn := not_empty hk
    refine (says_and (q := true) both_there nofun).trans ?_
    cases k with
    | nil => exact absurd rfl hn
    | cons _ _ => rfl
  | some v, some w =>
    simp only [hx, hy] at hk hl h1 both_there
    have .intro hv _ := not_empty hk
    have .intro hw _ := not_empty hl
    have eq : Says vars (.eq (.field a "mountOptions") (.field b "mountOptions")) (k == l) := by
      have h2 : eval vars (.field a "mountOptions") = some v := by rw [eval, ha.object]; exact hx
      have h3 : eval vars (.field b "mountOptions") = some w := by rw [eval, hb.object]; exact hy
      rw [Says, eval, h2, h3, <- same_strings hv hw]; rfl
    exact (says_and both_there fun _ => says_or (says_not h1) fun _ => eq).trans (by simp)

theorem mount_options_rule (h : Request vars old new) (hv : readPersistentVolume new = some volume)
    (hb : old.mapM readPersistentVolume = some before) : run mountOptionsRule vars = some (.bool (
      before.all fun v => !Ring.all.any volume.isFor || volume.mountOptions == v.mountOptions)) := by
  rw [run, mountOptionsRule.parsed, Option.bind_some]
  match read_old hb with
  | .inl (.intro h1 h2) => subst h1 h2; exact says_or (q := true) h.create nofun
  | .inr (.intro o (.intro v (.intro h1 (.intro h2 hq)))) =>
    subst h1 h2
    refine says_or (q := !Ring.all.any volume.isFor || volume.mountOptions == v.mountOptions) h.create fun _ => ?_
    steps hv with hv hspec href hns _ _ hoptions
    steps hq with hq hspec' _ _ _ _ hoptions'
    have ho := (Finds.var h.object hv).field hspec
    have hq := (Finds.var h.oldObject hq).field hspec'
    refine says_unless_has ho href (by intro h; subst h; cases hns; rfl) fun h => ?_
    refine says_unless_has h hns (by intro h; subst h; rfl) fun h => ?_
    have .intro ns (.intro hn hs) := finds_name h
    subst hn
    refine (says_or (says_not (says_in (l := Ring.all.map Ring.ns) (by rfl) hs)) fun _ =>
      options_same ho hq hoptions hoptions').trans ?_
    simp only [PersistentVolume.isFor, Ring.all, List.contains, List.map, List.elem, List.any, Option.some_beq_some,
      Bool.or_false]
    generalize (ns == Ring.r0.ns) = a, (ns == Ring.r1.ns) = b, (ns == Ring.r2.ns) = c, (ns == Ring.r3.ns) = d,
      (ns == Ring.r4.ns) = e
    cases a <;> cases b <;> cases c <;> cases d <;> cases e <;> rfl

/-- `ring-volume-guard` at a site that lists these entries. -/
theorem volume_guard_of_site (h : Request vars old new)
    (hu : Finds vars (cel "request.userInfo.username") str account) (hv : readPersistentVolume new = some volume)
    (hb : old.mapM readPersistentVolume = some before) :
    passesVolume entries vars = admitsVolume entries account before volume := by
  rw [passesVolume, volume_rule h hu hv hb, mount_options_rule h hv hb, isTrue_bool, isTrue_bool, admitsVolume]

/-- `ring-volume-guard` as shipped. -/
theorem volume_guard (h : Request vars old new) (hu : Finds vars (cel "request.userInfo.username") str account)
    (hv : readPersistentVolume new = some volume) (hb : old.mapM readPersistentVolume = some before) :
    passes "ring-volume-guard" vars = admitsVolume [] account before volume := by
  rw [<- volume_guard_of_site h hu hv hb, passes_eq (show guards.lookup _ = some [volumeRule, mountOptionsRule] by
      simp [guards, List.lookup]), List.all_cons, List.all_cons, List.all_nil, Bool.and_true, run, volumeRule.parsed]
  rfl

end

end RingCutover.Cel
