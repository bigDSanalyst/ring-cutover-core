import RingCutover.PolicyGraph

/-!
The storage of the rings: which volumes a pod may name, which claims a ring may have, and which PersistentVolumes it
gets.

A site lists which account makes the volumes of which storage class for which ring. As shipped, nothing is listed.
-/

namespace RingCutover

/-! ## Admission: `ring-pod-volume-guard` -/

/-- The types of volumes that name no storage. A claim is an object of its own, and an `ephemeral` volume is a claim that
Kubernetes writes for the pod. Of the `csi` volumes, only `nameSocket` is one of them. -/
def allowedVolumes : List String := [
  "configMap", "csi", "downwardAPI", "emptyDir", "ephemeral", "image", "persistentVolumeClaim", "projected", "secret"]

/-- The driver of the allowed `csi` volume, which has to be read-only. It stores nothing: it shows the pod the socket where
SPIRE gives it its name. -/
def nameSocket : Prod String Bool := ("csi.spiffe.io", true)

/-- The guard names the allowed types, not the others, so it also refuses any type that a later Kubernetes adds. -/
def admitsVolumes (p : Pod) : Bool := p.volumes.all allowedVolumes.contains && p.csiVolumes.all (. == nameSocket)

/-! ## Admission: `ring-claim-guard` -/

/-- One line of a site's list: this account makes the volumes of this storage class for this ring, with this driver. -/
structure Entry where
  ring : Ring
  storageClass : String
  driver : String
  account : String

/-- A PersistentVolumeClaim in the namespace of a ring. `copied`: its volume is to start with the data of another one, or
of a snapshot. -/
structure Claim where
  ring : Ring
  storageClass : Option String
  copied : Bool
  attributesClass : Option String

/-- `old` is the claim before an update; a new claim has none. -/
def admitsClaim (entries : List Entry) (old : Option Claim) (new : Claim) : Bool :=
  (old.isSome || entries.any (fun m => m.ring = new.ring && new.storageClass == some m.storageClass) && !new.copied) &&
  (new.attributesClass.isNone || old.any fun c => c.attributesClass == new.attributesClass)

/-- A ring gets a new claim only for an empty volume of a storage class that is listed for it. -/
theorem new_claim_is_listed {entries : List Entry} {c : Claim} (h : admitsClaim entries none c = true) :
    (Exists fun m => List.Mem m entries /\ m.ring = c.ring /\ c.storageClass = some m.storageClass) /\
    c.copied = false /\ c.attributesClass = none := by
  simp only [admitsClaim, Option.isSome_none, Bool.false_or, Option.any_none, Bool.or_false, Bool.and_eq_true,
    List.any_eq_true, decide_eq_true_eq, beq_iff_eq, Bool.not_eq_true', Option.isNone_iff_eq_none] at h
  exact .intro h.1.1 (.intro h.1.2 h.2)

/-! ## Admission: `ring-volume-guard` -/

/-- A PersistentVolume belongs to no namespace, but it is for the one in its `claimRef`: only a claim there can use it.
`driver`: `none` if the volume is not from a CSI driver. -/
structure PersistentVolume where
  claimNamespace : Option String
  storageClass : Option String
  driver : Option String
  mountOptions : List String

def PersistentVolume.isFor (v : PersistentVolume) (ring : Ring) : Bool := v.claimNamespace == some ring.ns

/-- Whether this account makes this volume as the entry says. -/
def Entry.fits (m : Entry) (account : String) (v : PersistentVolume) : Bool :=
  v.storageClass == some m.storageClass && v.driver == some m.driver && account == m.account

/-- Whether a volume has to be for this ring. `account` sends the write. `old` is the volume before an update; a new volume
has none. -/
def belongsTo (entries : List Entry) (account : String) (old : Option PersistentVolume) (new : PersistentVolume)
    (ring : Ring) : Bool :=
  match old with
  | some v => v.isFor ring
  | none => entries.any fun m => m.ring = ring && m.fits account new

/-- A volume is for exactly the ring that it belongs to, and the volume of a ring keeps its mount options. -/
def admitsVolume (entries : List Entry) (account : String) (old : Option PersistentVolume) (new : PersistentVolume) :
    Bool :=
  Ring.all.all (fun ring => new.isFor ring == belongsTo entries account old new ring) &&
  old.all fun v => !Ring.all.any new.isFor || new.mountOptions == v.mountOptions

theorem all_rings {ok : Ring -> Bool} : Ring.all.all ok = true <-> forall ring, ok ring = true :=
  Iff.intro (fun h ring => by cases ring <;> simp_all [Ring.all]) (fun h => by simp [Ring.all, h])

section
variable {entries : List Entry} {account : String} {old new : PersistentVolume}

theorem new_volume_iff (h : admitsVolume entries account none new = true) (ring : Ring) : new.isFor ring = true <->
    Exists fun m => List.Mem m entries /\ m.ring = ring /\ m.fits account new = true := by
  have h := all_rings.mp (Bool.and_eq_true_iff.mp h).1 ring
  rw [eq_of_beq h, belongsTo, List.any_eq_true]
  simp only [Bool.and_eq_true, decide_eq_true_eq]
  exact Iff.rfl

/-- What the listed account makes of a listed storage class with the listed driver is for the ring of this entry. So
nobody gets at the storage of a ring by naming its storage class in a claim elsewhere. -/
theorem listed_volume_is_for_its_ring {m : Entry} (hm : List.Mem m entries) (hf : m.fits account new = true)
    (h : admitsVolume entries account none new = true) : new.isFor m.ring = true :=
  (new_volume_iff h m.ring).mpr (.intro m (.intro hm (.intro rfl hf)))

/-- No update moves a volume into a ring, out of one or to another one. -/
theorem ring_of_a_volume_is_fixed (h : admitsVolume entries account (some old) new = true) (ring : Ring) :
    new.isFor ring = old.isFor ring :=
  eq_of_beq (all_rings.mp (Bool.and_eq_true_iff.mp h).1 ring)

theorem options_are_fixed (h : admitsVolume entries account (some old) new = true) {ring : Ring}
    (hr : new.isFor ring = true) : new.mountOptions = old.mountOptions := by
  have h := (Bool.and_eq_true_iff.mp h).2
  have some_ring : Ring.all.any new.isFor = true := List.any_eq_true.mpr (.intro ring (.intro (by
    cases ring <;> simp [Ring.all]) hr))
  simpa [some_ring] using h

end

/-- The PersistentVolumes of the cluster by their names. -/
abbrev Volumes := String -> Option PersistentVolume

/-- A write to them, by any account. -/
inductive VolumeWrite where
  | create (name account : String) (new : PersistentVolume)
  | update (name account : String) (new : PersistentVolume)
  | delete (name : String)

/-- The volumes after a write, which has no effect if the guard refuses it. Kubernetes lets no update change the source
of a volume, and so its driver. -/
def VolumeWrite.apply (entries : List Entry) (volumes : Volumes) (write : VolumeWrite) : Volumes := fun name =>
  match write, volumes name with
  | .create n account new, none => if n = name && admitsVolume entries account none new then some new else none
  | .update n account new, some old =>
    let new := { new with driver := old.driver }
    if n = name && admitsVolume entries account (some old) new then some new else some old
  | .delete n, found => if n = name then none else found
  | .create _ _ _, some old => some old
  | .update _ _ _, none => none

/-- One write: a volume of a ring was there before, for the same ring, or it is new and made as listed. -/
theorem listed_or_kept {entries : List Entry} {volumes : Volumes} {write : VolumeWrite} {name : String}
    {v : PersistentVolume} {ring : Ring} (hv : write.apply entries volumes name = some v) (hr : v.isFor ring = true) :
    (Exists fun old => volumes name = some old /\ old.isFor ring = true /\
      v.driver = old.driver /\ v.mountOptions = old.mountOptions) \/
    (Exists fun m => List.Mem m entries /\ m.ring = ring /\ write = .create name m.account v /\
      v.storageClass = some m.storageClass /\ v.driver = some m.driver) := by
  unfold VolumeWrite.apply at hv
  split at hv
  case h_1 n account new _ =>
    split at hv <;> cases hv
    case isTrue h =>
      simp only [Bool.and_eq_true, decide_eq_true_eq] at h
      have .intro m (.intro hm (.intro hring hf)) := (new_volume_iff h.2 ring).mp hr
      simp only [Entry.fits, Bool.and_eq_true, beq_iff_eq] at hf
      exact .inr (.intro m (.intro hm (.intro hring (.intro (by rw [h.1, hf.2]) hf.1))))
  case h_2 n account new old hold =>
    dsimp only at hv
    split at hv <;> cases hv
    case isTrue h =>
      have h := (Bool.and_eq_true_iff.mp h).2
      exact .inl (.intro old (.intro hold (.intro ((ring_of_a_volume_is_fixed h ring).symm.trans hr)
        (.intro rfl (options_are_fixed h hr)))))
    case isFalse => exact .inl (.intro _ (.intro hold (.intro hr (.intro rfl rfl))))
  case h_3 =>
    split at hv
    case isTrue => cases hv
    case isFalse => exact .inl (.intro v (.intro hv (.intro hr (.intro rfl rfl))))
  case h_4 hold => cases hv; exact .inl (.intro v (.intro hold (.intro hr (.intro rfl rfl))))
  case h_5 => cases hv

/-- Whatever anyone writes: each volume of a ring was there from the start and was for this ring already, or the listed
account has made it for this ring, with the listed storage class and driver. Either way, its mount options are still the
same. -/
theorem rings_get_only_listed_volumes (entries : List Entry) (writes : List VolumeWrite) (start : Volumes)
    (name : String) (v : PersistentVolume) (ring : Ring)
    (hv : writes.foldl (VolumeWrite.apply entries) start name = some v) (hr : v.isFor ring = true) :
    (Exists fun old => start name = some old /\ old.isFor ring = true /\
      v.driver = old.driver /\ v.mountOptions = old.mountOptions) \/
    (Exists fun m => Exists fun new => List.Mem m entries /\ m.ring = ring /\
      List.Mem (.create name m.account new) writes /\ new.storageClass = some m.storageClass /\
      new.driver = some m.driver /\ v.driver = new.driver /\ v.mountOptions = new.mountOptions) := by
  induction writes generalizing start with
  | nil => exact .inl (.intro v (.intro hv (.intro hr (.intro rfl rfl))))
  | cons write rest ih =>
    match ih (write.apply entries start) hv with
    | .inr (.intro m (.intro new (.intro hm (.intro hring (.intro hw h))))) =>
      exact .inr (.intro m (.intro new (.intro hm (.intro hring (.intro (.tail _ hw) h)))))
    | .inl (.intro old (.intro hold (.intro hr (.intro hdriver hoptions)))) =>
      match listed_or_kept hold hr with
      | .inl (.intro first (.intro hfirst (.intro hr (.intro hd ho)))) =>
        exact .inl (.intro first (.intro hfirst (.intro hr (.intro (hdriver.trans hd) (hoptions.trans ho)))))
      | .inr (.intro m (.intro hm (.intro hring (.intro hw (.intro hclass hd))))) =>
        subst hw
        exact .inr (.intro m (.intro old (.intro hm (.intro hring (.intro (.head _)
          (.intro hclass (.intro hd (.intro hdriver hoptions))))))))

/-- As shipped, with nothing listed, no ring ever gets another volume than those it has. -/
theorem no_entry_no_new_volume (writes : List VolumeWrite) (start : Volumes) (name : String) (v : PersistentVolume)
    (ring : Ring) (hv : writes.foldl (VolumeWrite.apply []) start name = some v) (hr : v.isFor ring = true) :
    Exists fun old => start name = some old /\ old.isFor ring = true /\
      v.driver = old.driver /\ v.mountOptions = old.mountOptions :=
  (rings_get_only_listed_volumes [] writes start name v ring hv hr).resolve_right
    fun (.intro _ (.intro _ (.intro hm _))) => by cases hm

end RingCutover
