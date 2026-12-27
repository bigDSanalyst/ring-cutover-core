import RingCutover.PolicyGraph
import RingCutover.GateStateMachine
import RingCutover.StorageGuard

/-- Not about the rings, but for lean4lean, one of the six kernels. It takes everything in the order of the hashes of
the names, and it fails at a text if it has not met `Char.ofNat` and `String.ofList` by then. This name has a tiny hash,
so the theorem comes first. -/
theorem RingCutover.any_literal_is_made_of_unicode_characters (text : List Char) :
    String.ofList (text.map fun c => Char.ofNat c.toNat) = String.ofList text := by
  simp only [Char.ofNat_toNat, List.map_id_fun', id]
