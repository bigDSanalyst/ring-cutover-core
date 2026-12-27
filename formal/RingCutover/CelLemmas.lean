import RingCutover.Rules

/-!
What the definitions in `Cel.lean` come to in the cases that the guard needs.
-/

namespace RingCutover.Cel

/-! ## Regular expressions -/

/-- A match of `r` at the beginning of `text` can leave `rest` over. -/
def Leaves (r : Regex) (n : Nat) (text rest : List Char) : Prop := Membership.mem (r.run n text) rest

namespace Leaves

variable {a b : Regex} {ok : Char -> Bool} {n : Nat} {text rest : List Char}

theorem seq : Leaves (.seq a b) n text rest <-> Exists fun mid => Leaves a n text mid /\ Leaves b n mid rest :=
  List.mem_flatMap

theorem alt : Leaves (.alt a b) n text rest <-> Leaves a n text rest \/ Leaves b n text rest := List.mem_append

theorem empty : Leaves .empty n text rest <-> rest = text := List.mem_singleton

theorem start : Leaves .start n text rest <-> rest = text /\ text.length = n := by
  by_cases h : text.length = n <;> simp [Leaves, Regex.run, h]

theorem stop : Leaves .stop n text rest <-> rest = text /\ text = [] := by
  by_cases h : text = [] <;> simp [Leaves, Regex.run, h]

theorem char : Leaves (.char ok) n text rest <-> Exists fun c => text = c :: rest /\ ok c = true := by
  cases text with
  | nil => simp [Leaves, Regex.run]
  | cons c text => by_cases h : ok c = true <;> simp [Leaves, Regex.run, h, and_assoc, @eq_comm _ rest]

theorem times {count : Nat} : Leaves (Cel.times (.char ok) count) n text rest <->
    Exists fun u => text = u ++ rest /\ u.length = count /\ u.all ok = true := by
  induction count generalizing text with
  | zero =>
    simp only [Cel.times, empty, List.length_eq_zero_iff]
    exact .intro (fun h => .intro [] (by simp [h])) fun (.intro u h) => by simp_all
  | succ count ih =>
    simp only [Cel.times, seq, char, ih]
    constructor
    . intro (.intro _ (.intro (.intro c (.intro h hc)) (.intro u (.intro hu h2))))
      exact .intro (c :: u) (by simp_all)
    . intro (.intro u (.intro h h2))
      cases u with
      | nil => cases h2.1
      | cons c u => exact .intro (u ++ rest) (.intro (.intro c (by simp_all)) (.intro u (by simp_all)))

theorem before_stop : Leaves (.seq a (.seq .stop .empty)) n text rest <-> rest = [] /\ Leaves a n text [] := by
  simp only [seq, stop, empty]
  exact .intro (fun (.intro _ (.intro h (.intro _ (.intro (.intro h1 h2) h3)))) => by simp_all) fun (.intro h1 h2) =>
    .intro [] (.intro h2 (.intro [] (.intro (.intro rfl rfl) h1)))

/-- A word, letter by letter, and then `b`. -/
theorem word {same : Char -> Char -> Bool} {w : List Char} :
    Leaves (w.foldr (fun c r => .seq (.char (same c)) r) b) n text rest <->
      Exists fun u => Exists fun mid => text = u ++ mid /\ w.isEqv u same = true /\ Leaves b n mid rest := by
  induction w generalizing text with
  | nil =>
    refine .intro (fun h => .intro [] (.intro text (.intro rfl (.intro rfl h)))) fun h => ?_
    have .intro u (.intro mid (.intro h (.intro hu hb))) := h
    cases u with
    | nil => rw [h]; exact hb
    | cons => cases hu
  | cons c w ih =>
    simp only [List.foldr_cons, seq, char, ih]
    constructor
    . intro (.intro _ (.intro (.intro d (.intro h hd)) (.intro u (.intro mid (.intro hu (.intro hw hb))))))
      exact .intro (d :: u) (.intro mid (.intro (by simp [h, hu]) (.intro (by simp [List.isEqv, hd, hw]) hb)))
    . intro (.intro u (.intro mid (.intro h (.intro hw hb))))
      cases u with
      | nil => cases hw
      | cons d u =>
        simp only [List.isEqv, Bool.and_eq_true] at hw
        exact .intro (u ++ mid) (.intro (.intro d (.intro h hw.1))
          (.intro u (.intro mid (.intro rfl (.intro hw.2 hb)))))

end Leaves

theorem search_iff {r : Regex} {n : Nat} {text : List Char} : r.search n text = true <->
    Exists fun before => Exists fun rest => text = before ++ rest /\ Exists fun left => Leaves r n rest left := by
  have found (rest : List Char) : (r.run n rest != []) = true <-> Exists fun left => Leaves r n rest left := by
    cases h : r.run n rest <;> simp [Leaves, h]
  induction text with
  | nil => simp [Regex.search, found, and_assoc]
  | cons c text ih =>
    rw [Regex.search, Bool.or_eq_true, found]
    refine (or_congr Iff.rfl ih).trans (.intro ?_ ?_)
    . intro
      | .inl h => exact .intro [] (.intro _ (.intro rfl h))
      | .inr (.intro before (.intro rest (.intro h hr))) =>
        exact .intro (c :: before) (.intro rest (.intro (by simp [h]) hr))
    . intro (.intro before (.intro rest (.intro h hr)))
      cases before with
      | nil => exact .inl (by simp_all)
      | cons b before => exact .inr (.intro before (.intro rest (by simp_all)))

theorem digit_class (c : Char) : ((decide ('0' <= c) && decide (c <= '9') ||
    (decide ('a' <= c) && decide (c <= 'f') || false)) != false) = isHexDigit c := by
  simp [isHexDigit, Char.isDigit, Char.le_def]

theorem search_start {r : Regex} {text : List Char} : (Regex.seq .start r).search text.length text = true <->
    Exists fun left => Leaves r text.length text left := by
  simp only [search_iff, Leaves.seq, Leaves.start]
  constructor
  . intro (.intro before (.intro rest (.intro h (.intro left (.intro _ (.intro (.intro h1 h2) hr))))))
    have : before = [] := by
      have := congrArg List.length h
      rw [List.length_append] at this
      exact List.length_eq_zero_iff.mp (by omega)
    subst this h1
    exact .intro left (by simpa [h] using hr)
  . intro (.intro left h)
    exact .intro [] (.intro text (.intro rfl (.intro left (.intro text (.intro (.intro rfl rfl) h)))))

theorem pinned_iff (image : String) : pinned image = true <-> Exists fun before => Exists fun hex =>
    image.toList = before ++ ("@sha256:".toList ++ hex) /\ hex.length = 64 /\ hex.all isHexDigit = true := by
  have start : "@sha256:".toList.length = 8 := by decide
  have hp : pinned image = ("@sha256:".toList.isSuffixOf (image.toList.take (image.toList.length - 64)) &&
      (image.toList.drop (image.toList.length - 64)).all isHexDigit) := by
    rw [pinned, digest]
    split <;> simp_all
  rw [hp, Bool.and_eq_true, List.isSuffixOf_iff_suffix]
  generalize "@sha256:".toList = algorithm at *
  generalize image.toList = text at *
  constructor
  . intro (.intro (.intro before h) ok)
    refine .intro before (.intro _ (.intro (by rw [<- List.append_assoc, h, List.take_append_drop]) (.intro ?_ ok)))
    have := congrArg List.length h
    simp only [List.length_append, List.length_take, start] at this
    rw [List.length_drop]
    omega
  . intro (.intro before (.intro hex (.intro h (.intro hl ok))))
    subst h
    have : (before ++ (algorithm ++ hex)).length - 64 = (before ++ algorithm).length := by
      simp only [List.length_append]; omega
    rw [this, <- List.append_assoc, List.take_left, List.drop_left]
    exact .intro (.intro before rfl) ok

theorem isEqv_beq {w u : List Char} : w.isEqv u (fun c d => d == c) = true <-> u = w := by
  induction w generalizing u with
  | nil => cases u <;> simp [List.isEqv]
  | cons c w ih => cases u <;> simp [List.isEqv, ih]

theorem digest_at_the_end (image : String) : matchesPattern image "@sha256:[0-9a-f]{64}$" = some (pinned image) := by
  have hr : readPattern "@sha256:[0-9a-f]{64}$".toList = some (
      "@sha256:".toList.foldr (fun c r => .seq (.char (. == c)) r) (.seq (times (.char fun c =>
        (decide ('0' <= c) && decide (c <= '9') || (decide ('a' <= c) && decide (c <= 'f') || false)) != false) 64)
      (.seq .stop .empty))) := by
    repeat rw [String.toList_ofList]
    rfl
  rw [matchesPattern, hr]
  refine congrArg some (Bool.eq_iff_iff.mpr ?_)
  simp only [digit_class, search_iff, Leaves.word (same := fun c d => d == c), isEqv_beq, Leaves.seq, Leaves.times,
    Leaves.stop, Leaves.empty, pinned_iff]
  generalize "@sha256:".toList = algorithm
  constructor
  . grind
  . intro (.intro before (.intro hex (.intro h ok)))
    exact .intro before (.intro _ (.intro h (.intro [] (.intro algorithm (.intro hex (.intro rfl (.intro rfl
      (.intro [] (.intro (.intro hex (.intro (by simp) ok)) (.intro [] (.intro (.intro rfl rfl) rfl)))))))))))

/-! ### Capability names -/

theorem letter_class (c : Char) : ((decide ('A' <= c) && decide (c <= 'Z') ||
    (decide ('a' <= c) && decide (c <= 'z') || (c == '_' || false))) != true) = !isCapChar c := by
  simp [isCapChar, Char.isAlpha, Char.isUpper, Char.isLower, Char.le_def, Bool.or_assoc]

theorem no_other_character (name : String) :
    matchesPattern name "[^A-Za-z_]" = some (!name.toList.all isCapChar) := by
  have hr : readPattern "[^A-Za-z_]".toList = some (.seq (.char fun c => (decide ('A' <= c) && decide (c <= 'Z') ||
      (decide ('a' <= c) && decide (c <= 'z') || (c == '_' || false))) != true) .empty) := by
    rw [String.toList_ofList]
    rfl
  rw [matchesPattern, hr]
  refine congrArg some (Bool.eq_iff_iff.mpr ?_)
  simp only [letter_class, search_iff, Leaves.seq, Leaves.char, Leaves.empty, List.not_all_eq_any_not, List.any_eq_true]
  constructor
  . intro (.intro before (.intro _ (.intro h (.intro _ (.intro _ (.intro (.intro c (.intro h2 ok)) _))))))
    exact .intro c (.intro (by simp [h, h2]) ok)
  . intro (.intro c (.intro hc ok))
    have .intro before (.intro rest h) := List.append_of_mem hc
    exact .intro before (.intro _ (.intro h (.intro rest (.intro rest (.intro (.intro c (.intro rfl ok)) rfl)))))

/-- In a text of letters. -/
theorem isEqv_sameLetter {w u : List Char} (hw : (w.all fun c => c.toUpper == c) = true) (hu : u.all isCapChar = true) :
    w.isEqv u sameLetter = true <-> u.map Char.toUpper = w := by
  have same (a b : Char) (ha : a.toUpper = a) (hb : isCapChar b = true) : sameLetter a b = (b.toUpper == a) := by
    have h1 : (b == '\u017f') = false := beq_false_of_ne fun h => by subst h; exact absurd hb (by decide)
    have h2 : (b == '\u212a') = false := beq_false_of_ne fun h => by subst h; exact absurd hb (by decide)
    simp [sameLetter, ha, h1, h2, Bool.beq_comm]
  induction w generalizing u with
  | nil => cases u <;> simp [List.isEqv]
  | cons c w ih => cases u <;> simp_all [List.isEqv]

theorem blocked_in_any_spelling (name : String) (h : name.toList.all isCapChar = true) :
    matchesPattern name "(?i)^(CAP_)?(ALL|SYS_ADMIN|NET_ADMIN|SYS_PTRACE)$" =
      some (blockedCaps.any (means (name.toList.map Char.toUpper))) := by
  let word (w : String) : Regex := w.toList.foldr (fun c r => .seq (.char (sameLetter c)) r) .empty
  have hr : readPattern "(?i)^(CAP_)?(ALL|SYS_ADMIN|NET_ADMIN|SYS_PTRACE)$".toList = some (
      .seq .start (.seq (.alt (word "CAP_") .empty) (.seq
        (.alt (word "ALL") (.alt (word "SYS_ADMIN") (.alt (word "NET_ADMIN") (word "SYS_PTRACE"))))
      (.seq .stop .empty)))) := by
    simp only [word]
    repeat rw [String.toList_ofList]
    rfl
  rw [matchesPattern, hr]
  refine congrArg some (Bool.eq_iff_iff.mpr ?_)
  rw [search_start]
  generalize name.toList = text at h
  generalize text.length = n
  have whole {t : List Char} (ht : t.all isCapChar = true) (w : String)
      (hw : (w.toList.all fun c => c.toUpper == c) = true) :
      Leaves (word w) n t [] <-> t.map Char.toUpper = w.toList := by
    simp only [word, Leaves.word, Leaves.empty]
    constructor
    . intro (.intro u (.intro _ (.intro h1 (.intro h2 h3))))
      subst h3
      rw [List.append_nil] at h1
      subst h1
      exact (isEqv_sameLetter hw ht).mp h2
    . intro h
      exact .intro t (.intro [] (.intro (List.append_nil t).symm (.intro ((isEqv_sameLetter hw ht).mpr h) rfl)))
  have four {t left : List Char} (ht : t.all isCapChar = true) :
      Leaves (.seq (.alt (word "ALL") (.alt (word "SYS_ADMIN") (.alt (word "NET_ADMIN") (word "SYS_PTRACE"))))
        (.seq .stop .empty)) n t left <->
      left = [] /\ Exists fun cap => Membership.mem blockedCaps cap /\ t.map Char.toUpper = cap.toList := by
    rw [Leaves.before_stop, Leaves.alt, Leaves.alt, Leaves.alt, whole ht _ (by decide), whole ht _ (by decide),
      whole ht _ (by decide), whole ht _ (by decide)]
    simp [blockedCaps]
  generalize Regex.seq (.alt (word "ALL") _) _ = rest at four |-
  simp only [Leaves.seq, Leaves.alt, Leaves.empty, List.any_eq_true, means, Bool.or_eq_true, beq_iff_eq]
  constructor
  . intro (.intro _ (.intro _ (.intro hp hs)))
    rcases hp with hp | hp
    . have .intro u (.intro _ (.intro h1 (.intro h2 h3))) := Leaves.word.mp hp
      cases Leaves.empty.mp h3
      subst h1
      simp only [List.all_append, Bool.and_eq_true] at h
      have .intro _ (.intro cap (.intro hc hs)) := (four h.2).mp hs
      exact .intro cap (.intro hc (.inr (by rw [List.map_append, hs, (isEqv_sameLetter (by decide) h.1).mp h2])))
    . subst hp
      have .intro _ (.intro cap (.intro hc hs)) := (four h).mp hs
      exact .intro cap (.intro hc (.inl hs))
  . intro (.intro cap (.intro hc hs))
    rcases hs with hs | hs
    . exact .intro [] (.intro text (.intro (.inr rfl) ((four h).mpr (.intro rfl (.intro cap (.intro hc hs))))))
    . have .intro u (.intro v (.intro h1 (.intro hu hv))) := List.map_eq_append_iff.mp hs
      subst h1
      simp only [List.all_append, Bool.and_eq_true] at h
      exact .intro [] (.intro v (.intro (.inl (Leaves.word.mpr (.intro u (.intro v (.intro rfl (.intro
        ((isEqv_sameLetter (by decide) h.1).mpr hu) (Leaves.empty.mpr rfl)))))))
        ((four h.2).mpr (.intro rfl (.intro cap (.intro hc hv))))))

/-! ## Expressions -/

variable {A : Type} {vars fields : Fields} {e key a b r : Expr} {name x : String} {v : Value} {p q : Bool}
  {read : Value -> Option A} {default value : A} {l : List A} {ok : A -> Bool}

/-- The value of `e` is `b`. -/
abbrev Says (vars : Fields) (e : Expr) (b : Bool) : Prop := eval vars e = some (.bool b)

/-- What `read` makes of the value of `e` is `value`. -/
abbrev Finds (vars : Fields) (e : Expr) (read : Value -> Option A) (value : A) : Prop :=
  (eval vars e).bind read = some value

/-- `a || b` -/
abbrev Expr.or (a b : Expr) : Expr := .not (.and (.not a) (.not b))

theorem of_bool (h : bool v = some p) : v = .bool p := by cases v <;> simp_all [bool]
theorem of_int {n : Int} (h : int v = some n) : v = .int n := by cases v <;> simp_all [int]
theorem of_str {s : String} (h : str v = some s) : v = .str s := by cases v <;> simp_all [str]
theorem of_object (h : object v = some fields) : v = .map fields := by cases v <;> simp_all [object]

namespace Finds

theorem mk (h : eval vars e = some v) (hr : read v = some value) : Finds vars e read value := by
  rw [Finds, h]; exact hr

theorem exists_value (h : Finds vars e read value) : Exists fun v => eval vars e = some v /\ read v = some value :=
  Option.bind_eq_some_iff.mp h

theorem bool (h : Finds vars e bool p) : Says vars e p := by
  have .intro _ (.intro h hr) := h.exists_value
  rw [Says, h, of_bool hr]

theorem int {n : Int} (h : Finds vars e int n) : eval vars e = some (.int n) := by
  have .intro _ (.intro h hr) := h.exists_value
  rw [h, of_int hr]

theorem str {s : String} (h : Finds vars e str s) : eval vars e = some (.str s) := by
  have .intro _ (.intro h hr) := h.exists_value
  rw [h, of_str hr]

theorem object (h : Finds vars e object fields) : eval vars e = some (.map fields) := by
  have .intro _ (.intro h hr) := h.exists_value
  rw [h, of_object hr]

theorem var (h : vars.lookup x = some v) (hr : read v = some value) : Finds vars (.var x) read value :=
  mk (by rw [eval, h]) hr

/-- The variable of a loop. -/
theorem here (hr : read v = some value) : Finds ((x, v) :: vars) (.var x) read value :=
  var (by simp) hr

theorem field (h : Finds vars e Cel.object fields) (hr : required fields name read = some value) :
    Finds vars (.field e name) read value := by
  rw [Finds, eval, h.object]; exact hr

/-- A field that does not have its default. -/
theorem present (h : Finds vars e Cel.object fields) (ho : optional fields name default read = some value)
    (hd : Not (value = default)) : Finds vars (.field e name) read value := by
  refine h.field ?_
  unfold optional at ho
  cases hv : fields.lookup name <;> rw [hv] at ho
  . exact absurd (Option.some.inj ho).symm hd
  . rw [required, hv]; exact ho

theorem index (h : Finds vars e Cel.object fields) (hk : Finds vars key Cel.str name)
    (hr : required fields name read = some value) : Finds vars (.index e key) read value := by
  rw [Finds, eval, hk.str, h.object]; exact hr

end Finds

/-! ### Operators -/

theorem says_not (h : Says vars a p) : Says vars (.not a) (!p) := by rw [Says, eval, h]; rfl

theorem both_bool (p q : Bool) : both (some (.bool p)) (some (.bool q)) = some (.bool (p && q)) := by
  cases p <;> cases q <;> rfl

/-- If `a` is false, then `b` may as well be an error. -/
theorem says_and (ha : Says vars a p) (hb : p = true -> Says vars b q) : Says vars (.and a b) (p && q) := by
  cases p
  . rw [Says, eval, ha]; rfl
  . rw [Says, eval, ha, hb rfl, both_bool]

theorem says_or (ha : Says vars a p) (hb : p = false -> Says vars b q) : Says vars (.or a b) (p || q) := by
  simpa using says_not (says_and (says_not ha) fun h => says_not (hb (by simpa using h)))

theorem eval_and_assoc {c : Expr} : eval vars (.and a (.and b c)) = eval vars (.and (.and a b) c) := by
  simp only [eval]
  generalize eval vars a = a, eval vars b = b, eval vars c = c
  rcases a with _ | (_ | (_ | _) | _ | _ | _ | _) <;> rcases b with _ | (_ | (_ | _) | _ | _ | _ | _) <;>
    rcases c with _ | (_ | (_ | _) | _ | _ | _ | _) <;> rfl

theorem says_eq {s t : String} (ha : Finds vars a str s) (hb : Finds vars b str t) : Says vars (.eq a b) (s == t) := by
  rw [Says, eval, ha.str, hb.str]; rfl

theorem says_eq_bool (h : Finds vars e bool p) : Says vars (.eq e (.bool q)) (p == q) := by
  rw [Says, eval, h.bool, eval]; rfl

theorem says_eq_int {n : Int} {m : Nat} (h : Finds vars e int n) : Says vars (.eq e (.int m)) (n == m) := by
  rw [Says, eval, h.int, eval]; rfl

theorem says_search {s pattern : String} (h : Finds vars e str s) (hm : matchesPattern s pattern = some p) :
    Says vars (.search e pattern) p := by
  rw [Says, eval, h.str]; exact congrArg (Option.map Value.bool) hm

theorem says_is_list : eval vars e = some v -> Says vars (.isList e) (v matches .list _) := by
  intro h; rw [Says, eval, h]; rfl

theorem says_cond (h : Says vars e p) (ha : p = true -> Says vars a q) (hb : p = false -> Says vars b q) :
    Says vars (.cond e a b) q := by
  cases p <;> rw [Says, eval, h]
  . exact hb rfl
  . exact ha rfl

/-! ### Fields that may be missing -/

theorem says_has (h : Finds vars e object fields) : Says vars (.has e name) (fields.lookup name).isSome := by
  rw [Says, eval, h.object]; rfl

/-- `has(e.name) && r` -/
theorem says_if_has (h : Finds vars e object fields) (ho : optional fields name default read = some value)
    (hd : value = default -> p = false) (hr : Finds vars (.field e name) read value -> Says vars r p) :
    Says vars (.and (.has e name) r) p := by
  have hh := says_has (name := name) h
  unfold optional at ho
  cases hv : fields.lookup name <;> rw [hv] at ho hh
  . rw [hd (Option.some.inj ho).symm]; exact says_and (q := true) hh fun h => by cases h
  . exact says_and hh fun _ => hr (h.field (by rw [required, hv]; exact ho))

/-- `!has(e.name) || r` -/
theorem says_unless_has (h : Finds vars e object fields) (ho : optional fields name default read = some value)
    (hd : value = default -> p = true) (hr : Finds vars (.field e name) read value -> Says vars r p) :
    Says vars (.or (.not (.has e name)) r) p := by
  have hh := says_has (name := name) h
  unfold optional at ho
  cases hv : fields.lookup name <;> rw [hv] at ho hh
  . rw [hd (Option.some.inj ho).symm]; exact says_or (q := true) (says_not hh) fun h => by cases h
  . exact says_or (says_not hh) fun _ => hr (h.field (by rw [required, hv]; exact ho))

/-! ### Lists -/

/-- `e.all(x, r)` -/
theorem says_all (h : Finds vars e (list read) l) (hr : forall v a, read v = some a -> Says ((x, v) :: vars) r (ok a)) :
    Says vars (.all e x r) (l.all ok) := by
  have .intro v (.intro hv hl) := h.exists_value
  clear h
  cases v <;> simp only [list, reduceCtorEq] at hl
  rw [Says, eval, hv]
  show List.foldr _ _ _ = _
  clear hv
  rename_i vs
  induction vs generalizing l with
  | nil => cases hl; rfl
  | cons v vs ih =>
    simp only [List.mapM_cons, Option.bind_eq_bind, Option.bind_eq_some_iff, Option.pure_def, Option.some.injEq] at hl
    have .intro a (.intro ha (.intro as (.intro has h))) := hl
    subst h
    rw [List.foldr_cons, ih has, hr v a ha, both_bool, List.all_cons]

/-- `!has(e.name) || e.name.all(x, r)` -/
theorem says_every (h : Finds vars e object fields) (hl : optional fields name [] (list read) = some l)
    (hr : forall v a, read v = some a -> Says ((x, v) :: vars) r (ok a)) :
    Says vars (.or (.not (.has e name)) (.all (.field e name) x r)) (l.all ok) :=
  says_unless_has h hl (fun h => by rw [h]; rfl) fun h => says_all h hr

/-- `e.exists(x, r)` -/
theorem says_any (h : Finds vars e (list read) l) (hr : forall v a, read v = some a -> Says ((x, v) :: vars) r (ok a)) :
    Says vars (.not (.all e x (.not r))) (l.any ok) := by
  have := says_not (says_all (r := .not r) (ok := fun a => !ok a) h fun v a ha => says_not (hr v a ha))
  rwa [List.not_all_eq_any_not, funext fun a => Bool.not_not (ok a)] at this

/-- `key in e`, where `e` is an object -/
theorem says_in_object (h : Finds vars e object fields) (hk : Finds vars key str name) :
    Says vars (.isIn key e) (fields.lookup name).isSome := by
  rw [Says, eval, hk.str, h.object]
  refine congrArg (fun b => some (Value.bool b)) ?_
  clear h
  induction fields with
  | nil => rfl
  | cons field fields ih =>
    rw [List.map_cons, List.any_cons, ih, List.lookup_cons]
    show (name == field.1 || _) = _
    cases name == field.1 <;> rfl

/-- `key in e`, where `e` is a list -/
theorem says_in {l : List String} (h : Finds vars e (list str) l) (hk : Finds vars key str name) :
    Says vars (.isIn key e) (l.contains name) := by
  have .intro v (.intro hv hl) := h.exists_value
  clear h
  cases v <;> simp only [list, reduceCtorEq] at hl
  rw [Says, eval, hk.str, hv]
  refine congrArg (fun b => some (Value.bool b)) ?_
  clear hv
  rename_i vs
  induction vs generalizing l with
  | nil => cases hl; rfl
  | cons v vs ih =>
    simp only [List.mapM_cons, Option.bind_eq_bind, Option.bind_eq_some_iff, Option.pure_def, Option.some.injEq] at hl
    have .intro a (.intro ha (.intro as (.intro has h))) := hl
    subst h
    rw [of_str ha, List.any_cons, ih has, List.contains_cons]; rfl

end RingCutover.Cel
