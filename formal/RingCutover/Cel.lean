/-!
How the API server reads the expressions of the guard: the parts of CEL, and of RE2 within `matches`, that they use.

These definitions say what the texts in the manifest mean, so no proof can show that they are right. Instead,
`tests/test_apiserver.py` compares them with real API servers on random expressions and objects. They are only about
texts that the API server accepts. If a text uses more of CEL or RE2 than is defined here, `parse` is `none`.
-/

namespace RingCutover.Cel

def isWordChar (c : Char) : Bool := c.isAlphanum || c == '_'

def number (digits : List Char) : Option Nat :=
  if digits.all Char.isDigit && digits.head? != some '0' && digits != [] then
    some (digits.foldl (fun n d => 10 * n + (d.toNat - '0'.toNat)) 0)
  else none

/-! ## Regular expressions -/

inductive Regex where
  | char (ok : Char -> Bool)
  | start
  | stop
  | empty
  | seq (a b : Regex)
  | alt (a b : Regex)

/-- Everything that may be left over after a match at the beginning of `rest`, which is the end of a text of `length`
characters. -/
def Regex.run (length : Nat) : Regex -> List Char -> List (List Char)
  | .char _, [] => []
  | .char ok, c :: rest => if ok c then [rest] else []
  | .start, rest => if rest.length = length then [rest] else []
  | .stop, rest => if rest = [] then [rest] else []
  | .empty, rest => [rest]
  | .seq a b, rest => (a.run length rest).flatMap (b.run length)
  | .alt a b, rest => a.run length rest ++ b.run length rest

/-- Whether a match begins anywhere in `rest`. -/
def Regex.search (length : Nat) (r : Regex) : List Char -> Bool
  | [] => r.run length [] != []
  | c :: rest => r.run length (c :: rest) != [] || r.search length rest

/-- Under `(?i)`, a letter also stands for its other case, and `s` and `k` for a sign outside ASCII each. -/
def sameLetter (a b : Char) : Bool :=
  a.toUpper == b.toUpper || a.toUpper == 'S' && b == '\u017f' || a.toUpper == 'K' && b == '\u212a'

/-- The characters of a class up to its `]`: single ones, and ranges such as `a-z`. -/
def charClass : List Char -> Option (Prod (Char -> Bool) (List Char))
  | ']' :: rest => some (fun _ => false, rest)
  | a :: '-' :: b :: rest => do
    let (ok, rest) <- charClass rest
    if isWordChar a && isWordChar b && decide (a <= b) then
      some (fun c => decide (a <= c) && decide (c <= b) || ok c, rest)
    else none
  | a :: rest => do
    let (ok, rest) <- charClass rest
    if isWordChar a then some (fun c => c == a || ok c, rest) else none
  | [] => none

def times (r : Regex) : Nat -> Regex
  | 0 => .empty
  | n + 1 => .seq r (times r n)

/-- Reads alternatives (`all`), or only one of them, up to a `)` or the end. Here and below, `fuel` bounds the number of
steps. It only has to be large enough. -/
def regex (ignoreCase : Bool) : (fuel : Nat) -> (all : Bool) -> List Char -> Option (Prod Regex (List Char))
  | 0, _, _ => none
  | fuel + 1, true, text => do
    let (a, rest) <- regex ignoreCase fuel false text
    match rest with
    | '|' :: rest => do
      let (b, rest) <- regex ignoreCase fuel true rest
      some (.alt a b, rest)
    | _ => some (a, rest)
  | _ + 1, false, [] => some (.empty, [])
  | _ + 1, false, ')' :: rest => some (.empty, ')' :: rest)
  | _ + 1, false, '|' :: rest => some (.empty, '|' :: rest)
  | fuel + 1, false, c :: rest => do
    let (a, rest) <- match c with
      | '(' => do
        let (a, ')' :: rest) <- regex ignoreCase fuel true rest | none
        some (a, rest)
      | '[' => do
        let (negated, rest) := if rest.head? = some '^' then (true, rest.drop 1) else (false, rest)
        let (ok, after) <- charClass rest
        if ignoreCase || rest.head? = some ']' then none else some (.char (ok . != negated), after)
      | '^' => some (.start, rest)
      | '$' => some (.stop, rest)
      | _ => if isWordChar c || c == '@' || c == ':' then
          some (.char (if ignoreCase then sameLetter c else (. == c)), rest) else none
    let (a, rest) <- match rest with
      | '?' :: rest => some (.alt a .empty, rest)
      | '{' :: rest => do
        let n <- number (rest.takeWhile (. != '}'))
        some (times a n, (rest.dropWhile (. != '}')).drop 1)
      | _ => some (a, rest)
    let (b, rest) <- regex ignoreCase fuel false rest
    some (.seq a b, rest)

def readPattern (pattern : List Char) : Option Regex := do
  let (ignoreCase, text) := match pattern with
    | '(' :: '?' :: 'i' :: ')' :: rest => (true, rest)
    | _ => (false, pattern)
  let (r, []) <- regex ignoreCase 10000 true text | none
  some r

/-- CEL's `matches`: whether there is a match anywhere in the text. -/
def matchesPattern (text pattern : String) : Option Bool :=
  (readPattern pattern.toList).map fun r => r.search text.toList.length text.toList

/-! ## Expressions -/

/-- `||`, `!=` and `exists` are read as `!`, `&&` and `all`: `a || b` is `!(!a && !b)`. -/
inductive Expr where
  | var (name : String)
  | str (value : String)
  | int (value : Nat)
  | bool (value : Bool)
  | strings (values : List String)
  | field (e : Expr) (name : String)
  | has (e : Expr) (name : String)
  | index (e key : Expr)
  | isList (e : Expr)
  | search (e : Expr) (pattern : String)
  | not (e : Expr)
  | eq (a b : Expr)
  | isIn (a b : Expr)
  | and (a b : Expr)
  | cond (test yes no : Expr)
  | all (list : Expr) (x : String) (rule : Expr)
  deriving DecidableEq, Repr

inductive Token where
  | word (name : String)
  | str (value : List Char)
  | int (value : Nat)
  | sign (c : Char)
  | list
  | and
  | or
  | eq
  | ne

def tokens : (fuel : Nat) -> List Char -> Option (List Token)
  | _, [] => some []
  | 0, _ => none
  | fuel + 1, ' ' :: rest => tokens fuel rest
  | fuel + 1, '&' :: '&' :: rest => (tokens fuel rest).map (.and :: .)
  | fuel + 1, '|' :: '|' :: rest => (tokens fuel rest).map (.or :: .)
  | fuel + 1, '=' :: '=' :: rest => (tokens fuel rest).map (.eq :: .)
  | fuel + 1, '!' :: '=' :: rest => (tokens fuel rest).map (.ne :: .)
  | fuel + 1, '\'' :: rest => do
    let value := rest.takeWhile (. != '\'')
    let '\'' :: rest := rest.drop value.length | none
    if value.contains '\\' then none else (tokens fuel rest).map (.str value :: .)
  | fuel + 1, c :: rest =>
    if isWordChar c then do
      let word := (c :: rest).takeWhile isWordChar
      let token <- if c.isDigit then (if word = ['0'] then some 0 else number word).map .int
        else some (if word = ['l', 'i', 's', 't'] then .list else .word (String.ofList word))
      (tokens fuel ((c :: rest).drop word.length)).map (token :: .)
    else if ['!', '?', ':', '.', ',', '(', ')', '[', ']'].contains c then (tokens fuel rest).map (.sign c :: .)
    else none

/-- The strings of a list up to its `]`. -/
def strings : List Token -> Option (Prod (List String) (List Token))
  | .str s :: .sign ']' :: ts => some ([String.ofList s], ts)
  | .str s :: .sign ',' :: ts => do
    let (l, ts) <- strings ts
    some (String.ofList s :: l, ts)
  | _ => none

mutual

/-- Reads an expression without the operators that bind more loosely than `level` says:
0 `? :`, 1 `||`, 2 `&&`, 3 `==`, `!=` and `in`, 4 `!`. -/
def expr : (fuel level : Nat) -> List Token -> Option (Prod Expr (List Token))
  | 0, _, _ => none
  | fuel + 1, 0, ts => do
    let (a, .sign '?' :: ts) <- expr fuel 1 ts | expr fuel 1 ts
    let (b, .sign ':' :: ts) <- expr fuel 1 ts | none
    let (c, ts) <- expr fuel 0 ts
    some (.cond a b c, ts)
  | fuel + 1, 1, ts => do
    let (a, .or :: ts) <- expr fuel 2 ts | expr fuel 2 ts
    let (b, ts) <- expr fuel 1 ts
    some (.not (.and (.not a) (.not b)), ts)
  | fuel + 1, 2, ts => do
    let (a, .and :: ts) <- expr fuel 3 ts | expr fuel 3 ts
    let (b, ts) <- expr fuel 2 ts
    some (.and a b, ts)
  | fuel + 1, 3, ts => do
    let (a, ts) <- expr fuel 4 ts
    relations fuel a ts
  | fuel + 1, _, ts => do
    match ts with
    | .sign '!' :: ts => do
      let (a, ts) <- expr fuel 4 ts
      some (.not a, ts)
    | .sign '(' :: ts => do
      let (a, .sign ')' :: ts) <- expr fuel 0 ts | none
      suffixes fuel a ts
    | .sign '[' :: ts => do
      let (l, ts) <- strings ts
      suffixes fuel (.strings l) ts
    | .str s :: ts => suffixes fuel (.str (String.ofList s)) ts
    | .int n :: ts => some (.int n, ts)
    | .word "true" :: ts => some (.bool true, ts)
    | .word "false" :: ts => some (.bool false, ts)
    | .word "has" :: .sign '(' :: ts => do
      let (.field e name, .sign ')' :: ts) <- expr fuel 0 ts | none
      some (.has e name, ts)
    | .word "type" :: .sign '(' :: ts => do
      let (e, .sign ')' :: .ne :: .list :: ts) <- expr fuel 0 ts | none
      some (.not (.isList e), ts)
    | .word "null" :: _ => none
    | .word x :: ts => suffixes fuel (.var x) ts
    | _ => none

/-- Reads each `==`, `!=` or `in` that follows `a`, and what comes after it. -/
def relations : (fuel : Nat) -> (a : Expr) -> List Token -> Option (Prod Expr (List Token))
  | 0, _, _ => none
  | fuel + 1, a, .eq :: ts => do
    let (b, ts) <- expr fuel 4 ts
    relations fuel (.eq a b) ts
  | fuel + 1, a, .ne :: ts => do
    let (b, ts) <- expr fuel 4 ts
    relations fuel (.not (.eq a b)) ts
  | fuel + 1, a, .word "in" :: ts => do
    let (b, ts) <- expr fuel 4 ts
    relations fuel (.isIn a b) ts
  | _ + 1, a, ts => some (a, ts)

/-- Reads what may follow `e`: a field, an index, or one of three functions. -/
def suffixes : (fuel : Nat) -> (e : Expr) -> List Token -> Option (Prod Expr (List Token))
  | 0, _, _ => none
  | fuel + 1, e, .sign '[' :: ts => do
    let (key, .sign ']' :: ts) <- expr fuel 0 ts | none
    suffixes fuel (.index e key) ts
  | fuel + 1, e, .sign '.' :: .word "all" :: .sign '(' :: .word x :: .sign ',' :: ts => do
    let (rule, .sign ')' :: ts) <- expr fuel 0 ts | none
    suffixes fuel (.all e x rule) ts
  | fuel + 1, e, .sign '.' :: .word "exists" :: .sign '(' :: .word x :: .sign ',' :: ts => do
    let (rule, .sign ')' :: ts) <- expr fuel 0 ts | none
    suffixes fuel (.not (.all e x (.not rule))) ts
  | fuel + 1, e, .sign '.' :: .word "matches" :: .sign '(' :: .str pattern :: .sign ')' :: ts =>
    if (readPattern pattern).isNone then none else suffixes fuel (.search e (String.ofList pattern)) ts
  | fuel + 1, e, .sign '.' :: .word name :: ts => suffixes fuel (.field e name) ts
  | _ + 1, e, ts => some (e, ts)

end

def parse (text : String) : Option Expr := do
  let ts <- tokens 10000 text.toList
  let (e, []) <- expr 10000 0 ts | none
  some e

/-! ## Values -/

/-- A value of JSON, except for numbers with a fraction. No two fields of an object have the same name. -/
inductive Value where
  | null
  | bool (b : Bool)
  | int (n : Int)
  | str (s : String)
  | list (entries : List Value)
  | map (fields : List (Prod String Value))

abbrev Fields := List (Prod String Value)

mutual

/-- `==`. Values of different kinds differ. The order of the fields of an object does not matter. -/
def Value.same : Value -> Value -> Bool
  | .null, .null => true
  | .bool a, .bool b => a == b
  | .int a, .int b => a == b
  | .str a, .str b => a == b
  | .list a, .list b => sameEntries a b
  | .map a, .map b => a.length == b.length && sameFields a b
  | _, _ => false

def sameEntries : List Value -> List Value -> Bool
  | [], [] => true
  | a :: as, b :: bs => a.same b && sameEntries as bs
  | _, _ => false

/-- Whether each field of the first object is in the second. -/
def sameFields : Fields -> Fields -> Bool
  | [], _ => true
  | (name, a) :: as, bs => (bs.lookup name).any (a.same .) && sameFields as bs

end

/-- `v[key]`. `none` stands for an error, here and below. -/
def Value.at : (v key : Value) -> Option Value
  | .map fields, .str name => fields.lookup name
  | .list l, .int (.ofNat n) => l[n]?
  | _, _ => none

/-- `has(v.name)` -/
def Value.has (name : String) : Value -> Option Value
  | .map fields => some (.bool (fields.lookup name).isSome)
  | .list _ => none
  | _ => some (.bool false)

/-- What a loop over `v` goes through, and what `in` searches. (Only for a loop over an empty text, API servers differ:
Kubernetes 1.34 reports an error, and 1.38 takes it for one over nothing. The guard has no loop over a text.) -/
def Value.entries : (v : Value) -> Option (List Value)
  | .list l => some l
  | .map fields => some (fields.map fun field => .str field.1)
  | _ => none

/-- `!` -/
def neg : Option Value -> Option Value
  | some (.bool b) => some (.bool !b)
  | _ => none

/-- `&&`. A `false` on either side outweighs an error on the other. -/
def both : Option Value -> Option Value -> Option Value
  | some (.bool false), _ => some (.bool false)
  | _, some (.bool false) => some (.bool false)
  | some (.bool true), some (.bool true) => some (.bool true)
  | _, _ => none

/-- The value of an expression. `none` stands for an error. (`parse` refuses a pattern that has no meaning here.) -/
def eval (vars : Fields) : Expr -> Option Value
  | .var x => vars.lookup x
  | .str s => some (.str s)
  | .int n => some (.int n)
  | .bool b => some (.bool b)
  | .strings l => some (.list (l.map .str))
  | .field e name => (eval vars e).bind (Value.at . (.str name))
  | .has e name => (eval vars e).bind (Value.has name)
  | .index e key => (eval vars e).bind fun v => (eval vars key).bind v.at
  | .isList e => (eval vars e).map fun v => .bool (v matches .list _)
  | .search e pattern => match eval vars e with
    | some (.str s) => (matchesPattern s pattern).map .bool
    | _ => none
  | .not e => neg (eval vars e)
  | .eq a b => (eval vars a).bind fun a => (eval vars b).map fun b => .bool (a.same b)
  | .isIn a b => (eval vars a).bind fun a => ((eval vars b).bind Value.entries).map fun l => .bool (l.any a.same)
  | .and a b => both (eval vars a) (eval vars b)
  | .cond test yes no => match eval vars test with
    | some (.bool true) => eval vars yes
    | some (.bool false) => eval vars no
    | _ => none
  | .all e x rule => ((eval vars e).bind Value.entries).bind
    (List.foldr (fun v rest => both (eval ((x, v) :: vars) rule) rest) (some (.bool true)))

/-- The value of an expression, given as text. -/
def run (text : String) (vars : Fields) : Option Value :=
  (parse text).bind (eval vars)

end RingCutover.Cel
