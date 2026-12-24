import Lean
import RingCutover

/-!
Environment-level audit, run by `verify_lean.sh`. It enumerates every constant that the
`RingCutover` modules put in the environment, so a new theorem cannot be left out of the audit
and a declaration made by a macro cannot hide from it. Any finding is an error.
-/

open Lean Elab Command

def permittedAxioms : List Name := [``propext, ``Quot.sound, ``Classical.choice]

def conclusion : Expr -> Expr
  | .forallE _ _ body _ => conclusion body
  | .mdata _ e => conclusion e
  | e => e

/-- `T.ctorIdx` and its `_impl`, which Lean itself generates (as unsafe compiled code) for every
enumeration type `T`. User code cannot redeclare these names. -/
def generatedCtorIdx (env : Environment) : Name -> Bool
  | .str name "_impl" => generatedCtorIdx env name
  | .str type "ctorIdx" => (env.find? type matches some (.inductInfo _))
  | _ => false

run_cmd do
  let env <- getEnv
  let mut theorems := 0
  let mut axiomFree := 0
  let mut bad : Array String := #[]
  for (mod, data) in env.header.moduleNames.zip env.header.moduleData do
    unless mod.getRoot == `RingCutover do continue
    for (name, info) in data.constNames.zip data.constants do
      if generatedCtorIdx env name then continue
      if info.isUnsafe || info.isPartial || info matches .axiomInfo _ | .opaqueInfo _ then
        bad := bad.push s!"{name}: axiom, opaque, partial or unsafe declaration"
      if (Compiler.getImplementedBy? env name).isSome || isExtern env name then
        bad := bad.push s!"{name}: compiled code replaced by implemented_by or extern"
      let axioms <- collectAxioms name
      for ax in axioms do
        unless permittedAxioms.contains ax do bad := bad.push s!"{name}: depends on axiom {ax}"
      if info matches .thmInfo _ then
        if (conclusion info.type).isConstOf ``True then
          bad := bad.push s!"{name}: vacuous, concludes True"
        if !name.isInternalDetail && (<- findDeclarationRanges? name).isSome then
          theorems := theorems + 1
          if axioms.isEmpty then axiomFree := axiomFree + 1
          IO.println s!"  {name}: {axioms.toList}"
  if theorems == 0 then bad := bad.push "no theorems found"
  unless bad.isEmpty do throwError "AUDIT FAIL\n{"\n".intercalate bad.toList}"
  IO.println s!"AUDIT PASS: {theorems} theorems, {axiomFree} without any axiom."
