import IndexMerge.Head

/-!
# The head decision at 433e44f83

The two planners share the base model and the unchanged data types `QuerySource` and `PlanChange`. The decision functions below are frozen at 433e44f83, with one exception: which composites a prefix admits, and with it which carriers there are, follows the observation of 2026-12-24 in both planners (`recordedMerge` and `recordedPlan` are the head's), so the comparison stays about the rules added since.
-/

namespace IM.Pinned

/-! ## The gate -/

/-- The path a filter is on. -/
def Filter.path : Filter → Field
  | .eq f => f
  | .isNull f => f
  | .contains f => f
  | .containsAny f => f
  | .gt f => f

/-- A plain equality or a plain array-contains on a field other than `__name__`. -/
def Filter.plainAtom : Filter → Bool
  | .eq f => f != NAME
  | .contains f => f != NAME
  | _ => false

def Filter.isContains : Filter → Bool
  | .contains _ => true
  | _ => false

/-- The query as the client wrote it is a plain conjunction: every atom a plain equality or a
plain array-contains on a field other than `__name__`, the paths distinct, at most one
array-contains. `IS NULL`, ranges, `array-contains-any` and filters on `__name__` fail it. -/
def Query.conjunction (q : Query) : Bool :=
  q.filters.all Filter.plainAtom &&
    (q.filters.map Filter.path).eraseDups.length == q.filters.length &&
    (q.filters.filter Filter.isContains).length ≤ 1

/-- A plain conjunction of exactly one equality. -/
def Query.singleEquality (q : Query) : Bool :=
  (Query.conjunction q) &&
    match q.filters with
    | [.eq _] => true
    | _ => false

def gate (p : Policy) (e : Edition) : Bool :=
  p.productionRules && e == .standard

/-- The unserved cases eligible for (a) or (b). The modeled contains-any atom has one
operand. Normalizing it here checks the distinct paths of its conjunction. -/
def mergeGate (q : Query) (source : QuerySource) : Bool :=
  let r := reqOf q
  let any := q.filters.any (fun f => match f with | .containsAny _ => true | _ => false)
  let normalized := { q with filters := q.filters.map fun (f : Filter) =>
    match f with | .containsAny p => .contains p | other => other }
  let nameOnly := q.orderBy.length ≤ 1 && q.orderBy.all (·.path == NAME)
  (Query.conjunction normalized) && r.contains.isSome && !r.eq.isEmpty && nameOnly &&
    if nameDirOf r.order == .desc then
      source == .plain && ((!(q.group || any)) || (r.eq.length == 1 && !(q.group && any)))
    else
      !q.group &&
        if source == .count || any then
          (source == .plain || (source == .count && !any)) && q.orderBy.isEmpty && r.eq.length == 2
        else
          source == .plain && (q.orderBy.isEmpty || r.eq.length != 1)

/-! ## The recorded merge (a) and (b) -/

/-- The members of the recorded merge, when it applies: the head's. -/
def recordedMerge (r : Req) (s : ISet) (coll : Nat) (group : Bool) : Option (List Index) :=
  IM.recordedMerge r s coll group

/-! ## The single-equality refusal (c) -/

/-- The base's fallback for an unserved requirement. -/
def unservedDecision (r : Req) (coll : Nat) (group : Bool) (p : Policy) (e : Edition) :
    Decision :=
  let q := requiredIndex r coll group
  if p.assumes && e == .standard then .assumed q
  else
    match e with
    | .standard => .missing q
    | .enterprise => .fullScan q

/-- On the recorded axes, an ordered automatic mode can serve an equality requirement
only when its mode agrees with the effective document-name direction. -/
def AutomaticEqualityServes (m : Mode) (d : Dir) : Prop := m = modeFor d

/-- The canonical order forms around the projected equality. A single explicit descending
equality order supplies the implicit descending name; an explicit name order may follow it. -/
def Query.equalityOrder (q : Query) : Bool :=
  match q.filters, q.orderBy with
  | [.eq f], [o] => o.path == f && o.dir == .desc
  | [.eq f], [o, n] => o.path == f && n.path == NAME
  | _, _ => false

def Query.equalityRefusal (q : Query) (source : QuerySource) : Bool :=
  let nameOnly := q.orderBy.all (·.path == NAME)
  if nameDirOf (reqOf q).order == .asc then
    q.group && source == .plain && nameOnly && (Query.singleEquality q)
  else
    match source with
    | .plain =>
      ((Query.singleEquality q) && (nameOnly || (Query.equalityOrder q))) ||
        (nameOnly && match q.filters with | [.isNull f] => f != NAME | _ => false)
    | .inOne | .orTwo | .count => nameOnly && (Query.singleEquality q)
    | .sharedArray => false

/-- (c) changes a base automatic scan only on the recorded axes, if its ordered mode
disagrees with the effective document-name direction and no composite serves. -/
def refusesSingleEquality (q : Query) (s : ISet) (i : Index)
    (source : QuerySource := .plain) : Bool :=
  let r := reqOf q
  Query.equalityRefusal q source && r.eq.length == 1 && r.contains.isNone &&
    r.order.all (·.path == NAME) &&
    i.fields.head?.any (fun f => f.mode != modeFor (nameDirOf r.order)) &&
    automaticIndexFor r s q.coll q.group == some i &&
    (s.composites.find? (fun c => compositeServes c r q.coll q.group)).isNone

/-! ## The head decision -/

inductive Guard where
  | none
  | a
  | b
  | c
  | reverse
  | shared
  | carrier
  deriving DecidableEq, Repr

def PlanChange.guard : PlanChange → Guard
  | .reverse _ => .reverse
  | .shared _ => .shared
  | .carrier _ => .carrier

def PlanChange.members : PlanChange → List Index
  | .reverse ms | .shared ms | .carrier ms => ms

/-- The recorded ascending member orders and shared-array plans: the head's. -/
def recordedPlan (q : Query) (s : ISet) (source : QuerySource) (base : List Index) :
    Option PlanChange :=
  IM.recordedPlan q s source base

/-- Which override fires for a query, if any. -/
def guardOf (q : Query) (s : ISet) (p : Policy) (e : Edition)
    (source : QuerySource := .plain) : Guard :=
  if !gate p e then .none
  else
    let r := reqOf q
    match decideBase q s p e with
    | .use i => if refusesSingleEquality q s i source then .c else .none
    | .merge ms => ((recordedPlan q s source ms).map PlanChange.guard).getD .none
    | .missing _ | .assumed _ =>
      if mergeGate q source then
        match recordedMerge r s q.coll q.group with
        | some _ => if nameDirOf r.order == .desc then .a else .b
        | none => .none
      else .none
    | _ => .none

/-- The head decision: the base answer, overridden where a recorded rule applies. -/
def decideHead (q : Query) (s : ISet) (p : Policy) (e : Edition)
    (source : QuerySource := .plain) : Decision :=
  let base := decideBase q s p e
  if !gate p e then base
  else
    let r := reqOf q
    match base with
    | .use i =>
      if refusesSingleEquality q s i source then unservedDecision r q.coll q.group p e else base
    | .merge ms => ((recordedPlan q s source ms).map (Decision.merge ∘ PlanChange.members)).getD base
    | .missing _ | .assumed _ =>
      if mergeGate q source then
        match recordedMerge r s q.coll q.group with
        | some ms => .merge ms
        | none => base
      else base
    | _ => base

end IM.Pinned
