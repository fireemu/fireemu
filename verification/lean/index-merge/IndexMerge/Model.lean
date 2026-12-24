/-!
# The base planner: `crates/fireemu-core-firestore/src/index.rs` before the recorded rules

The decision at 4fcd8a7a3 (before the index-merge observation's rules, "stage B"), which the
planner keeps as its base: `IndexMerge/Head.lean` applies the recorded rules on top of it under
one gate. A transcription of the functions the index-merge decision depends on, one Lean
definition per Rust function, in the same order of checks. The C planner that replaced the Rust one
(`engine/native/services/femu_fs_index.c`) keeps the structure; the observation of 2026-12-24
(`spec/compatibility/observations/2026-12-24-firestore-composite-index-field-order.json`) changed
two rules in both:

- a composite's prefix holds the equality fields and the array field in any order (`prefixField`,
  `heldPrefix`; `femu_fsi_prefix_field`);
- when a field other than `__name__` is ordered, a composite that carries the array field is a
  candidate of the merge (`asked`, `compositeCandidate`; `fsi_merge_member`), and the merge covers
  the equality and the array filter each by its own kind (`Want`).

The functions:

- `compositeServes` is `composite_fields_serve` (through `composite_serves`);
- `automaticIndexFor` is `automatic_index_for`;
- `compositeCandidates`, `sortDesc`, `autoCandidates`, `greedy` and `mergedIndexesFor` are the
  three phases of `merged_indexes_for` (candidate collection, largest-prefix-first ordering,
  greedy cover);
- `requiredIndex`, `decideReq` are `required_index` and `decide_disjunct` with
  `missing_decision` for one disjunct;
- `reqOf` is `requirement_for` over `Query::effective_order_by` for one conjunction.

Field paths are natural numbers: `NAME` (0) is `__name__`, and the corpus generator gives the
other numbers names whose `FieldPath` order is the numeric order. Collection groups are numbers
too. The single-field configuration is the effective result of `IndexSet::single_field_modes`
per collection group and field; how overrides are inherited along map paths is not modelled.
-/

namespace IM

abbrev Field := Nat

/-- `__name__`. -/
def NAME : Field := 0

inductive Mode where
  | asc
  | desc
  | contains
  | vector (dim : Nat)
  deriving DecidableEq, Repr, Ord

/-- `IndexFieldMode::is_ordered`. -/
def Mode.ordered : Mode → Bool
  | .asc => true
  | .desc => true
  | _ => false

inductive Dir where
  | asc
  | desc
  deriving DecidableEq, Repr

/-- `mode_for_direction`. -/
def modeFor : Dir → Mode
  | .asc => .asc
  | .desc => .desc

inductive Scope where
  | collection
  | group
  deriving DecidableEq, Repr, Ord

/-- `scope_for`. -/
def scopeFor (group : Bool) : Scope := if group then .group else .collection

structure IField where
  path : Field
  mode : Mode
  deriving DecidableEq, Repr, Ord

/-- `IndexDefinition`. -/
structure Index where
  coll : Nat
  scope : Scope
  fields : List IField
  deriving DecidableEq, Repr, Ord

structure OrderC where
  path : Field
  dir : Dir
  deriving DecidableEq, Repr

/-- `Requirement`. -/
structure Req where
  eq : List Field
  contains : Option Field
  order : List OrderC
  eqOrdered : Bool
  deriving DecidableEq, Repr

/-- `IndexSet`: the composites in the order they were added and the effective single-field
modes of each (collection group, field). -/
structure ISet where
  composites : List Index
  modes : Nat → Field → List (Scope × Mode)

/-- `has_single_field_mode`. -/
def hasMode (s : ISet) (coll : Nat) (f : Field) (group : Bool) (m : Mode) : Bool :=
  (s.modes coll f).any fun p => p.1 == scopeFor group && p.2 == m

/-- `IndexSet::is_exempt`. -/
def isExempt (s : ISet) (coll : Nat) (f : Field) (group : Bool) : Bool :=
  !(s.modes coll f).any fun p => (p.1 == .group) == group

/-! ## `composite_fields_serve` -/

/-- The direction the query asks of `__name__` (`requested_name_direction`). -/
def nameDirOf (order : List OrderC) : Dir :=
  match order.find? (·.path == NAME) with
  | some o => o.dir
  | none => .asc

/-- The loop over the non-`__name__` index fields after the equality prefix (and the array
field): each must be the next non-`__name__` order with its direction, and no order may be left.
On success it returns `last_ordered`. -/
def matchOrder : List IField → List OrderC → Option (Option Mode)
  | [], [] => some none
  | [], _ :: _ => none
  | _ :: _, [] => none
  | f :: fs, o :: os =>
    if f.path == o.path && f.mode == modeFor o.dir then
      match matchOrder fs os with
      | some (some m) => some (some m)
      | some none => some (some f.mode)
      | none => none
    else none

/-- The tail of `composite_fields_serve`: the ordered fields, then the `__name__` check. `tail` is
the direction an equality at the end of the prefix leaves for the implied `__name__`. -/
def suffixServes (tail : Option Mode) (rest : List IField) (order : List OrderC) : Bool :=
  match matchOrder (rest.filter (·.path != NAME)) (order.filter (·.path != NAME)) with
  | none => false
  | some last =>
    let wanted := modeFor (nameDirOf order)
    match rest.find? (·.path == NAME) with
    | some n => n.mode == wanted
    | none =>
      match last.or tail with
      | some m => m == wanted
      | none => true

/-- `femu_fsi_prefix_field`: a field of an index's prefix is an equality in either direction, or
the array field. -/
def prefixField (r : Req) (f : IField) : Bool :=
  (f.mode.ordered && r.eq.contains f.path) || (f.mode == .contains && r.contains == some f.path)

def holdsArray (pre : List IField) : Bool := pre.any (·.mode == .contains)

/-- The equality fields a prefix holds, in its order. -/
def orderedPaths (pre : List IField) : List Field := (pre.filter (·.mode.ordered)).map (·.path)

/-- The direction of the equality that ends the prefix after the array field: the implied
`__name__` follows it. -/
def prefixTail (pre : List IField) : Option Mode :=
  match pre.getLast? with
  | some f => if f.mode.ordered && holdsArray pre then some f.mode else none
  | none => none

/-- `composite_serves`: the prefix holds every equality and, when asked for, the array field once,
in any order; the ordered fields follow. -/
def compositeServes (idx : Index) (r : Req) (coll : Nat) (group : Bool) : Bool :=
  let n := r.eq.length + r.contains.toList.length
  if idx.coll != coll || (idx.scope == .collection && group) then false
  else if idx.fields.length < n then false
  else
    let pre := idx.fields.take n
    pre.all (prefixField r) &&
      (pre.filter (·.mode == .contains)).length == r.contains.toList.length &&
      r.eq.all (fun p => pre.any (fun f => f.mode.ordered && f.path == p)) &&
      suffixServes (prefixTail pre) (idx.fields.drop n) r.order

/-! ## `automatic_index_for` -/

/-- `single_field_index`: `(field mode, __name__ nameMode)`. -/
def singleFieldIndex (coll : Nat) (group : Bool) (f : Field) (m nm : Mode) : Index :=
  ⟨coll, scopeFor group, [⟨f, m⟩, ⟨NAME, nm⟩]⟩

/-- The fields a requirement touches besides `__name__`. -/
def touched (r : Req) : List Field :=
  (r.eq ++ r.contains.toList ++ (r.order.filter (·.path != NAME)).map (·.path)).eraseDups

/-- The mode `automatic_index_for` picks for the one touched field `f`, before checking that
it is enabled. -/
def autoMode (r : Req) (s : ISet) (coll : Nat) (group : Bool) (f : Field) : Option Mode :=
  let nd := nameDirOf r.order
  let ordered := r.order.find? (·.path == f)
  if r.contains.isSome then (if ordered.isSome then none else some .contains)
  else
    match ordered with
    | some o => if o.dir != nd then none else some (modeFor o.dir)
    | none => [modeFor nd, .asc, .desc].find? (fun m => hasMode s coll f group m)

def automaticIndexFor (r : Req) (s : ISet) (coll : Nat) (group : Bool) : Option Index :=
  let t := touched r
  if t.length > 1 then none
  else
    let nd := nameDirOf r.order
    let nm := modeFor nd
    match t with
    | [] => if nd == .desc then none else some ⟨coll, scopeFor group, [⟨NAME, nm⟩]⟩
    | f :: _ =>
      if isExempt s coll f group then none
      else
        match autoMode r s coll group f with
        | none => none
        | some m => if hasMode s coll f group m then some (singleFieldIndex coll group f m nm) else none

/-! ## `merged_indexes_for` -/

/-- What a merge must cover. An equality and an array filter on the same field are two wants. -/
inductive Want where
  | eq (f : Field)
  | array (f : Field)
  deriving DecidableEq, Repr

def Want.path : Want → Field
  | .eq f => f
  | .array f => f

/-- Nothing but `__name__` is ordered. -/
def nameOnly (r : Req) : Bool := r.order.all (·.path == NAME)

/-- The want of the array filter on `c` (`femu_fsi_merge_separate`). With `__name__` alone in the
order, an equality on the same field stands for it, as the base always did: the recorded shared-path
rules of `Head.lean` replace that merge. -/
def arrayWant (r : Req) (c : Field) : Want :=
  if nameOnly r && r.eq.contains c then .eq c else .array c

/-- The filters a composite member is read against (`femu_fsi_merge_carries`): with `__name__` alone
in the order, a composite that holds the array field joins only through the recorded carriers. -/
def asked (r : Req) : Req := if nameOnly r then { r with contains := none } else r

/-- The longest prefix of an index made of the requirement's equality fields and its array field,
the latter once. -/
def heldPrefix (r : Req) : Bool → List IField → List IField
  | _, [] => []
  | seen, f :: fs =>
    if prefixField r f && !(seen && f.mode == .contains) then
      f :: heldPrefix r (seen || f.mode == .contains) fs
    else []

/-- The sub-requirement a member must serve: some equality fields, optionally the array field, and
the same order. -/
def subReqC (r : Req) (S : List Field) (c : Option Field) : Req := ⟨S, c, r.order, false⟩

def subReq (r : Req) (eqs : List Field) : Req := subReqC r eqs none

/-- The wants a composite member covers. -/
def cover (S : List Field) (c : Option Field) : List Want := S.map .eq ++ c.toList.map .array

/-- `fsi_merge_member`: one composite as a candidate. A composite that holds the array field and
repeats an equality is none (`femu_fsi_merge_candidate`). -/
def compositeCandidate (r : Req) (coll : Nat) (group : Bool) (idx : Index) :
    Option (List Want × Index) :=
  let pre := heldPrefix (asked r) false idx.fields
  let eqs := orderedPaths pre
  let c := if holdsArray pre then (asked r).contains else none
  if pre.isEmpty || (c.isSome && eqs.eraseDups.length != eqs.length) then none
  else if compositeServes idx (subReqC r eqs c) coll group then some (cover eqs.eraseDups c, idx)
  else none

/-- Candidate members from the composites, in list order. The field set is a `BTreeSet`
in Rust; `eraseDups` keeps its size. -/
def compositeCandidates (r : Req) (s : ISet) (coll : Nat) (group : Bool) :
    List (List Want × Index) :=
  s.composites.filterMap (compositeCandidate r coll group)

/-- One step of a stable sort by decreasing field count (`sort_by_key` with `Reverse`). -/
def insertDesc (x : List Want × Index) : List (List Want × Index) → List (List Want × Index)
  | [] => [x]
  | y :: ys => if y.1.length > x.1.length then y :: insertDesc x ys else x :: y :: ys

def sortDesc : List (List Want × Index) → List (List Want × Index)
  | [] => []
  | x :: xs => insertDesc x (sortDesc xs)

/-- Ascending insertion sort of field paths (`Vec::sort`). -/
def insertField (x : Field) : List Field → List Field
  | [] => [x]
  | y :: ys => if y < x then y :: insertField x ys else x :: y :: ys

def sortFields : List Field → List Field
  | [] => []
  | x :: xs => insertField x (sortFields xs)

/-- The automatic single-field candidates, only when nothing but `__name__` is ordered: each
equality field whose index in the requested `__name__` direction is enabled, then the array
field through its contains index when `__name__` runs ascending. -/
def autoCandidates (r : Req) (s : ISet) (coll : Nat) (group : Bool) : List (List Want × Index) :=
  if nameOnly r then
    let nm := modeFor (nameDirOf r.order)
    let eqs := (sortFields r.eq).filterMap fun f =>
      if !isExempt s coll f group && hasMode s coll f group nm then
        some ([.eq f], singleFieldIndex coll group f nm nm)
      else none
    let cs := match r.contains with
      | some c =>
        if nm == .asc && !isExempt s coll c group && hasMode s coll c group .contains then
          [([arrayWant r c], singleFieldIndex coll group c .contains nm)]
        else []
      | none => []
    eqs ++ cs
  else []

def candidates (r : Req) (s : ISet) (coll : Nat) (group : Bool) : List (List Want × Index) :=
  sortDesc (compositeCandidates r s coll group) ++ autoCandidates r s coll group

/-- The greedy cover: a candidate whose wants are all covered is skipped, any other is taken. -/
def greedy : List Want → List (List Want × Index) → List Want × List Index
  | covered, [] => (covered, [])
  | covered, p :: rest =>
    if p.1.all (· ∈ covered) then greedy covered rest
    else
      let res := greedy (covered ++ p.1) rest
      (res.1, p.2 :: res.2)

/-- What a merge must cover. -/
def wanted (r : Req) : List Want := r.eq.map .eq ++ r.contains.toList.map (arrayWant r)

/-- `members` in Rust: the equality fields plus the array field. -/
def wantedCount (r : Req) : Nat := r.eq.length + (if r.contains.isSome then 1 else 0)

def mergedIndexesFor (r : Req) (s : ISet) (coll : Nat) (group : Bool) : Option (List Index) :=
  if wantedCount r < 2 || r.eqOrdered then none
  else
    let res := greedy [] (candidates r s coll group)
    if (wanted r).all (· ∈ res.1) && res.1.all (· ∈ wanted r) then some res.2 else none

/-! ## `decide_disjunct` for one disjunct -/

inductive Policy where
  | production
  | report
  | emulator
  deriving DecidableEq, Repr

inductive Edition where
  | standard
  | enterprise
  deriving DecidableEq, Repr

/-- `IndexValidationPolicy::production_rules`. -/
def Policy.productionRules : Policy → Bool
  | .emulator => false
  | _ => true

/-- `IndexValidationPolicy::assumes_missing_indexes`. -/
def Policy.assumes : Policy → Bool
  | .production => false
  | _ => true

inductive Decision where
  | use (i : Index)
  | merge (ms : List Index)
  | missing (req : Index)
  | assumed (req : Index)
  | fullScan (req : Index)
  deriving DecidableEq, Repr

/-- `required_index`. -/
def requiredIndex (r : Req) (coll : Nat) (group : Bool) : Index :=
  ⟨coll, scopeFor group,
    (sortFields r.eq).map (fun f => ⟨f, .asc⟩) ++ r.contains.toList.map (fun c => ⟨c, .contains⟩)
      ++ r.order.map (fun o => ⟨o.path, modeFor o.dir⟩)⟩

def decideReq (r : Req) (s : ISet) (coll : Nat) (group : Bool) (p : Policy) (e : Edition) :
    Decision :=
  match automaticIndexFor r s coll group with
  | some a => .use a
  | none =>
    match s.composites.find? (fun i => compositeServes i r coll group) with
    | some i => .use i
    | none =>
      match (if p.productionRules then mergedIndexesFor r s coll group else none) with
      | some ms => .merge ms
      | none =>
        let q := requiredIndex r coll group
        if p.assumes && e == .standard then .assumed q
        else
          match e with
          | .standard => .missing q
          | .enterprise => .fullScan q

/-- Whether the decision serves the query from configured indexes. -/
def Decision.served : Decision → Bool
  | .use _ => true
  | .merge _ => true
  | _ => false

/-! ## `requirement_for` and `effective_order_by` for one conjunction -/

inductive Filter where
  /-- `field == value`; with `NAME` an equality on the document name. -/
  | eq (f : Field)
  /-- `field IS NULL` (a unary equality). -/
  | isNull (f : Field)
  | contains (f : Field)
  /-- `field array-contains-any [value]` (one disjunct of the DNF keeps it as such); the
  requirement takes it as the array filter, like `contains`. -/
  | containsAny (f : Field)
  /-- `field > value`; with `NAME` a range on the document name. -/
  | gt (f : Field)
  deriving DecidableEq, Repr

structure Query where
  coll : Nat
  group : Bool
  filters : List Filter
  orderBy : List OrderC
  deriving DecidableEq, Repr

/-- Appends unless present (`if !equality.contains(field) { push }`). -/
def addUniq (l : List Field) (f : Field) : List Field := if l.contains f then l else l ++ [f]

def eqFields (fs : List Filter) : List Field :=
  fs.foldl (fun acc a =>
    match a with
    | .eq f => if f == NAME then acc else addUniq acc f
    | .isNull f => if f == NAME then acc else addUniq acc f
    | _ => acc) []

def containsField (fs : List Filter) : Option Field :=
  fs.foldl (fun acc a =>
    match a with
    | .contains f => some f
    | .containsAny f => some f
    | _ => acc) none

/-- `Query::inequality_fields` (a `BTreeSet`, so sorted and without duplicates). -/
def ineqFields (fs : List Filter) : List Field :=
  sortFields (fs.filterMap (fun a => match a with | .gt f => some f | _ => none)).eraseDups

def effectiveOrder (q : Query) : List OrderC :=
  let last := match q.orderBy.getLast? with
    | some o => o.dir
    | none => .asc
  let extra := ((ineqFields q.filters).filter
      (fun f => f != NAME && !(q.orderBy.any (·.path == f)))).map (fun f => ⟨f, last⟩)
  let out := q.orderBy ++ extra
  if out.any (·.path == NAME) then out else out ++ [⟨NAME, last⟩]

def reqOf (q : Query) : Req :=
  let eq := eqFields q.filters
  let eff := effectiveOrder q
  ⟨eq, containsField q.filters, eff.filter (fun o => !(eq.contains o.path)),
    eff.any (fun o => eq.contains o.path)⟩

def decideQuery (q : Query) (s : ISet) (p : Policy) (e : Edition) : Decision :=
  decideReq (reqOf q) s q.coll q.group p e

/-- The base decision for a whole query (one conjunction). -/
def decideBase (q : Query) (s : ISet) (p : Policy) (e : Edition) : Decision :=
  decideQuery q s p e

end IM
