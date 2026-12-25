import IndexMerge.Model

/-!
# The declarative specification of an index merge

`MergeSpec r s coll group` says when production's rules serve requirement `r` by merging
indexes, as a statement about the existence of members, without candidate lists, ordering or a
greedy choice: there are at least two wanted fields (the equality fields and the array field),
no explicit order names an equality field, and every want is covered by some member.

A member (`Member`) is one of:

- a configured composite that, on its own, serves the requirement made of some of the equality
  fields, optionally the array field, and the same order (`compositeServes`, the single-index
  rule). It may carry the array field only when a field other than `__name__` is ordered, and then
  repeats no equality;
- the automatic index `(f m, __name__ m)` of an equality field `f`, when nothing but `__name__`
  is ordered and that index is enabled for the query's scope, `m` being the requested
  `__name__` direction;
- the automatic contains index `(c CONTAINS, __name__ ASC)` of the array field, when nothing but
  `__name__` is ordered, ascending, and the index is enabled.

`BroadSpec` is the wider reading of the plan ("each member serves a subset of the wanted fields
followed by the same order suffix") with the planner's own single-index rules: a member is any
index that `automaticIndexFor` or `compositeServes` accepts for a sub-requirement of some
equality fields and, optionally, the array field. `Theorems.lean` proves
`MergeSpec → BroadSpec` and shows that the converse fails.
-/

namespace IM

/-- What `reqOf` guarantees of a requirement: `__name__` is never an equality field, and no
order names an equality field (they are filtered out, `eqOrdered` records whether one was). -/
structure WF (r : Req) : Prop where
  name_not_eq : NAME ∉ r.eq
  order_not_eq : ∀ o ∈ r.order, o.path ∉ r.eq

/-- What a merge must cover: every equality and the array filter. -/
def Wanted (r : Req) (x : Want) : Prop :=
  (∃ f ∈ r.eq, x = .eq f) ∨ ∃ c, r.contains = some c ∧ x = arrayWant r c

inductive Member (r : Req) (s : ISet) (coll : Nat) (group : Bool) : Index → List Want → Prop
  | composite (idx : Index) (S : List Field) (c : Option Field) :
      idx ∈ s.composites → (S ≠ [] ∨ c.isSome = true) → (∀ x ∈ S, x ∈ r.eq) →
      (c = none ∨ c = (asked r).contains) → (c.isSome = true → S.Nodup) →
      compositeServes idx (subReqC r S c) coll group = true →
      Member r s coll group idx (cover S c)
  | automatic (f : Field) :
      f ∈ r.eq → nameOnly r = true →
      hasMode s coll f group (modeFor (nameDirOf r.order)) = true →
      Member r s coll group
        (singleFieldIndex coll group f (modeFor (nameDirOf r.order)) (modeFor (nameDirOf r.order)))
        [.eq f]
  | arrayContains (c : Field) :
      r.contains = some c → nameOnly r = true → nameDirOf r.order = .asc →
      hasMode s coll c group .contains = true →
      Member r s coll group (singleFieldIndex coll group c .contains .asc) [arrayWant r c]

def MergeSpec (r : Req) (s : ISet) (coll : Nat) (group : Bool) : Prop :=
  2 ≤ wantedCount r ∧ r.eqOrdered = false ∧
    ∀ x, Wanted r x → ∃ m S, Member r s coll group m S ∧ x ∈ S

/-- A field the requirement filters on, whatever the filter's kind. -/
def WantedPath (r : Req) (x : Field) : Prop := x ∈ r.eq ∨ r.contains = some x

/-- The planner's single-index rules applied to a sub-requirement. -/
def SingleServes (r : Req) (s : ISet) (coll : Nat) (group : Bool) (m : Index) (S : List Field)
    (c : Option Field) : Prop :=
  (S ≠ [] ∨ c.isSome) ∧ (∀ x ∈ S, x ∈ r.eq) ∧ (c = none ∨ c = r.contains) ∧
    (automaticIndexFor (subReqC r S c) s coll group = some m ∨
      (m ∈ s.composites ∧ compositeServes m (subReqC r S c) coll group = true))

def BroadSpec (r : Req) (s : ISet) (coll : Nat) (group : Bool) : Prop :=
  2 ≤ wantedCount r ∧ r.eqOrdered = false ∧
    ∀ x, WantedPath r x → ∃ m S c, SingleServes r s coll group m S c ∧ (x ∈ S ∨ c = some x)

/-- One index set is contained in another: every composite of the first is in the second, and
every enabled single-field mode of the first is enabled in the second. -/
def ISet.le (s s' : ISet) : Prop :=
  (∀ i ∈ s.composites, i ∈ s'.composites) ∧ ∀ c f p, p ∈ s.modes c f → p ∈ s'.modes c f

end IM
