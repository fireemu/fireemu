import IndexMerge.Lemmas

/-!
# Properties of the merge decision

- `merged_sound`: a merge's members are members in the sense of `Member` (configured
  composites serving some equality fields, optionally the array field, with the same order, or
  enabled automatic indexes) and together cover every want.
- `ordered_merge_kinds`: with a field other than `__name__` ordered, every equality has a member
  that holds it in an ordered mode, and the array filter one that holds it in contains mode.
- `merged_iff_spec`: the algorithm (maximal equality prefixes, largest first, greedy cover)
  merges exactly when the declarative `MergeSpec` holds; `merged_none_iff` restates the refusal
  conditions, and `merged_refuses_few` and `merged_refuses_eq_ordered` are the documented ones.
- `merged_mono`, `decide_mono`: adding composites or enabling single-field modes never turns a
  served requirement into a refused one.
- `merged_perm`, `decide_served_perm`: whether a requirement is served does not depend on the
  order composites were added in (the members chosen do: `Counterexamples.lean`).
- `reqOf_wf`: every requirement built from a query satisfies `WF`.
-/

namespace IM

/-! ## Candidates -/

theorem asked_contains {r : Req} : (asked r).contains = none ∨
    ((asked r).contains = r.contains ∧ nameOnly r = false) := by
  unfold asked
  cases h : nameOnly r <;> simp

theorem asked_eq {r : Req} : (asked r).eq = r.eq := by
  unfold asked
  split <;> rfl

theorem mem_eq_of_heldPrefix {r : Req} {fs : List IField} {x : Field}
    (h : x ∈ orderedPaths (heldPrefix (asked r) false fs)) : x ∈ r.eq := by
  obtain ⟨f, hf, hm, rfl⟩ := mem_orderedPaths.mp h
  have := heldPrefix_field f hf
  cases hfm : f.mode <;> simp_all [prefixField, Mode.ordered, asked_eq]

theorem compositeCandidate_member {r : Req} {s : ISet} {coll : Nat} {group : Bool}
    {p : List Want × Index} (h : p ∈ compositeCandidates r s coll group) :
    ∃ S c, Member r s coll group p.2 (cover S c) ∧ p.1 = cover S.eraseDups c := by
  obtain ⟨idx, hidx, hp⟩ := List.mem_filterMap.mp h
  unfold compositeCandidate at hp
  dsimp only at hp
  generalize hcdef : (if holdsArray (heldPrefix (asked r) false idx.fields) = true then
    (asked r).contains else none) = c at hp
  split at hp
  · contradiction
  · rename_i hguard
    split at hp
    · rename_i hserves
      cases hp
      refine ⟨_, _, .composite idx _ _ hidx ?_ (fun x hx => mem_eq_of_heldPrefix hx) ?_ ?_ hserves,
        rfl⟩
      · -- a nonempty prefix holds an equality or the array field
        simp only [Bool.or_eq_true, not_or, Bool.not_eq_true, List.isEmpty_eq_false_iff] at hguard
        obtain ⟨f, hf⟩ := List.exists_mem_of_ne_nil _ hguard.1
        have hfield := heldPrefix_field f hf
        cases hfm : f.mode with
        | contains =>
          right
          have ha : holdsArray (heldPrefix (asked r) false idx.fields) = true :=
            List.any_eq_true.mpr ⟨f, hf, by simp [hfm]⟩
          simp only [prefixField, hfm, Mode.ordered, Bool.false_and, Bool.false_or, beq_self_eq_true,
            Bool.true_and, beq_iff_eq] at hfield
          simp [← hcdef, ha, hfield]
        | asc | desc =>
          left
          exact List.ne_nil_of_mem (mem_orderedPaths.mpr ⟨f, hf, by simp [hfm, Mode.ordered], rfl⟩)
        | vector d => simp [prefixField, hfm, Mode.ordered] at hfield
      · rw [← hcdef]
        split
        · exact Or.inr rfl
        · exact Or.inl rfl
      · intro hc
        simp only [Bool.or_eq_true, not_or, Bool.and_eq_true, not_and, bne_iff_ne, ne_eq,
          Decidable.not_not] at hguard
        exact nodup_of_eraseDups_length (hguard.2 hc)
    · contradiction

theorem autoCandidates_mem {r : Req} {s : ISet} {coll : Nat} {group : Bool}
    {p : List Want × Index} (h : p ∈ autoCandidates r s coll group) :
    nameOnly r = true ∧
      ((∃ f, f ∈ r.eq ∧ hasMode s coll f group (modeFor (nameDirOf r.order)) = true ∧
          p = ([.eq f], singleFieldIndex coll group f (modeFor (nameDirOf r.order))
            (modeFor (nameDirOf r.order)))) ∨
        (∃ c, r.contains = some c ∧ nameDirOf r.order = .asc ∧
          hasMode s coll c group .contains = true ∧
          p = ([arrayWant r c], singleFieldIndex coll group c .contains .asc))) := by
  unfold autoCandidates at h
  split at h
  · rename_i hall
    refine ⟨hall, ?_⟩
    rcases List.mem_append.mp h with h | h
    · left
      obtain ⟨f, hf, hp⟩ := List.mem_filterMap.mp h
      split at hp
      · rename_i hc
        simp only [Bool.and_eq_true] at hc
        cases hp
        exact ⟨f, mem_sortFields.mp hf, hc.2, rfl⟩
      · contradiction
    · right
      split at h
      · rename_i c hc
        split at h
        · rename_i hcond
          simp only [Bool.and_eq_true, beq_iff_eq] at hcond
          have hdir : nameDirOf r.order = .asc := by
            have := hcond.1.1
            revert this
            cases nameDirOf r.order <;> simp [modeFor]
          simp only [List.mem_singleton] at h
          subst h
          refine ⟨c, hc, hdir, hcond.2, ?_⟩
          rw [hcond.1.1]
        · simp at h
      · simp at h
  · simp at h

theorem mem_cover {S : List Field} {c : Option Field} {x : Want} :
    x ∈ cover S c ↔ (∃ f ∈ S, x = .eq f) ∨ ∃ t, c = some t ∧ x = .array t := by
  cases c <;> simp [cover, eq_comm]

/-- Every candidate is a member covering the candidate's wants. -/
theorem member_of_candidate {r : Req} {s : ISet} {coll : Nat} {group : Bool}
    {p : List Want × Index} (h : p ∈ candidates r s coll group) :
    ∃ S, Member r s coll group p.2 S ∧ ∀ x, x ∈ S ↔ x ∈ p.1 := by
  unfold candidates at h
  rcases List.mem_append.mp h with h | h
  · obtain ⟨S, c, hmem, hp⟩ := compositeCandidate_member (mem_sortDesc.mp h)
    refine ⟨_, hmem, fun x => ?_⟩
    rw [hp, mem_cover, mem_cover]
    simp only [List.mem_eraseDups]
  · obtain ⟨hall, (⟨f, hf, hm, rfl⟩ | ⟨c, hc, hdir, hm, rfl⟩)⟩ := autoCandidates_mem h
    · exact ⟨[.eq f], .automatic f hf hall hm, fun _ => Iff.rfl⟩
    · exact ⟨[arrayWant r c], .arrayContains c hc hall hdir hm, fun _ => Iff.rfl⟩

theorem wanted_of_member {r : Req} {s : ISet} {coll : Nat} {group : Bool} {m : Index}
    {S : List Want} (h : Member r s coll group m S) : ∀ x ∈ S, Wanted r x := by
  cases h with
  | composite _ S c _ _ hS hc _ _ =>
    intro x hx
    rcases mem_cover.mp hx with ⟨f, hf, rfl⟩ | ⟨t, rfl, rfl⟩
    · exact Or.inl ⟨f, hS f hf, rfl⟩
    · rcases hc with hc | hc
      · contradiction
      · rcases asked_contains (r := r) with h | ⟨h, hn⟩
        · rw [h] at hc; contradiction
        · exact Or.inr ⟨t, by rw [← h, ← hc], by simp [arrayWant, hn]⟩
  | automatic f hf _ _ => intro x hx; simp at hx; subst hx; exact Or.inl ⟨f, hf, rfl⟩
  | arrayContains c hc _ _ _ => intro x hx; simp at hx; subst hx; exact Or.inr ⟨c, hc, rfl⟩

/-! ## A member's fields are exactly the prefix the composite holds -/

theorem matchOrder_cons {f : IField} {fs : List IField} {os : List OrderC}
    (h : matchOrder (f :: fs) os ≠ none) : ∃ o os', os = o :: os' ∧ f.path = o.path := by
  cases os with
  | nil => simp [matchOrder] at h
  | cons o os' =>
    refine ⟨o, os', rfl, ?_⟩
    simp only [matchOrder] at h
    split at h
    · rename_i hc
      simp only [Bool.and_eq_true, beq_iff_eq] at hc
      exact hc.1
    · simp at h

theorem matchOrder_of_suffixServes {tail : Option Mode} {rest : List IField} {order : List OrderC}
    (h : suffixServes tail rest order = true) :
    matchOrder (rest.filter (·.path != NAME)) (order.filter (·.path != NAME)) ≠ none := by
  unfold suffixServes at h
  split at h
  · simp at h
  · rename_i last heq
    rw [heq]
    simp

/-- The array field never stands among the ordered fields. -/
theorem suffixServes_array {tail : Option Mode} {f : IField} {t : List IField} {order : List OrderC}
    (hm : f.mode = .contains) : suffixServes tail (f :: t) order = false := by
  by_cases hn : f.path = NAME
  · unfold suffixServes
    split
    · rfl
    · cases hd : nameDirOf order <;> simp [hn, hm, modeFor]
  · have hfilter : (f :: t).filter (·.path != NAME) = f :: t.filter (·.path != NAME) := by simp [hn]
    have : matchOrder ((f :: t).filter (·.path != NAME)) (order.filter (·.path != NAME)) = none := by
      rw [hfilter]
      cases order.filter (·.path != NAME) with
      | nil => rfl
      | cons o os => cases hd : o.dir <;> simp [matchOrder, hm, modeFor, hd]
    unfold suffixServes
    rw [this]

/-- The field after a serving composite's prefix is no equality field, as orders name none, and not
the array field. -/
theorem not_prefixField_of_suffixServes {r : Req} (hwf : WF r) {tail : Option Mode}
    {rest : List IField} (h : suffixServes tail rest r.order = true) :
    ∀ f ∈ rest.head?, prefixField (asked r) f = false := by
  cases rest with
  | nil => simp
  | cons f t =>
    intro g hg
    simp only [List.head?_cons, Option.mem_some_iff] at hg
    subst hg
    cases hp : prefixField (asked r) f with
    | false => rfl
    | true =>
      exfalso
      simp only [prefixField, asked_eq, Bool.or_eq_true, Bool.and_eq_true, List.contains_iff_mem,
        beq_iff_eq] at hp
      rcases hp with ⟨_, heq⟩ | ⟨hm, _⟩
      · have hfn : f.path ≠ NAME := fun e => hwf.name_not_eq (e ▸ heq)
        have hm := matchOrder_of_suffixServes h
        have hfilter : (f :: t).filter (·.path != NAME) = f :: t.filter (·.path != NAME) := by
          simp [hfn]
        rw [hfilter] at hm
        obtain ⟨o, os', hos, hpath⟩ := matchOrder_cons hm
        have ho : o ∈ r.order := by
          have : o ∈ r.order.filter (·.path != NAME) := by rw [hos]; exact List.mem_cons_self
          exact (List.mem_filter.mp this).1
        exact hwf.order_not_eq o ho (hpath ▸ heq)
      · rw [suffixServes_array hm] at h
        contradiction

/-- The prefix a member composite holds is the one its sub-requirement reads. -/
theorem heldPrefix_of_serves {r : Req} (hwf : WF r) {idx : Index} {S : List Field}
    {c : Option Field} {coll : Nat} {group : Bool} (hS : ∀ x ∈ S, x ∈ r.eq)
    (hc : c = none ∨ c = (asked r).contains)
    (h : compositeServes idx (subReqC r S c) coll group = true) :
    let pre := heldPrefix (asked r) false idx.fields
    (orderedPaths pre).length = S.length ∧ (∀ x, x ∈ orderedPaths pre ↔ x ∈ S) ∧
      (if holdsArray pre then (asked r).contains else none) = c ∧
      pre.length = S.length + c.toList.length := by
  obtain ⟨hlen, hall, hcount, hcover, hsuffix⟩ := compositeServes_parts h
  simp only [subReqC] at hlen hall hcount hcover hsuffix
  have hall' : ∀ f ∈ idx.fields.take (S.length + c.toList.length),
      prefixField (asked r) f = true := by
    intro f hf
    have hp := hall f hf
    simp only [prefixField, asked_eq, Bool.or_eq_true, Bool.and_eq_true, List.contains_iff_mem,
      beq_iff_eq] at hp ⊢
    rcases hp with ⟨h1, h2⟩ | ⟨h1, h2⟩
    · exact Or.inl ⟨h1, hS _ h2⟩
    · rcases hc with hc | hc
      · rw [hc] at h2; contradiction
      · exact Or.inr ⟨h1, by rw [← hc]; exact h2⟩
  have hpre : heldPrefix (asked r) false idx.fields =
      idx.fields.take (S.length + c.toList.length) := by
    conv => lhs; rw [← List.take_append_drop (S.length + c.toList.length) idx.fields]
    apply heldPrefix_append hall'
    · rw [hcount]
      cases c <;> simp
    · exact not_prefixField_of_suffixServes hwf hsuffix
  dsimp only
  rw [hpre]
  have hsum := orderedPaths_length hall
  have hplen : (idx.fields.take (S.length + c.toList.length)).length =
      S.length + c.toList.length := by
    rw [List.length_take]; omega
  refine ⟨by omega, fun x => ⟨fun hx => ?_, hcover x⟩, ?_, hplen⟩
  · obtain ⟨f, hf, hm, rfl⟩ := mem_orderedPaths.mp hx
    have := hall f hf
    cases hfm : f.mode <;> simp_all [prefixField, Mode.ordered]
  · cases c with
    | none =>
      have : holdsArray (idx.fields.take (S.length + (none : Option Field).toList.length)) = false :=
        by
          rw [Bool.eq_false_iff]
          exact fun hh => holdsArray_iff.mp hh (by simpa using hcount)
      rw [this]
      rfl
    | some t =>
      rcases hc with hc | hc
      · contradiction
      · have : holdsArray (idx.fields.take (S.length + (some t).toList.length)) = true :=
          holdsArray_iff.mpr (by rw [hcount]; simp)
        rw [this]
        exact hc.symm

/-- Every member's wants are covered by one candidate. -/
theorem candidate_of_member {r : Req} (hwf : WF r) {s : ISet} {coll : Nat} {group : Bool}
    {m : Index} {S : List Want} (h : Member r s coll group m S) :
    ∃ q ∈ candidates r s coll group, ∀ x ∈ S, x ∈ q.1 := by
  cases h with
  | composite _ S c hm hne hS hc hnodup hserves =>
    obtain ⟨hlen, hmem, harray, hplen⟩ := heldPrefix_of_serves hwf hS hc hserves
    refine ⟨(cover (orderedPaths (heldPrefix (asked r) false m.fields)).eraseDups c, m), ?_,
      fun x hx => ?_⟩
    · unfold candidates
      apply List.mem_append_left
      apply mem_sortDesc.mpr
      apply List.mem_filterMap.mpr
      refine ⟨m, hm, ?_⟩
      have hpos : (heldPrefix (asked r) false m.fields).isEmpty = false := by
        rw [List.isEmpty_eq_false_iff]
        intro e
        rw [e] at hplen
        rcases hne with hne | hne
        · exact hne (List.length_eq_zero_iff.mp (by simp at hplen; omega))
        · cases c <;> simp at hne hplen
      have hdup : (c.isSome && (orderedPaths (heldPrefix (asked r) false m.fields)).eraseDups.length
          != (orderedPaths (heldPrefix (asked r) false m.fields)).length) = false := by
        cases hcs : c.isSome with
        | false => rfl
        | true =>
          simp [eraseDups_length_of_nodup (hnodup hcs) (fun x hx => (hmem x).2 hx) hlen]
      have hserves' : compositeServes m
          (subReqC r (orderedPaths (heldPrefix (asked r) false m.fields)) c) coll group = true := by
        rw [← hserves]
        exact compositeServes_congr _ _ _ _ _ hlen hmem rfl rfl
      unfold compositeCandidate
      simp only [harray, hpos, hdup, hserves', Bool.or_false, Bool.false_eq_true, ite_false, ite_true]
    · rcases mem_cover.mp hx with ⟨f, hf, rfl⟩ | ⟨t, ht, rfl⟩
      · exact mem_cover.mpr (Or.inl ⟨f, List.mem_eraseDups.mpr ((hmem f).2 hf), rfl⟩)
      · exact mem_cover.mpr (Or.inr ⟨t, ht, rfl⟩)
  | automatic f hf hall hm =>
    refine ⟨([.eq f], singleFieldIndex coll group f (modeFor (nameDirOf r.order))
      (modeFor (nameDirOf r.order))), ?_, fun x hx => hx⟩
    unfold candidates
    apply List.mem_append_right
    unfold autoCandidates
    rw [ite_eq_left hall]
    apply List.mem_append_left
    apply List.mem_filterMap.mpr
    refine ⟨f, mem_sortFields.mpr hf, ?_⟩
    simp [not_exempt_of_hasMode hm, hm]
  | arrayContains c hc hall hdir hm =>
    refine ⟨([arrayWant r c], singleFieldIndex coll group c .contains .asc), ?_, fun x hx => hx⟩
    unfold candidates
    apply List.mem_append_right
    unfold autoCandidates
    rw [ite_eq_left hall]
    apply List.mem_append_right
    simp [hc, hdir, modeFor, not_exempt_of_hasMode hm, hm]

/-! ## Soundness and the specification -/

theorem wanted_iff {r : Req} {x : Want} : x ∈ wanted r ↔ Wanted r x := by
  unfold wanted Wanted
  cases h : r.contains <;> simp [eq_comm]

/-- A merge's members are members, each covering wanted fields only, and together they cover
every want. -/
theorem merged_sound {r : Req} {s : ISet} {coll : Nat} {group : Bool} {ms : List Index}
    (h : mergedIndexesFor r s coll group = some ms) :
    2 ≤ wantedCount r ∧ r.eqOrdered = false ∧
      (∀ m ∈ ms, ∃ S, Member r s coll group m S ∧ ∀ x ∈ S, Wanted r x) ∧
      ∀ x, Wanted r x → ∃ m ∈ ms, ∃ S, Member r s coll group m S ∧ x ∈ S := by
  unfold mergedIndexesFor at h
  dsimp only at h
  split at h
  · contradiction
  · rename_i hguard
    simp only [Bool.or_eq_true, decide_eq_true_eq, not_or, Bool.not_eq_true] at hguard
    split at h
    · rename_i hcov
      cases h
      obtain ⟨chosen, hsub, hms, hgreedy⟩ := greedy_spec [] (candidates r s coll group)
      refine ⟨by omega, hguard.2, ?_, ?_⟩
      · intro m hm
        rw [hms] at hm
        obtain ⟨p, hp, rfl⟩ := List.mem_map.mp hm
        obtain ⟨S, hmem, hS⟩ := member_of_candidate (hsub p hp)
        exact ⟨S, hmem, wanted_of_member hmem⟩
      · intro x hx
        simp only [Bool.and_eq_true, List.all_eq_true, decide_eq_true_eq] at hcov
        have hin := (hgreedy x).1 (hcov.1 x (wanted_iff.mpr hx))
        simp only [List.not_mem_nil, false_or] at hin
        obtain ⟨p, hp, hxp⟩ := hin
        obtain ⟨S, hmem, hS⟩ := member_of_candidate (hsub p hp)
        exact ⟨p.2, by rw [hms]; exact List.mem_map_of_mem hp, S, hmem, (hS x).2 hxp⟩
    · contradiction

/-- The algorithm merges exactly when the declarative specification holds. -/
theorem merged_iff_spec {r : Req} (hwf : WF r) (s : ISet) (coll : Nat) (group : Bool) :
    (mergedIndexesFor r s coll group).isSome = true ↔ MergeSpec r s coll group := by
  constructor
  · intro h
    obtain ⟨ms, hms⟩ := Option.isSome_iff_exists.mp h
    obtain ⟨h2, hord, _, hcov⟩ := merged_sound hms
    exact ⟨h2, hord, fun x hx => by
      obtain ⟨m, _, S, hm, hxS⟩ := hcov x hx
      exact ⟨m, S, hm, hxS⟩⟩
  · rintro ⟨h2, hord, hcov⟩
    unfold mergedIndexesFor
    dsimp only
    have hguard : (wantedCount r < 2 || r.eqOrdered) = false := by
      simp [hord]; omega
    simp only [hguard, Bool.false_eq_true, ite_false]
    have hall : (((wanted r).all fun x => decide (x ∈ (greedy [] (candidates r s coll group)).1)) &&
        ((greedy [] (candidates r s coll group)).1.all fun x => decide (x ∈ wanted r))) = true := by
      simp only [Bool.and_eq_true, List.all_eq_true, decide_eq_true_eq]
      constructor
      · intro x hx
        obtain ⟨m, S, hm, hxS⟩ := hcov x (wanted_iff.mp hx)
        obtain ⟨q, hq, hqS⟩ := candidate_of_member hwf hm
        exact greedy_covers [] _ q hq x (hqS x hxS)
      · intro x hx
        obtain ⟨chosen, hsub, _, hgreedy⟩ := greedy_spec [] (candidates r s coll group)
        have hin := (hgreedy x).1 hx
        simp only [List.not_mem_nil, false_or] at hin
        obtain ⟨p, hp, hxp⟩ := hin
        obtain ⟨S, hmem, hS⟩ := member_of_candidate (hsub p hp)
        exact wanted_iff.mpr (wanted_of_member hmem x ((hS x).2 hxp))
    simp only [hall, ite_true]
    rfl

/-- A member composite's own fields show what it covers. -/
theorem fields_of_serves {idx : Index} {r : Req} {S : List Field} {c : Option Field} {coll : Nat}
    {group : Bool} (h : compositeServes idx (subReqC r S c) coll group = true) :
    (∀ f ∈ S, ∃ fld ∈ idx.fields, fld.path = f ∧ fld.mode.ordered = true) ∧
      ∀ t, c = some t → ∃ fld ∈ idx.fields, fld.path = t ∧ fld.mode = .contains := by
  obtain ⟨_, hall, hcount, hcover, _⟩ := compositeServes_parts h
  simp only [subReqC] at hall hcount hcover
  refine ⟨fun f hf => ?_, fun t ht => ?_⟩
  · obtain ⟨fld, hfld, hm, hp⟩ := mem_orderedPaths.mp (hcover f hf)
    exact ⟨fld, List.mem_of_mem_take hfld, hp, hm⟩
  · subst ht
    obtain ⟨fld, hfld⟩ := List.exists_mem_of_length_pos (by rw [hcount]; simp)
    obtain ⟨hfld, hm⟩ := List.mem_filter.mp hfld
    have hp := hall fld hfld
    simp only [beq_iff_eq] at hm
    simp only [prefixField, hm, Mode.ordered, Bool.false_and, Bool.false_or, beq_self_eq_true,
      Bool.true_and, beq_iff_eq, Option.some.injEq] at hp
    exact ⟨fld, List.mem_of_mem_take hfld, hp.symm, hm⟩

/-- With a field other than `__name__` ordered, a merge covers each filter by its own kind: an
equality and an array filter on one field need a member each. -/
theorem ordered_merge_kinds {r : Req} {s : ISet} {coll : Nat} {group : Bool} {ms : List Index}
    (hord : nameOnly r = false) (h : mergedIndexesFor r s coll group = some ms) :
    (∀ f ∈ r.eq, ∃ m ∈ ms, m ∈ s.composites ∧
        ∃ fld ∈ m.fields, fld.path = f ∧ fld.mode.ordered = true) ∧
      ∀ t, r.contains = some t →
        ∃ m ∈ ms, m ∈ s.composites ∧ ∃ fld ∈ m.fields, fld.path = t ∧ fld.mode = .contains := by
  obtain ⟨_, _, _, hcov⟩ := merged_sound h
  refine ⟨fun f hf => ?_, fun t ht => ?_⟩
  · obtain ⟨m, hm, S, hmem, hx⟩ := hcov (.eq f) (Or.inl ⟨f, hf, rfl⟩)
    cases hmem with
    | composite _ S c hidx _ _ _ _ hserves =>
      rcases mem_cover.mp hx with ⟨g, hg, e⟩ | ⟨t, _, e⟩
      · cases e
        exact ⟨m, hm, hidx, (fields_of_serves hserves).1 f hg⟩
      · contradiction
    | automatic _ _ hn _ => simp [hord] at hn
    | arrayContains _ _ hn _ _ => simp [hord] at hn
  · obtain ⟨m, hm, S, hmem, hx⟩ := hcov (.array t) (Or.inr ⟨t, ht, by simp [arrayWant, hord]⟩)
    cases hmem with
    | composite _ S c hidx _ _ _ _ hserves =>
      rcases mem_cover.mp hx with ⟨g, _, e⟩ | ⟨t', hc, e⟩
      · contradiction
      · cases e
        exact ⟨m, hm, hidx, (fields_of_serves hserves).2 t hc⟩
    | automatic _ _ hn _ => simp [hord] at hn
    | arrayContains _ _ hn _ _ => simp [hord] at hn

/-- The documented refusals: fewer than two wanted fields. -/
theorem merged_refuses_few {r : Req} {s : ISet} {coll : Nat} {group : Bool}
    (h : wantedCount r < 2) : mergedIndexesFor r s coll group = none := by
  unfold mergedIndexesFor
  simp [h]

/-- The documented refusals: an explicit order on an equality field. -/
theorem merged_refuses_eq_ordered {r : Req} {s : ISet} {coll : Nat} {group : Bool}
    (h : r.eqOrdered = true) : mergedIndexesFor r s coll group = none := by
  unfold mergedIndexesFor
  simp [h]

/-- The algorithm refuses exactly in the documented cases and when some wanted field has no
member. -/
theorem merged_none_iff {r : Req} (hwf : WF r) (s : ISet) (coll : Nat) (group : Bool) :
    mergedIndexesFor r s coll group = none ↔
      (wantedCount r < 2 ∨ r.eqOrdered = true ∨
        ∃ x, Wanted r x ∧ ∀ m S, Member r s coll group m S → x ∉ S) := by
  have hiff := merged_iff_spec hwf s coll group
  rw [← Option.not_isSome_iff_eq_none, hiff]
  unfold MergeSpec
  constructor
  · intro h
    by_cases h2 : wantedCount r < 2
    · exact Or.inl h2
    · by_cases ho : r.eqOrdered = true
      · exact Or.inr (Or.inl ho)
      · refine Or.inr (Or.inr ?_)
        apply Classical.byContradiction
        intro hne
        apply h
        refine ⟨by omega, by simpa using ho, fun x hx => ?_⟩
        apply Classical.byContradiction
        intro hno
        exact hne ⟨x, hx, fun m S hm hxS => hno ⟨m, S, hm, hxS⟩⟩
  · rintro (h2 | ho | ⟨x, hx, hno⟩) ⟨h2', ho', hcov⟩
    · omega
    · simp [ho] at ho'
    · obtain ⟨m, S, hm, hxS⟩ := hcov x hx
      exact hno m S hm hxS

/-! ## Monotonicity and order independence -/

theorem member_mono {r : Req} {s s' : ISet} (hle : s.le s') {coll : Nat} {group : Bool}
    {m : Index} {S : List Want} (h : Member r s coll group m S) : Member r s' coll group m S := by
  cases h with
  | composite _ S c hidx hne hS hc hd hserves =>
    exact .composite _ S c (hle.1 _ hidx) hne hS hc hd hserves
  | automatic f hf hall hm => exact .automatic f hf hall (hasMode_mono hle hm)
  | arrayContains c hc hall hdir hm => exact .arrayContains c hc hall hdir (hasMode_mono hle hm)

theorem merged_mono {r : Req} (hwf : WF r) {s s' : ISet} (hle : s.le s') (coll : Nat)
    (group : Bool) (h : (mergedIndexesFor r s coll group).isSome = true) :
    (mergedIndexesFor r s' coll group).isSome = true := by
  obtain ⟨h2, ho, hcov⟩ := (merged_iff_spec hwf s coll group).mp h
  apply (merged_iff_spec hwf s' coll group).mpr
  refine ⟨h2, ho, fun x hx => ?_⟩
  obtain ⟨m, S, hm, hxS⟩ := hcov x hx
  exact ⟨m, S, member_mono hle hm, hxS⟩

/-- If the first index set picks an enabled mode, the larger one picks an enabled mode too. -/
theorem autoMode_mono {r : Req} {s s' : ISet} (hle : s.le s') {coll : Nat} {group : Bool}
    {f : Field}
    (h : (match autoMode r s coll group f with
      | none => none
      | some m => if hasMode s coll f group m = true then some (singleFieldIndex coll group f m
          (modeFor (nameDirOf r.order))) else none).isSome = true) :
    ∃ m, autoMode r s' coll group f = some m ∧ hasMode s' coll f group m = true := by
  split at h
  · simp at h
  · rename_i m hm
    split at h
    · rename_i hen
      unfold autoMode at hm ⊢
      simp only at hm ⊢
      split
      · rename_i hc
        rw [ite_eq_left hc] at hm
        exact ⟨m, hm, hasMode_mono hle hen⟩
      · rename_i hc
        rw [ite_eq_right hc] at hm
        split
        · rename_i o ho
          rw [ho] at hm
          exact ⟨m, hm, hasMode_mono hle hen⟩
        · rename_i ho
          rw [ho] at hm
          obtain ⟨x, hx, hpx⟩ := List.find?_isSome.mp (Option.isSome_iff_exists.mpr ⟨m, hm⟩)
          have hs' : (List.find? (fun m => hasMode s' coll f group m)
              [modeFor (nameDirOf r.order), .asc, .desc]).isSome = true :=
            List.find?_isSome.mpr ⟨x, hx, hasMode_mono hle hpx⟩
          obtain ⟨m', hm'⟩ := Option.isSome_iff_exists.mp hs'
          exact ⟨m', hm', List.find?_some hm'⟩
    · simp at h

theorem automatic_mono {r : Req} {s s' : ISet} (hle : s.le s') (coll : Nat) (group : Bool)
    (h : (automaticIndexFor r s coll group).isSome = true) :
    (automaticIndexFor r s' coll group).isSome = true := by
  unfold automaticIndexFor at *
  simp only at *
  split at h
  · simp at h
  · rename_i hlen
    rw [ite_eq_right hlen]
    split at h
    · exact h
    · rename_i f rest ht
      split at h
      · simp at h
      · rename_i hex
        have hex' : isExempt s' coll f group = false := by
          cases hc : isExempt s' coll f group
          · rfl
          · exact absurd (isExempt_mono hle hc) hex
        rw [ite_eq_right (by simp [hex'])]
        obtain ⟨m', hm', hen'⟩ := autoMode_mono hle h
        rw [hm']
        simp [hen']

/-- When `decideReq` serves a requirement. -/
theorem served_iff (r : Req) (s : ISet) (coll : Nat) (group : Bool) (p : Policy) (e : Edition) :
    (decideReq r s coll group p e).served = true ↔
      ((automaticIndexFor r s coll group).isSome = true ∨
        (s.composites.find? fun i => compositeServes i r coll group).isSome = true ∨
        (p.productionRules = true ∧ (mergedIndexesFor r s coll group).isSome = true)) := by
  unfold decideReq
  cases ha : automaticIndexFor r s coll group with
  | some a => simp [Decision.served]
  | none =>
    cases hf : s.composites.find? (fun i => compositeServes i r coll group) with
    | some i => simp [Decision.served]
    | none =>
      cases hm : mergedIndexesFor r s coll group <;> cases p <;> cases e <;>
        simp [Decision.served, Policy.productionRules, Policy.assumes]

theorem find_mono {r : Req} {s s' : ISet} (hle : s.le s') (coll : Nat) (group : Bool)
    (h : (s.composites.find? fun i => compositeServes i r coll group).isSome = true) :
    (s'.composites.find? fun i => compositeServes i r coll group).isSome = true := by
  obtain ⟨i, hi, hp⟩ := List.find?_isSome.mp h
  exact List.find?_isSome.mpr ⟨i, hle.1 i hi, hp⟩

/-- Adding composites or enabling single-field modes never turns a served requirement into a
refused one. -/
theorem decide_mono {r : Req} (hwf : WF r) {s s' : ISet} (hle : s.le s') (coll : Nat)
    (group : Bool) (p : Policy) (e : Edition)
    (h : (decideReq r s coll group p e).served = true) :
    (decideReq r s' coll group p e).served = true := by
  rw [served_iff] at *
  rcases h with h | h | ⟨hp, h⟩
  · exact Or.inl (automatic_mono hle coll group h)
  · exact Or.inr (Or.inl (find_mono hle coll group h))
  · exact Or.inr (Or.inr ⟨hp, merged_mono hwf hle coll group h⟩)

theorem le_of_perm {s s' : ISet} (hp : s.composites.Perm s'.composites) (hm : s.modes = s'.modes) :
    s.le s' :=
  ⟨fun _ hi => hp.mem_iff.mp hi, fun _ _ _ hx => hm ▸ hx⟩

/-- Whether a merge exists does not depend on the order composites were added in. -/
theorem merged_perm {r : Req} (hwf : WF r) {s s' : ISet} (hp : s.composites.Perm s'.composites)
    (hm : s.modes = s'.modes) (coll : Nat) (group : Bool) :
    (mergedIndexesFor r s coll group).isSome = (mergedIndexesFor r s' coll group).isSome := by
  apply Bool.eq_iff_iff.mpr
  exact ⟨merged_mono hwf (le_of_perm hp hm) coll group,
    merged_mono hwf (le_of_perm hp.symm hm.symm) coll group⟩

/-- Whether a requirement is served does not depend on the order composites were added in. -/
theorem decide_served_perm {r : Req} (hwf : WF r) {s s' : ISet}
    (hp : s.composites.Perm s'.composites) (hm : s.modes = s'.modes) (coll : Nat) (group : Bool)
    (p : Policy) (e : Edition) :
    (decideReq r s coll group p e).served = (decideReq r s' coll group p e).served := by
  apply Bool.eq_iff_iff.mpr
  exact ⟨decide_mono hwf (le_of_perm hp hm) coll group p e,
    decide_mono hwf (le_of_perm hp.symm hm.symm) coll group p e⟩

/-! ## Requirements built from queries -/

theorem not_name_eqFields_aux (fs : List Filter) (acc : List Field) (h : NAME ∉ acc) :
    NAME ∉ fs.foldl (fun acc a =>
      match a with
      | .eq f => if f == NAME then acc else addUniq acc f
      | .isNull f => if f == NAME then acc else addUniq acc f
      | _ => acc) acc := by
  induction fs generalizing acc with
  | nil => exact h
  | cons a rest ih =>
    simp only [List.foldl_cons]
    apply ih
    cases a with
    | eq f | isNull f =>
      simp only
      split
      · exact h
      · rename_i hf
        unfold addUniq
        split
        · exact h
        · simp only [List.mem_append, List.mem_singleton, not_or]
          exact ⟨h, fun e => hf (by simp [e])⟩
    | contains f => exact h
    | containsAny f => exact h
    | gt f => exact h

theorem reqOf_wf (q : Query) : WF (reqOf q) where
  name_not_eq := not_name_eqFields_aux q.filters [] (by simp)
  order_not_eq := by
    intro o ho
    simp only [reqOf, List.mem_filter] at ho ⊢
    simpa [List.contains_iff_mem] using ho.2

end IM
