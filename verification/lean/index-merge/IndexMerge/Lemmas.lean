import IndexMerge.Spec

/-!
# Lemmas about the model: sorting, the greedy cover, candidates
-/

namespace IM

/-! ## Sorting keeps the elements -/

theorem mem_insertDesc {x y : List Want × Index} {l : List (List Want × Index)} :
    y ∈ insertDesc x l ↔ y = x ∨ y ∈ l := by
  induction l with
  | nil => simp [insertDesc]
  | cons z zs ih =>
    unfold insertDesc
    split <;> simp_all [or_left_comm]

theorem mem_sortDesc {y : List Want × Index} {l : List (List Want × Index)} :
    y ∈ sortDesc l ↔ y ∈ l := by
  induction l with
  | nil => simp [sortDesc]
  | cons z zs ih => simp [sortDesc, mem_insertDesc, ih]

theorem mem_insertField {x y : Field} {l : List Field} : y ∈ insertField x l ↔ y = x ∨ y ∈ l := by
  induction l with
  | nil => simp [insertField]
  | cons z zs ih =>
    unfold insertField
    split <;> simp_all [or_left_comm]

theorem mem_sortFields {y : Field} {l : List Field} : y ∈ sortFields l ↔ y ∈ l := by
  induction l with
  | nil => simp [sortFields]
  | cons z zs ih => simp [sortFields, mem_insertField, ih]

/-! ## The greedy cover -/

/-- What the greedy loop covers is what it started with plus the fields of the candidates it
took, and every member it returns is a candidate it took. -/
theorem greedy_spec (cov : List Want) (cs : List (List Want × Index)) :
    ∃ chosen : List (List Want × Index), (∀ p ∈ chosen, p ∈ cs) ∧
      (greedy cov cs).2 = chosen.map (·.2) ∧
      ∀ x, x ∈ (greedy cov cs).1 ↔ (x ∈ cov ∨ ∃ p ∈ chosen, x ∈ p.1) := by
  induction cs generalizing cov with
  | nil => exact ⟨[], by simp, by simp [greedy], by simp [greedy]⟩
  | cons p rest ih =>
    unfold greedy
    split
    · obtain ⟨ch, hsub, hms, hcov⟩ := ih cov
      exact ⟨ch, fun q hq => List.mem_cons_of_mem _ (hsub q hq), hms, hcov⟩
    · obtain ⟨ch, hsub, hms, hcov⟩ := ih (cov ++ p.1)
      refine ⟨p :: ch, ?_, by simp [hms], ?_⟩
      · intro q hq
        rcases List.mem_cons.mp hq with h | h
        · exact h ▸ List.mem_cons_self
        · exact List.mem_cons_of_mem _ (hsub q h)
      · intro x
        rw [hcov x]
        simp only [List.mem_append, List.mem_cons, exists_eq_or_imp]
        exact or_assoc

/-- Everything the greedy loop started with stays covered. -/
theorem greedy_keeps (cov : List Want) (cs : List (List Want × Index)) {x : Want}
    (h : x ∈ cov) : x ∈ (greedy cov cs).1 := by
  obtain ⟨_, _, _, hcov⟩ := greedy_spec cov cs
  exact (hcov x).2 (Or.inl h)

/-- The greedy loop covers the fields of every candidate: a skipped one was already covered. -/
theorem greedy_covers (cov : List Want) (cs : List (List Want × Index)) :
    ∀ p ∈ cs, ∀ x ∈ p.1, x ∈ (greedy cov cs).1 := by
  induction cs generalizing cov with
  | nil => simp
  | cons q rest ih =>
    intro p hp x hx
    unfold greedy
    split
    · rename_i hall
      rcases List.mem_cons.mp hp with h | h
      · subst h
        exact greedy_keeps cov rest (by simpa using (List.all_eq_true.mp hall) x hx)
      · exact ih cov p h x hx
    · rcases List.mem_cons.mp hp with h | h
      · subst h
        exact greedy_keeps _ rest (List.mem_append_right _ hx)
      · exact ih _ p h x hx

/-! ## Modes -/

/-- An enabled mode means the field is not exempt: the exemption check in `merged_indexes_for`
never decides anything once the mode is enabled. -/
theorem not_exempt_of_hasMode {s : ISet} {coll : Nat} {f : Field} {group : Bool} {m : Mode}
    (h : hasMode s coll f group m = true) : isExempt s coll f group = false := by
  unfold hasMode at h
  unfold isExempt
  obtain ⟨p, hp, hpm⟩ := List.any_eq_true.mp h
  simp only [Bool.and_eq_true, beq_iff_eq] at hpm
  simp only [Bool.not_eq_false', List.any_eq_true]
  refine ⟨p, hp, ?_⟩
  cases group <;> simp [scopeFor] at hpm <;> simp [hpm.1]

theorem hasMode_mono {s s' : ISet} (hle : s.le s') {coll : Nat} {f : Field} {group : Bool}
    {m : Mode} (h : hasMode s coll f group m = true) : hasMode s' coll f group m = true := by
  unfold hasMode at *
  obtain ⟨p, hp, hpm⟩ := List.any_eq_true.mp h
  exact List.any_eq_true.mpr ⟨p, hle.2 _ _ _ hp, hpm⟩

theorem isExempt_mono {s s' : ISet} (hle : s.le s') {coll : Nat} {f : Field} {group : Bool}
    (h : isExempt s' coll f group = true) : isExempt s coll f group = true := by
  unfold isExempt at *
  simp only [Bool.not_eq_true', List.any_eq_false] at *
  exact fun p hp => h p (hle.2 _ _ _ hp)

/-! ## `compositeServes` reads the equality fields only through their count and membership -/

theorem contains_congr {l₁ l₂ : List Field} (h : ∀ x, x ∈ l₁ ↔ x ∈ l₂) (y : Field) :
    l₁.contains y = l₂.contains y := by
  apply Bool.eq_iff_iff.mpr
  simp [h]

theorem compositeServes_congr (idx : Index) (r₁ r₂ : Req) (coll : Nat) (group : Bool)
    (hlen : r₁.eq.length = r₂.eq.length) (hmem : ∀ x, x ∈ r₁.eq ↔ x ∈ r₂.eq)
    (hc : r₁.contains = r₂.contains) (ho : r₁.order = r₂.order) :
    compositeServes idx r₁ coll group = compositeServes idx r₂ coll group := by
  have hfield : prefixField r₁ = prefixField r₂ := by
    funext f
    simp only [prefixField, contains_congr hmem, hc]
  have hall : ∀ p : Field → Bool, r₁.eq.all p = r₂.eq.all p := fun p => by
    apply Bool.eq_iff_iff.mpr
    simp only [List.all_eq_true]
    exact ⟨fun h x hx => h x ((hmem x).2 hx), fun h x hx => h x ((hmem x).1 hx)⟩
  unfold compositeServes
  simp only [hlen, hc, ho, hfield, hall]

/-! ## Lists without repetition -/

theorem length_eraseDups_le (l : List Field) : l.eraseDups.length ≤ l.length := by
  generalize hn : l.length = n
  induction n using Nat.strongRecOn generalizing l with
  | _ n ih =>
    cases l with
    | nil => simp
    | cons a as =>
      rw [List.eraseDups_cons]
      have hle := List.length_filter_le (fun b => !b == a) as
      simp only [List.length_cons] at hn ⊢
      have := ih _ (by omega) (as.filter fun b => !b == a) rfl
      omega

theorem nodup_of_eraseDups_length {l : List Field} (h : l.eraseDups.length = l.length) :
    l.Nodup := by
  induction l with
  | nil => simp
  | cons a as ih =>
    rw [List.eraseDups_cons] at h
    simp only [List.length_cons, Nat.add_right_cancel_iff] at h
    have h1 := length_eraseDups_le (as.filter fun b => !b == a)
    have h2 := List.length_filter_le (fun b => !b == a) as
    have hall := List.length_filter_eq_length_iff.mp (show (as.filter fun b => !b == a).length = as.length by omega)
    have hf : (as.filter fun b => !b == a) = as := List.filter_eq_self.mpr hall
    rw [hf] at h
    refine List.nodup_cons.mpr ⟨fun ha => ?_, ih h⟩
    have := hall a ha
    simp at this

/-- A list as long as a repetition-free one with the same elements repeats nothing either. -/
theorem eraseDups_length_of_nodup {S l : List Field} (hS : S.Nodup) (hsub : ∀ x ∈ S, x ∈ l)
    (hlen : l.length = S.length) : l.eraseDups.length = l.length := by
  have h1 : S.length ≤ l.eraseDups.length :=
    hS.length_le_of_subset (fun x hx => List.mem_eraseDups.mpr (hsub x hx))
  have h2 := length_eraseDups_le l
  omega

/-! ## The prefix a requirement holds -/

theorem heldPrefix_prefix (r : Req) (seen : Bool) (fs : List IField) :
    heldPrefix r seen fs <+: fs := by
  induction fs generalizing seen with
  | nil => simp [heldPrefix]
  | cons f fs ih =>
    unfold heldPrefix
    split
    · exact List.prefix_cons_inj f |>.mpr (ih _)
    · exact List.nil_prefix

theorem heldPrefix_field {r : Req} {seen : Bool} {fs : List IField} :
    ∀ f ∈ heldPrefix r seen fs, prefixField r f = true := by
  induction fs generalizing seen with
  | nil => simp [heldPrefix]
  | cons g fs ih =>
    unfold heldPrefix
    split
    · rename_i h
      intro f hf
      rcases List.mem_cons.mp hf with rfl | hf
      · exact (Bool.and_eq_true_iff.mp h).1
      · exact ih f hf
    · simp

/-- A run of prefix fields with the array field at most once, followed by a field that is none, is
the held prefix. -/
theorem heldPrefix_append {r : Req} {pre rest : List IField} {seen : Bool}
    (hall : ∀ f ∈ pre, prefixField r f = true)
    (hcount : (pre.filter (·.mode == .contains)).length + (if seen then 1 else 0) ≤ 1)
    (hstop : ∀ f ∈ rest.head?, prefixField r f = false) :
    heldPrefix r seen (pre ++ rest) = pre := by
  induction pre generalizing seen with
  | nil =>
    cases rest with
    | nil => simp [heldPrefix]
    | cons f fs =>
      have := hstop f (by simp)
      simp [heldPrefix, this]
  | cons f fs ih =>
    have hf := hall f List.mem_cons_self
    have hrest := fun s h => ih (seen := s) (fun g hg => hall g (List.mem_cons_of_mem _ hg)) h
    simp only [List.cons_append, heldPrefix, hf, Bool.true_and]
    cases hm : f.mode == .contains
    · simp only [hm, List.filter_cons, Bool.false_eq_true, ite_false] at hcount
      simp [hrest seen hcount]
    · simp only [hm, List.filter_cons, ite_true, List.length_cons] at hcount
      cases seen
      · simp only [Bool.false_eq_true, ite_false] at hcount
        simp [hrest true (by simp only [ite_true]; omega)]
      · simp at hcount

theorem mem_orderedPaths {pre : List IField} {x : Field} :
    x ∈ orderedPaths pre ↔ ∃ f ∈ pre, f.mode.ordered = true ∧ f.path = x := by
  simp only [orderedPaths, List.mem_map, List.mem_filter]
  exact ⟨fun ⟨f, ⟨h1, h2⟩, h3⟩ => ⟨f, h1, h2, h3⟩, fun ⟨f, h1, h2, h3⟩ => ⟨f, ⟨h1, h2⟩, h3⟩⟩

/-- Every prefix field is an equality or the array field, so the two counts make up its length. -/
theorem orderedPaths_length {r : Req} {pre : List IField}
    (hall : ∀ f ∈ pre, prefixField r f = true) :
    (orderedPaths pre).length + (pre.filter (·.mode == .contains)).length = pre.length := by
  induction pre with
  | nil => rfl
  | cons f fs ih =>
    have h := ih fun g hg => hall g (List.mem_cons_of_mem _ hg)
    have hf := hall f List.mem_cons_self
    simp only [orderedPaths, List.length_map] at h ⊢
    cases hm : f.mode <;> simp_all [prefixField, Mode.ordered] <;> omega

theorem holdsArray_iff {pre : List IField} :
    holdsArray pre = true ↔ (pre.filter (·.mode == .contains)).length ≠ 0 := by
  simp [holdsArray]

/-- What a serving composite looks like. -/
theorem compositeServes_parts {idx : Index} {r : Req} {coll : Nat} {group : Bool}
    (h : compositeServes idx r coll group = true) :
    let n := r.eq.length + r.contains.toList.length
    n ≤ idx.fields.length ∧ (∀ f ∈ idx.fields.take n, prefixField r f = true) ∧
      ((idx.fields.take n).filter (·.mode == .contains)).length = r.contains.toList.length ∧
      (∀ p ∈ r.eq, p ∈ orderedPaths (idx.fields.take n)) ∧
      suffixServes (prefixTail (idx.fields.take n)) (idx.fields.drop n) r.order = true := by
  unfold compositeServes at h
  dsimp only at h ⊢
  split at h
  · contradiction
  · split at h
    · contradiction
    · rename_i hlen
      simp only [Bool.and_eq_true, List.all_eq_true, beq_iff_eq, List.any_eq_true] at h
      obtain ⟨⟨⟨h1, h2⟩, h3⟩, h4⟩ := h
      exact ⟨by omega, h1, h2, fun p hp => mem_orderedPaths.mpr (h3 p hp), h4⟩

end IM
