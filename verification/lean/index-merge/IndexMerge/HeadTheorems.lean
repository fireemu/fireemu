import IndexMerge.HeadPinned
import IndexMerge.Theorems

/-!
# Properties of the head decision

- `head_eq_base_outside_guards`: when no override fires (`guardOf` is none), the head answer is
  the base answer, verdict, members and their order, for the whole query;
  `head_eq_base_off_gate`, `head_eq_base_emulator`, `head_eq_base_enterprise`,
  `head_eq_base_group_outside_guards`: for the emulator policy, on Enterprise and at
  collection-group scope outside the recorded refusal and merge guards.
- `head_override`: what each override answers.
- `first_attempt_kept`: the head keeps a serving base merge outside the plan replacements and array-first refusals.
- `recorded_kinds`, `head_merge_kinds`: a merge the recorded rules add covers every equality by
  a member with that field in an ordered mode and the array filter by a member with that field
  in contains mode.
-/

namespace IM

/-! ## Head and base agree outside the guards -/

/-- Equality includes the selected members, their order and the exact missing-index suggestion. -/
theorem head_eq_base_outside_guards (q : Query) (s : ISet) (p : Policy) (e : Edition)
    (source : QuerySource) (h : guardOf q s p e source = .none) :
    decideHead q s p e source = decideBase q s p e := by
  unfold decideHead guardOf at *
  cases hg : gate p e <;> simp [hg] at h ⊢
  cases hf : arrayFirst q s source (decideBase q s p e) <;> simp [hf] at h ⊢
  cases hd : decideBase q s p e with
  | use i =>
    cases hc : refusesSingleEquality q s i source <;> cases ho : refusesGroupOrdered q s i source <;>
      simp_all
  | merge ms =>
    cases hp : recordedPlan q s source ms with
    | none => simp [hp]
    | some change => cases change <;> simp [hd, hp, PlanChange.guard] at h
  | missing i | assumed i =>
    cases hm : mergeGate q source <;> simp [hd, hm] at h ⊢
    cases hc : recordedCompletion q s source <;> simp [hc] at h ⊢
    split at h <;> contradiction
  | fullScan => rfl

theorem guardOf_off_gate {q : Query} {s : ISet} {p : Policy} {e : Edition}
    (source : QuerySource) (h : gate p e = false) : guardOf q s p e source = .none := by
  unfold guardOf
  simp [h]

/-- Outside the gate the head answer is the base answer. -/
theorem head_eq_base_off_gate {q : Query} {s : ISet} {p : Policy} {e : Edition}
    (source : QuerySource) (h : gate p e = false) :
    decideHead q s p e source = decideBase q s p e := by
  unfold decideHead
  simp [h]

theorem head_eq_base_emulator (q : Query) (s : ISet) (e : Edition)
    (source : QuerySource) :
    decideHead q s .emulator e source = decideBase q s .emulator e :=
  head_eq_base_off_gate source (by simp [gate, Policy.productionRules])

theorem head_eq_base_enterprise (q : Query) (s : ISet) (p : Policy)
    (source : QuerySource) :
    decideHead q s p .enterprise source = decideBase q s p .enterprise :=
  head_eq_base_off_gate source (by simp [gate])

theorem head_eq_base_group_outside_guards
    (q : Query) (s : ISet) (p : Policy) (e : Edition) (source : QuerySource)
    (hg : q.group = true) (ha : guardOf q s p e source ≠ .a)
    (hb : guardOf q s p e source ≠ .b) (hc : guardOf q s p e source ≠ .c)
    (hf : guardOf q s p e source ≠ .arrayFirst) :
    decideHead q s p e source = decideBase q s p e := by
  apply head_eq_base_outside_guards
  unfold guardOf at *
  dsimp only at *
  split <;> simp_all
  split <;> simp_all
  cases hd : decideBase q s p e <;> simp_all [refusesGroupOrdered]
  all_goals repeat first | split <;> simp_all | contradiction
  simp [recordedPlan, hg]

/-- With the recorded canonical shape, one equality requirement, and the base's automatic
mode unopposed by a serving composite, the override is the negation of the direction rule. -/
theorem recorded_refusal_iff_not_automatic_equality_serves
    (q : Query) (s : ISet) (i : Index) (f : IField) (source : QuerySource)
    (hshape : q.equalityRefusal source = true) (heq : (reqOf q).eq.length = 1)
    (harray : (reqOf q).contains = none)
    (horder : (reqOf q).order.all (·.path == NAME) = true)
    (hmode : i.fields.head? = some f)
    (hauto : automaticIndexFor (reqOf q) s q.coll q.group = some i)
    (hcomp : (s.composites.find? (fun c => compositeServes c (reqOf q) q.coll q.group)).isNone = true) :
    refusesSingleEquality q s i source = true ↔
      ¬ AutomaticEqualityServes f.mode (nameDirOf (reqOf q).order) := by
  simp [refusesSingleEquality, AutomaticEqualityServes, hshape, heq, harray, horder, hmode, hauto, hcomp]

/-- What each override answers. -/
theorem head_override (q : Query) (s : ISet) (p : Policy) (e : Edition)
    (source : QuerySource) :
    ((guardOf q s p e source = .c ∨ guardOf q s p e source = .groupOrdered) →
      decideHead q s p e source = unservedDecision (reqOf q) q.coll q.group p e) ∧
    (guardOf q s p e source = .arrayFirst →
      decideHead q s p e source = unservedDecision (reqOf q) q.coll q.group p e true) ∧
    (guardOf q s p e source = .a ∨ guardOf q s p e source = .b →
      ∃ ms, recordedCompletion q s source = some ms ∧ decideHead q s p e source = .merge ms) := by
  unfold decideHead guardOf
  cases gate p e <;> simp
  cases arrayFirst q s source (decideBase q s p e) <;> simp
  cases hd : decideBase q s p e with
  | use i =>
    cases hc : refusesSingleEquality q s i source <;> cases ho : refusesGroupOrdered q s i source <;> simp [hc, ho]
  | merge ms =>
    cases hp : recordedPlan q s source ms with
    | none => simp [hp]
    | some change => cases change <;> simp [hp, PlanChange.guard]
  | missing i | assumed i =>
    cases mergeGate q source <;> simp
    cases recordedCompletion q s source <;> simp
    split <;> simp
  | fullScan => simp

/-! ## The first attempt is kept -/

theorem wantedCount_one {r : Req} (h1 : r.eq.length = 1) (hc : r.contains = none) :
    wantedCount r = 1 := by
  simp [wantedCount, h1, hc]

/-- The head keeps a serving merge outside the recorded plan replacements and array-first refusals. -/
theorem first_attempt_kept (q : Query) (s : ISet) (p : Policy) (e : Edition)
    (source : QuerySource)
    (hm : (mergedIndexesFor (reqOf q) s q.coll q.group).isSome = true)
    (hf : arrayFirst q s source (decideBase q s p e) = false)
    (hplan : ∀ ms, recordedPlan q s source ms = none) :
    decideHead q s p e source = decideBase q s p e := by
  cases hg : gate p e
  · exact head_eq_base_off_gate source hg
  · have hp : p.productionRules = true := by
      simp only [gate, Bool.and_eq_true] at hg
      exact hg.1
    unfold decideHead
    simp only [hg, Bool.not_true, Bool.false_eq_true, ite_false, hf]
    cases hd : decideBase q s p e with
    | use i =>
      simp only
      split
      · rename_i hr
        exfalso
        rcases Bool.or_eq_true_iff.mp hr with hr | hr
        · simp only [refusesSingleEquality, Bool.and_eq_true, beq_iff_eq,
            Option.isNone_iff_eq_none] at hr
          obtain ⟨⟨⟨⟨⟨⟨_, hlen⟩, hcon⟩, _⟩, _⟩, _⟩, _⟩ := hr
          have hw := wantedCount_one hlen hcon
          rw [merged_refuses_few (by omega)] at hm
          simp at hm
        · unfold refusesGroupOrdered at hr
          simp only [Bool.and_eq_true, Bool.or_eq_true, Query.singleEquality,
            List.isEmpty_iff] at hr
          obtain ⟨⟨⟨_, hq⟩, _⟩, _⟩ := hr
          have hw : wantedCount (reqOf q) ≤ 1 := by
            rcases hq with ⟨⟨_, he⟩, _⟩ | ⟨he, _⟩
            · split at he <;> simp_all [wantedCount, reqOf, eqFields, containsField, addUniq]
              split <;> simp
            · simp [wantedCount, reqOf, eqFields, containsField, he]
          rw [merged_refuses_few (by omega)] at hm
          simp at hm
      · rfl
    | merge ms => simp [hplan ms]
    | missing i | assumed i =>
      exfalso
      obtain ⟨ms, hms⟩ := Option.isSome_iff_exists.mp hm
      unfold decideBase decideQuery decideReq at hd
      revert hd
      cases automaticIndexFor (reqOf q) s q.coll q.group <;>
        cases s.composites.find? (fun i => compositeServes i (reqOf q) q.coll q.group) <;>
        simp [hp, hms]
    | fullScan i => rfl

/-- A base merge keeps its members and order outside the plan replacements and array-first refusals. -/
theorem base_merge_kept (q : Query) (s : ISet) (p : Policy) (e : Edition) (ms : List Index)
    (source : QuerySource) (h : decideBase q s p e = .merge ms)
    (hf : arrayFirst q s source (.merge ms) = false)
    (hp : recordedPlan q s source ms = none) :
    decideHead q s p e source = .merge ms := by
  unfold decideHead
  cases gate p e <;> simp [h, hp, hf]

/-- Two related carriers of the form the search ends in leave no carrier that stands alone, and not
the absence of one either. -/
theorem carrierChoice_multiple {r : Req} {s : ISet} {coll : Nat} {group : Bool} {t : Field}
    (h : 2 ≤ (relatedCarriers r s coll true).length ∨
      (relatedCarriers r s coll true = [] ∧ 2 ≤ (relatedCarriers r s coll false).length)) :
    carrierChoice r s coll group t ≠ .noCarrier ∧
      ∀ idx, carrierChoice r s coll group t ≠ .member idx true := by
  unfold carrierChoice
  dsimp only
  rcases h with h | ⟨h0, h⟩
  · have h1 : ((relatedCarriers r s coll true).length == 1) = false := by simp; omega
    have he : (relatedCarriers r s coll true).isEmpty = false := by
      cases hl : relatedCarriers r s coll true <;> simp [hl] at h ⊢
    rw [h1, he]
    split <;> simp
    split <;> simp
  · have h1 : ((relatedCarriers r s coll false).length == 1) = false := by simp; omega
    have he : (relatedCarriers r s coll false).isEmpty = false := by
      cases hl : relatedCarriers r s coll false <;> simp [hl] at h ⊢
    rw [h0, h1, he]
    simp
    split <;> simp

/-- A related carrier, none of them qualified. -/
theorem carrierChoice_unqualified {r : Req} {s : ISet} {coll : Nat} {group : Bool} {t : Field}
    (hrelated : relatedCarriers r s coll true ++ relatedCarriers r s coll false ≠ [])
    (hnone : ∀ idx ∈ relatedCarriers r s coll true ++ relatedCarriers r s coll false,
      qualifiedCarrier r coll group t idx = false) :
    carrierChoice r s coll group t = .unavailable := by
  have hf : ∀ last, (relatedCarriers r s coll last).filter (qualifiedCarrier r coll group t) = [] := by
    intro last
    rw [List.filter_eq_nil_iff]
    intro idx hidx
    have := hnone idx (by cases last <;> simp [hidx])
    simp [this]
  unfold carrierChoice
  simp only [hf]
  split
  · rename_i he
    simp only [Bool.and_eq_true, List.isEmpty_iff] at he
    simp [he.1, he.2] at hrelated
  · rfl

/-- Two or more related carriers preserve any served base merge for the implicit-order
carrier shape, including the base member order. -/
theorem multiple_related_carriers_keep_implicit_plan
    (q : Query) (s : ISet) (p : Policy) (e : Edition) (ms : List Index) (t : Field)
    (horder : q.orderBy = []) (hgroup : q.group = false)
    (hcontains : (reqOf q).contains = some t)
    (hcarriers : 2 ≤ (relatedCarriers (reqOf q) s q.coll true).length ∨
      (relatedCarriers (reqOf q) s q.coll true = [] ∧
        2 ≤ (relatedCarriers (reqOf q) s q.coll false).length))
    (hbase : decideBase q s p e = .merge ms) :
    decideHead q s p e .plain = .merge ms := by
  apply base_merge_kept q s p e ms .plain hbase
  · simp [arrayFirst, horder, hcontains]
    split <;> simp
  obtain ⟨hno, halone⟩ := carrierChoice_multiple (group := false) (t := t) hcarriers
  simp only [recordedPlan, horder, hgroup, hcontains]
  cases hc : carrierChoice (reqOf q) s q.coll false t with
  | noCarrier => exact absurd hc hno
  | unavailable =>
    simp
    exact fun _ two _ => two
  | member idx alone =>
    cases alone with
    | true => exact absurd hc (halone idx)
    | false =>
      simp
      exact fun _ two _ => two

/-- Related indexes that all fall outside the qualifying scope, prefix or suffix keep the base
merge for the implicit-order carrier shape. -/
theorem unqualified_carrier_keeps_implicit_plan
    (q : Query) (s : ISet) (p : Policy) (e : Edition) (ms : List Index) (t : Field)
    (horder : q.orderBy = []) (hgroup : q.group = false)
    (hcontains : (reqOf q).contains = some t)
    (hrelated : relatedCarriers (reqOf q) s q.coll true ++
      relatedCarriers (reqOf q) s q.coll false ≠ [])
    (hqualified : ∀ idx ∈ relatedCarriers (reqOf q) s q.coll true ++
      relatedCarriers (reqOf q) s q.coll false,
      qualifiedCarrier (reqOf q) q.coll false t idx = false)
    (hbase : decideBase q s p e = .merge ms) :
    decideHead q s p e .plain = .merge ms := by
  apply base_merge_kept q s p e ms .plain hbase
  · simp [arrayFirst, horder, hcontains]
    split <;> simp
  simp [recordedPlan, horder, hgroup, hcontains, carrierChoice_unqualified hrelated hqualified]
  exact fun _ two _ => two

/-! ## Coverage by kind of the recorded merges -/

/-- The chosen carrier is a configured composite that serves its equalities and the array field. -/
theorem carrierChoice_member {r : Req} {s : ISet} {coll : Nat} {group : Bool} {t : Field}
    {idx : Index} {alone : Bool} (h : carrierChoice r s coll group t = .member idx alone) :
    idx ∈ s.composites ∧ qualifiedCarrier r coll group t idx = true := by
  have key : ∀ last, idx ∈ (relatedCarriers r s coll last).filter (qualifiedCarrier r coll group t) →
      idx ∈ s.composites ∧ qualifiedCarrier r coll group t idx = true := by
    intro last hm
    obtain ⟨h1, h2⟩ := List.mem_filter.mp hm
    exact ⟨(List.mem_filter.mp h1).1, h2⟩
  unfold carrierChoice at h
  dsimp only at h
  split at h
  · rename_i i hl
    cases h
    exact key true (by rw [hl]; exact List.mem_singleton_self _)
  · contradiction
  · split at h
    · rename_i i hl
      cases h
      exact key false (by rw [hl]; exact List.mem_singleton_self _)
    · contradiction
    · split at h <;> contradiction

theorem automaticMembers_spec {s : ISet} {coll : Nat} {group : Bool} {m : Mode}
    {fs : List Field} {ms : List Index} (h : automaticMembers s coll group m fs = some ms) :
    ms = fs.map fun f => singleFieldIndex coll group f m m := by
  unfold automaticMembers at h
  split at h
  · cases h; rfl
  · contradiction

theorem automatic_member_field {coll : Nat} {group : Bool} {m : Mode} {fs : List Field}
    {f : Field} (hf : f ∈ fs) (hm : m.ordered = true) :
    ∃ mi ∈ fs.map (fun f => singleFieldIndex coll group f m m),
      ∃ fld ∈ mi.fields, fld.path = f ∧ fld.mode.ordered = true :=
  ⟨singleFieldIndex coll group f m m, List.mem_map_of_mem hf, ⟨f, m⟩,
    by simp [singleFieldIndex], rfl, hm⟩

/-- A recorded merge covers every equality by a member with that field in an ordered mode, and
the array filter by a member with that field in contains mode. -/
theorem recorded_kinds {r : Req} {s : ISet} {coll : Nat} {group : Bool} {ms : List Index}
    (h : recordedMerge r s coll group = some ms) :
    (∀ f ∈ r.eq, ∃ m ∈ ms, ∃ fld ∈ m.fields, fld.path = f ∧ fld.mode.ordered = true) ∧
      (∀ t, r.contains = some t →
        ∃ m ∈ ms, ∃ fld ∈ m.fields, fld.path = t ∧ fld.mode = .contains) := by
  unfold recordedMerge at h
  split at h
  · contradiction
  · split at h
    · contradiction
    · rename_i t ht
      simp only at h
      split at h
      · -- (a)
        split at h
        · obtain ⟨ms0, hms0, rfl⟩ := Option.map_eq_some_iff.mp h
          rw [automaticMembers_spec hms0]
          refine ⟨fun f hf => ?_, fun t' ht' => ?_⟩
          · obtain ⟨mi, hmi, hfld⟩ :=
              automatic_member_field (coll := coll) (group := group) (m := .desc)
                (mem_sortFields.mpr hf) rfl
            exact ⟨mi, List.mem_cons_of_mem _ hmi, hfld⟩
          · rw [ht] at ht'
            cases ht'
            exact ⟨_, List.mem_cons_self, ⟨t, .contains⟩, by simp [singleFieldIndex], rfl, rfl⟩
        · contradiction
      · -- (b)
        split at h
        · rename_i idx alone hcar
          obtain ⟨ms0, hms0, rfl⟩ := Option.map_eq_some_iff.mp h
          rw [automaticMembers_spec hms0]
          have hq := (carrierChoice_member hcar).2
          simp only [qualifiedCarrier, Bool.and_eq_true] at hq
          have hfields := fields_of_serves hq.2
          refine ⟨fun f hf => ?_, fun t' ht' => ?_⟩
          · by_cases hsp : (orderedPaths (heldPrefix r false idx.fields)).contains f = true
            · obtain ⟨fld, hfld, hfp⟩ :=
                hfields.1 f (List.mem_eraseDups.mpr (List.contains_iff_mem.mp hsp))
              exact ⟨idx, List.mem_cons_self, fld, hfld, hfp⟩
            · have hnot : (!(orderedPaths (heldPrefix r false idx.fields)).contains f) = true := by
                simpa using hsp
              obtain ⟨mi, hmi, hfld⟩ :=
                automatic_member_field (coll := coll) (group := group) (m := .asc)
                  (fs := (sortFields r.eq).filter
                    (fun f => !(orderedPaths (heldPrefix r false idx.fields)).contains f))
                  (List.mem_filter.mpr ⟨mem_sortFields.mpr hf, hnot⟩) rfl
              exact ⟨mi, List.mem_cons_of_mem _ hmi, hfld⟩
          · rw [ht] at ht'
            cases ht'
            obtain ⟨fld, hfld, hfp⟩ := hfields.2 t rfl
            exact ⟨idx, List.mem_cons_self, fld, hfld, hfp⟩
        · contradiction

/-- A different relevant configuration excludes this particular row even when another row applies. -/
theorem different_catalog_excludes_row (q : Query) (s : ISet) (source : QuerySource)
    (row : ServingCatalog × List Index) (different : relevantCatalog q s ≠ row.1) :
    (servingRows q source).find? (fun candidate => relevantCatalog q s == candidate.1) ≠ some row := by
  intro found
  have matched := List.find?_some found
  exact different (by simpa using matched)

/-- A configuration mismatch rules out every applicable serving row, including rows sharing the same query. -/
theorem completion_outside_serving_catalogs (q : Query) (s : ISet) (source : QuerySource)
    (different : ∀ row ∈ servingRows q source, relevantCatalog q s ≠ row.1) :
    recordedCompletion q s source = earlierCompletion q s := by
  have h : (servingRows q source).find? (fun row => relevantCatalog q s == row.1) = none := by
    apply List.find?_eq_none.mpr
    simpa using different
  simp [recordedCompletion, h]

/-- Outside the serving catalogs, only a separately applicable earlier rule or strict refusal can change the base. -/
theorem head_eq_base_outside_serving_catalogs (q : Query) (s : ISet) (p : Policy) (e : Edition)
    (source : QuerySource) (different : ∀ row ∈ servingRows q source, relevantCatalog q s ≠ row.1)
    (earlier : earlierCompletion q s = none)
    (refusal : arrayFirst q s source (decideBase q s p e) = false)
    (single : ∀ i, decideBase q s p e = .use i →
      (refusesSingleEquality q s i source || refusesGroupOrdered q s i source) = false)
    (plan : ∀ ms, decideBase q s p e = .merge ms → recordedPlan q s source ms = none) :
    decideHead q s p e source = decideBase q s p e := by
  unfold decideHead
  simp only [refusal, Bool.false_eq_true, ite_false]
  split
  · rfl
  cases hd : decideBase q s p e <;>
    simp_all [completion_outside_serving_catalogs q s source different]

/-- Outside the six serving configurations, the only changes to the pinned decision are the production-rules refusals. Q5 and Q12 use the membership-first suggestion, Q7 refuses a group ordered index, and Q2 extends the ascending single-equality refusal to collection queries. -/
theorem head_outside_serving_catalogs (q : Query) (s : ISet) (p : Policy) (e : Edition)
    (source : QuerySource) (different : ∀ row ∈ servingRows q source, relevantCatalog q s ≠ row.1) :
    decideHead q s p e source =
      if gate p e && arrayFirst q s source (decideBase q s p e) then
        unservedDecision (reqOf q) q.coll q.group p e true
      else if gate p e && (match decideBase q s p e with
          | .use i => refusesGroupOrdered q s i source ||
              (!q.group && nameDirOf (reqOf q).order == .asc && refusesSingleEquality q s i source)
          | _ => false) then
        unservedDecision (reqOf q) q.coll q.group p e
      else Pinned.decideHead q s p e source := by
  have completion :
      (if mergeGate q source then recordedCompletion q s source else none) =
      (if Pinned.mergeGate q source then Pinned.recordedMerge (reqOf q) s q.coll q.group else none) := by
    rw [completion_outside_serving_catalogs q s source different]
    cases hg : q.group with
    | false => simp [earlierCompletion, mergeGate, Pinned.mergeGate, hg]; rfl
    | true =>
      have noCarrier (t : Field) (i : Index) (alone : Bool) :
          carrierChoice (reqOf q) s q.coll true t ≠ .member i alone := by
        intro hc
        have := (carrierChoice_member hc).2
        cases hs : i.scope <;> simp [qualifiedCarrier, compositeServes, hs] at this
      cases hd : nameDirOf (reqOf q).order with
      | asc =>
        have noMerge : recordedMerge (reqOf q) s q.coll true = none := by
          unfold recordedMerge
          split
          · rfl
          · cases (reqOf q).contains with
            | none => rfl
            | some t =>
              cases hc : carrierChoice (reqOf q) s q.coll true t with
              | member i alone => exact absurd hc (noCarrier t i alone)
              | noCarrier | unavailable => simp [hd, hc]
        simp [earlierCompletion, mergeGate, Pinned.mergeGate, hg, hd, noMerge]
      | desc =>
        by_cases hn : (reqOf q).eq.length = 2 <;>
          simp [earlierCompletion, mergeGate, Pinned.mergeGate, hg, hd, hn] <;> rfl
  unfold decideHead Pinned.decideHead
  simp only [show Pinned.gate = gate from rfl, show Pinned.recordedPlan = recordedPlan from rfl,
    show Pinned.PlanChange.members = PlanChange.members from rfl]
  cases gate p e <;> simp
  cases arrayFirst q s source (decideBase q s p e) <;> simp
  cases decideBase q s p e with
  | use i =>
    have single : Pinned.refusesSingleEquality q s i source =
        (if !q.group && nameDirOf (reqOf q).order == .asc then false else refusesSingleEquality q s i source) := by
      cases hgroup : q.group <;> cases hd : nameDirOf (reqOf q).order <;>
        simp [Pinned.refusesSingleEquality, refusesSingleEquality, Pinned.Query.equalityRefusal,
          Query.equalityRefusal, hgroup, hd] <;> rfl
    simp only [single]
    cases q.group <;> cases nameDirOf (reqOf q).order <;> cases refusesSingleEquality q s i source <;>
      cases refusesGroupOrdered q s i source <;> rfl
  | merge | fullScan => rfl
  | missing i | assumed i =>
    cases hn : mergeGate q source <;> cases hp : Pinned.mergeGate q source <;>
      simp [hn, hp] at completion ⊢ <;>
      cases hc : Pinned.recordedMerge (reqOf q) s q.coll q.group <;> simp_all

/-- A differing decision outside the recorded serving configurations is missing under Production or assumed under ProductionReport, always on Standard. -/
theorem strict_refusal_outside_serving_catalogs (q : Query) (s : ISet) (p : Policy) (e : Edition)
    (source : QuerySource) (different : ∀ row ∈ servingRows q source, relevantCatalog q s ≠ row.1)
    (changed : decideHead q s p e source ≠ Pinned.decideHead q s p e source) :
    p.productionRules = true ∧ e = .standard ∧ ∃ i,
      decideHead q s p e source = (if p.assumes then .assumed i else .missing i) := by
  have answer := head_outside_serving_catalogs q s p e source different
  have refusal : gate p e = true ∧ ∃ first : Bool,
      decideHead q s p e source = unservedDecision (reqOf q) q.coll q.group p e first := by
    split at answer
    · rename_i h
      exact ⟨(Bool.and_eq_true_iff.mp h).1, true, answer⟩
    · cases hg : gate p e with
      | false => exact (changed (by simpa [hg] using answer)).elim
      | true =>
        refine ⟨rfl, false, ?_⟩
        split at answer <;> split at answer <;> first | exact answer | exact (changed answer).elim
  obtain ⟨active, first, result⟩ := refusal
  obtain ⟨production, rfl⟩ : p.productionRules = true ∧ e = .standard := by simpa [gate] using active
  refine ⟨production, rfl, ?_⟩
  rw [result]
  unfold unservedDecision
  exact ⟨_, by cases p.assumes <;> rfl⟩

/-- Outside Standard's production rules all four refusal exceptions disappear, even on a serving catalog. -/
theorem head_eq_pinned_off_gate (q : Query) (s : ISet) (p : Policy) (e : Edition)
    (source : QuerySource) (offGate : p.productionRules = false ∨ e = .enterprise) :
    decideHead q s p e source = Pinned.decideHead q s p e source := by
  rcases offGate with hp | rfl <;> simp_all [decideHead, Pinned.decideHead, gate, Pinned.gate]

theorem canonicalCarrier_fields {i : Index} {f : IField} (h : f ∈ (canonicalCarrier i).fields) :
    f ∈ i.fields := by
  unfold canonicalCarrier at h
  split at h
  · rename_i hf
    rw [hf]
    simp only [List.mem_cons, List.not_mem_nil, or_false] at h ⊢
    exact h.symm
  · exact h

/-- The configured index has every field of the recorded carrier it stands for. -/
theorem catalogEntry_fields {s : ISet} {m : Index} {f : IField} (h : f ∈ m.fields) :
    f ∈ (catalogEntry s m).fields := by
  unfold catalogEntry
  cases hf : s.composites.find? (fun i => i == m || canonicalCarrier i == m) with
  | none => exact h
  | some i =>
    have := List.find?_some hf
    simp only [Bool.or_eq_true, beq_iff_eq] at this
    rcases this with rfl | rfl
    · exact h
    · exact canonicalCarrier_fields h

/-- Every row of the serving catalogs names a member for each filter, by its own kind. -/
theorem servingRows_kinds {q : Query} {source : QuerySource} {row : ServingCatalog × List Index}
    (hm : row ∈ servingRows q source) :
    (∀ f ∈ (reqOf q).eq, ∃ m ∈ row.2, ∃ fld ∈ m.fields, fld.path = f ∧ fld.mode.ordered = true) ∧
      (∀ t, (reqOf q).contains = some t →
        ∃ m ∈ row.2, ∃ fld ∈ m.fields, fld.path = t ∧ fld.mode = .contains) := by
  unfold servingRows at hm
  split at hm <;> try dsimp only at hm
  · split at hm <;> simp_all [singleFieldIndex, Mode.ordered]
  · split at hm
    · simp at hm
    · simp only [List.mem_append] at hm
      rcases hm with (hm | hm) | hm <;> split at hm <;>
        simp_all [singleFieldIndex, Mode.ordered]
      rcases hm with rfl | rfl <;> simp
  · simp at hm

theorem completion_kinds {q : Query} {s : ISet} {source : QuerySource} {ms : List Index}
    (h : recordedCompletion q s source = some ms) :
    (∀ f ∈ (reqOf q).eq, ∃ m ∈ ms, ∃ fld ∈ m.fields, fld.path = f ∧ fld.mode.ordered = true) ∧
      (∀ t, (reqOf q).contains = some t →
        ∃ m ∈ ms, ∃ fld ∈ m.fields, fld.path = t ∧ fld.mode = .contains) := by
  unfold recordedCompletion at h
  rcases Option.or_eq_some_iff.mp h with found | ⟨_, old⟩
  · obtain ⟨row, hrow, rfl⟩ := Option.map_eq_some_iff.mp found
    obtain ⟨heq, harray⟩ := servingRows_kinds (List.mem_of_find?_eq_some hrow)
    refine ⟨fun f hf => ?_, fun t ht => ?_⟩
    · obtain ⟨m, hm, fld, hfld, h⟩ := heq f hf
      exact ⟨_, List.mem_map_of_mem hm, fld, catalogEntry_fields hfld, h⟩
    · obtain ⟨m, hm, fld, hfld, h⟩ := harray t ht
      exact ⟨_, List.mem_map_of_mem hm, fld, catalogEntry_fields hfld, h⟩
  · unfold earlierCompletion at old
    dsimp only at old
    split at old
    · contradiction
    · exact recorded_kinds old

/-- A head merge is the base merge, the result of a recorded plan replacement of that merge,
or a recorded merge with coverage by kind. -/
theorem head_merge_kinds (q : Query) (s : ISet) (p : Policy) (e : Edition) (ms : List Index)
    (source : QuerySource) (h : decideHead q s p e source = .merge ms) :
    decideBase q s p e = .merge ms ∨
      (∃ before change, decideBase q s p e = .merge before ∧
        recordedPlan q s source before = some change ∧ change.members = ms) ∨
      (recordedCompletion q s source = some ms ∧
        (∀ f ∈ (reqOf q).eq, ∃ m ∈ ms, ∃ fld ∈ m.fields, fld.path = f ∧ fld.mode.ordered = true) ∧
        (∀ t, (reqOf q).contains = some t →
          ∃ m ∈ ms, ∃ fld ∈ m.fields, fld.path = t ∧ fld.mode = .contains)) := by
  unfold decideHead at h
  cases hg : gate p e
  · simp only [hg, Bool.not_false, ite_true] at h
    exact Or.inl h
  · simp only [hg, Bool.not_true, Bool.false_eq_true, ite_false] at h
    split at h
    · simp only [unservedDecision, ite_true] at h
      split at h
      · contradiction
      · cases e <;> contradiction
    cases hd : decideBase q s p e with
    | use i =>
      rw [hd] at h
      simp only at h
      split at h
      · unfold unservedDecision at h
        simp only at h
        split at h
        · cases h
        · split at h <;> cases h
      · cases h
    | merge ms' =>
      rw [hd] at h
      cases hp : recordedPlan q s source ms' with
      | none =>
        simp [hp] at h
        exact Or.inl (by simpa using congrArg Decision.merge h)
      | some change =>
        simp [hp, Function.comp_def] at h
        exact Or.inr (Or.inl ⟨ms', change, rfl, hp, h⟩)
    | missing i | assumed i =>
      cases hm : mergeGate q source
      · simp [hd, hm] at h
      · simp only [hd, hm, ite_true] at h
        cases hr : recordedCompletion q s source with
        | none => rw [hr] at h; cases h
        | some ms' =>
          rw [hr] at h
          cases h
          exact Or.inr (Or.inr ⟨by simp, completion_kinds hr⟩)
    | fullScan i =>
      rw [hd] at h
      cases h

end IM
