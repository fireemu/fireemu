module FemuRtdbOptionalConcat

open FStar.Classical

// Each operand starts in an accepting state and has an edge to an accepting terminal for the same nonempty class.
// Concatenation lets every accepting state also follow the initial edges of all later operands.
type subset =
  | Initial
  | Suffix : first:pos -> subset
  | Dead

let has_terminal (count:nat) (s:subset) (target:pos) : prop =
  match s with
  | Suffix first -> first <= target /\ target <= count
  | _ -> False

let explicit_step (count:nat) (s:subset) (hit:bool) (target:pos) : prop =
  hit /\ target <= count /\
  (s == Initial \/ (exists (source:pos). has_terminal count s source /\ source < target))

let compact_step (count:nat) (s:subset) (hit:bool) : subset =
  if not hit then Dead else
  match s with
  | Initial -> if count = 0 then Dead else Suffix 1
  | Suffix first -> if first < count then Suffix (first + 1) else Dead
  | Dead -> Dead

let step_equivalence (count:nat) (s:subset) (hit:bool) (target:pos)
  : Lemma (has_terminal count (compact_step count s hit) target <==> explicit_step count s hit target) =
  match s with
  | Suffix first ->
    if hit && first < count && first < target && target <= count then
      exists_intro (fun (source:pos) -> has_terminal count s source /\ source < target) first
  | _ -> ()

let rec follow_matching (count:nat) (units:nat) : Tot subset (decreases units) =
  if units = 0 then Initial else compact_step count (follow_matching count (units - 1)) true

let rec chain_reachable (count:nat) (units:pos{units <= count})
  : Lemma (ensures (follow_matching count units == Suffix units)) (decreases units) =
  if units > 1 then chain_reachable count (units - 1)

let empty_reachable (count:nat)
  : Lemma (follow_matching count (count + 1) == Dead) =
  if count > 0 then chain_reachable count count

let suffixes_distinct (count:nat) (left:pos) (right:pos)
  : Lemma (requires left < right /\ right <= count)
          (ensures has_terminal count (Suffix left) left /\ ~(has_terminal count (Suffix right) left)) = ()

// The initial subset is the only one containing an operand's initial state, and other nonempty subsets are suffixes.
// The representable subset indices, including the empty subset, are exactly 0 through count + 1.
let valid (count:nat) (s:subset) : prop =
  match s with
  | Suffix first -> first <= count
  | _ -> True

let index (count:nat) (s:subset{valid count s}) : nat =
  match s with
  | Initial -> 0
  | Suffix first -> first
  | Dead -> count + 1

let by_index (count:nat) (i:nat{i <= count + 1}) : s:subset{valid count s} =
  if i = 0 then Initial else if i = count + 1 then Dead else Suffix i

let index_roundtrip (count:nat) (s:subset{valid count s})
  : Lemma (by_index count (index count s) == s) =
  match s with
  | Initial | Suffix _ | Dead -> ()

let subset_roundtrip (count:nat) (i:nat{i <= count + 1})
  : Lemma (index count (by_index count i) == i) = ()
