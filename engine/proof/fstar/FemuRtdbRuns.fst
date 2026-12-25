module FemuRtdbRuns

open FStar.Classical

// Each adjacent pair of rows agrees on acceptance, edge labels and how to reach the corresponding target.
let aligned (row previous current:nat) : prop =
  (previous == row /\ current == row + 1) \/
  (previous =!= row /\ current =!= row + 1 /\ current == previous)

let project (lo target row:nat) : nat =
  if target = lo + 1 then row + 1 else target

let rec projected (to_state:nat -> nat) (lo row:nat)
  : Lemma (requires lo <= row /\
             (forall (q:nat). lo < q /\ q <= row ==> aligned q (to_state (q - 1)) (to_state q)))
          (ensures to_state row == project lo (to_state lo) row /\
             (to_state row == row + 1 <==> to_state lo == lo + 1))
          (decreases row) =
  if row > lo then (
    projected to_state lo (row - 1);
    assert (aligned row (to_state (row - 1)) (to_state row))
  )

// The endpoints used by graph_run_targets describe exactly the image of a nonempty interval.
let image (lo hi target q:nat)
  : Lemma (requires lo <= hi)
          (ensures (target <= q /\ q <= project lo target hi) <==>
            (exists (row:nat). lo <= row /\ row <= hi /\ project lo target row == q)) =
  if target <= q && q <= project lo target hi then (
    let row = if target = lo + 1 then q - 1 else lo in
    exists_intro (fun (i:nat) -> lo <= i /\ i <= hi /\ project lo target i == q) row
  )

type span = { first:nat; last:(z:nat{first <= z}) }

let covers (s:span) (x:nat) : prop = s.first <= x /\ x <= s.last

// Merging the next sorted span with the last output span preserves membership, including at a shared boundary.
let merge (a b:span) (x:nat)
  : Lemma (requires a.first <= b.first /\ b.first <= a.last + 1)
          (ensures (covers a x \/ covers b x) <==>
            (a.first <= x /\ x <= (if a.last < b.last then b.last else a.last))) = ()

let rec has (rs:list span) (x:nat) : prop =
  match rs with
  | [] -> False
  | s::rest -> covers s x \/ has rest x

let rec canonical (rs:list span) : prop =
  match rs with
  | [] | [_] -> True
  | s::t::rest -> s.last + 1 < t.first /\ canonical (t::rest)

let rec below (s:span) (rest:list span) (x:nat)
  : Lemma (requires canonical (s::rest) /\ x < s.first)
          (ensures ~(has (s::rest) x))
          (decreases rest) =
  match rest with
  | [] -> ()
  | t::tail -> below t tail x

let after (s:span) (rest:list span) (x:nat)
  : Lemma (requires canonical (s::rest) /\ x <= s.last + 1)
          (ensures ~(has rest x)) =
  match rest with
  | [] -> ()
  | t::tail -> below t tail x

let same (a b:list span) : prop = forall (x:nat). has a x <==> has b x

let equal_tail (s:span) (a b:list span) (x:nat)
  : Lemma (requires canonical (s::a) /\ canonical (s::b) /\ same (s::a) (s::b))
          (ensures has a x <==> has b x) =
  if x <= s.last then (after s a x; after s b x)

let rec unique (a b:list span)
  : Lemma (requires canonical a /\ canonical b /\ same a b)
          (ensures a == b) (decreases a) =
  match a, b with
  | [], [] -> ()
  | s::_, [] -> assert (has a s.first)
  | [], t::_ -> assert (has b t.first)
  | s::xs, t::ys ->
    if s.first < t.first then below t ys s.first;
    if t.first < s.first then below s xs t.first;
    assert (s.first == t.first);
    if s.last < t.last then after s xs (s.last + 1);
    if t.last < s.last then after t ys (t.last + 1);
    assert (s == t);
    forall_intro (move_requires (equal_tail s xs ys));
    unique xs ys
