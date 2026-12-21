module FemuRtdbFinite

// The reference steps every reachable subset on every input unit before minimization, including a step to the empty subset.
noeq type dfa = {
  start: nat;
  step: nat -> nat -> nat;
  accepts: nat -> bool
}

type word = list nat

let rec width (w:word) : nat =
  match w with
  | [] -> 0
  | _::tail -> 1 + width tail

let rec join (w v:word) : word =
  match w with
  | [] -> v
  | x::tail -> x::join tail v

let rec run (d:dfa) (q:nat) (w:word) : Tot nat (decreases w) =
  match w with
  | [] -> q
  | x::tail -> run d (d.step q x) tail

let rec append_run (d:dfa) (q:nat) (w v:word)
  : Lemma (ensures (run d q (join w v) == run d (run d q w) v /\ width (join w v) == width w + width v)) (decreases w) =
  match w with
  | [] -> ()
  | x::tail -> append_run d (d.step q x) tail v

let accepted (d:dfa) (w:word) : prop = d.accepts (run d d.start w)
let longest (d:dfa) (w:word) : prop =
  accepted d w /\ (forall (v:word). accepted d v ==> width v <= width w)
let shortest (d:dfa) (w:word) : prop =
  accepted d w /\ (forall (v:word). accepted d v ==> width v >= width w)

// The two prefixes end on opposite sides of a nonempty middle word. If they reached the same state, the middle could be skipped or duplicated.
let prefixes_distinct (d:dfa) (p middle s:word)
  : Lemma (requires width middle > 0 /\ (longest d (join p (join middle s)) \/ shortest d (join p (join middle s))))
          (ensures run d d.start p =!= run d d.start (join p middle)) =
  let q = run d d.start p in
  append_run d d.start p middle;
  append_run d d.start p (join middle s);
  append_run d q middle s;
  if q = run d d.start (join p middle) then (
    append_run d d.start p s;
    assert (accepted d (join p s));
    append_run d q middle (join middle s);
    append_run d d.start p (join middle (join middle s));
    assert (accepted d (join p (join middle (join middle s))))
  )

// One further unit reaches a subset distinct from every prefix, even when the longest accepted word uses the whole alphabet.
let beyond_longest (d:dfa) (p s:word) (unit_value:nat)
  : Lemma (requires longest d (join p s))
          (ensures run d d.start p =!= run d d.start (join (join p s) [unit_value])) =
  let extended = join (join p s) [unit_value] in
  append_run d d.start p s;
  append_run d d.start (join p s) [unit_value];
  append_run d d.start extended s;
  if run d d.start p = run d d.start extended then
    assert (accepted d (join extended s))

// A chain with an accepting terminal can reach that terminal in exactly its width in units. Repeating that witness reaches the length bound.
let rec copies (w:word) (n:nat) : Tot word (decreases n) =
  if n = 0 then [] else join w (copies w (n - 1))

let rec copies_width (d:dfa) (w:word) (n:nat)
  : Lemma (ensures (width (copies w n) == width w * n)) (decreases n) =
  if n > 0 then (
    copies_width d w (n - 1);
    append_run d d.start w (copies w (n - 1))
  )

let finite_subsets (length count:nat)
  : k:nat{k == length * count + 2} =
  length * count + 2

// A repetition accepts concatenations of child words. Bound any such decomposition, independent of the choice of words or of ambiguity.
let rec concatenate (pieces:list word) : word =
  match pieces with
  | [] -> []
  | w::rest -> join w (concatenate rest)

let rec piece_count (pieces:list word) : nat =
  match pieces with
  | [] -> 0
  | _::rest -> 1 + piece_count rest

let rec within (lo hi:nat) (pieces:list word) : prop =
  match pieces with
  | [] -> True
  | w::rest -> lo <= width w /\ width w <= hi /\ within lo hi rest

let rec length_bounds (d:dfa) (lo hi:nat) (pieces:list word)
  : Lemma (requires within lo hi pieces)
          (ensures lo * piece_count pieces <= width (concatenate pieces) /\ width (concatenate pieces) <= hi * piece_count pieces)
          (decreases pieces) =
  match pieces with
  | [] -> ()
  | w::rest ->
    length_bounds d lo hi rest;
    append_run d d.start w (concatenate rest)

let finite_guard (d:dfa) (w:word) (count:nat) (pieces:list word)
  : Lemma (requires within 0 (width w) pieces /\ piece_count pieces <= count)
          (ensures width (concatenate pieces) <= width (copies w count) /\ finite_subsets (width w) count == width (copies w count) + 2) =
  copies_width d w count;
  length_bounds d 0 (width w) pieces

// The upper bound may be the largest component of this one decomposition, even if the child language is infinite.
let nonempty_guard (d:dfa) (min_count hi:nat) (pieces:list word)
  : Lemma (requires within 1 hi pieces /\ piece_count pieces >= min_count)
          (ensures width (concatenate pieces) + 1 >= min_count + 1) =
  length_bounds d 1 hi pieces

// For an unbounded repetition, the reference retains indexed pairs until the required copies run out.
// Index each state of a nonnullable chain by its depth. The tail never contributes to this projection of a key.
type indexed = nat -> nat -> prop
let initial_indexed (i depth:nat) : prop = i == 0 /\ depth == 0

let next_indexed (w m:pos) (accepts hit:nat -> bool) (p:indexed) (i depth:nat) : prop =
  (depth > 0 /\ depth <= w /\ p i (depth - 1) /\ hit (depth - 1)) \/
  (depth == 1 /\ i > 0 /\ i < m /\ hit 0 /\ (exists (d:nat). p (i - 1) d /\ accepts d))

let ranked (w m:pos) (n:nat) (p:indexed) : prop =
  forall (i d:nat). p i d ==> (i < m /\ d <= w /\ n <= i * w + d)

let witness (w:pos) (n:nat) (p:indexed) (i d:nat) : prop =
  p i d /\ i * w + d == n

let indexed_start (w m:pos)
  : Lemma (ranked w m 0 initial_indexed /\ witness w 0 initial_indexed 0 0) = ()

// Continuing adds one to the rank. Restarting after a shorter accepted prefix can only increase it further.
let indexed_step (w m:pos) (n:nat) (accepts hit:nat -> bool) (p:indexed)
  : Lemma (requires ranked w m n p)
          (ensures ranked w m (n + 1) (next_indexed w m accepts hit p)) = ()

// Choose the next unit on the path spelling a longest child word m times. At a terminal the first edge of the next copy matches.
let indexed_witness (w m:pos) (n i d:nat) (accepts hit:nat -> bool) (p:indexed)
  : Lemma (requires ranked w m n p /\ witness w n p i d /\ n < m * w /\ accepts w /\ hit (if d = w then 0 else d))
          (ensures (if d = w then witness w (n + 1) (next_indexed w m accepts hit p) (i + 1) 1
                    else witness w (n + 1) (next_indexed w m accepts hit p) i (d + 1))) =
  if d = w then (
    assert (i + 1 < m);
    FStar.Classical.exists_intro (fun (k:nat) -> p i k /\ accepts k) w
  )

// A pair of minimum rank in the earlier key distinguishes it from every later key, regardless of the tail.
let indexed_distinct (w m:pos) (n later i d:nat) (p q:indexed)
  : Lemma (requires witness w n p i d /\ n < later /\ ranked w m later q)
          (ensures p i d /\ ~(q i d)) = ()

// At index m*w + 1 even the largest available pair is gone. Count indices starting at zero.
let indexed_end (w m:pos) (p:indexed)
  : Lemma (requires ranked w m (m * w + 1) p)
          (ensures (forall (i d:nat). ~(p i d)) /\ finite_subsets w m == m * w + 2) = ()
