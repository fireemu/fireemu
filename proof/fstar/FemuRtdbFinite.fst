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

let finite_guard (d:dfa) (w:word) (count:nat)
  : Lemma (requires longest d (copies w count))
          (ensures finite_subsets (width w) count == width (copies w count) + 2) =
  copies_width d w count
