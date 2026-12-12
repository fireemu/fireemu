module FemuRtdbTail

// With one mandatory copy, an indexed or nullable prefix is empty or holds one child state in copy zero.
type prefix =
  | Root
  | Empty
  | Single : state:nat -> prefix

let missing : nat = 4294967295

let valid (n:nat) (p:prefix) : prop =
  match p with
  | Single q -> q < n
  | _ -> True

let code (n:nat) (p:prefix) : nat =
  match p with
  | Root -> n
  | Empty -> missing
  | Single q -> q

let source (n initial tag:nat) : nat =
  if tag = n then initial else tag

let distinct (n:nat) (p q:prefix)
  : Lemma (requires n < missing /\ valid n p /\ valid n q)
          (ensures (code n p == code n q <==> p == q)) =
  match p, q with
  | Root, _ | Empty, _ | Single _, _ -> ()

let move (f:nat -> nat) (q:nat) : prefix =
  if f q = missing then Empty else Single (f q)

let step (initial:nat) (p:prefix) (f:nat -> nat) : prefix =
  match p with
  | Root -> move f initial
  | Empty -> Empty
  | Single q -> move f q

let accepts (p:prefix) (final_state:nat -> bool) : bool =
  match p with
  | Root -> true
  | Empty -> false
  | Single q -> final_state q

// The source code substitutes the initial state only for the nullable root. The empty prefix cannot restart.
let prefix_step (n initial:nat) (p:prefix) (f:nat -> nat) (final_state:nat -> bool)
  : Lemma (requires initial < n /\ n < missing /\ valid n p /\
             (p == Root ==> final_state initial) /\
             (forall (q:nat). q < n ==> (f q < n \/ f q == missing)))
          (ensures (let q = source n initial (code n p) in
                    let next = step initial p f in
                    valid n next /\ next =!= Root /\
                    code n next == (if q = missing then missing else f q) /\
                    accepts p final_state == (q <> missing && final_state q))) =
  match p with
  | Root -> ()
  | Empty -> ()
  | Single _ -> ()

// The tail retains its child IDs. All accepting sources restart at the same target on this unit.
let tail_step (tail:nat -> prop) (final_state:nat -> bool) (f:nat -> nat)
              (prefix_accepts tail_accepts:bool) (initial target:nat)
  : Lemma (requires target < missing /\
             (tail_accepts <==> (exists (q:nat). tail q /\ final_state q)))
          (ensures (let image = (exists (q:nat). tail q /\ f q == target) in
                    (image \/ (prefix_accepts /\ f initial == target) \/
                     (exists (q:nat). tail q /\ final_state q /\ f initial == target))
                    <==>
                    (image \/ ((prefix_accepts || tail_accepts) /\ f initial =!= missing /\ f initial == target)))) = ()
