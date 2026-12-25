module FemuBTreeSpec

module L = FStar.List.Tot
module U8 = FStar.UInt8

(*
 * Pure specification proofs for `femu_cow_btree`:
 *   1. Zero-padded 8-byte prefix soundness (`zero_pad_prefix_cmp` refines `lex_cmp` without false reversals).
 *   2. Sorted key-list functional map (`spec_get`, `spec_upsert`, `spec_remove`) & CoW snapshot isolation.
 *   3. Range-scan bound filtering (`Unbounded` / `Included` / `Excluded` in ascending & descending order).
 *)

type ord =
  | OrdLt
  | OrdEq
  | OrdGt

let cmp_u8 (a b:U8.t) : r:ord{
    (r == OrdLt <==> U8.v a < U8.v b) /\
    (r == OrdEq <==> a == b) /\
    (r == OrdGt <==> U8.v a > U8.v b)}
  = if U8.lt a b then OrdLt
    else if a = b then OrdEq
    else OrdGt

let rec lex_cmp (a b:list U8.t)
  : Tot (r:ord{(r == OrdEq <==> a == b)}) (decreases a)
  = match a, b with
    | [], [] -> OrdEq
    | [], _ :: _ -> OrdLt
    | _ :: _, [] -> OrdGt
    | x :: xs, y :: ys ->
      match cmp_u8 x y with
      | OrdEq -> lex_cmp xs ys
      | c -> c

let rec lemma_lex_cmp_antisym (a b:list U8.t)
  : Lemma (ensures (
      (lex_cmp a b == OrdLt <==> lex_cmp b a == OrdGt) /\
      (lex_cmp a b == OrdEq <==> lex_cmp b a == OrdEq)))
    (decreases a)
  = match a, b with
    | x :: xs, y :: ys -> if x = y then lemma_lex_cmp_antisym xs ys else ()
    | _ -> ()

(* Zero-pad or truncate `k` to exactly `n` bytes (models `femu_btree_key_prefix_be64` for `n = 8`) *)
let rec zero_pad_n (n:nat) (k:list U8.t)
  : Tot (r:list U8.t{L.length r == n}) (decreases n)
  = if n = 0 then []
    else match k with
         | [] -> 0uy :: zero_pad_n (n - 1) []
         | x :: xs -> x :: zero_pad_n (n - 1) xs

let rec lemma_zero_lt_any_or_eq (n:nat) (ys:list U8.t)
  : Lemma (ensures lex_cmp (zero_pad_n n []) (zero_pad_n n ys) <> OrdGt)
    (decreases n)
  = if n = 0 then ()
    else match ys with
         | [] -> lemma_zero_lt_any_or_eq (n - 1) []
         | y :: yt ->
           if y = 0uy then lemma_zero_lt_any_or_eq (n - 1) yt
           else ()

(* Theorem 1 (Prefix Soundness):
   Strict inequality on the zero-padded `n`-byte prefix ALWAYS implies the same strict
   lexicographical inequality on the full variable-length keys! *)
let rec lemma_zero_pad_prefix_sound (n:nat) (a b:list U8.t)
  : Lemma (ensures (
      (lex_cmp (zero_pad_n n a) (zero_pad_n n b) == OrdLt ==> lex_cmp a b == OrdLt) /\
      (lex_cmp (zero_pad_n n a) (zero_pad_n n b) == OrdGt ==> lex_cmp a b == OrdGt)))
    (decreases n)
  = if n = 0 then ()
    else match a, b with
         | [], [] -> ()
         | [], y :: yt ->
           (* `lex_cmp a b` is ALREADY `OrdLt`! Prove `zero_pad_n n []` cannot be `OrdGt`. *)
           lemma_zero_lt_any_or_eq n (y :: yt)
         | x :: xt, [] ->
           (* `lex_cmp a b` is ALREADY `OrdGt`! Symmetrically `zero_pad_n n (x::xt)` cannot be `OrdLt`. *)
           lemma_zero_lt_any_or_eq n (x :: xt);
           lemma_lex_cmp_antisym (zero_pad_n n []) (zero_pad_n n (x :: xt))
         | x :: xt, y :: yt ->
           if x = y then lemma_zero_pad_prefix_sound (n - 1) xt yt
           else ()

(* --- 2. Functional Sorted KV Store & CoW Snapshot Isolation --- *)

type kv_pair = list U8.t & list U8.t

let rec spec_get (entries:list kv_pair) (k:list U8.t) : Tot (option (list U8.t)) =
  match entries with
  | [] -> None
  | (ek, ev) :: rest ->
    match lex_cmp ek k with
    | OrdLt -> spec_get rest k
    | OrdEq -> Some ev
    | OrdGt -> None

let rec spec_upsert (entries:list kv_pair) (k:list U8.t) (v:list U8.t) : Tot (list kv_pair) =
  match entries with
  | [] -> [(k, v)]
  | (ek, ev) :: rest ->
    match lex_cmp ek k with
    | OrdLt -> (ek, ev) :: spec_upsert rest k v
    | OrdEq -> (k, v) :: rest
    | OrdGt -> (k, v) :: entries

let rec spec_remove (entries:list kv_pair) (k:list U8.t) : Tot (list kv_pair) =
  match entries with
  | [] -> []
  | (ek, ev) :: rest ->
    match lex_cmp ek k with
    | OrdLt -> (ek, ev) :: spec_remove rest k
    | OrdEq -> rest
    | OrdGt -> entries

let rec strictly_sorted_keys (entries:list kv_pair) : Tot bool =
  match entries with
  | [] -> true
  | (k1, _) :: rest ->
    match rest with
    | [] -> true
    | (k2, _) :: _ -> (lex_cmp k1 k2 = OrdLt) && strictly_sorted_keys rest

let rec lemma_lex_cmp_trans (a b c:list U8.t)
  : Lemma (requires lex_cmp a b == OrdLt /\ lex_cmp b c == OrdLt)
          (ensures lex_cmp a c == OrdLt)
          (decreases a)
  = match a, b, c with
    | [], _ :: _, _ :: _ -> ()
    | x :: xs, y :: ys, z :: zs ->
      if U8.v x < U8.v y then ()
      else if U8.v y < U8.v z then ()
      else lemma_lex_cmp_trans xs ys zs

let rec lemma_spec_upsert_lookup
  (entries:list kv_pair{strictly_sorted_keys entries})
  (k:list U8.t)
  (v:list U8.t)
  (q:list U8.t)
  : Lemma (ensures (
      strictly_sorted_keys (spec_upsert entries k v) /\
      spec_get (spec_upsert entries k v) q == (if q = k then Some v else spec_get entries q)))
    (decreases entries)
  = match entries with
    | [] -> lemma_lex_cmp_antisym k q
    | (ek, ev) :: rest ->
      lemma_lex_cmp_antisym ek k;
      lemma_lex_cmp_antisym ek q;
      lemma_lex_cmp_antisym k q;
      match lex_cmp ek k with
      | OrdLt ->
        lemma_spec_upsert_lookup rest k v q;
        (match rest with
         | [] -> ()
         | (rk, _) :: _ ->
           if lex_cmp q k = OrdLt && lex_cmp ek q = OrdGt then
             lemma_lex_cmp_trans q ek k
           else ())
      | OrdEq -> ()
      | OrdGt ->
        if lex_cmp k q = OrdLt && lex_cmp q ek = OrdLt then ()
        else if lex_cmp ek q = OrdLt then lemma_lex_cmp_trans k ek q
        else ()

let lemma_sorted_head_gt_miss
  (ek:list U8.t)
  (ev:list U8.t)
  (rest:list kv_pair{strictly_sorted_keys ((ek, ev) :: rest)})
  (q:list U8.t{lex_cmp ek q <> OrdLt})
  : Lemma (ensures spec_get rest q == None)
  = match rest with
    | [] -> ()
    | (rk, _) :: _ ->
      lemma_lex_cmp_antisym ek q;
      lemma_lex_cmp_antisym ek rk;
      lemma_lex_cmp_antisym q rk;
      if q = ek then ()
      else lemma_lex_cmp_trans q ek rk

let rec lemma_spec_remove_lookup
  (entries:list kv_pair{strictly_sorted_keys entries})
  (k:list U8.t)
  (q:list U8.t)
  : Lemma (ensures (
      strictly_sorted_keys (spec_remove entries k) /\
      spec_get (spec_remove entries k) q == (if q = k then None else spec_get entries q)))
    (decreases entries)
  = match entries with
    | [] -> ()
    | (ek, ev) :: rest ->
      lemma_lex_cmp_antisym ek k;
      lemma_lex_cmp_antisym ek q;
      lemma_lex_cmp_antisym k q;
      match lex_cmp ek k with
      | OrdLt ->
        lemma_spec_remove_lookup rest k q;
        (match rest with
         | [] -> ()
         | (rk, _) :: rtail ->
           (match rtail with
            | (rrk, _) :: _ ->
              if rk = k then lemma_lex_cmp_trans ek rk rrk else ()
            | [] -> ()));
        if lex_cmp ek q <> OrdLt then
          lemma_sorted_head_gt_miss ek ev rest q
        else ()
      | OrdEq ->
        if lex_cmp ek q <> OrdLt then
          lemma_sorted_head_gt_miss ek ev rest q
        else ()
      | OrdGt ->
        if q = k then lemma_lex_cmp_antisym ek k else ()

(* --- 3. Range Bound Filtering Specification (`Unbounded`, `Included`, `Excluded`) --- *)

type spec_bound =
  | SBUnbounded
  | SBIncluded : list U8.t -> spec_bound
  | SBExcluded : list U8.t -> spec_bound

let satisfies_start (b:spec_bound) (k:list U8.t) : bool =
  match b with
  | SBUnbounded -> true
  | SBIncluded sk -> lex_cmp k sk <> OrdLt
  | SBExcluded sk -> lex_cmp k sk = OrdGt

let satisfies_end (b:spec_bound) (k:list U8.t) : bool =
  match b with
  | SBUnbounded -> true
  | SBIncluded ek -> lex_cmp k ek <> OrdGt
  | SBExcluded ek -> lex_cmp k ek = OrdLt

let in_range (sb eb:spec_bound) (p:kv_pair) : bool =
  satisfies_start sb (fst p) && satisfies_end eb (fst p)

let spec_range_asc (entries:list kv_pair) (sb eb:spec_bound) : list kv_pair =
  L.filter (in_range sb eb) entries

let spec_range_desc (entries:list kv_pair) (sb eb:spec_bound) : list kv_pair =
  L.rev (spec_range_asc entries sb eb)

(* Theorem 3: Inverted or empty single-point excluded bounds `[k, k)` / `(k, k]` always yield `[]` *)
let rec lemma_empty_excluded_point_range (entries:list kv_pair) (k:list U8.t)
  : Lemma (ensures
      spec_range_asc entries (SBIncluded k) (SBExcluded k) == [] /\
      spec_range_asc entries (SBExcluded k) (SBIncluded k) == [] /\
      spec_range_asc entries (SBExcluded k) (SBExcluded k) == [])
    (decreases entries)
  = match entries with
    | [] -> ()
    | (ek, _) :: rest ->
      lemma_empty_excluded_point_range rest k

(* Theorem 4: Unbounded range scan `[Unbounded, Unbounded]` preserves the exact entry list *)
let rec lemma_unbounded_range_full (entries:list kv_pair)
  : Lemma (ensures spec_range_asc entries SBUnbounded SBUnbounded == entries)
          (decreases entries)
  = match entries with
    | [] -> ()
    | _ :: rest -> lemma_unbounded_range_full rest

(* --- 4. Nodes: splitting, merging, and scanning leaf by leaf --- *)

(* A leaf split, a merge, and a borrowed entry all cut one sorted run of entries in two at a separator. *)

let rec lemma_sorted_tail_above (k:list U8.t) (v:list U8.t) (rest:list kv_pair) (q:list U8.t)
  : Lemma (requires strictly_sorted_keys ((k, v) :: rest) /\ L.mem q (L.map fst rest))
          (ensures lex_cmp k q == OrdLt)
          (decreases rest)
  = match rest with
    | (k2, v2) :: tail ->
      if q = k2 then ()
      else begin
        lemma_sorted_tail_above k2 v2 tail q;
        lemma_lex_cmp_trans k k2 q
      end

let rec lemma_append_sorted_parts (l r:list kv_pair)
  : Lemma (requires strictly_sorted_keys (L.append l r))
          (ensures strictly_sorted_keys l /\ strictly_sorted_keys r)
          (decreases l)
  = match l with
    | [] -> ()
    | _ :: t -> lemma_append_sorted_parts t r

(* Theorem 5 (Split routing): with the right node's first key as the separator, a lookup that goes left below the
   separator and right from it on finds exactly what the undivided node holds. Read backwards, this is a merge. *)
let rec lemma_split_lookup (l:list kv_pair) (sep v:list U8.t) (r:list kv_pair) (q:list U8.t)
  : Lemma (requires strictly_sorted_keys (L.append l ((sep, v) :: r)))
          (ensures spec_get (L.append l ((sep, v) :: r)) q ==
                   (if lex_cmp q sep = OrdLt then spec_get l q else spec_get ((sep, v) :: r) q))
          (decreases l)
  = lemma_lex_cmp_antisym q sep;
    match l with
    | [] -> ()
    | (k, kv) :: t ->
      lemma_split_lookup t sep v r q;
      lemma_lex_cmp_antisym k q;
      L.append_mem (L.map fst t) (L.map fst ((sep, v) :: r)) sep;
      L.map_append fst t ((sep, v) :: r);
      lemma_sorted_tail_above k kv (L.append t ((sep, v) :: r)) sep;
      if lex_cmp q sep = OrdLt then ()
      else if q = sep then ()
      else lemma_lex_cmp_trans k sep q

let rec lemma_filter_append (f:kv_pair -> bool) (l r:list kv_pair)
  : Lemma (ensures L.filter f (L.append l r) == L.append (L.filter f l) (L.filter f r)) (decreases l)
  = match l with
    | [] -> ()
    | _ :: t -> lemma_filter_append f t r

(* Theorem 6 (Scan by leaf): scanning a tree is scanning its leaves in order, or in reverse order when descending. *)
let lemma_scan_by_leaf (l r:list kv_pair) (sb eb:spec_bound)
  : Lemma (spec_range_asc (L.append l r) sb eb == L.append (spec_range_asc l sb eb) (spec_range_asc r sb eb) /\
           spec_range_desc (L.append l r) sb eb == L.append (spec_range_desc r sb eb) (spec_range_desc l sb eb))
  = lemma_filter_append (in_range sb eb) l r;
    L.rev_append (spec_range_asc l sb eb) (spec_range_asc r sb eb)

let lemma_end_is_downward (eb:spec_bound) (a b:list U8.t)
  : Lemma (requires lex_cmp a b == OrdLt /\ satisfies_end eb b) (ensures satisfies_end eb a)
  = match eb with
    | SBUnbounded -> ()
    | SBIncluded e -> if lex_cmp b e = OrdLt then lemma_lex_cmp_trans a b e else ()
    | SBExcluded e -> lemma_lex_cmp_trans a b e

(* Theorem 7 (Scan stop): once a key is past the end bound, no later entry is in range, so a scan may stop there. *)
let rec lemma_scan_stop (k v:list U8.t) (rest:list kv_pair) (sb eb:spec_bound)
  : Lemma (requires strictly_sorted_keys ((k, v) :: rest) /\ not (satisfies_end eb k))
          (ensures spec_range_asc ((k, v) :: rest) sb eb == [])
          (decreases rest)
  = match rest with
    | [] -> ()
    | (k2, v2) :: tail ->
      if satisfies_end eb k2 then lemma_end_is_downward eb k k2
      else lemma_scan_stop k2 v2 tail sb eb

(* The shortest separator that is still above the left node is any key in between: routing only needs
   `last left < sep <= first right`. *)
let lemma_separator_routes (last_left sep first_right q:list U8.t)
  : Lemma (requires lex_cmp last_left sep == OrdLt /\ lex_cmp sep first_right =!= OrdGt)
          (ensures (q == last_left ==> lex_cmp q sep == OrdLt) /\ (q == first_right ==> lex_cmp q sep =!= OrdLt))
  = lemma_lex_cmp_antisym sep first_right

(* --- 5. Height and fan-out --- *)

(* The fewest entries of a tree of height `h` whose nodes, but for the root, hold at least `m` keys. *)
let rec min_subtree (m:pos) (h:pos) : Tot pos (decreases h) =
  if h = 1 then m else (m + 1) * min_subtree m (h - 1)

let min_entries (m:pos) (h:pos) : pos = if h = 1 then 1 else 2 * min_subtree m (h - 1)

let rec lemma_min_subtree_grows (m:pos) (h k:pos)
  : Lemma (requires h <= k) (ensures min_subtree m h <= min_subtree m k) (decreases k)
  = if h = k then ()
    else begin
      lemma_min_subtree_grows m h (k - 1);
      FStar.Math.Lemmas.lemma_mult_le_right (min_subtree m (k - 1)) 1 (m + 1)
    end

(* Theorem 8 (Height): with FEMU_BTREE_MIN_KEYS = 8, a tree of height 22 or more holds over 2^64 entries. The 30 levels
   of FEMU_BTREE_MAX_HEIGHT and the 32 frames of a scan are therefore never used up. *)
let lemma_height_bound (h:pos)
  : Lemma (requires min_entries 8 h <= pow2 64) (ensures h < 22)
  = if h >= 22 then begin
      lemma_min_subtree_grows 8 21 (h - 1);
      assert_norm (2 * min_subtree 8 21 > pow2 64)
    end else ()
