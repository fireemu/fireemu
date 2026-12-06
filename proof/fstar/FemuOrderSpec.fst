module FemuOrderSpec

module U8 = FStar.UInt8
module U32 = FStar.UInt32
module L = FStar.List.Tot

(* Total ordering outcome *)
type ord =
  | OrdLt
  | OrdEq
  | OrdGt

(* Unsigned byte-wise lexicographical comparison (`memcmp` semantics) *)
let rec lex_cmp (a b:list U8.t) : GTot ord (decreases a) =
  match a, b with
  | [], [] -> OrdEq
  | [], _ :: _ -> OrdLt
  | _ :: _, [] -> OrdGt
  | x :: xs, y :: ys ->
    if U8.v x < U8.v y then OrdLt
    else if U8.v x > U8.v y then OrdGt
    else lex_cmp xs ys

let rec lemma_lex_cmp_eq_iff (a b:list U8.t)
  : Lemma (ensures lex_cmp a b == OrdEq <==> a == b) (decreases a)
  = match a, b with
    | [], [] -> ()
    | [], _ :: _ -> ()
    | _ :: _, [] -> ()
    | x :: xs, y :: ys ->
      if x = y then lemma_lex_cmp_eq_iff xs ys
      else ()

let rec lemma_lex_cmp_fixed_prefix (p1 p2 r1 r2:list U8.t)
  : Lemma
    (requires L.length p1 == L.length p2)
    (ensures lex_cmp (L.append p1 r1) (L.append p2 r2) ==
             (match lex_cmp p1 p2 with
              | OrdEq -> lex_cmp r1 r2
              | c -> c))
    (decreases p1)
  = match p1, p2 with
    | [], [] -> ()
    | x :: xs, y :: ys ->
      if x = y then lemma_lex_cmp_fixed_prefix xs ys r1 r2
      else ()

(* Segment-wise lexicographical comparison (`a.split('/').cmp(b.split('/'))` for References) *)
let rec lex_cmp_segments (s1 s2:list (list U8.t)) : GTot ord (decreases s1) =
  match s1, s2 with
  | [], [] -> OrdEq
  | [], _ :: _ -> OrdLt
  | _ :: _, [] -> OrdGt
  | h1 :: t1, h2 :: t2 ->
    match lex_cmp h1 h2 with
    | OrdEq -> lex_cmp_segments t1 t2
    | c -> c

(* Zero-escaped byte sequence encoding (`0x00 -> [0x00; 0xFF]`, terminator `[0x00; 0x00]`) *)
let rec escape_bytes_cont (src rest:list U8.t) : GTot (list U8.t) (decreases src) =
  match src with
  | [] -> 0uy :: 0uy :: rest
  | b :: bs ->
    if b = 0uy then 0uy :: 255uy :: escape_bytes_cont bs rest
    else b :: escape_bytes_cont bs rest

let escape_bytes (src:list U8.t) : GTot (list U8.t) =
  escape_bytes_cont src []

let rec lemma_escape_bytes_order_isomorphic (a b r1 r2:list U8.t)
  : Lemma
    (ensures lex_cmp (escape_bytes_cont a r1) (escape_bytes_cont b r2) ==
             (match lex_cmp a b with
              | OrdEq -> lex_cmp r1 r2
              | c -> c))
    (decreases a)
  = match a, b with
    | [], [] -> ()
    | [], _ :: _ -> ()
    | _ :: _, [] -> ()
    | x :: xs, y :: ys ->
      if x = y then lemma_escape_bytes_order_isomorphic xs ys r1 r2
      else ()

let lemma_escape_bytes_standalone (a b:list U8.t)
  : Lemma (ensures lex_cmp (escape_bytes a) (escape_bytes b) == lex_cmp a b)
  = lemma_escape_bytes_order_isomorphic a b [] []

(* Segment-escaped encoding for Firestore References (`0x00 -> [0x00; 0xFF]`, seg end `[0x00; 0x01]`, list end `[0x00; 0x00]`) *)
let rec escape_seg_body_cont (seg next:list U8.t) : GTot (list U8.t) (decreases seg) =
  match seg with
  | [] -> 0uy :: 1uy :: next
  | b :: bs ->
    if b = 0uy then 0uy :: 255uy :: escape_seg_body_cont bs next
    else b :: escape_seg_body_cont bs next

let rec escape_segments_cont (segs:list (list U8.t)) (rest:list U8.t)
  : GTot (list U8.t) (decreases segs)
  = match segs with
    | [] -> 0uy :: 0uy :: rest
    | s :: ss -> escape_seg_body_cont s (escape_segments_cont ss rest)

let escape_segments (segs:list (list U8.t)) : GTot (list U8.t) =
  escape_segments_cont segs []

let rec lemma_escape_seg_body_order (s1 s2 n1 n2:list U8.t)
  : Lemma
    (ensures lex_cmp (escape_seg_body_cont s1 n1) (escape_seg_body_cont s2 n2) ==
             (match lex_cmp s1 s2 with
              | OrdEq -> lex_cmp n1 n2
              | c -> c))
    (decreases s1)
  = match s1, s2 with
    | [], [] -> ()
    | [], _ :: _ -> ()
    | _ :: _, [] -> ()
    | x :: xs, y :: ys ->
      if x = y then lemma_escape_seg_body_order xs ys n1 n2
      else ()

let rec lemma_escape_segments_order_isomorphic (s1 s2:list (list U8.t)) (r1 r2:list U8.t)
  : Lemma
    (ensures lex_cmp (escape_segments_cont s1 r1) (escape_segments_cont s2 r2) ==
             (match lex_cmp_segments s1 s2 with
              | OrdEq -> lex_cmp r1 r2
              | c -> c))
    (decreases s1)
  = match s1, s2 with
    | [], [] -> ()
    | [], _ :: _ -> ()
    | _ :: _, [] -> ()
    | h1 :: t1, h2 :: t2 ->
      lemma_escape_seg_body_order h1 h2 (escape_segments_cont t1 r1) (escape_segments_cont t2 r2);
      match lex_cmp h1 h2 with
      | OrdEq -> lemma_escape_segments_order_isomorphic t1 t2 r1 r2
      | _ -> ()

let lemma_reference_slash_before_bang ()
  : Lemma (ensures lex_cmp (escape_segments [[97uy]; [98uy]])
                           (escape_segments [[97uy; 33uy]]) == OrdLt)
  = assert_norm (lex_cmp (escape_segments [[97uy]; [98uy]])
                         (escape_segments [[97uy; 33uy]]) == OrdLt)

(*
 * Full recursive specification model of all 12 Firestore `ValueKind`s.
 * Fixed-width scalar payloads (`SVNumber`, `SVTimestamp`, `SVGeoPoint`, and `SVVector`
 * dimensions) are modeled here as pre-normalized big-endian byte tuples (`bytes8`..`bytes16`).
 * The 80-bit cross-numeric (`int64_t` / `double`) encoding into `bytes10` is proved
 * order-isomorphic in Z3 (`verification/smt/verify_number_order_equiv.smt2`), while
 * `femu_f64_order_bits` / `femu_write_be64` are verified in C with PAL and the full C
 * Timestamp/GeoPoint/Vector emitters are cross-checked against Rust `fireemu`.
 *)
type bytes8  = l:list U8.t{L.length l == 8}
type bytes10 = l:list U8.t{L.length l == 10}
type bytes12 = l:list U8.t{L.length l == 12}
type bytes16 = l:list U8.t{L.length l == 16}

noeq
type spec_value =
  | SVNull
  | SVBool      : bool -> spec_value
  | SVNan
  | SVNumber    : bytes10 -> spec_value
  | SVTimestamp : bytes12 -> spec_value
  | SVString    : list U8.t -> spec_value
  | SVBytes     : list U8.t -> spec_value
  | SVReference : list (list U8.t) -> spec_value
  | SVGeoPoint  : bytes16 -> spec_value
  | SVArray     : list spec_value -> spec_value
  | SVVector    : count_be:bytes8 -> dims:list bytes8 -> spec_value
  | SVMap       : list (list U8.t & spec_value) -> spec_value

let sv_rank (v:spec_value) : GTot nat =
  match v with
  | SVNull          -> 0
  | SVBool _        -> 1
  | SVNan           -> 2
  | SVNumber _      -> 3
  | SVTimestamp _   -> 4
  | SVString _      -> 5
  | SVBytes _       -> 6
  | SVReference _   -> 7
  | SVGeoPoint _    -> 8
  | SVArray _       -> 9
  | SVVector _ _    -> 10
  | SVMap _         -> 11

let rec lex_cmp_bytes8_list (a b:list bytes8) : GTot ord (decreases a) =
  match a, b with
  | [], [] -> OrdEq
  | [], _ :: _ -> OrdLt
  | _ :: _, [] -> OrdGt
  | x :: xs, y :: ys ->
    match lex_cmp x y with
    | OrdEq -> lex_cmp_bytes8_list xs ys
    | c -> c

let rec spec_canonical_cmp (a b:spec_value) : GTot ord (decreases a) =
  let ra = sv_rank a in
  let rb = sv_rank b in
  if ra < rb then OrdLt
  else if ra > rb then OrdGt
  else
    match a, b with
    | SVNull, SVNull -> OrdEq
    | SVBool ba, SVBool bb ->
      if ba = bb then OrdEq else if not ba then OrdLt else OrdGt
    | SVNan, SVNan -> OrdEq
    | SVNumber na, SVNumber nb -> lex_cmp na nb
    | SVTimestamp ta, SVTimestamp tb -> lex_cmp ta tb
    | SVString sa, SVString sb -> lex_cmp sa sb
    | SVBytes ba, SVBytes bb -> lex_cmp ba bb
    | SVReference ra, SVReference rb -> lex_cmp_segments ra rb
    | SVGeoPoint ga, SVGeoPoint gb -> lex_cmp ga gb
    | SVArray la, SVArray lb -> spec_cmp_list la lb
    | SVVector ca da, SVVector cb db ->
      (match lex_cmp ca cb with
       | OrdEq -> lex_cmp_bytes8_list da db
       | c -> c)
    | SVMap ma, SVMap mb -> spec_cmp_map ma mb

and spec_cmp_list (la lb:list spec_value) : GTot ord (decreases la) =
  match la, lb with
  | [], [] -> OrdEq
  | [], _ :: _ -> OrdLt
  | _ :: _, [] -> OrdGt
  | ha :: ta, hb :: tb ->
    match spec_canonical_cmp ha hb with
    | OrdEq -> spec_cmp_list ta tb
    | c -> c

and spec_cmp_map (ma mb:list (list U8.t & spec_value)) : GTot ord (decreases ma) =
  match ma, mb with
  | [], [] -> OrdEq
  | [], _ :: _ -> OrdLt
  | _ :: _, [] -> OrdGt
  | (ka, va) :: ta, (kb, vb) :: tb ->
    match lex_cmp ka kb with
    | OrdEq ->
      (match spec_canonical_cmp va vb with
       | OrdEq -> spec_cmp_map ta tb
       | c -> c)
    | c -> c

let rec flatten_bytes8_cont (ds:list bytes8) (rest:list U8.t) : GTot (list U8.t) (decreases ds) =
  match ds with
  | [] -> rest
  | d :: tl -> L.append d (flatten_bytes8_cont tl rest)

let rec spec_encode_value_cont (v:spec_value) (rest:list U8.t) : GTot (list U8.t) (decreases v) =
  match v with
  | SVNull          -> 1uy :: rest
  | SVBool false    -> 2uy :: rest
  | SVBool true     -> 3uy :: rest
  | SVNan           -> 4uy :: rest
  | SVNumber n10    -> 5uy :: L.append n10 rest
  | SVTimestamp t12 -> 6uy :: L.append t12 rest
  | SVString s      -> 7uy :: escape_bytes_cont s rest
  | SVBytes b       -> 8uy :: escape_bytes_cont b rest
  | SVReference r   -> 9uy :: escape_segments_cont r rest
  | SVGeoPoint g16  -> 10uy :: L.append g16 rest
  | SVArray items   -> 11uy :: spec_encode_array_cont items rest
  | SVVector c8 ds  -> 12uy :: L.append c8 (flatten_bytes8_cont ds rest)
  | SVMap entries   -> 13uy :: spec_encode_map_cont entries rest

and spec_encode_array_cont (items:list spec_value) (rest:list U8.t) : GTot (list U8.t) (decreases items) =
  match items with
  | [] -> 0uy :: rest
  | h :: tl -> spec_encode_value_cont h (spec_encode_array_cont tl rest)

and spec_encode_map_cont (entries:list (list U8.t & spec_value)) (rest:list U8.t)
  : GTot (list U8.t) (decreases entries)
  = match entries with
    | [] -> 0uy :: rest
    | (k, v) :: tl -> 1uy :: escape_bytes_cont k (spec_encode_value_cont v (spec_encode_map_cont tl rest))

let spec_encode_value (v:spec_value) : GTot (list U8.t) =
  spec_encode_value_cont v []

let lemma_spec_encode_head_nonzero (v:spec_value) (rest:list U8.t)
  : Lemma (ensures Cons? (spec_encode_value_cont v rest) /\
                   U8.v (L.hd (spec_encode_value_cont v rest)) >= 1)
  = ()

let rec lemma_flatten_bytes8_order (a b:list bytes8) (r1 r2:list U8.t)
  : Lemma
    (requires L.length a == L.length b)
    (ensures lex_cmp (flatten_bytes8_cont a r1) (flatten_bytes8_cont b r2) ==
             (match lex_cmp_bytes8_list a b with
              | OrdEq -> lex_cmp r1 r2
              | c -> c))
    (decreases a)
  = match a, b with
    | [], [] -> ()
    | da :: ta, db :: tb ->
      lemma_lex_cmp_fixed_prefix da db (flatten_bytes8_cont ta r1) (flatten_bytes8_cont tb r2);
      match lex_cmp da db with
      | OrdEq -> lemma_flatten_bytes8_order ta tb r1 r2
      | _ -> ()

(* Well-formedness predicate for Vector: `count_be` uniquely determines `L.length dims` *)
let wf_vector_pair (v1 v2:spec_value) : prop =
  (match v1, v2 with
   | SVVector c1 d1, SVVector c2 d2 -> (c1 == c2 ==> L.length d1 == L.length d2)
   | _, _ -> True)

let rec wf_all_vectors (v1 v2:spec_value) : GTot prop (decreases v1) =
  match v1, v2 with
  | SVVector c1 d1, SVVector c2 d2 -> c1 == c2 ==> L.length d1 == L.length d2
  | SVArray l1, SVArray l2 -> wf_all_vectors_list l1 l2
  | SVMap m1, SVMap m2 -> wf_all_vectors_map m1 m2
  | _, _ -> True

and wf_all_vectors_list (l1 l2:list spec_value) : GTot prop (decreases l1) =
  match l1, l2 with
  | h1 :: t1, h2 :: t2 -> wf_all_vectors h1 h2 /\ wf_all_vectors_list t1 t2
  | _, _ -> True

and wf_all_vectors_map (m1 m2:list (list U8.t & spec_value)) : GTot prop (decreases m1) =
  match m1, m2 with
  | (_, v1) :: t1, (_, v2) :: t2 -> wf_all_vectors v1 v2 /\ wf_all_vectors_map t1 t2
  | _, _ -> True

(*
 * Master Order-Isomorphism Theorem across ALL 12 recursive `spec_value` variants
 * (including nested `SVArray`, `SVVector`, and `SVMap` with empty `""` keys / embedded `0x00`s)
 *)
let rec lemma_spec_encode_value_order_isomorphic (v1 v2:spec_value) (r1 r2:list U8.t)
  : Lemma
    (requires wf_all_vectors v1 v2)
    (ensures lex_cmp (spec_encode_value_cont v1 r1) (spec_encode_value_cont v2 r2) ==
             (match spec_canonical_cmp v1 v2 with
              | OrdEq -> lex_cmp r1 r2
              | c -> c))
    (decreases v1)
  = let rk1 = sv_rank v1 in
    let rk2 = sv_rank v2 in
    if rk1 <> rk2 then ()
    else
      match v1, v2 with
      | SVNull, SVNull -> ()
      | SVBool b1, SVBool b2 -> ()
      | SVNan, SVNan -> ()
      | SVNumber n1, SVNumber n2 -> lemma_lex_cmp_fixed_prefix n1 n2 r1 r2
      | SVTimestamp t1, SVTimestamp t2 -> lemma_lex_cmp_fixed_prefix t1 t2 r1 r2
      | SVString s1, SVString s2 -> lemma_escape_bytes_order_isomorphic s1 s2 r1 r2
      | SVBytes b1, SVBytes b2 -> lemma_escape_bytes_order_isomorphic b1 b2 r1 r2
      | SVReference s1, SVReference s2 -> lemma_escape_segments_order_isomorphic s1 s2 r1 r2
      | SVGeoPoint g1, SVGeoPoint g2 -> lemma_lex_cmp_fixed_prefix g1 g2 r1 r2
      | SVArray l1, SVArray l2 -> lemma_spec_encode_array_order l1 l2 r1 r2
      | SVVector c1 d1, SVVector c2 d2 ->
        lemma_lex_cmp_fixed_prefix c1 c2 (flatten_bytes8_cont d1 r1) (flatten_bytes8_cont d2 r2);
        (match lex_cmp c1 c2 with
         | OrdEq ->
           lemma_lex_cmp_eq_iff c1 c2;
           lemma_flatten_bytes8_order d1 d2 r1 r2
         | _ -> ())
      | SVMap m1, SVMap m2 -> lemma_spec_encode_map_order m1 m2 r1 r2

and lemma_spec_encode_array_order (l1 l2:list spec_value) (r1 r2:list U8.t)
  : Lemma
    (requires wf_all_vectors_list l1 l2)
    (ensures lex_cmp (spec_encode_array_cont l1 r1) (spec_encode_array_cont l2 r2) ==
             (match spec_cmp_list l1 l2 with
              | OrdEq -> lex_cmp r1 r2
              | c -> c))
    (decreases l1)
  = match l1, l2 with
    | [], [] -> ()
    | [], h2 :: t2 ->
      lemma_spec_encode_head_nonzero h2 (spec_encode_array_cont t2 r2)
    | h1 :: t1, [] ->
      lemma_spec_encode_head_nonzero h1 (spec_encode_array_cont t1 r1)
    | h1 :: t1, h2 :: t2 ->
      lemma_spec_encode_value_order_isomorphic
        h1 h2 (spec_encode_array_cont t1 r1) (spec_encode_array_cont t2 r2);
      match spec_canonical_cmp h1 h2 with
      | OrdEq -> lemma_spec_encode_array_order t1 t2 r1 r2
      | _ -> ()

and lemma_spec_encode_map_order (m1 m2:list (list U8.t & spec_value)) (r1 r2:list U8.t)
  : Lemma
    (requires wf_all_vectors_map m1 m2)
    (ensures lex_cmp (spec_encode_map_cont m1 r1) (spec_encode_map_cont m2 r2) ==
             (match spec_cmp_map m1 m2 with
              | OrdEq -> lex_cmp r1 r2
              | c -> c))
    (decreases m1)
  = match m1, m2 with
    | [], [] -> ()
    | [], _ :: _ -> ()
    | _ :: _, [] -> ()
    | (k1, v1) :: t1, (k2, v2) :: t2 ->
      lemma_escape_bytes_order_isomorphic
        k1 k2
        (spec_encode_value_cont v1 (spec_encode_map_cont t1 r1))
        (spec_encode_value_cont v2 (spec_encode_map_cont t2 r2));
      match lex_cmp k1 k2 with
      | OrdEq ->
        lemma_spec_encode_value_order_isomorphic
          v1 v2 (spec_encode_map_cont t1 r1) (spec_encode_map_cont t2 r2);
        (match spec_canonical_cmp v1 v2 with
         | OrdEq -> lemma_spec_encode_map_order t1 t2 r1 r2
         | _ -> ())
      | _ -> ()
