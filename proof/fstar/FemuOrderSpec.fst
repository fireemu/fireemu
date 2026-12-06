module FemuOrderSpec

module U8 = FStar.UInt8
module U32 = FStar.UInt32

(* Total ordering outcome *)
type ord =
  | OrdLt
  | OrdEq
  | OrdGt

(* Firestore canonical ValueKind ranks (matches `fireemu-core-firestore/src/value.rs:155-200`) *)
type value_kind =
  | VKNull
  | VKBoolean
  | VKNan
  | VKNumber
  | VKTimestamp
  | VKString
  | VKBytes
  | VKReference
  | VKGeoPoint
  | VKArray
  | VKVector
  | VKMap

let kind_rank (k:value_kind) : GTot nat =
  match k with
  | VKNull      -> 0
  | VKBoolean   -> 1
  | VKNan       -> 2
  | VKNumber    -> 3
  | VKTimestamp -> 4
  | VKString    -> 5
  | VKBytes     -> 6
  | VKReference -> 7
  | VKGeoPoint  -> 8
  | VKArray     -> 9
  | VKVector    -> 10
  | VKMap       -> 11

(* Single-byte tag prefix used in memcomparable encoding *)
let kind_tag_byte (k:value_kind) : GTot U8.t =
  match k with
  | VKNull      -> 1uy
  | VKBoolean   -> 2uy  (* false = 2uy, true = 3uy; next kind starts at 4uy *)
  | VKNan       -> 4uy
  | VKNumber    -> 5uy
  | VKTimestamp -> 6uy
  | VKString    -> 7uy
  | VKBytes     -> 8uy
  | VKReference -> 9uy
  | VKGeoPoint  -> 10uy
  | VKArray     -> 11uy
  | VKVector    -> 12uy
  | VKMap       -> 13uy

let lemma_kind_tag_strictly_monotonic (k1 k2:value_kind)
  : Lemma (ensures (kind_rank k1 < kind_rank k2 <==> U8.v (kind_tag_byte k1) < U8.v (kind_tag_byte k2)) /\
                   (kind_rank k1 == kind_rank k2 <==> k1 == k2))
  = ()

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

(*
 * Zero-escaped byte sequence encoding with continuation `rest`:
 *   - Every `0x00` byte in payload encodes as `[0x00; 0xFF]`
 *   - Every non-zero byte `x` encodes as `[x]`
 *   - Payload terminator encodes as `[0x00; 0x00]` followed by `rest`
 *)
let rec escape_bytes_cont (src rest:list U8.t) : GTot (list U8.t) (decreases src) =
  match src with
  | [] -> 0uy :: 0uy :: rest
  | b :: bs ->
    if b = 0uy then 0uy :: 255uy :: escape_bytes_cont bs rest
    else b :: escape_bytes_cont bs rest

let escape_bytes (src:list U8.t) : GTot (list U8.t) =
  escape_bytes_cont src []

(*
 * Theorem 1 (Prefix-Free Order Isomorphism for Strings & Bytes):
 * Comparing `escape_bytes_cont a r1` against `escape_bytes_cont b r2` via `lex_cmp`
 * strictly decides `lex_cmp a b` first, and falls through to `lex_cmp r1 r2` iff `a == b`,
 * even when `a` or `b` contains arbitrary embedded `0x00` bytes or one is a prefix of the other.
 *)
let rec lemma_escape_bytes_order_isomorphic (a b r1 r2:list U8.t)
  : Lemma
    (ensures lex_cmp (escape_bytes_cont a r1) (escape_bytes_cont b r2) ==
             (match lex_cmp a b with
              | OrdEq -> lex_cmp r1 r2
              | c -> c))
    (decreases a)
  = match a, b with
    | [], [] -> ()
    | [], y :: ys -> ()
    | x :: xs, [] -> ()
    | x :: xs, y :: ys ->
      if x = y then lemma_escape_bytes_order_isomorphic xs ys r1 r2
      else ()

let lemma_escape_bytes_standalone (a b:list U8.t)
  : Lemma (ensures lex_cmp (escape_bytes a) (escape_bytes b) == lex_cmp a b)
  = lemma_escape_bytes_order_isomorphic a b [] []

(*
 * Segment-escaped encoding for Firestore References:
 *   - Inside a segment: `0x00 -> [0x00; 0xFF]`, `x != 0 -> [x]`
 *   - End of each segment: `[0x00; 0x01]`
 *   - End of segment list: `[0x00; 0x00]` followed by `rest`
 *)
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

(*
 * Theorem 2 (Prefix-Free Order Isomorphism for Firestore Reference Paths):
 * Segment-escaped encoding is strictly order-isomorphic to `lex_cmp_segments`
 * regardless of trailing bytes `r1, r2`.
 *)
let rec lemma_escape_segments_order_isomorphic (s1 s2:list (list U8.t)) (r1 r2:list U8.t)
  : Lemma
    (ensures lex_cmp (escape_segments_cont s1 r1) (escape_segments_cont s2 r2) ==
             (match lex_cmp_segments s1 s2 with
              | OrdEq -> lex_cmp r1 r2
              | c -> c))
    (decreases s1)
  = match s1, s2 with
    | [], [] -> ()
    | [], h2 :: t2 -> ()
    | h1 :: t1, [] -> ()
    | h1 :: t1, h2 :: t2 ->
      lemma_escape_seg_body_order h1 h2 (escape_segments_cont t1 r1) (escape_segments_cont t2 r2);
      match lex_cmp h1 h2 with
      | OrdEq -> lemma_escape_segments_order_isomorphic t1 t2 r1 r2
      | _ -> ()

(* Concrete regression witness: `"a/b"` (`[["a"]; ["b"]]`) < `"a!"` (`[["a!"]]`),
   even though ASCII `'/'` (0x2F) > `'!'` (0x21). *)
let lemma_reference_slash_before_bang ()
  : Lemma (ensures lex_cmp (escape_segments [[97uy]; [98uy]])
                           (escape_segments [[97uy; 33uy]]) == OrdLt)
  = assert_norm (lex_cmp (escape_segments [[97uy]; [98uy]])
                         (escape_segments [[97uy; 33uy]]) == OrdLt)
