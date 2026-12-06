module FemuCrypto
#lang-pulse

open Pulse.Lib.Pervasives
open Pulse.Lib.Array
module U8 = FStar.UInt8
module U32 = FStar.UInt32
module Size = FStar.SizeT
module Seq = FStar.Seq

(* --- 1. Branchless Constant-Time Byte Equality (`ct_memeq`) --- *)

let lemma_u8_xor_zero_iff (x y:U8.t)
  : Lemma (ensures (U8.logxor x y == 0uy <==> x == y))
  = FStar.UInt.logxor_self #8 (U8.v x);
    if x <> y then FStar.UInt.logxor_neq_nonzero #8 (U8.v x) (U8.v y) else ()

let lemma_u8_or_zero_iff (a b:U8.t)
  : Lemma (ensures (U8.logor a b == 0uy <==> (a == 0uy /\ b == 0uy)))
  = FStar.UInt.logor_lemma_1 #8 0;
    FStar.UInt.logor_ge #8 (U8.v a) (U8.v b)

let prefix_eq (sa sb:Seq.seq U8.t) (n:nat{n <= Seq.length sa /\ n <= Seq.length sb}) : prop =
  forall (k:nat). k < n ==> Seq.index sa k == Seq.index sb k

(* Tail-recursive branchless XOR-accumulator scanning ALL `len` bytes without early exit;
   KaRaMeL `-ftail-calls` compiles this into a tight branchless `while` loop. *)
fn rec ct_xor_step
  (a:array U8.t)
  (b:array U8.t)
  (#sa:FStar.Ghost.erased (Seq.seq U8.t))
  (#sb:FStar.Ghost.erased (Seq.seq U8.t))
  (len:U32.t{U32.v len <= Seq.length sa /\ U32.v len <= Seq.length sb})
  (idx:U32.t{U32.v idx <= U32.v len})
  (acc:U8.t)
  (#pa:perm)
  (#pb:perm)
  requires
    pts_to a #pa sa **
    pts_to b #pb sb **
    pure ((acc == 0uy) <==> prefix_eq sa sb (U32.v idx))
  returns res:U8.t
  ensures
    pts_to a #pa sa **
    pts_to b #pb sb **
    pure ((res == 0uy) <==> prefix_eq sa sb (U32.v len))
  decreases (U32.v len - U32.v idx)
{
  pts_to_len a #pa #sa;
  pts_to_len b #pb #sb;
  if (idx = len) {
    acc
  } else {
    let xa = a.(Size.uint32_to_sizet idx);
    let xb = b.(Size.uint32_to_sizet idx);
    let diff = U8.logxor xa xb;
    let next_acc = U8.logor acc diff;
    lemma_u8_xor_zero_iff xa xb;
    lemma_u8_or_zero_iff acc diff;
    ct_xor_step a b len (U32.add idx 1ul) next_acc
  }
}

fn ct_memeq
  (a:array U8.t)
  (b:array U8.t)
  (#sa:FStar.Ghost.erased (Seq.seq U8.t))
  (#sb:FStar.Ghost.erased (Seq.seq U8.t))
  (len:U32.t{U32.v len == Seq.length sa /\ U32.v len == Seq.length sb})
  (#pa:perm)
  (#pb:perm)
  requires
    pts_to a #pa sa **
    pts_to b #pb sb
  returns eq:bool
  ensures
    pts_to a #pa sa **
    pts_to b #pb sb **
    pure (eq <==> Seq.equal sa sb)
{
  let diff = ct_xor_step a b len 0ul 0uy;
  (diff = 0uy)
}

(* --- 2. RFC 4648 / RFC 7515 Base64 & Base64url Sextet Codecs --- *)

let spec_b64url_enc (v:nat{v < 64}) : c:nat{c < 128} =
  if v < 26 then 65 + v
  else if v < 52 then 97 + (v - 26)
  else if v < 62 then 48 + (v - 52)
  else if v = 62 then 45 (* '-' *)
  else 95 (* '_' *)

let spec_b64url_dec (c:nat{c < 256}) : v:nat{v <= 63 \/ v == 255} =
  if c >= 65 && c <= 90 then c - 65
  else if c >= 97 && c <= 122 then c - 97 + 26
  else if c >= 48 && c <= 57 then c - 48 + 52
  else if c = 45 then 62
  else if c = 95 then 63
  else 255

let lemma_b64url_bijection (v:nat{v < 64})
  : Lemma (ensures spec_b64url_dec (spec_b64url_enc v) == v)
  = ()

let lemma_b64url_canonical (c:nat{c < 256})
  : Lemma (ensures (
      let v = spec_b64url_dec c in
      v < 64 ==> spec_b64url_enc v == c))
  = ()

let spec_b64std_enc (v:nat{v < 64}) : c:nat{c < 128} =
  if v < 26 then 65 + v
  else if v < 52 then 97 + (v - 26)
  else if v < 62 then 48 + (v - 52)
  else if v = 62 then 43 (* '+' *)
  else 47 (* '/' *)

let spec_b64std_dec (c:nat{c < 256}) : v:nat{v <= 63 \/ v == 255} =
  if c >= 65 && c <= 90 then c - 65
  else if c >= 97 && c <= 122 then c - 97 + 26
  else if c >= 48 && c <= 57 then c - 48 + 52
  else if c = 43 then 62
  else if c = 47 then 63
  else 255

let lemma_b64std_bijection (v:nat{v < 64})
  : Lemma (ensures spec_b64std_dec (spec_b64std_enc v) == v)
  = ()

let lemma_b64std_canonical (c:nat{c < 256})
  : Lemma (ensures (
      let v = spec_b64std_dec c in
      v < 64 ==> spec_b64std_enc v == c))
  = ()

fn b64url_encode_sextet (v:U8.t{U8.v v < 64})
  requires emp
  returns c:U8.t
  ensures emp ** pure (U8.v c == spec_b64url_enc (U8.v v) /\ spec_b64url_dec (U8.v c) == U8.v v)
{
  lemma_b64url_bijection (U8.v v);
  if (U8.lt v 26uy) {
    U8.add 65uy v
  } else if (U8.lt v 52uy) {
    U8.add 97uy (U8.sub v 26uy)
  } else if (U8.lt v 62uy) {
    U8.add 48uy (U8.sub v 52uy)
  } else if (v = 62uy) {
    45uy
  } else {
    95uy
  }
}

fn b64url_decode_byte (c:U8.t)
  requires emp
  returns v:U8.t
  ensures emp ** pure (
    U8.v v == spec_b64url_dec (U8.v c) /\
    (U8.v v < 64 \/ U8.v v == 255) /\
    (U8.v v < 64 ==> spec_b64url_enc (U8.v v) == U8.v c))
{
  lemma_b64url_canonical (U8.v c);
  if (U8.gte c 65uy && U8.lte c 90uy) {
    U8.sub c 65uy
  } else if (U8.gte c 97uy && U8.lte c 122uy) {
    U8.add (U8.sub c 97uy) 26uy
  } else if (U8.gte c 48uy && U8.lte c 57uy) {
    U8.add (U8.sub c 48uy) 52uy
  } else if (c = 45uy) {
    62uy
  } else if (c = 95uy) {
    63uy
  } else {
    255uy
  }
}

fn b64std_encode_sextet (v:U8.t{U8.v v < 64})
  requires emp
  returns c:U8.t
  ensures emp ** pure (U8.v c == spec_b64std_enc (U8.v v) /\ spec_b64std_dec (U8.v c) == U8.v v)
{
  lemma_b64std_bijection (U8.v v);
  if (U8.lt v 26uy) {
    U8.add 65uy v
  } else if (U8.lt v 52uy) {
    U8.add 97uy (U8.sub v 26uy)
  } else if (U8.lt v 62uy) {
    U8.add 48uy (U8.sub v 52uy)
  } else if (v = 62uy) {
    43uy
  } else {
    47uy
  }
}

fn b64std_decode_byte (c:U8.t)
  requires emp
  returns v:U8.t
  ensures emp ** pure (
    U8.v v == spec_b64std_dec (U8.v c) /\
    (U8.v v < 64 \/ U8.v v == 255) /\
    (U8.v v < 64 ==> spec_b64std_enc (U8.v v) == U8.v c))
{
  lemma_b64std_canonical (U8.v c);
  if (U8.gte c 65uy && U8.lte c 90uy) {
    U8.sub c 65uy
  } else if (U8.gte c 97uy && U8.lte c 122uy) {
    U8.add (U8.sub c 97uy) 26uy
  } else if (U8.gte c 48uy && U8.lte c 57uy) {
    U8.add (U8.sub c 48uy) 52uy
  } else if (c = 43uy) {
    62uy
  } else if (c = 47uy) {
    63uy
  } else {
    255uy
  }
}
