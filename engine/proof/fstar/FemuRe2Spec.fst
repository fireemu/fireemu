module FemuRe2Spec
#lang-pulse

open Pulse.Lib.Pervasives
open Pulse.Lib.Array
module U8 = FStar.UInt8
module U32 = FStar.UInt32
module Size = FStar.SizeT
module Seq = FStar.Seq

(* Refined opcode constants for Thompson linear-time NFA bytecode *)
inline_for_extraction let re2_op_match  : (v:U8.t{U8.v v == 0}) = 0uy
inline_for_extraction let re2_op_byte   : (v:U8.t{U8.v v == 1}) = 1uy
inline_for_extraction let re2_op_any    : (v:U8.t{U8.v v == 2}) = 2uy
inline_for_extraction let re2_op_class  : (v:U8.t{U8.v v == 3}) = 3uy
inline_for_extraction let re2_op_assert : (v:U8.t{U8.v v == 4}) = 4uy
inline_for_extraction let re2_op_split  : (v:U8.t{U8.v v == 5}) = 5uy
inline_for_extraction let re2_op_jmp    : (v:U8.t{U8.v v == 6}) = 6uy
inline_for_extraction let re2_op_save   : (v:U8.t{U8.v v == 7}) = 7uy

(* 1. RE2 ASCII word-character predicate (`[0-9A-Za-z_]`, `regex.rs` `\w` / `\b` / `\B`) *)
let re2_is_digit_byte (b:U8.t) : (r:bool{r <==> (U8.v b >= 48 /\ U8.v b <= 57)}) =
  U8.gte b 48uy && U8.lte b 57uy

let re2_is_upper_byte (b:U8.t) : (r:bool{r <==> (U8.v b >= 65 /\ U8.v b <= 90)}) =
  U8.gte b 65uy && U8.lte b 90uy

let re2_is_lower_byte (b:U8.t) : (r:bool{r <==> (U8.v b >= 97 /\ U8.v b <= 122)}) =
  U8.gte b 97uy && U8.lte b 122uy

let re2_is_word_byte (b:U8.t)
  : (r:bool{r <==> ((U8.v b >= 48 /\ U8.v b <= 57) \/
                    (U8.v b >= 65 /\ U8.v b <= 90) \/
                    (U8.v b >= 97 /\ U8.v b <= 122) \/
                    U8.v b == 95)})
  = re2_is_digit_byte b || re2_is_upper_byte b || re2_is_lower_byte b || (b = 95uy)

(* 2. Word-boundary assertion (`\b` iff `prev_word <> cur_word`, `\B` iff `prev_word = cur_word`) *)
let re2_is_word_boundary (prev_word:bool) (cur_word:bool)
  : (r:bool{r <==> (prev_word <> cur_word)})
  = prev_word <> cur_word

(* 3. ASCII case-fold to lowercase (`'A'..'Z' -> 'a'..'z'`) *)
let re2_ascii_lower (b:U8.t)
  : (r:U8.t{
      (U8.v b >= 65 /\ U8.v b <= 90 ==> U8.v r == U8.v b + 32) /\
      ((U8.v b < 65 \/ U8.v b > 90) ==> U8.v r == U8.v b)})
  = if U8.gte b 65uy && U8.lte b 90uy then U8.add b 32uy else b

(* Lemma: `re2_ascii_lower` is idempotent on all 256 byte values *)
let lemma_re2_ascii_lower_idempotent (b:U8.t)
  : Lemma (ensures (re2_ascii_lower (re2_ascii_lower b) == re2_ascii_lower b))
  = ()

(* 4. Pure specification of O(1) generation-stamped sparse-set NFA state insertion:
      Guarantees at most one active thread per `pc` in `nlist`, bounding per-byte work to `O(num_states)` *)
noeq
type spec_sparse_res = {
  ssr_dense  : Seq.seq U32.t;
  ssr_sparse : Seq.seq U32.t;
  ssr_count  : nat;
  ssr_added  : bool;
}

let spec_sparse_add
  (dense:Seq.seq U32.t)
  (sparse:Seq.seq U32.t)
  (num_states:nat{num_states == Seq.length dense /\ num_states == Seq.length sparse})
  (count:nat{count <= num_states})
  (pc:U32.t{U32.v pc < num_states})
  (gen:U32.t)
  : GTot spec_sparse_res
  = let pci = U32.v pc in
    if Seq.index dense pci = gen || count = num_states then
      { ssr_dense = dense; ssr_sparse = sparse; ssr_count = count; ssr_added = false }
    else
      {
        ssr_dense  = Seq.upd dense pci gen;
        ssr_sparse = Seq.upd sparse count pc;
        ssr_count  = count + 1;
        ssr_added  = true;
      }

let lemma_sparse_add_invariants
  (dense:Seq.seq U32.t)
  (sparse:Seq.seq U32.t)
  (num_states:nat{num_states == Seq.length dense /\ num_states == Seq.length sparse})
  (count:nat{count <= num_states})
  (pc:U32.t{U32.v pc < num_states})
  (gen:U32.t)
  : Lemma (ensures (
      let pci = U32.v pc in
      let r = spec_sparse_add dense sparse num_states count pc gen in
      r.ssr_count <= num_states /\
      Seq.index r.ssr_dense pci == (if count = num_states && Seq.index dense pci <> gen then Seq.index dense pci else gen) /\
      (Seq.index dense pci == gen ==> (r.ssr_added == false /\ r.ssr_count == count))))
  = ()

(* 5. Pulse separation-logic implementation of `re2_sparse_add` extracted unpatched via KaRaMeL *)
fn re2_sparse_add
  (dense:array U32.t)
  (sparse:array U32.t)
  (num_states:U32.t)
  (count:U32.t{U32.v count <= U32.v num_states})
  (pc:U32.t{U32.v pc < U32.v num_states})
  (gen:U32.t)
  (#sd:Ghost.erased (Seq.seq U32.t){Seq.length sd == U32.v num_states})
  (#ss:Ghost.erased (Seq.seq U32.t){Seq.length ss == U32.v num_states})
  requires (
    pts_to dense sd **
    pts_to sparse ss
  )
  returns new_count:U32.t
  ensures (
    exists* sd' ss'.
      pts_to dense sd' **
      pts_to sparse ss' **
      pure (
        let r = spec_sparse_add sd ss (U32.v num_states) (U32.v count) pc gen in
        Seq.equal sd' r.ssr_dense /\
        Seq.equal ss' r.ssr_sparse /\
        U32.v new_count == r.ssr_count /\
        U32.v new_count <= U32.v num_states
      )
  )
{
  pts_to_len dense #1.0R #sd;
  pts_to_len sparse #1.0R #ss;
  let cur_gen = dense.(Size.uint32_to_sizet pc);
  if (cur_gen = gen || count = num_states) {
    count
  } else {
    dense.(Size.uint32_to_sizet pc) <- gen;
    sparse.(Size.uint32_to_sizet count) <- pc;
    U32.add count 1ul
  }
}
