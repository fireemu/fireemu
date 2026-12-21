module FemuPbWire
#lang-pulse

open Pulse.Lib.Pervasives
open Pulse.Lib.Array
module U8 = FStar.UInt8
module U32 = FStar.UInt32
module U64 = FStar.UInt64
module Size = FStar.SizeT
module Seq = FStar.Seq

(* Status codes returned by the verified Protobuf wire scanner *)
inline_for_extraction let pb_ok : U8.t = 0uy
inline_for_extraction let pb_eof : U8.t = 1uy
inline_for_extraction let pb_overflow : U8.t = 2uy
inline_for_extraction let pb_bad_wire : U8.t = 3uy
inline_for_extraction let pb_zero_field : U8.t = 4uy

(* Protobuf wire types *)
inline_for_extraction let wire_varint : U8.t = 0uy
inline_for_extraction let wire_fixed64 : U8.t = 1uy
inline_for_extraction let wire_len_delim : U8.t = 2uy
inline_for_extraction let wire_fixed32 : U8.t = 5uy

(* Pure ghost specification of a 1..10 byte base-128 Varint64 decode *)
noeq
type spec_varint_res = {
  sv_status : U8.t;
  sv_val    : U64.t;
  sv_next   : nat;
}

let rec spec_varint_loop
  (bytes:Seq.seq U8.t)
  (pos:nat)
  (limit:nat{limit <= Seq.length bytes})
  (idx:nat{idx <= 9 /\ pos + idx <= limit})
  (acc:U64.t)
  : GTot spec_varint_res (decreases (10 - idx))
  = if pos + idx >= limit then
      { sv_status = pb_eof; sv_val = 0uL; sv_next = pos }
    else
      let b = Seq.index bytes (pos + idx) in
      if idx = 9 then
        if U8.v b > 1 then
          { sv_status = pb_overflow; sv_val = 0uL; sv_next = pos }
        else
          let limb = U64.shift_left (FStar.Int.Cast.uint8_to_uint64 (U8.logand b 1uy)) 63ul in
          { sv_status = pb_ok; sv_val = U64.logor acc limb; sv_next = pos + 10 }
      else
        let low7 = FStar.Int.Cast.uint8_to_uint64 (U8.logand b 127uy) in
        let shift = U32.mul (U32.uint_to_t idx) 7ul in
        let acc' = U64.logor acc (U64.shift_left low7 shift) in
        if U8.v b < 128 then
          { sv_status = pb_ok; sv_val = acc'; sv_next = pos + idx + 1 }
        else
          spec_varint_loop bytes pos limit (idx + 1) acc'

let spec_read_varint64
  (bytes:Seq.seq U8.t)
  (pos:nat)
  (limit:nat{pos <= limit /\ limit <= Seq.length bytes})
  : GTot spec_varint_res
  = spec_varint_loop bytes pos limit 0 0uL

let rec lemma_spec_varint_bounds
  (bytes:Seq.seq U8.t)
  (pos:nat)
  (limit:nat{limit <= Seq.length bytes})
  (idx:nat{idx <= 9 /\ pos + idx <= limit})
  (acc:U64.t)
  : Lemma
    (ensures (
      let r = spec_varint_loop bytes pos limit idx acc in
      (r.sv_status == pb_ok ==> (pos + idx < r.sv_next /\ r.sv_next <= limit /\ r.sv_next - pos <= 10)) /\
      (r.sv_status <> pb_ok ==> (r.sv_status == pb_eof \/ r.sv_status == pb_overflow) /\
                                r.sv_val == 0uL /\ r.sv_next == pos)))
    (decreases (10 - idx))
  = if pos + idx >= limit then ()
    else
      let b = Seq.index bytes (pos + idx) in
      if idx = 9 then ()
      else if U8.v b < 128 then ()
      else
        let low7 = FStar.Int.Cast.uint8_to_uint64 (U8.logand b 127uy) in
        let shift = U32.mul (U32.uint_to_t idx) 7ul in
        let acc' = U64.logor acc (U64.shift_left low7 shift) in
        lemma_spec_varint_bounds bytes pos limit (idx + 1) acc'

(* Tail-recursive Pulse worker matching `spec_varint_loop` step-for-step; KaRaMeL `-ftail-calls` compiles this to a C `while` loop *)
fn rec pb_varint_step
  (buf:array U8.t)
  (#bytes:FStar.Ghost.erased (Seq.seq U8.t))
  (size:U32.t{U32.v size == Seq.length bytes})
  (pos:U32.t)
  (limit:U32.t{U32.v pos <= U32.v limit /\ U32.v limit <= U32.v size})
  (idx:U32.t{U32.v idx <= 9 /\ U32.v pos + U32.v idx <= U32.v limit})
  (acc:U64.t)
  (out_val:ref U64.t)
  (out_next:ref U32.t)
  (#p:perm)
  (#v0:FStar.Ghost.erased U64.t)
  (#n0:FStar.Ghost.erased U32.t)
  requires
    pts_to buf #p bytes **
    pts_to out_val v0 **
    pts_to out_next n0
  returns status:U8.t
  ensures exists* (vf:U64.t) (nf:U32.t).
    pts_to buf #p bytes **
    pts_to out_val vf **
    pts_to out_next nf **
    pure (
      let s = spec_varint_loop bytes (U32.v pos) (U32.v limit) (U32.v idx) acc in
      status == s.sv_status /\
      vf == s.sv_val /\
      U32.v nf == s.sv_next /\
      (status == pb_ok ==> (U32.v pos < U32.v nf /\ U32.v nf <= U32.v limit /\ U32.v nf - U32.v pos <= 10)) /\
      (status <> pb_ok ==> (vf == 0uL /\ nf == pos)))
  decreases (10 - U32.v idx)
{
  pts_to_len buf #p #bytes;
  lemma_spec_varint_bounds bytes (U32.v pos) (U32.v limit) (U32.v idx) acc;
  let rem = U32.sub limit pos;
  if (U32.lte rem idx) {
    out_val := 0uL;
    out_next := pos;
    pb_eof
  } else {
    let cur = U32.add pos idx;
    let b = buf.(Size.uint32_to_sizet cur);
    if (idx = 9ul) {
      if (U8.gt b 1uy) {
        out_val := 0uL;
        out_next := pos;
        pb_overflow
      } else {
        let limb = U64.shift_left (FStar.Int.Cast.uint8_to_uint64 (U8.logand b 1uy)) 63ul;
        out_val := U64.logor acc limb;
        out_next := U32.add pos 10ul;
        pb_ok
      }
    } else {
      let low7 = FStar.Int.Cast.uint8_to_uint64 (U8.logand b 127uy);
      let shift = U32.mul idx 7ul;
      let acc_next = U64.logor acc (U64.shift_left low7 shift);
      if (U8.lt b 128uy) {
        out_val := acc_next;
        out_next := U32.add cur 1ul;
        pb_ok
      } else {
        pb_varint_step buf size pos limit (U32.add idx 1ul) acc_next out_val out_next
      }
    }
  }
}

(* Entry point 1: Decode a 64-bit Protobuf varint within `[pos, limit)` *)
fn pb_read_varint64
  (buf:array U8.t)
  (#bytes:FStar.Ghost.erased (Seq.seq U8.t))
  (size:U32.t{U32.v size == Seq.length bytes})
  (pos:U32.t)
  (limit:U32.t{U32.v pos <= U32.v limit /\ U32.v limit <= U32.v size})
  (out_val:ref U64.t)
  (out_next:ref U32.t)
  (#p:perm)
  (#v0:FStar.Ghost.erased U64.t)
  (#n0:FStar.Ghost.erased U32.t)
  requires
    pts_to buf #p bytes **
    pts_to out_val v0 **
    pts_to out_next n0
  returns status:U8.t
  ensures exists* (vf:U64.t) (nf:U32.t).
    pts_to buf #p bytes **
    pts_to out_val vf **
    pts_to out_next nf **
    pure (
      let s = spec_read_varint64 bytes (U32.v pos) (U32.v limit) in
      status == s.sv_status /\
      vf == s.sv_val /\
      U32.v nf == s.sv_next /\
      (status == pb_ok ==> (U32.v pos < U32.v nf /\ U32.v nf <= U32.v limit /\ U32.v nf - U32.v pos <= 10)) /\
      (status <> pb_ok ==> (vf == 0uL /\ nf == pos)))
{
  pb_varint_step buf size pos limit 0ul 0uL out_val out_next
}

(* Pure ghost specification of Proto3 tag decoding (`(field_number << 3) | wire_type`).
   Supports non-group wire types `{0, 1, 2, 5}`; deprecated Protobuf2 `group` wire types
   (`3 = SGROUP`, `4 = EGROUP`) and reserved wire types (`6`, `7`) are intentionally rejected. *)
noeq
type spec_tag_res = {
  st_status : U8.t;
  st_field  : U32.t;
  st_wire   : U8.t;
  st_next   : nat;
}

let valid_wire_type (wt:U8.t)
  : b:bool{b <==> (U8.v wt == 0 \/ U8.v wt == 1 \/ U8.v wt == 2 \/ U8.v wt == 5)}
  = wt = 0uy || wt = 1uy || wt = 2uy || wt = 5uy

let spec_read_tag
  (bytes:Seq.seq U8.t)
  (pos:nat)
  (limit:nat{pos <= limit /\ limit <= Seq.length bytes})
  : GTot spec_tag_res
  = let vr = spec_read_varint64 bytes pos limit in
    if vr.sv_status <> pb_ok then
      { st_status = vr.sv_status; st_field = 0ul; st_wire = 0uy; st_next = pos }
    else if U64.v vr.sv_val > 4294967295 then
      { st_status = pb_overflow; st_field = 0ul; st_wire = 0uy; st_next = pos }
    else
      let raw32 = FStar.Int.Cast.uint64_to_uint32 vr.sv_val in
      let wt = FStar.Int.Cast.uint32_to_uint8 (U32.logand raw32 7ul) in
      let fno = U32.shift_right raw32 3ul in
      if fno = 0ul then
        { st_status = pb_zero_field; st_field = 0ul; st_wire = 0uy; st_next = pos }
      else if not (valid_wire_type wt) then
        { st_status = pb_bad_wire; st_field = 0ul; st_wire = 0uy; st_next = pos }
      else
        { st_status = pb_ok; st_field = fno; st_wire = wt; st_next = vr.sv_next }

(* Entry point 2: Decode a Protobuf tag (`field_number` in [1..2^29-1] and supported `wire_type`) *)
fn pb_read_tag
  (buf:array U8.t)
  (#bytes:FStar.Ghost.erased (Seq.seq U8.t))
  (size:U32.t{U32.v size == Seq.length bytes})
  (pos:U32.t)
  (limit:U32.t{U32.v pos <= U32.v limit /\ U32.v limit <= U32.v size})
  (out_field:ref U32.t)
  (out_wire:ref U8.t)
  (out_next:ref U32.t)
  (#p:perm)
  (#f0:FStar.Ghost.erased U32.t)
  (#w0:FStar.Ghost.erased U8.t)
  (#n0:FStar.Ghost.erased U32.t)
  requires
    pts_to buf #p bytes **
    pts_to out_field f0 **
    pts_to out_wire w0 **
    pts_to out_next n0
  returns status:U8.t
  ensures exists* (ff:U32.t) (wf:U8.t) (nf:U32.t).
    pts_to buf #p bytes **
    pts_to out_field ff **
    pts_to out_wire wf **
    pts_to out_next nf **
    pure (
      let s = spec_read_tag bytes (U32.v pos) (U32.v limit) in
      status == s.st_status /\
      ff == s.st_field /\
      wf == s.st_wire /\
      U32.v nf == s.st_next /\
      (status == pb_ok ==> (U32.v pos < U32.v nf /\ U32.v nf <= U32.v limit /\ U32.v ff >= 1 /\ valid_wire_type wf)))
{
  let mut raw = 0uL;
  let mut next = pos;
  let st = pb_read_varint64 buf size pos limit raw next;
  if (st <> 0uy) {
    out_field := 0ul;
    out_wire := 0uy;
    out_next := pos;
    st
  } else {
    let rv = !raw;
    if (U64.gt rv 4294967295uL) {
      out_field := 0ul;
      out_wire := 0uy;
      out_next := pos;
      pb_overflow
    } else {
      let raw32 = FStar.Int.Cast.uint64_to_uint32 rv;
      let wt = FStar.Int.Cast.uint32_to_uint8 (U32.logand raw32 7ul);
      let fno = U32.shift_right raw32 3ul;
      if (fno = 0ul) {
        out_field := 0ul;
        out_wire := 0uy;
        out_next := pos;
        pb_zero_field
      } else {
        if (not (valid_wire_type wt)) {
          out_field := 0ul;
          out_wire := 0uy;
          out_next := pos;
          pb_bad_wire
        } else {
          out_field := fno;
          out_wire := wt;
          out_next := !next;
          pb_ok
        }
      }
    }
  }
}

(* Pure ghost specification of zero-copy length-delimited slice extraction *)
noeq
type spec_slice_res = {
  ss_status : U8.t;
  ss_first  : nat;
  ss_last   : nat;
}

let spec_read_len_delim
  (bytes:Seq.seq U8.t)
  (pos:nat)
  (limit:nat{pos <= limit /\ limit <= Seq.length bytes})
  : GTot spec_slice_res
  = let vr = spec_read_varint64 bytes pos limit in
    if vr.sv_status <> pb_ok then
      { ss_status = vr.sv_status; ss_first = pos; ss_last = pos }
    else
      let rem = limit - vr.sv_next in
      if U64.v vr.sv_val > rem then
        { ss_status = pb_eof; ss_first = pos; ss_last = pos }
      else
        { ss_status = pb_ok; ss_first = vr.sv_next; ss_last = vr.sv_next + U64.v vr.sv_val }

(* Entry point 3: Decode length-delimited subslice `[out_first, out_last)` without allocation *)
fn pb_read_len_delim
  (buf:array U8.t)
  (#bytes:FStar.Ghost.erased (Seq.seq U8.t))
  (size:U32.t{U32.v size == Seq.length bytes})
  (pos:U32.t)
  (limit:U32.t{U32.v pos <= U32.v limit /\ U32.v limit <= U32.v size})
  (out_first:ref U32.t)
  (out_last:ref U32.t)
  (#p:perm)
  (#a0:FStar.Ghost.erased U32.t)
  (#b0:FStar.Ghost.erased U32.t)
  requires
    pts_to buf #p bytes **
    pts_to out_first a0 **
    pts_to out_last b0
  returns status:U8.t
  ensures exists* (af:U32.t) (bf:U32.t).
    pts_to buf #p bytes **
    pts_to out_first af **
    pts_to out_last bf **
    pure (
      let s = spec_read_len_delim bytes (U32.v pos) (U32.v limit) in
      status == s.ss_status /\
      U32.v af == s.ss_first /\
      U32.v bf == s.ss_last /\
      (status == pb_ok ==> (U32.v pos < U32.v af /\ U32.v af <= U32.v bf /\ U32.v bf <= U32.v limit)))
{
  let mut len64 = 0uL;
  let mut after_len = pos;
  let st = pb_read_varint64 buf size pos limit len64 after_len;
  if (st <> 0uy) {
    out_first := pos;
    out_last := pos;
    st
  } else {
    let start_off = !after_len;
    let rem32 = U32.sub limit start_off;
    let rem64 = FStar.Int.Cast.uint32_to_uint64 rem32;
    let lv = !len64;
    if (U64.gt lv rem64) {
      out_first := pos;
      out_last := pos;
      pb_eof
    } else {
      FStar.Math.Lemmas.small_mod (U64.v lv) (pow2 32);
      let len32 = FStar.Int.Cast.uint64_to_uint32 lv;
      out_first := start_off;
      out_last := U32.add start_off len32;
      pb_ok
    }
  }
}

(* Pure ghost specification of skipping an arbitrary Protobuf wire value *)
let spec_skip_payload
  (bytes:Seq.seq U8.t)
  (wt:U8.t)
  (pos:nat)
  (limit:nat{pos <= limit /\ limit <= Seq.length bytes})
  : GTot (U8.t & nat)
  = if wt = 0uy then
      let vr = spec_read_varint64 bytes pos limit in
      (vr.sv_status, vr.sv_next)
    else if wt = 1uy then
      if limit - pos < 8 then (pb_eof, pos)
      else (pb_ok, pos + 8)
    else if wt = 2uy then
      let sr = spec_read_len_delim bytes pos limit in
      (sr.ss_status, sr.ss_last)
    else if wt = 5uy then
      if limit - pos < 4 then (pb_eof, pos)
      else (pb_ok, pos + 4)
    else
      (pb_bad_wire, pos)

(* Entry point 4: Skip a Protobuf field payload safely by `wire_type` *)
fn pb_skip_payload
  (buf:array U8.t)
  (#bytes:FStar.Ghost.erased (Seq.seq U8.t))
  (size:U32.t{U32.v size == Seq.length bytes})
  (wt:U8.t)
  (pos:U32.t)
  (limit:U32.t{U32.v pos <= U32.v limit /\ U32.v limit <= U32.v size})
  (out_next:ref U32.t)
  (#p:perm)
  (#n0:FStar.Ghost.erased U32.t)
  requires
    pts_to buf #p bytes **
    pts_to out_next n0
  returns status:U8.t
  ensures exists* (nf:U32.t).
    pts_to buf #p bytes **
    pts_to out_next nf **
    pure (
      let (st_s, nx_s) = spec_skip_payload bytes wt (U32.v pos) (U32.v limit) in
      status == st_s /\
      U32.v nf == nx_s /\
      (status == pb_ok ==> (U32.v pos <= U32.v nf /\ U32.v nf <= U32.v limit)))
{
  if (wt = 0uy) {
    let mut dummy = 0uL;
    pb_read_varint64 buf size pos limit dummy out_next
  } else {
    if (wt = 1uy) {
      let rem = U32.sub limit pos;
      if (U32.lt rem 8ul) {
        out_next := pos;
        pb_eof
      } else {
        out_next := U32.add pos 8ul;
        pb_ok
      }
    } else {
      if (wt = 2uy) {
        let mut first = pos;
        pb_read_len_delim buf size pos limit first out_next
      } else {
        if (wt = 5uy) {
          let rem = U32.sub limit pos;
          if (U32.lt rem 4ul) {
            out_next := pos;
            pb_eof
          } else {
            out_next := U32.add pos 4ul;
            pb_ok
          }
        } else {
          out_next := pos;
          pb_bad_wire
        }
      }
    }
  }
}
