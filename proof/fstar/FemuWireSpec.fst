module FemuWireSpec
#lang-pulse

open Pulse.Lib.Pervasives
open Pulse.Lib.Array
module U8 = FStar.UInt8
module U32 = FStar.UInt32
module Size = FStar.SizeT
module Seq = FStar.Seq

(* Refined status codes for HTTP/2 9-byte frame headers, gRPC 5-byte headers, & HPACK integers *)
inline_for_extraction let wire_ok : (v:U8.t{U8.v v == 0}) = 0uy
inline_for_extraction let wire_eof : (v:U8.t{U8.v v == 1}) = 1uy
inline_for_extraction let wire_grpc_compressed_unimpl : (v:U8.t{U8.v v == 2}) = 2uy
inline_for_extraction let wire_grpc_bad_flag : (v:U8.t{U8.v v == 3}) = 3uy
inline_for_extraction let wire_grpc_too_large : (v:U8.t{U8.v v == 4}) = 4uy
inline_for_extraction let wire_hpack_overflow : (v:U8.t{U8.v v == 5}) = 5uy

(* Fireemu `MAX_GRPC_MESSAGE_BYTES = 11 * 1024 * 1024 = 11,534,336` (`serve.rs:32-67`) *)
inline_for_extraction let max_grpc_msg_bytes : (v:U32.t{U32.v v == 11534336}) = 11534336ul

(* 1. `grpc-message` percent-encoding predicate (`production_status.rs:476-502`):
      ONLY `'%'` (37) and bytes outside printable ASCII `0x20..0x7E` (`32..126`) are `%XX`-encoded *)
let grpc_msg_needs_pct_encode (b:U8.t)
  : (r:bool{r <==> (U8.v b == 37 \/ U8.v b < 32 \/ U8.v b > 126)})
  = b = 37uy || U8.lt b 32uy || U8.gt b 126uy

(* 2. RFC 9113 §4.1 9-byte HTTP/2 Frame Header Decoder *)
let pack_be24 (b0 b1 b2:U8.t)
  : (r:U32.t{U32.v r == U8.v b0 * 65536 + U8.v b1 * 256 + U8.v b2 /\ U32.v r <= 16777215})
  = let u0 = FStar.Int.Cast.uint8_to_uint32 b0 in
    let u1 = FStar.Int.Cast.uint8_to_uint32 b1 in
    let u2 = FStar.Int.Cast.uint8_to_uint32 b2 in
    U32.add (U32.add (U32.mul u0 65536ul) (U32.mul u1 256ul)) u2

let mask_7bits (b:U8.t) : (r:U8.t{U8.v r == U8.v b % 128 /\ U8.v r <= 127}) =
  if U8.gte b 128uy then U8.sub b 128uy else b

let pack_be31 (b0_raw b1 b2 b3:U8.t)
  : (r:U32.t{
      U32.v r == (U8.v b0_raw % 128) * 16777216 + U8.v b1 * 65536 + U8.v b2 * 256 + U8.v b3 /\
      U32.v r <= 2147483647})
  = let m0 = FStar.Int.Cast.uint8_to_uint32 (mask_7bits b0_raw) in
    let u1 = FStar.Int.Cast.uint8_to_uint32 b1 in
    let u2 = FStar.Int.Cast.uint8_to_uint32 b2 in
    let u3 = FStar.Int.Cast.uint8_to_uint32 b3 in
    U32.add (U32.add (U32.mul m0 16777216ul) (U32.mul u1 65536ul))
            (U32.add (U32.mul u2 256ul) u3)

let pack_be32 (b0 b1 b2 b3:U8.t)
  : (r:U32.t{U32.v r == U8.v b0 * 16777216 + U8.v b1 * 65536 + U8.v b2 * 256 + U8.v b3})
  = let u0 = FStar.Int.Cast.uint8_to_uint32 b0 in
    let u1 = FStar.Int.Cast.uint8_to_uint32 b1 in
    let u2 = FStar.Int.Cast.uint8_to_uint32 b2 in
    let u3 = FStar.Int.Cast.uint8_to_uint32 b3 in
    U32.add (U32.add (U32.mul u0 16777216ul) (U32.mul u1 65536ul))
            (U32.add (U32.mul u2 256ul) u3)

noeq
type spec_h2_hdr = {
  sh2_status : U8.t;
  sh2_len    : U32.t;
  sh2_type   : U8.t;
  sh2_flags  : U8.t;
  sh2_sid    : U32.t;
  sh2_next   : nat;
}

let spec_h2_read_frame_header
  (bytes:Seq.seq U8.t)
  (pos:nat)
  (limit:nat{pos <= limit /\ limit <= Seq.length bytes})
  : GTot spec_h2_hdr
  = if limit - pos < 9 then
      { sh2_status = wire_eof; sh2_len = 0ul; sh2_type = 0uy; sh2_flags = 0uy; sh2_sid = 0ul; sh2_next = pos }
    else
      let b0 = Seq.index bytes pos in
      let b1 = Seq.index bytes (pos + 1) in
      let b2 = Seq.index bytes (pos + 2) in
      let b3 = Seq.index bytes (pos + 3) in
      let b4 = Seq.index bytes (pos + 4) in
      let b5 = Seq.index bytes (pos + 5) in
      let b6 = Seq.index bytes (pos + 6) in
      let b7 = Seq.index bytes (pos + 7) in
      let b8 = Seq.index bytes (pos + 8) in
      {
        sh2_status = wire_ok;
        sh2_len    = pack_be24 b0 b1 b2;
        sh2_type   = b3;
        sh2_flags  = b4;
        sh2_sid    = pack_be31 b5 b6 b7 b8;
        sh2_next   = pos + 9;
      }

fn h2_read_frame_header
  (buf: array U8.t)
  (#p: perm)
  (#s: Ghost.erased (Seq.seq U8.t))
  (size: U32.t{U32.v size == Seq.length s})
  (pos: U32.t)
  (limit: U32.t{U32.v pos <= U32.v limit /\ U32.v limit <= U32.v size})
  (out_len: ref U32.t)
  (out_type: ref U8.t)
  (out_flags: ref U8.t)
  (out_sid: ref U32.t)
  (out_next: ref U32.t)
  requires
    pts_to buf #p s **
    pts_to out_len 'vl **
    pts_to out_type 'vt **
    pts_to out_flags 'vf **
    pts_to out_sid 'vs **
    pts_to out_next 'vn
  returns st: U8.t
  ensures exists* vl' vt' vf' vs' vn'.
    pts_to buf #p s **
    pts_to out_len vl' **
    pts_to out_type vt' **
    pts_to out_flags vf' **
    pts_to out_sid vs' **
    pts_to out_next vn' **
    pure (
      let spec = spec_h2_read_frame_header s (U32.v pos) (U32.v limit) in
      st == spec.sh2_status /\
      vl' == spec.sh2_len /\
      vt' == spec.sh2_type /\
      vf' == spec.sh2_flags /\
      vs' == spec.sh2_sid /\
      U32.v vn' == spec.sh2_next /\
      (st == wire_ok ==> (U32.v vl' <= 16777215 /\ U32.v vs' <= 2147483647 /\ U32.v vn' == U32.v pos + 9)))
{
  pts_to_len buf #p #s;
  let rem = U32.sub limit pos;
  if (U32.lt rem 9ul) {
    out_len := 0ul;
    out_type := 0uy;
    out_flags := 0uy;
    out_sid := 0ul;
    out_next := pos;
    wire_eof
  } else {
    let b0 = buf.(Size.uint32_to_sizet pos);
    let b1 = buf.(Size.uint32_to_sizet (U32.add pos 1ul));
    let b2 = buf.(Size.uint32_to_sizet (U32.add pos 2ul));
    let b3 = buf.(Size.uint32_to_sizet (U32.add pos 3ul));
    let b4 = buf.(Size.uint32_to_sizet (U32.add pos 4ul));
    let b5 = buf.(Size.uint32_to_sizet (U32.add pos 5ul));
    let b6 = buf.(Size.uint32_to_sizet (U32.add pos 6ul));
    let b7 = buf.(Size.uint32_to_sizet (U32.add pos 7ul));
    let b8 = buf.(Size.uint32_to_sizet (U32.add pos 8ul));
    out_len := pack_be24 b0 b1 b2;
    out_type := b3;
    out_flags := b4;
    out_sid := pack_be31 b5 b6 b7 b8;
    out_next := U32.add pos 9ul;
    wire_ok
  }
}

(* 3. 5-byte gRPC Length-Prefixed Message Header Decoder (`serve.rs:32-88, 876-896`) *)
noeq
type spec_grpc_hdr = {
  sg_status : U8.t;
  sg_len    : U32.t;
  sg_next   : nat;
}

let spec_grpc_read_frame_header
  (bytes:Seq.seq U8.t)
  (pos:nat)
  (limit:nat{pos <= limit /\ limit <= Seq.length bytes})
  : GTot spec_grpc_hdr
  = if limit - pos < 5 then
      { sg_status = wire_eof; sg_len = 0ul; sg_next = pos }
    else
      let flag = Seq.index bytes pos in
      if U8.gt flag 1uy then
        { sg_status = wire_grpc_bad_flag; sg_len = 0ul; sg_next = pos }
      else if flag = 1uy then
        { sg_status = wire_grpc_compressed_unimpl; sg_len = 0ul; sg_next = pos }
      else
        let mlen = pack_be32 (Seq.index bytes (pos + 1))
                             (Seq.index bytes (pos + 2))
                             (Seq.index bytes (pos + 3))
                             (Seq.index bytes (pos + 4)) in
        if U32.gt mlen max_grpc_msg_bytes then
          { sg_status = wire_grpc_too_large; sg_len = mlen; sg_next = pos }
        else
          { sg_status = wire_ok; sg_len = mlen; sg_next = pos + 5 }

fn grpc_read_frame_header
  (buf: array U8.t)
  (#p: perm)
  (#s: Ghost.erased (Seq.seq U8.t))
  (size: U32.t{U32.v size == Seq.length s})
  (pos: U32.t)
  (limit: U32.t{U32.v pos <= U32.v limit /\ U32.v limit <= U32.v size})
  (out_msg_len: ref U32.t)
  (out_next: ref U32.t)
  requires
    pts_to buf #p s **
    pts_to out_msg_len 'vm **
    pts_to out_next 'vn
  returns st: U8.t
  ensures exists* vm' vn'.
    pts_to buf #p s **
    pts_to out_msg_len vm' **
    pts_to out_next vn' **
    pure (
      let spec = spec_grpc_read_frame_header s (U32.v pos) (U32.v limit) in
      st == spec.sg_status /\
      vm' == spec.sg_len /\
      U32.v vn' == spec.sg_next /\
      (st == wire_ok ==> (U32.v vm' <= 11534336 /\ U32.v vn' == U32.v pos + 5)))
{
  pts_to_len buf #p #s;
  let rem = U32.sub limit pos;
  if (U32.lt rem 5ul) {
    out_msg_len := 0ul;
    out_next := pos;
    wire_eof
  } else {
    let flag = buf.(Size.uint32_to_sizet pos);
    if (U8.gt flag 1uy) {
      out_msg_len := 0ul;
      out_next := pos;
      wire_grpc_bad_flag
    } else if (flag = 1uy) {
      out_msg_len := 0ul;
      out_next := pos;
      wire_grpc_compressed_unimpl
    } else {
      let b1 = buf.(Size.uint32_to_sizet (U32.add pos 1ul));
      let b2 = buf.(Size.uint32_to_sizet (U32.add pos 2ul));
      let b3 = buf.(Size.uint32_to_sizet (U32.add pos 3ul));
      let b4 = buf.(Size.uint32_to_sizet (U32.add pos 4ul));
      let mlen = pack_be32 b1 b2 b3 b4;
      if (U32.gt mlen max_grpc_msg_bytes) {
        out_msg_len := mlen;
        out_next := pos;
        wire_grpc_too_large
      } else {
        out_msg_len := mlen;
        out_next := U32.add pos 5ul;
        wire_ok
      }
    }
  }
}

(* 4. RFC 7541 §5.1 HPACK Prefix Integer Decoder (`prefix_bits` in `1..8`, up to `UINT32_MAX`) *)
let prefix_mask_u32 (pbits:U8.t{U8.v pbits >= 1 /\ U8.v pbits <= 8})
  : (m:U32.t{
      (U8.v pbits == 1 ==> U32.v m == 1) /\
      (U8.v pbits == 2 ==> U32.v m == 3) /\
      (U8.v pbits == 3 ==> U32.v m == 7) /\
      (U8.v pbits == 4 ==> U32.v m == 15) /\
      (U8.v pbits == 5 ==> U32.v m == 31) /\
      (U8.v pbits == 6 ==> U32.v m == 63) /\
      (U8.v pbits == 7 ==> U32.v m == 127) /\
      (U8.v pbits == 8 ==> U32.v m == 255) /\
      U32.v m >= 1 /\ U32.v m <= 255})
  = if pbits = 1uy then 1ul
    else if pbits = 2uy then 3ul
    else if pbits = 3uy then 7ul
    else if pbits = 4uy then 15ul
    else if pbits = 5uy then 31ul
    else if pbits = 6uy then 63ul
    else if pbits = 7uy then 127ul
    else 255ul

let low_prefix_val (b:U8.t) (mask:U32.t{U32.v mask == 1 \/ U32.v mask == 3 \/ U32.v mask == 7 \/
                                         U32.v mask == 15 \/ U32.v mask == 31 \/ U32.v mask == 63 \/
                                         U32.v mask == 127 \/ U32.v mask == 255})
  : (r:U32.t{U32.v r == U8.v b % (U32.v mask + 1) /\ U32.v r <= U32.v mask})
  = let ub = FStar.Int.Cast.uint8_to_uint32 b in
    if mask = 1ul then U32.rem ub 2ul
    else if mask = 3ul then U32.rem ub 4ul
    else if mask = 7ul then U32.rem ub 8ul
    else if mask = 15ul then U32.rem ub 16ul
    else if mask = 31ul then U32.rem ub 32ul
    else if mask = 63ul then U32.rem ub 64ul
    else if mask = 127ul then U32.rem ub 128ul
    else ub

let limb_mul_pow2 (low7:U32.t{U32.v low7 <= 127}) (idx:U8.t{U8.v idx <= 4 /\ (U8.v idx < 4 \/ U32.v low7 <= 15)})
  : (p:U32.t{
      (U8.v idx == 0 ==> U32.v p == U32.v low7) /\
      (U8.v idx == 1 ==> U32.v p == U32.v low7 * 128) /\
      (U8.v idx == 2 ==> U32.v p == U32.v low7 * 16384) /\
      (U8.v idx == 3 ==> U32.v p == U32.v low7 * 2097152) /\
      (U8.v idx == 4 ==> U32.v p == U32.v low7 * 268435456)})
  = if idx = 0uy then low7
    else if idx = 1uy then U32.mul low7 128ul
    else if idx = 2uy then U32.mul low7 16384ul
    else if idx = 3uy then U32.mul low7 2097152ul
    else U32.mul low7 268435456ul

noeq
type spec_hpack_int = {
  sh_status : U8.t;
  sh_val    : U32.t;
  sh_next   : nat;
}

let rec spec_hpack_cont
  (bytes:Seq.seq U8.t)
  (start:nat)
  (cur:nat)
  (limit:nat{start <= cur /\ cur <= limit /\ limit <= Seq.length bytes})
  (idx:nat{idx <= 5})
  (acc:U32.t)
  : GTot spec_hpack_int (decreases (5 - idx))
  = if cur >= limit then
      { sh_status = wire_eof; sh_val = 0ul; sh_next = start }
    else if idx = 5 then
      { sh_status = wire_hpack_overflow; sh_val = 0ul; sh_next = start }
    else
      let b = Seq.index bytes cur in
      let has_more = U8.gte b 128uy in
      let low7_u8 = mask_7bits b in
      let low7 = FStar.Int.Cast.uint8_to_uint32 low7_u8 in
      if idx = 4 && U32.gt low7 15ul then
        { sh_status = wire_hpack_overflow; sh_val = 0ul; sh_next = start }
      else
        let idx_u8 : (k:U8.t{U8.v k == idx /\ U8.v k <= 4}) =
          if idx = 0 then 0uy else if idx = 1 then 1uy else if idx = 2 then 2uy else if idx = 3 then 3uy else 4uy in
        let addend = limb_mul_pow2 low7 idx_u8 in
        if U32.gt addend (U32.sub 4294967295ul acc) then
          { sh_status = wire_hpack_overflow; sh_val = 0ul; sh_next = start }
        else
          let next_acc = U32.add acc addend in
          if not has_more then
            { sh_status = wire_ok; sh_val = next_acc; sh_next = cur + 1 }
          else
            spec_hpack_cont bytes start (cur + 1) limit (idx + 1) next_acc

let spec_hpack_decode_prefix
  (bytes:Seq.seq U8.t)
  (pos:nat)
  (limit:nat{pos <= limit /\ limit <= Seq.length bytes})
  (pbits:U8.t{U8.v pbits >= 1 /\ U8.v pbits <= 8})
  : GTot spec_hpack_int
  = if pos >= limit then
      { sh_status = wire_eof; sh_val = 0ul; sh_next = pos }
    else
      let mask = prefix_mask_u32 pbits in
      let first = low_prefix_val (Seq.index bytes pos) mask in
      if U32.lt first mask then
        { sh_status = wire_ok; sh_val = first; sh_next = pos + 1 }
      else
        spec_hpack_cont bytes pos (pos + 1) limit 0 first

fn rec hpack_cont_pulse
  (buf: array U8.t)
  (#p: perm)
  (#s: Ghost.erased (Seq.seq U8.t))
  (size: U32.t{U32.v size == Seq.length s})
  (start: U32.t)
  (cur: U32.t{U32.v start <= U32.v cur})
  (limit: U32.t{U32.v cur <= U32.v limit /\ U32.v limit <= U32.v size})
  (idx: U8.t{U8.v idx <= 5})
  (acc: U32.t)
  (out_val: ref U32.t)
  (out_next: ref U32.t)
  requires
    pts_to buf #p s **
    pts_to out_val 'vv **
    pts_to out_next 'vn
  returns st: U8.t
  ensures exists* vv' vn'.
    pts_to buf #p s **
    pts_to out_val vv' **
    pts_to out_next vn' **
    pure (
      let spec = spec_hpack_cont s (U32.v start) (U32.v cur) (U32.v limit) (U8.v idx) acc in
      st == spec.sh_status /\
      vv' == spec.sh_val /\
      U32.v vn' == spec.sh_next /\
      (st == wire_ok ==> (U32.v vn' > U32.v cur /\ U32.v vn' <= U32.v limit)))
  decreases (5 - U8.v idx)
{
  pts_to_len buf #p #s;
  if (U32.gte cur limit) {
    out_val := 0ul;
    out_next := start;
    wire_eof
  } else if (idx = 5uy) {
    out_val := 0ul;
    out_next := start;
    wire_hpack_overflow
  } else {
    let b = buf.(Size.uint32_to_sizet cur);
    let has_more = U8.gte b 128uy;
    let low7 = FStar.Int.Cast.uint8_to_uint32 (mask_7bits b);
    if (idx = 4uy && U32.gt low7 15ul) {
      out_val := 0ul;
      out_next := start;
      wire_hpack_overflow
    } else {
      let addend = limb_mul_pow2 low7 idx;
      if (U32.gt addend (U32.sub 4294967295ul acc)) {
        out_val := 0ul;
        out_next := start;
        wire_hpack_overflow
      } else {
        let next_acc = U32.add acc addend;
        let next_cur = U32.add cur 1ul;
        if (not has_more) {
          out_val := next_acc;
          out_next := next_cur;
          wire_ok
        } else {
          hpack_cont_pulse buf size start next_cur limit (U8.add idx 1uy) next_acc out_val out_next
        }
      }
    }
  }
}

fn hpack_decode_prefix_u32
  (buf: array U8.t)
  (#p: perm)
  (#s: Ghost.erased (Seq.seq U8.t))
  (size: U32.t{U32.v size == Seq.length s})
  (pos: U32.t)
  (limit: U32.t{U32.v pos <= U32.v limit /\ U32.v limit <= U32.v size})
  (pbits: U8.t{U8.v pbits >= 1 /\ U8.v pbits <= 8})
  (out_val: ref U32.t)
  (out_next: ref U32.t)
  requires
    pts_to buf #p s **
    pts_to out_val 'vv **
    pts_to out_next 'vn
  returns st: U8.t
  ensures exists* vv' vn'.
    pts_to buf #p s **
    pts_to out_val vv' **
    pts_to out_next vn' **
    pure (
      let spec = spec_hpack_decode_prefix s (U32.v pos) (U32.v limit) pbits in
      st == spec.sh_status /\
      vv' == spec.sh_val /\
      U32.v vn' == spec.sh_next /\
      (st == wire_ok ==> (U32.v vn' > U32.v pos /\ U32.v vn' <= U32.v limit)))
{
  pts_to_len buf #p #s;
  if (U32.gte pos limit) {
    out_val := 0ul;
    out_next := pos;
    wire_eof
  } else {
    let mask = prefix_mask_u32 pbits;
    let first = low_prefix_val (buf.(Size.uint32_to_sizet pos)) mask;
    if (U32.lt first mask) {
      out_val := first;
      out_next := U32.add pos 1ul;
      wire_ok
    } else {
      hpack_cont_pulse buf size pos (U32.add pos 1ul) limit 0uy first out_val out_next
    }
  }
}
