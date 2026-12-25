module FemuWsSpec
#lang-pulse

open Pulse.Lib.Pervasives
open Pulse.Lib.Array
module U8 = FStar.UInt8
module U16 = FStar.UInt16
module U32 = FStar.UInt32
module U64 = FStar.UInt64
module Size = FStar.SizeT
module Seq = FStar.Seq

(* RFC 6455 section 5.2 frame header of a client frame, decoded as the reference
   `fireemu-adapter-database/src/websocket.rs` `decode` does, in the same order of checks:
   incomplete first two bytes, reserved bits, unknown opcode, missing mask, the extended length
   (incomplete when its bytes are missing), a fragmented or long control frame, a payload above the
   limit, and finally the incomplete masking key. The payload itself is the caller's: `next` is the
   offset of its first byte. *)

inline_for_extraction let ws_ok : (v:U8.t{U8.v v == 0}) = 0uy
inline_for_extraction let ws_need_more : (v:U8.t{U8.v v == 1}) = 1uy
inline_for_extraction let ws_reserved_bits : (v:U8.t{U8.v v == 2}) = 2uy
inline_for_extraction let ws_unknown_opcode : (v:U8.t{U8.v v == 3}) = 3uy
inline_for_extraction let ws_unmasked : (v:U8.t{U8.v v == 4}) = 4uy
inline_for_extraction let ws_bad_control : (v:U8.t{U8.v v == 5}) = 5uy
inline_for_extraction let ws_too_big : (v:U8.t{U8.v v == 6}) = 6uy

(* 1. Opcodes RFC 6455 defines: continuation, text, binary, close, ping, pong. *)
let ws_opcode_known (op:U8.t)
  : (r:bool{r <==> (U8.v op == 0 \/ U8.v op == 1 \/ U8.v op == 2 \/ U8.v op == 8 \/ U8.v op == 9 \/ U8.v op == 10)})
  = op = 0uy || op = 1uy || op = 2uy || op = 8uy || op = 9uy || op = 10uy

(* (Nested conditionals: the extracted C then mixes no `&&` into `||`.) *)
let code_in (code lo hi:U16.t) : (r:bool{r <==> (U16.v code >= U16.v lo /\ U16.v code <= U16.v hi)}) =
  if U16.gte code lo then U16.lte code hi else false

(* 2. Close codes an endpoint may send (reference `close_message`): 1000-1003, 1007-1014, 3000-4999. *)
let ws_close_code_sendable (code:U16.t)
  : (r:bool{r <==> ((U16.v code >= 1000 /\ U16.v code <= 1003) \/
                    (U16.v code >= 1007 /\ U16.v code <= 1014) \/
                    (U16.v code >= 3000 /\ U16.v code <= 4999))})
  = code_in code 1000us 1003us || code_in code 1007us 1014us || code_in code 3000us 4999us

(* 3. Big-endian accumulation of the extended payload length, one byte at a time. *)
let be_step (acc:U64.t) (b:U8.t)
            (bound:Ghost.erased nat{Ghost.reveal bound <= 72057594037927936 /\ U64.v acc < Ghost.reveal bound})
  : (r:U64.t{U64.v r == U64.v acc * 256 + U8.v b /\ U64.v r < Ghost.reveal bound * 256})
  = U64.add (U64.mul acc 256uL) (FStar.Int.Cast.uint8_to_uint64 b)

let spec_be16 (b0 b1:U8.t) : nat = U8.v b0 * 256 + U8.v b1

let spec_be64 (b0 b1 b2 b3 b4 b5 b6 b7:U8.t) : nat =
  ((((((U8.v b0 * 256 + U8.v b1) * 256 + U8.v b2) * 256 + U8.v b3) * 256 + U8.v b4) * 256 + U8.v b5) * 256
    + U8.v b6) * 256 + U8.v b7

let pack_be16 (b0 b1:U8.t) : (r:U64.t{U64.v r == spec_be16 b0 b1 /\ U64.v r <= 65535})
  = let a0 = FStar.Int.Cast.uint8_to_uint64 b0 in
    be_step a0 b1 (Ghost.hide 256)

let pack_be64 (b0 b1 b2 b3 b4 b5 b6 b7:U8.t) : (r:U64.t{U64.v r == spec_be64 b0 b1 b2 b3 b4 b5 b6 b7})
  = let a0 = FStar.Int.Cast.uint8_to_uint64 b0 in
    let a1 = be_step a0 b1 (Ghost.hide 256) in
    let a2 = be_step a1 b2 (Ghost.hide 65536) in
    let a3 = be_step a2 b3 (Ghost.hide 16777216) in
    let a4 = be_step a3 b4 (Ghost.hide 4294967296) in
    let a5 = be_step a4 b5 (Ghost.hide 1099511627776) in
    let a6 = be_step a5 b6 (Ghost.hide 281474976710656) in
    be_step a6 b7 (Ghost.hide 72057594037927936)

let pack_mask (b0 b1 b2 b3:U8.t)
  : (r:U32.t{U32.v r == U8.v b0 * 16777216 + U8.v b1 * 65536 + U8.v b2 * 256 + U8.v b3})
  = let u0 = FStar.Int.Cast.uint8_to_uint32 b0 in
    let u1 = FStar.Int.Cast.uint8_to_uint32 b1 in
    let u2 = FStar.Int.Cast.uint8_to_uint32 b2 in
    let u3 = FStar.Int.Cast.uint8_to_uint32 b3 in
    U32.add (U32.add (U32.mul u0 16777216ul) (U32.mul u1 65536ul))
            (U32.add (U32.mul u2 256ul) u3)

noeq
type spec_ws_hdr = {
  sw_status : U8.t;
  sw_fin    : bool;
  sw_opcode : U8.t;
  sw_len    : nat;
  sw_mask   : nat;
  sw_next   : nat;
}

let ws_fail (st:U8.t) (pos:nat) : spec_ws_hdr =
  { sw_status = st; sw_fin = false; sw_opcode = 0uy; sw_len = 0; sw_mask = 0; sw_next = pos }

(* The length field's own size: 0, 2 or 8 bytes after the first two. *)
let ext_bytes (len7:nat) : nat = if len7 = 126 then 2 else if len7 = 127 then 8 else 0

let spec_len (bytes:Seq.seq U8.t) (pos:nat) (len7:nat{len7 < 128 /\ pos + 2 + ext_bytes len7 <= Seq.length bytes}) : nat =
  if len7 = 126 then spec_be16 (Seq.index bytes (pos + 2)) (Seq.index bytes (pos + 3))
  else if len7 = 127 then
    spec_be64 (Seq.index bytes (pos + 2)) (Seq.index bytes (pos + 3)) (Seq.index bytes (pos + 4))
              (Seq.index bytes (pos + 5)) (Seq.index bytes (pos + 6)) (Seq.index bytes (pos + 7))
              (Seq.index bytes (pos + 8)) (Seq.index bytes (pos + 9))
  else len7

let spec_ws_read_frame_header
  (bytes:Seq.seq U8.t)
  (pos:nat)
  (limit:nat{pos <= limit /\ limit <= Seq.length bytes})
  (max_payload:nat)
  : GTot spec_ws_hdr
  = if limit - pos < 2 then ws_fail ws_need_more pos
    else
      let b0 = U8.v (Seq.index bytes pos) in
      let b1 = U8.v (Seq.index bytes (pos + 1)) in
      if (b0 / 16) % 8 <> 0 then ws_fail ws_reserved_bits pos
      else
        let op = b0 % 16 in
        if not (op = 0 || op = 1 || op = 2 || op = 8 || op = 9 || op = 10) then ws_fail ws_unknown_opcode pos
        else if b1 < 128 then ws_fail ws_unmasked pos
        else
          let len7 = b1 % 128 in
          let ext = ext_bytes len7 in
          if limit - pos < 2 + ext then ws_fail ws_need_more pos
          else
            let len = spec_len bytes pos len7 in
            let fin = b0 >= 128 in
            if op >= 8 && (not fin || len > 125) then ws_fail ws_bad_control pos
            else if len > max_payload then ws_fail ws_too_big pos
            else if limit - pos < 2 + ext + 4 then ws_fail ws_need_more pos
            else
              let at = pos + 2 + ext in
              { sw_status = ws_ok;
                sw_fin = fin;
                sw_opcode = U8.uint_to_t op;
                sw_len = len;
                sw_mask = U8.v (Seq.index bytes at) * 16777216 + U8.v (Seq.index bytes (at + 1)) * 65536 +
                          U8.v (Seq.index bytes (at + 2)) * 256 + U8.v (Seq.index bytes (at + 3));
                sw_next = at + 4 }

let low4 (b:U8.t) : (r:U8.t{U8.v r == U8.v b % 16}) = U8.rem b 16uy

let rsv_clear (b:U8.t) : (r:bool{r <==> (U8.v b / 16) % 8 == 0}) =
  U8.rem (U8.div b 16uy) 8uy = 0uy

fn ws_read_frame_header
  (buf: array U8.t)
  (#p: perm)
  (#s: Ghost.erased (Seq.seq U8.t))
  (size: U32.t{U32.v size == Seq.length s})
  (pos: U32.t)
  (limit: U32.t{U32.v pos <= U32.v limit /\ U32.v limit <= U32.v size})
  (max_payload: U64.t)
  (out_fin: ref U8.t)
  (out_opcode: ref U8.t)
  (out_len: ref U64.t)
  (out_mask: ref U32.t)
  (out_next: ref U32.t)
  requires
    pts_to buf #p s **
    pts_to out_fin 'vf **
    pts_to out_opcode 'vo **
    pts_to out_len 'vl **
    pts_to out_mask 'vm **
    pts_to out_next 'vn
  returns st: U8.t
  ensures exists* vf' vo' vl' vm' vn'.
    pts_to buf #p s **
    pts_to out_fin vf' **
    pts_to out_opcode vo' **
    pts_to out_len vl' **
    pts_to out_mask vm' **
    pts_to out_next vn' **
    pure (
      let spec = spec_ws_read_frame_header s (U32.v pos) (U32.v limit) (U64.v max_payload) in
      st == spec.sw_status /\
      (st == ws_ok ==> (
        (U8.v vf' == 1 <==> spec.sw_fin) /\ (U8.v vf' == 0 \/ U8.v vf' == 1) /\
        vo' == spec.sw_opcode /\
        U64.v vl' == spec.sw_len /\
        U64.v vl' <= U64.v max_payload /\
        U32.v vm' == spec.sw_mask /\
        U32.v vn' == spec.sw_next /\
        U32.v vn' <= U32.v limit /\
        (U32.v vn' == U32.v pos + 6 \/ U32.v vn' == U32.v pos + 8 \/ U32.v vn' == U32.v pos + 14))))
{
  pts_to_len buf #p #s;
  let rem = U32.sub limit pos;
  out_fin := 0uy;
  out_opcode := 0uy;
  out_len := 0uL;
  out_mask := 0ul;
  out_next := pos;
  if (U32.lt rem 2ul) {
    ws_need_more
  } else {
    let b0 = buf.(Size.uint32_to_sizet pos);
    let b1 = buf.(Size.uint32_to_sizet (U32.add pos 1ul));
    if (not (rsv_clear b0)) {
      ws_reserved_bits
    } else {
      let op = low4 b0;
      if (not (ws_opcode_known op)) {
        ws_unknown_opcode
      } else if (U8.lt b1 128uy) {
        ws_unmasked
      } else {
        let len7 = U8.sub b1 128uy;
        let ext : U32.t = (if (len7 = 126uy) then 2ul else if (len7 = 127uy) then 8ul else 0ul);
        if (U32.lt rem (U32.add 2ul ext)) {
          ws_need_more
        } else {
          let len : U64.t =
            (if (len7 = 126uy) then
              pack_be16 (buf.(Size.uint32_to_sizet (U32.add pos 2ul))) (buf.(Size.uint32_to_sizet (U32.add pos 3ul)))
            else if (len7 = 127uy) then
              pack_be64 (buf.(Size.uint32_to_sizet (U32.add pos 2ul))) (buf.(Size.uint32_to_sizet (U32.add pos 3ul)))
                        (buf.(Size.uint32_to_sizet (U32.add pos 4ul))) (buf.(Size.uint32_to_sizet (U32.add pos 5ul)))
                        (buf.(Size.uint32_to_sizet (U32.add pos 6ul))) (buf.(Size.uint32_to_sizet (U32.add pos 7ul)))
                        (buf.(Size.uint32_to_sizet (U32.add pos 8ul))) (buf.(Size.uint32_to_sizet (U32.add pos 9ul)))
            else FStar.Int.Cast.uint8_to_uint64 len7);
          let fin = U8.gte b0 128uy;
          if (U8.gte op 8uy && (not fin || U64.gt len 125uL)) {
            ws_bad_control
          } else if (U64.gt len max_payload) {
            ws_too_big
          } else if (U32.lt rem (U32.add (U32.add 2ul ext) 4ul)) {
            ws_need_more
          } else {
            let at = U32.add (U32.add pos 2ul) ext;
            let m0 = buf.(Size.uint32_to_sizet at);
            let m1 = buf.(Size.uint32_to_sizet (U32.add at 1ul));
            let m2 = buf.(Size.uint32_to_sizet (U32.add at 2ul));
            let m3 = buf.(Size.uint32_to_sizet (U32.add at 3ul));
            out_fin := (if fin then 1uy else 0uy);
            out_opcode := op;
            out_len := len;
            out_mask := pack_mask m0 m1 m2 m3;
            out_next := U32.add at 4ul;
            ws_ok
          }
        }
      }
    }
  }
}
