module FemuJsonEscape
#lang-pulse

open Pulse.Lib.Pervasives
open Pulse.Lib.Array
module U8 = FStar.UInt8
module U32 = FStar.UInt32
module Size = FStar.SizeT
module Seq = FStar.Seq

inline_for_extraction let json_esc_ok : (v:U8.t{U8.v v == 0}) = 0uy
inline_for_extraction let json_esc_eof : (v:U8.t{U8.v v == 1}) = 1uy
inline_for_extraction let json_esc_bad_char : (v:U8.t{U8.v v == 2}) = 2uy
inline_for_extraction let json_esc_bad_hex : (v:U8.t{U8.v v == 3}) = 3uy
inline_for_extraction let json_esc_lone_surrogate : (v:U8.t{U8.v v == 4}) = 4uy

(* Hex digit decoder returning `0..15`, or `255` (`0xFF`) if invalid *)
let hex_nibble (b:U8.t)
  : r:U8.t{
      (U8.v b >= 48 /\ U8.v b <= 57 ==> U8.v r == U8.v b - 48) /\
      (U8.v b >= 65 /\ U8.v b <= 70 ==> U8.v r == U8.v b - 55) /\
      (U8.v b >= 97 /\ U8.v b <= 102 ==> U8.v r == U8.v b - 87) /\
      ((U8.v b < 48 \/ (U8.v b > 57 /\ U8.v b < 65) \/ (U8.v b > 70 /\ U8.v b < 97) \/ U8.v b > 102) ==> U8.v r == 255) /\
      (U8.v r <= 15 \/ U8.v r == 255)}
  = if U8.gte b 48uy && U8.lte b 57uy then U8.sub b 48uy
    else if U8.gte b 65uy && U8.lte b 70uy then U8.sub b 55uy
    else if U8.gte b 97uy && U8.lte b 102uy then U8.sub b 87uy
    else 255uy

let combine_hex4
  (n0:U8.t{U8.v n0 <= 15})
  (n1:U8.t{U8.v n1 <= 15})
  (n2:U8.t{U8.v n2 <= 15})
  (n3:U8.t{U8.v n3 <= 15})
  : r:U32.t{U32.v r == U8.v n0 * 4096 + U8.v n1 * 256 + U8.v n2 * 16 + U8.v n3 /\ U32.v r <= 65535}
  = let u0 = FStar.Int.Cast.uint8_to_uint32 n0 in
    let u1 = FStar.Int.Cast.uint8_to_uint32 n1 in
    let u2 = FStar.Int.Cast.uint8_to_uint32 n2 in
    let u3 = FStar.Int.Cast.uint8_to_uint32 n3 in
    U32.add (U32.add (U32.mul u0 4096ul) (U32.mul u1 256ul))
            (U32.add (U32.mul u2 16ul) u3)

let is_high_surrogate (u:U32.t)
  : b:bool{b <==> (U32.v u >= 55296 /\ U32.v u <= 56319)}
  = U32.gte u 55296ul && U32.lte u 56319ul

let is_low_surrogate (u:U32.t)
  : b:bool{b <==> (U32.v u >= 56320 /\ U32.v u <= 57343)}
  = U32.gte u 56320ul && U32.lte u 57343ul

let combine_surrogates
  (hi:U32.t{U32.v hi >= 55296 /\ U32.v hi <= 56319})
  (lo:U32.t{U32.v lo >= 56320 /\ U32.v lo <= 57343})
  : cp:U32.t{
      U32.v cp == 65536 + (U32.v hi - 55296) * 1024 + (U32.v lo - 56320) /\
      U32.v cp >= 65536 /\ U32.v cp <= 1114111}
  = let h_off = U32.sub hi 55296ul in
    let l_off = U32.sub lo 56320ul in
    U32.add 65536ul (U32.add (U32.mul h_off 1024ul) l_off)

let valid_scalar_value (cp:nat) : prop =
  cp <= 1114111 /\ (cp < 55296 \/ cp >= 57344)

let utf8_encoded_len (cp:nat{valid_scalar_value cp})
  : l:nat{
      l >= 1 /\ l <= 4 /\
      (cp <= 127 <==> l == 1) /\
      ((cp >= 128 /\ cp <= 2047) <==> l == 2) /\
      ((cp >= 2048 /\ cp <= 65535) <==> l == 3) /\
      (cp >= 65536 <==> l == 4)}
  = if cp <= 127 then 1
    else if cp <= 2047 then 2
    else if cp <= 65535 then 3
    else 4

noeq
type spec_esc_res = {
  se_status : U8.t;
  se_cp     : U32.t;
  se_next   : nat;
}

let spec_parse_hex4
  (bytes:Seq.seq U8.t)
  (pos:nat{pos + 4 <= Seq.length bytes})
  : GTot (option (u:U32.t{U32.v u <= 65535}))
  = let n0 = hex_nibble (Seq.index bytes pos) in
    let n1 = hex_nibble (Seq.index bytes (pos + 1)) in
    let n2 = hex_nibble (Seq.index bytes (pos + 2)) in
    let n3 = hex_nibble (Seq.index bytes (pos + 3)) in
    if U8.v n0 = 255 || U8.v n1 = 255 || U8.v n2 = 255 || U8.v n3 = 255 then None
    else Some (combine_hex4 n0 n1 n2 n3)

(* Pure ghost specification of RFC 8259 escape decoding starting at `pos` (immediately after `'\\'`) *)
let spec_decode_escape
  (bytes:Seq.seq U8.t)
  (pos:nat)
  (limit:nat{pos <= limit /\ limit <= Seq.length bytes})
  : GTot spec_esc_res
  = if pos >= limit then
      { se_status = json_esc_eof; se_cp = 0ul; se_next = pos }
    else
      let c = Seq.index bytes pos in
      if c = 34uy then { se_status = json_esc_ok; se_cp = 34ul; se_next = pos + 1 }
      else if c = 92uy then { se_status = json_esc_ok; se_cp = 92ul; se_next = pos + 1 }
      else if c = 47uy then { se_status = json_esc_ok; se_cp = 47ul; se_next = pos + 1 }
      else if c = 98uy then { se_status = json_esc_ok; se_cp = 8ul; se_next = pos + 1 }
      else if c = 102uy then { se_status = json_esc_ok; se_cp = 12ul; se_next = pos + 1 }
      else if c = 110uy then { se_status = json_esc_ok; se_cp = 10ul; se_next = pos + 1 }
      else if c = 114uy then { se_status = json_esc_ok; se_cp = 13ul; se_next = pos + 1 }
      else if c = 116uy then { se_status = json_esc_ok; se_cp = 9ul; se_next = pos + 1 }
      else if c = 117uy then
        if limit - pos < 5 then
          { se_status = json_esc_eof; se_cp = 0ul; se_next = pos }
        else
          match spec_parse_hex4 bytes (pos + 1) with
          | None -> { se_status = json_esc_bad_hex; se_cp = 0ul; se_next = pos }
          | Some hi ->
            if is_low_surrogate hi then
              { se_status = json_esc_lone_surrogate; se_cp = 0ul; se_next = pos }
            else if is_high_surrogate hi then
              if limit - pos < 11 then
                { se_status = json_esc_lone_surrogate; se_cp = 0ul; se_next = pos }
              else if Seq.index bytes (pos + 5) <> 92uy || Seq.index bytes (pos + 6) <> 117uy then
                { se_status = json_esc_lone_surrogate; se_cp = 0ul; se_next = pos }
              else
                match spec_parse_hex4 bytes (pos + 7) with
                | None -> { se_status = json_esc_bad_hex; se_cp = 0ul; se_next = pos }
                | Some lo ->
                  if not (is_low_surrogate lo) then
                    { se_status = json_esc_lone_surrogate; se_cp = 0ul; se_next = pos }
                  else
                    { se_status = json_esc_ok; se_cp = combine_surrogates hi lo; se_next = pos + 11 }
            else
              { se_status = json_esc_ok; se_cp = hi; se_next = pos + 5 }
      else
        { se_status = json_esc_bad_char; se_cp = 0ul; se_next = pos }

(* Shrinkage & Unicode Scalar Theorem:
   Every decoded escape produces a valid Unicode scalar value (never a UTF-16 surrogate!),
   advances `pos` by `1`, `5`, or `11` bytes, and its UTF-8 encoding (`1..4` bytes) never
   exceeds the raw JSON escape sequence length `(se_next - pos) + 1` (including leading `'\\'`). *)
let lemma_spec_decode_escape_sound
  (bytes:Seq.seq U8.t)
  (pos:nat)
  (limit:nat{pos <= limit /\ limit <= Seq.length bytes})
  : Lemma (ensures (
      let r = spec_decode_escape bytes pos limit in
      (r.se_status == json_esc_ok ==>
        (valid_scalar_value (U32.v r.se_cp) /\
         pos < r.se_next /\
         r.se_next <= limit /\
         utf8_encoded_len (U32.v r.se_cp) <= (r.se_next - pos) + 1)) /\
      (r.se_status <> json_esc_ok ==> (r.se_cp == 0ul /\ r.se_next == pos))))
  = ()

(* Pulse helper: read 4 hex digits at `off` (`off + 4 <= size`) *)
fn read_hex4_pulse
  (buf:array U8.t)
  (#bytes:FStar.Ghost.erased (Seq.seq U8.t))
  (size:U32.t{U32.v size == Seq.length bytes})
  (off:U32.t{U32.v off + 4 <= U32.v size})
  (out_u16:ref U32.t)
  (#p:perm)
  (#u0:FStar.Ghost.erased U32.t)
  requires
    pts_to buf #p bytes **
    pts_to out_u16 u0
  returns ok:bool
  ensures exists* (uf:U32.t).
    pts_to buf #p bytes **
    pts_to out_u16 uf **
    pure (
      match spec_parse_hex4 bytes (U32.v off) with
      | None -> ok == false /\ uf == 0ul
      | Some v -> ok == true /\ uf == v /\ U32.v uf <= 65535)
{
  pts_to_len buf #p #bytes;
  let b0 = buf.(Size.uint32_to_sizet off);
  let b1 = buf.(Size.uint32_to_sizet (U32.add off 1ul));
  let b2 = buf.(Size.uint32_to_sizet (U32.add off 2ul));
  let b3 = buf.(Size.uint32_to_sizet (U32.add off 3ul));
  let n0 = hex_nibble b0;
  let n1 = hex_nibble b1;
  let n2 = hex_nibble b2;
  let n3 = hex_nibble b3;
  if (n0 = 255uy || n1 = 255uy || n2 = 255uy || n3 = 255uy) {
    out_u16 := 0ul;
    false
  } else {
    out_u16 := combine_hex4 n0 n1 n2 n3;
    true
  }
}

(* Extracted entry point: Decode RFC 8259 escape sequence starting at `pos` (after `'\\'`) *)
fn json_decode_escape
  (buf:array U8.t)
  (#bytes:FStar.Ghost.erased (Seq.seq U8.t))
  (size:U32.t{U32.v size == Seq.length bytes})
  (pos:U32.t)
  (limit:U32.t{U32.v pos <= U32.v limit /\ U32.v limit <= U32.v size})
  (out_cp:ref U32.t)
  (out_next:ref U32.t)
  (#p:perm)
  (#c0:FStar.Ghost.erased U32.t)
  (#n0:FStar.Ghost.erased U32.t)
  requires
    pts_to buf #p bytes **
    pts_to out_cp c0 **
    pts_to out_next n0
  returns status:U8.t
  ensures exists* (cf:U32.t) (nf:U32.t).
    pts_to buf #p bytes **
    pts_to out_cp cf **
    pts_to out_next nf **
    pure (
      let s = spec_decode_escape bytes (U32.v pos) (U32.v limit) in
      status == s.se_status /\
      cf == s.se_cp /\
      U32.v nf == s.se_next /\
      (status == json_esc_ok ==>
        (valid_scalar_value (U32.v cf) /\
         U32.v pos < U32.v nf /\
         U32.v nf <= U32.v limit)) /\
      (status <> json_esc_ok ==> (cf == 0ul /\ nf == pos)))
{
  pts_to_len buf #p #bytes;
  lemma_spec_decode_escape_sound bytes (U32.v pos) (U32.v limit);
  if (U32.gte pos limit) {
    out_cp := 0ul;
    out_next := pos;
    json_esc_eof
  } else {
    let c = buf.(Size.uint32_to_sizet pos);
    if (c = 34uy) {
      out_cp := 34ul;
      out_next := U32.add pos 1ul;
      json_esc_ok
    } else if (c = 92uy) {
      out_cp := 92ul;
      out_next := U32.add pos 1ul;
      json_esc_ok
    } else if (c = 47uy) {
      out_cp := 47ul;
      out_next := U32.add pos 1ul;
      json_esc_ok
    } else if (c = 98uy) {
      out_cp := 8ul;
      out_next := U32.add pos 1ul;
      json_esc_ok
    } else if (c = 102uy) {
      out_cp := 12ul;
      out_next := U32.add pos 1ul;
      json_esc_ok
    } else if (c = 110uy) {
      out_cp := 10ul;
      out_next := U32.add pos 1ul;
      json_esc_ok
    } else if (c = 114uy) {
      out_cp := 13ul;
      out_next := U32.add pos 1ul;
      json_esc_ok
    } else if (c = 116uy) {
      out_cp := 9ul;
      out_next := U32.add pos 1ul;
      json_esc_ok
    } else if (c = 117uy) {
      let rem = U32.sub limit pos;
      if (U32.lt rem 5ul) {
        out_cp := 0ul;
        out_next := pos;
        json_esc_eof
      } else {
        let mut hi : U32.t = 0ul; // tmt:ignore[int-literal-threshold@30:1ul] equivalent -- overwritten unconditionally by read_hex4_pulse
        let ok_hi = read_hex4_pulse buf size (U32.add pos 1ul) hi;
        if (not ok_hi) {
          out_cp := 0ul;
          out_next := pos;
          json_esc_bad_hex
        } else {
          let hv = !hi;
          if (is_low_surrogate hv) {
            out_cp := 0ul;
            out_next := pos;
            json_esc_lone_surrogate
          } else if (is_high_surrogate hv) {
            if (U32.lt rem 11ul) {
              out_cp := 0ul;
              out_next := pos;
              json_esc_lone_surrogate
            } else {
              let s5 = buf.(Size.uint32_to_sizet (U32.add pos 5ul));
              let s6 = buf.(Size.uint32_to_sizet (U32.add pos 6ul));
              if (not (s5 = 92uy && s6 = 117uy)) {
                out_cp := 0ul;
                out_next := pos;
                json_esc_lone_surrogate
              } else {
                let mut lo : U32.t = 0ul; // tmt:ignore[int-literal-threshold@38:1ul] equivalent -- overwritten unconditionally by read_hex4_pulse
                let ok_lo = read_hex4_pulse buf size (U32.add pos 7ul) lo;
                if (not ok_lo) {
                  out_cp := 0ul;
                  out_next := pos;
                  json_esc_bad_hex
                } else {
                  let lv = !lo;
                  if (not (is_low_surrogate lv)) {
                    out_cp := 0ul;
                    out_next := pos;
                    json_esc_lone_surrogate
                  } else {
                    out_cp := combine_surrogates hv lv;
                    out_next := U32.add pos 11ul;
                    json_esc_ok
                  }
                }
              }
            }
          } else {
            out_cp := hv;
            out_next := U32.add pos 5ul;
            json_esc_ok
          }
        }
      }
    } else {
      out_cp := 0ul;
      out_next := pos;
      json_esc_bad_char
    }
  }
}
