module FemuTxAggSpec
#lang-pulse

open Pulse.Lib.Pervasives
module R = Pulse.Lib.Reference
module U8 = FStar.UInt8
module U64 = FStar.UInt64
module I64 = FStar.Int64

inline_for_extraction let i64_min_lit : (v:I64.t{I64.v v == -9223372036854775808}) = -9223372036854775808L
inline_for_extraction let i64_max_lit : (v:I64.t{I64.v v == 9223372036854775807})  = 9223372036854775807L

(* 1. Saturating 64-bit signed addition for `FieldTransform.increment` (`store.rs:7420-7430`):
      Proved equal to exact mathematical `a + b` clamped to `[-2^63, 2^63 - 1]` with zero UB. *)
let tx_i64_saturating_add (a:I64.t) (b:I64.t)
  : (r:I64.t{
      let s = I64.v a + I64.v b in
      (s > 9223372036854775807 ==> I64.v r == 9223372036854775807) /\
      (s < -9223372036854775808 ==> I64.v r == -9223372036854775808) /\
      (s >= -9223372036854775808 /\ s <= 9223372036854775807 ==> I64.v r == s)})
  = if I64.gte b // tmt:ignore[mach-cmp-boundary@12:gt] equivalent -- when b == 0, neither overflow branch triggers
         0L then // tmt:ignore[int-literal-threshold@10:1L] equivalent -- when b == 0, else branch also returns a + 0 == a
      if I64.gt a (I64.sub i64_max_lit b) then // tmt:ignore[mach-cmp-boundary@14:gte] equivalent -- when a == INT64_MAX - b, a + b == INT64_MAX
        i64_max_lit
      else
        I64.add a b
    else if I64.lt a (I64.sub i64_min_lit b) then // tmt:ignore[mach-cmp-boundary@17:lte] equivalent -- when a == INT64_MIN - b, a + b == INT64_MIN
      i64_min_lit
    else
      I64.add a b

(* 2. Pulse checked 64-bit signed addition for `RunAggregationQuery` `SUM` (`store.rs:7387-7394`):
      Unlike `FieldTransform.increment`, `SUM` promotes `Int64 + Int64` overflow to IEEE-754 `Double`!
      Returns `true` and writes exact `a + b` iff no 64-bit signed overflow occurs. *)
fn tx_i64_checked_add
  (a:I64.t)
  (b:I64.t)
  (out_sum:R.ref I64.t)
  (#v0:Ghost.erased I64.t)
  requires R.pts_to out_sum v0
  returns fits:bool
  ensures (
    exists* vf.
      R.pts_to out_sum vf **
      pure (
        let s = I64.v a + I64.v b in
        (fits <==> (s >= -9223372036854775808 /\ s <= 9223372036854775807)) /\
        (fits ==> I64.v vf == s) /\
        (not fits ==> I64.v vf == 0)
      )
  )
{
  if (I64.gte b // tmt:ignore[mach-cmp-boundary@11:gt] equivalent -- when b == 0, neither overflow branch triggers
        0L) { // tmt:ignore[int-literal-threshold@9:1L] equivalent -- when b == 0, else branch also computes exact a + 0
    if (I64.gt a (I64.sub i64_max_lit b)) {
      out_sum := 0L;
      false
    } else {
      out_sum := I64.add a b;
      true
    }
  } else if (I64.lt a (I64.sub i64_min_lit b)) {
    out_sum := 0L;
    false
  } else {
    out_sum := I64.add a b;
    true
  }
}

(* 3. Tie-preserving `FieldTransform` `maximum` / `minimum` selector (`store.rs:7433-7452`):
      `cmp_tag`: `0uy` = stored < operand, `1uy` = stored == operand, `2uy` = stored > operand.
      Proves that on canonical ties (`Int(1)` vs `Double(1.0)`, `+0.0` vs `-0.0`), `false` is returned
      so the stored field's original value and runtime type are preserved unchanged! *)
let tx_extremum_take_operand (is_max:bool) (cmp_tag:U8.t{U8.v cmp_tag <= 2})
  : (take:bool{
      (U8.v cmp_tag == 1 ==> take == false) /\
      (is_max /\ U8.v cmp_tag == 0 ==> take == true) /\
      (is_max /\ U8.v cmp_tag == 2 ==> take == false) /\
      (not is_max /\ U8.v cmp_tag == 2 ==> take == true) /\
      (not is_max /\ U8.v cmp_tag == 0 ==> take == false)})
  = if is_max then (cmp_tag = 0uy) else (cmp_tag = 2uy)

(* 4. Bidirectional `Write` stream token sequence window check (`streams.rs:321-342`):
      Admits `got_seq` iff `1 <= ack_seq <= got_seq <= issued_seq`. *)
let tx_write_seq_valid (ack_seq:U64.t) (issued_seq:U64.t) (got_seq:U64.t)
  : (ok:bool{
      ok <==> (U64.v ack_seq >= 1 /\
               U64.v got_seq >= U64.v ack_seq /\
               U64.v got_seq <= U64.v issued_seq)})
  = U64.gte ack_seq 1UL && U64.gte got_seq ack_seq && U64.lte got_seq issued_seq

(* 5. Inclusive transaction TTL deadline check (`store.rs:1653-1718`, `now >= deadline` -> `ABORTED`) *)
let tx_is_expired (now_sec:I64.t) (deadline_sec:I64.t)
  : (exp:bool{exp <==> (I64.v now_sec >= I64.v deadline_sec)})
  = I64.gte now_sec deadline_sec
