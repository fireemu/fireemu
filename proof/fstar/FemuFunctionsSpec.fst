module FemuFunctionsSpec
#lang-pulse

open Pulse.Lib.Pervasives
module R = Pulse.Lib.Reference
module U8 = FStar.UInt8
module U16 = FStar.UInt16
module U32 = FStar.UInt32
module U64 = FStar.UInt64

(* 1. Event Delivery State Machine (`INV-EVENT-001`, `fireemu-core-events/src/state.rs`):
      Non-terminal states: `0uy` = Pending, `1uy` = Leased, `2uy` = Running, `3uy` = RetryWaiting
      Terminal states:     `4uy` = Succeeded, `5uy` = DeadLettered, `6uy` = Cancelled, `7uy` = DiscardedStaleEpoch
      Actions:
      `0uy` = Lease (`0 -> 1`)
      `1uy` = StartRun (`1 -> 2`, increments `attempt` when `< max_attempts`)
      `2uy` = Succeed (`2 -> 4`)
      `3uy` = ScheduleRetry (`2 -> 3` when `attempt < max_attempts`)
      `4uy` = DeadLetter (`2 -> 5`)
      `5uy` = RetryDue (`3 -> 0` when `now_ms >= due_ms`)
      `6uy` = Cancel (`0..=3 -> 6`)
      `7uy` = DiscardStale (`0..=3 -> 7` when `ev_epoch < cur_epoch`) *)

let fn_event_is_terminal (st:U8.t)
  : (b:bool{b <==> (U8.v st >= 4 /\ U8.v st <= 7)})
  = U8.gte st 4uy && U8.lte st 7uy

fn fn_event_step
  (action:U8.t)
  (max_attempts:U32.t)
  (now_ms:U64.t)
  (due_ms:U64.t)
  (ev_epoch:U64.t)
  (cur_epoch:U64.t)
  (io_state:R.ref U8.t)
  (io_attempt:R.ref U32.t)
  (#st0:Ghost.erased U8.t)
  (#att0:Ghost.erased U32.t)
  requires R.pts_to io_state st0 ** R.pts_to io_attempt att0
  returns ok:bool
  ensures (
    exists* st1 att1.
      R.pts_to io_state st1 **
      R.pts_to io_attempt att1 **
      pure (
        ((U8.v st0 >= 4) ==> (ok == false /\ st1 == st0 /\ att1 == att0)) /\
        ((not ok) ==> (st1 == st0 /\ att1 == att0)) /\
        ((U8.v st0 < 4 /\ action == 0uy) ==>
          ((ok <==> st0 == 0uy) /\ (ok ==> (st1 == 1uy /\ att1 == att0)))) /\
        ((U8.v st0 < 4 /\ action == 1uy) ==>
          ((ok <==> (st0 == 1uy /\ U32.v att0 < U32.v max_attempts)) /\
           (ok ==> (st1 == 2uy /\ U32.v att1 == U32.v att0 + 1)))) /\
        ((U8.v st0 < 4 /\ action == 2uy) ==>
          ((ok <==> st0 == 2uy) /\ (ok ==> (st1 == 4uy /\ att1 == att0)))) /\
        ((U8.v st0 < 4 /\ action == 3uy) ==>
          ((ok <==> (st0 == 2uy /\ U32.v att0 < U32.v max_attempts)) /\
           (ok ==> (st1 == 3uy /\ att1 == att0)))) /\
        ((U8.v st0 < 4 /\ action == 4uy) ==>
          ((ok <==> st0 == 2uy) /\ (ok ==> (st1 == 5uy /\ att1 == att0)))) /\
        ((U8.v st0 < 4 /\ action == 5uy) ==>
          ((ok <==> (st0 == 3uy /\ U64.v now_ms >= U64.v due_ms)) /\
           (ok ==> (st1 == 0uy /\ att1 == att0)))) /\
        ((U8.v st0 < 4 /\ action == 6uy) ==>
          (ok == true /\ st1 == 6uy /\ att1 == att0)) /\
        ((U8.v st0 < 4 /\ action == 7uy) ==>
          ((ok <==> U64.v ev_epoch < U64.v cur_epoch) /\
           (ok ==> (st1 == 7uy /\ att1 == att0)))) /\
        ((U8.v st0 < 4 /\ U8.v action > 7) ==> ok == false)
      )
  )
{
  let st = !io_state;
  let att = !io_attempt;
  if (U8.gte st 4uy) {
    false
  } else if (action = 0uy) {
    if (st = 0uy) {
      io_state := 1uy;
      true
    } else {
      false
    }
  } else if (action = 1uy) {
    if (st = 1uy && U32.lt att max_attempts) {
      io_state := 2uy;
      io_attempt := U32.add att 1ul;
      true
    } else {
      false
    }
  } else if (action = 2uy) {
    if (st = 2uy) {
      io_state := 4uy;
      true
    } else {
      false
    }
  } else if (action = 3uy) {
    if (st = 2uy && U32.lt att max_attempts) {
      io_state := 3uy;
      true
    } else {
      false
    }
  } else if (action = 4uy) {
    if (st = 2uy) {
      io_state := 5uy;
      true
    } else {
      false
    }
  } else if (action = 5uy) {
    if (st = 3uy && U64.gte now_ms due_ms) {
      io_state := 0uy;
      true
    } else {
      false
    }
  } else if (action = 6uy) {
    io_state := 6uy;
    true
  } else if (action = 7uy) {
    if (U64.lt ev_epoch cur_epoch) {
      io_state := 7uy;
      true
    } else {
      false
    }
  } else {
    false
  }
}

(* 2. Overflow-free Retry Backoff Recurrence Step (`fireemu-core-events/src/retry.rs:109-123`):
      - `do_double = true`:  `min(max_ms, cur_ms * 2)`
      - `do_double = false`: `min(max_ms, cur_ms + 2000)` (`LINEAR_STEP = 2s`) *)
let fn_retry_step_ms
  (cur_ms:U64.t)
  (max_ms:U64.t)
  (do_double:bool)
  : (r:U64.t{
      U64.v r <= U64.v max_ms /\
      (U64.v cur_ms >= U64.v max_ms ==> U64.v r == U64.v max_ms) /\
      ((U64.v cur_ms < U64.v max_ms /\ do_double) ==>
        ((U64.v cur_ms + U64.v cur_ms <= U64.v max_ms ==> U64.v r == U64.v cur_ms + U64.v cur_ms) /\
         (U64.v cur_ms + U64.v cur_ms > U64.v max_ms ==> U64.v r == U64.v max_ms))) /\
      ((U64.v cur_ms < U64.v max_ms /\ not do_double) ==>
        ((U64.v cur_ms + 2000 <= U64.v max_ms ==> U64.v r == U64.v cur_ms + 2000) /\
         (U64.v cur_ms + 2000 > U64.v max_ms ==> U64.v r == U64.v max_ms)))})
  = if U64.gte cur_ms max_ms then // tmt:ignore[mach-cmp-boundary@12:gt] equivalent -- when cur_ms == max_ms, diff == 0 so inner branches also return max_ms
      max_ms
    else
      let rem = U64.sub max_ms cur_ms in
      if do_double then
        if U64.lte cur_ms rem then // tmt:ignore[mach-cmp-boundary@16:lt] equivalent -- when cur_ms == rem, cur_ms + cur_ms == max_ms
          U64.add cur_ms cur_ms
        else
          max_ms
      else if U64.lte 2000UL rem then // tmt:ignore[mach-cmp-boundary@19:lt] equivalent -- when rem == 2000, cur_ms + 2000 == max_ms
        U64.add cur_ms 2000UL
      else
        max_ms

(* 3. Complete 17-Code `FunctionsErrorCode` / `HttpsError` -> HTTP Status Mapping (`blocking-error.mjs:1-18`):
      0=ok(200), 1=cancelled(499), 2=unknown(500), 3=invalid-argument(400), 4=deadline-exceeded(504),
      5=not-found(404), 6=already-exists(409), 7=permission-denied(403), 8=unauthenticated(401),
      9=resource-exhausted(429), 10=failed-precondition(400), 11=aborted(409), 12=out-of-range(400),
      13=unimplemented(501), 14=internal(500), 15=unavailable(503), 16=data-loss(500), >=17 -> 500 *)
let fn_https_error_http_status (code_id:U8.t)
  : (st:U16.t{
      (code_id == 0uy ==> U16.v st == 200) /\
      (code_id == 1uy ==> U16.v st == 499) /\
      (code_id == 2uy ==> U16.v st == 500) /\
      (code_id == 3uy ==> U16.v st == 400) /\
      (code_id == 4uy ==> U16.v st == 504) /\
      (code_id == 5uy ==> U16.v st == 404) /\
      (code_id == 6uy ==> U16.v st == 409) /\
      (code_id == 7uy ==> U16.v st == 403) /\
      (code_id == 8uy ==> U16.v st == 401) /\
      (code_id == 9uy ==> U16.v st == 429) /\
      (code_id == 10uy ==> U16.v st == 400) /\
      (code_id == 11uy ==> U16.v st == 409) /\
      (code_id == 12uy ==> U16.v st == 400) /\
      (code_id == 13uy ==> U16.v st == 501) /\
      (code_id == 14uy ==> U16.v st == 500) /\
      (code_id == 15uy ==> U16.v st == 503) /\
      (U8.v code_id >= 16 ==> U16.v st == 500)})
  = if code_id = 0uy then 200us
    else if code_id = 1uy then 499us
    else if code_id = 3uy then 400us
    else if code_id = 4uy then 504us
    else if code_id = 5uy then 404us
    else if code_id = 6uy then 409us
    else if code_id = 7uy then 403us
    else if code_id = 8uy then 401us
    else if code_id = 9uy then 429us
    else if code_id = 10uy then 400us
    else if code_id = 11uy then 409us
    else if code_id = 12uy then 400us
    else if code_id = 13uy then 501us
    else if code_id = 15uy then 503us
    else 500us

(* 4. Pulse `<decimal_byte_len>\n` Runner IPC Frame Prefix Step (`protocol.rs:93-112`):
      `MAX_FRAME_BYTES = 16777216` (`16 MiB`), `MAX_FRAME_LENGTH_DIGITS = 8`.
      Returns:
      - `0uy` = NeedMore (`*out_len` & `*out_digits` updated, `<= 16777216` and `<= 8`)
      - `1uy` = FrameReady (`b == '\n'` after `>= 1` digit, `*out_len == cur_len`)
      - `2uy` = MalformedOrTooLarge *)
fn fn_frame_prefix_step
  (b:U8.t)
  (cur_len:U32.t)
  (cur_digits:U8.t)
  (out_len:R.ref U32.t)
  (out_digits:R.ref U8.t)
  (#vl0:Ghost.erased U32.t)
  (#vd0:Ghost.erased U8.t)
  requires R.pts_to out_len vl0 ** R.pts_to out_digits vd0
  returns rc:U8.t
  ensures (
    exists* vl vd.
      R.pts_to out_len vl **
      R.pts_to out_digits vd **
      pure (
        let valid_state = U32.v cur_len <= 16777216 /\ U8.v cur_digits <= 8 in
        let is_nl = (b == 10uy) in
        let is_digit = (U8.v b >= 48 /\ U8.v b <= 57) in
        U8.v rc <= 2 /\
        ((not valid_state) ==> (rc == 2uy /\ U32.v vl == 0 /\ U8.v vd == 0)) /\
        ((valid_state /\ is_nl /\ U8.v cur_digits >= 1) ==>
          (rc == 1uy /\ vl == cur_len /\ vd == cur_digits)) /\
        ((valid_state /\ is_nl /\ U8.v cur_digits == 0) ==>
          (rc == 2uy /\ U32.v vl == 0 /\ U8.v vd == 0)) /\
        ((valid_state /\ is_digit /\ U8.v cur_digits < 8 /\
          U32.v cur_len * 10 + (U8.v b - 48) <= 16777216) ==>
          (rc == 0uy /\
           U32.v vl == U32.v cur_len * 10 + (U8.v b - 48) /\
           U8.v vd == U8.v cur_digits + 1)) /\
        ((valid_state /\ is_digit /\
          (U8.v cur_digits >= 8 \/ U32.v cur_len * 10 + (U8.v b - 48) > 16777216)) ==>
          (rc == 2uy /\ U32.v vl == 0 /\ U8.v vd == 0)) /\
        ((valid_state /\ not is_nl /\ not is_digit) ==>
          (rc == 2uy /\ U32.v vl == 0 /\ U8.v vd == 0))
      )
  )
{
  if (U32.gt cur_len 16777216ul || U8.gt cur_digits 8uy) {
    out_len := 0ul;
    out_digits := 0uy;
    2uy
  } else if (b = 10uy) {
    if (U8.gte cur_digits 1uy) {
      out_len := cur_len;
      out_digits := cur_digits;
      1uy
    } else {
      out_len := 0ul;
      out_digits := 0uy;
      2uy
    }
  } else if (U8.gte b 48uy && U8.lte b 57uy) {
    if (U8.gte cur_digits 8uy) {
      out_len := 0ul;
      out_digits := 0uy;
      2uy
    } else {
      let d32 = U32.sub (FStar.Int.Cast.uint8_to_uint32 b) 48ul;
      let next_len = U32.add (U32.mul cur_len 10ul) d32;
      if (U32.gt next_len 16777216ul) {
        out_len := 0ul;
        out_digits := 0uy;
        2uy
      } else {
        out_len := next_len;
        out_digits := U8.add cur_digits 1uy;
        0uy
      }
    }
  } else {
    out_len := 0ul;
    out_digits := 0uy;
    2uy
  }
}

(* 5. Runtime Quiescence Predicate (`:awaitIdle` `scope: "all"` vs `scope: "runnable"`): *)
let fn_is_quiescent
  (scope_all:bool)
  (pending:U32.t)
  (leased:U32.t)
  (running:U32.t)
  (active_http:U32.t)
  (retry_waiting:U32.t)
  : (b:bool{
      b <==> (U32.v pending == 0 /\
              U32.v leased == 0 /\
              U32.v running == 0 /\
              U32.v active_http == 0 /\
              (not scope_all \/ U32.v retry_waiting == 0))})
  = if pending <> 0ul || leased <> 0ul || running <> 0ul || active_http <> 0ul then
      false
    else if scope_all then
      retry_waiting = 0ul
    else
      true
