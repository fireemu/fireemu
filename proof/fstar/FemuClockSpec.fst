module FemuClockSpec

(* Pure F* formalization of Fireemu's Proleptic Gregorian Calendar rules (`time.rs`),
   `VirtualClock` monotonicity (`INV-TIME-001`, `clock.rs`), `peak_drift` wall-clock
   step-back clamping, and `(deadline, seq)` deterministic FIFO timer ordering. *)

let is_leap_year (y:int)
  : (b:bool{b <==> ((y % 4 = 0 /\ y % 100 <> 0) \/ (y % 400 = 0))})
  = ((y % 4 = 0) && (y % 100 <> 0)) || (y % 400 = 0)

let days_in_month (y:int) (m:int{m >= 1 /\ m <= 12})
  : (d:nat{
      d >= 28 /\ d <= 31 /\
      ((m = 1 \/ m = 3 \/ m = 5 \/ m = 7 \/ m = 8 \/ m = 10 \/ m = 12) <==> d = 31) /\
      ((m = 4 \/ m = 6 \/ m = 9 \/ m = 11) <==> d = 30) /\
      ((m = 2 /\ is_leap_year y) <==> d = 29) /\
      ((m = 2 /\ not (is_leap_year y)) <==> d = 28)})
  = if m = 2 then
      (if is_leap_year y then 29 else 28)
    else if m = 4 || m = 6 || m = 9 || m = 11 then
      30
    else
      31

(* RFC 3339 timestamp validation predicate matching `fireemu_core_types::time::parse_rfc3339`:
   leap second `sec = 60` is strictly rejected (`sec <= 59`), offset within `+-23:59`. *)
let valid_rfc3339_fields
  (year:int) (month:int) (day:int)
  (hour:int) (minute:int) (second:int)
  (nanos:int) (off_hour:int) (off_min:int)
  : (ok:bool{
      ok <==> (
        year >= 0 /\ year <= 9999 /\
        month >= 1 /\ month <= 12 /\
        day >= 1 /\ day <= days_in_month year month /\
        hour >= 0 /\ hour <= 23 /\
        minute >= 0 /\ minute <= 59 /\
        second >= 0 /\ second <= 59 /\
        nanos >= 0 /\ nanos <= 999999999 /\
        off_hour >= 0 /\ off_hour <= 23 /\
        off_min >= 0 /\ off_min <= 59)})
  = year >= 0 && year <= 9999 &&
    month >= 1 && month <= 12 &&
    day >= 1 && day <= days_in_month year month &&
    hour >= 0 && hour <= 23 &&
    minute >= 0 && minute <= 59 &&
    second >= 0 && second <= 59 &&
    nanos >= 0 && nanos <= 999999999 &&
    off_hour >= 0 && off_hour <= 23 &&
    off_min >= 0 && off_min <= 59

(* --- VirtualClock State & INV-TIME-001 Laws --- *)

type spec_vclock = {
  vc_now            : int;
  vc_following      : bool;
  vc_peak_drift     : nat;
  vc_backwards_sets : nat;
  vc_elapsed_nanos  : nat;
  vc_revision       : nat;
}

let spec_clock_publish (st:spec_vclock) (target:int) (allow_backwards:bool)
  : option spec_vclock
  = if target < st.vc_now && not allow_backwards then
      None
    else
      let fwd : nat = if target > st.vc_now then target - st.vc_now else 0 in // tmt:ignore[infix-cmp-boundary@33:>=] equivalent -- target - st.vc_now == 0 when equal
      let bwd : nat = if target < st.vc_now then st.vc_backwards_sets + 1 else st.vc_backwards_sets in
      Some {
        vc_now            = target;
        vc_following      = st.vc_following;
        vc_peak_drift     = st.vc_peak_drift;
        vc_backwards_sets = bwd;
        vc_elapsed_nanos  = st.vc_elapsed_nanos + fwd;
        vc_revision       = st.vc_revision + 1;
      }

(* Wall-clock sample with `PeakDrift` high-water clamping: a backwards OS clock jump holds flat,
   and sampling does NOT advance `vc_revision` (`clock.rs:696`, `femu_vclock_sample` parity) *)
let spec_wall_sample (st:spec_vclock{st.vc_following}) (raw_drift:int) : spec_vclock =
  let eff_drift : nat = if raw_drift > st.vc_peak_drift then raw_drift else st.vc_peak_drift in // tmt:ignore[infix-cmp-boundary@38:>=] equivalent -- max(raw_drift, vc_peak_drift) when equal
  let step : nat = eff_drift - st.vc_peak_drift in
  {
    vc_now            = st.vc_now + step;
    vc_following      = true;
    vc_peak_drift     = eff_drift;
    vc_backwards_sets = st.vc_backwards_sets;
    vc_elapsed_nanos  = st.vc_elapsed_nanos + step;
    vc_revision       = st.vc_revision;
  }

(* Theorem 1 (`INV-TIME-001`): Every accepted clock publication strictly increments `vc_revision`,
   never decreases `vc_elapsed_nanos`, refuses backwards moves when `allow_backwards == false`,
   and increments `vc_backwards_sets` iff `target < vc_now`. *)
let lemma_clock_publish_inv (st:spec_vclock) (target:int) (allow_backwards:bool)
  : Lemma (ensures (
      ((target < st.vc_now /\ allow_backwards == false) <==> None? (spec_clock_publish st target allow_backwards)) /\
      (match spec_clock_publish st target allow_backwards with
       | None -> target < st.vc_now /\ allow_backwards == false
       | Some st' ->
         st'.vc_now == target /\
         st'.vc_revision == st.vc_revision + 1 /\
         st'.vc_elapsed_nanos >= st.vc_elapsed_nanos /\
         (target <= st.vc_now ==> st'.vc_elapsed_nanos == st.vc_elapsed_nanos) /\
         (target > st.vc_now ==> st'.vc_elapsed_nanos == st.vc_elapsed_nanos + (target - st.vc_now)) /\
         (target < st.vc_now ==> st'.vc_backwards_sets == st.vc_backwards_sets + 1) /\
         (target >= st.vc_now ==> st'.vc_backwards_sets == st.vc_backwards_sets))))
  = ()

(* Theorem 2: `spec_wall_sample` never moves `vc_now` backwards even when `raw_drift < 0` or `< vc_peak_drift`,
   and leaves `vc_revision` unchanged *)
let lemma_wall_sample_monotonic (st:spec_vclock{st.vc_following}) (raw_drift:int)
  : Lemma (ensures (
      let st' = spec_wall_sample st raw_drift in
      st'.vc_following == true /\
      st'.vc_revision == st.vc_revision /\
      st'.vc_now >= st.vc_now /\
      st'.vc_peak_drift >= st.vc_peak_drift /\
      st'.vc_backwards_sets == st.vc_backwards_sets /\
      st'.vc_elapsed_nanos >= st.vc_elapsed_nanos /\
      (raw_drift <= st.vc_peak_drift ==> st'.vc_now == st.vc_now) /\
      (raw_drift > st.vc_peak_drift ==> st'.vc_now == st.vc_now + (raw_drift - st.vc_peak_drift))))
  = ()

(* --- Deterministic Timer Ordering `(deadline, seq)` --- *)

type timer_key = {
  tk_deadline : int;
  tk_seq      : nat;
}

let timer_key_lt (a b:timer_key)
  : (r:bool{r <==> (a.tk_deadline < b.tk_deadline \/ (a.tk_deadline = b.tk_deadline /\ a.tk_seq < b.tk_seq))})
  = (a.tk_deadline < b.tk_deadline) ||
    (a.tk_deadline = b.tk_deadline && a.tk_seq < b.tk_seq)

(* Theorem 3: `timer_key_lt` is a strict total order on distinct registration sequence numbers *)
let lemma_timer_key_strict_total_order (a b c:timer_key)
  : Lemma (ensures
      not (timer_key_lt a a) /\
      ((timer_key_lt a b /\ timer_key_lt b c) ==> timer_key_lt a c) /\
      (a.tk_seq <> b.tk_seq ==> (timer_key_lt a b \/ timer_key_lt b a)))
  = ()
