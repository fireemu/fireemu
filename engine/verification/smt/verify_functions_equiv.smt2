(set-logic QF_BV)

; =============================================================================
; Milestone 7 Z3 Bit-Vector Equivalence Proofs (`femu-functions`)
; Expects 7 `unsat` obligations.
; =============================================================================

; 1. Retry Backoff Recurrence Step (`fn_retry_step_ms` vs exact 128-bit mathematical specification):
;    For all 64-bit `cur_ms`, `max_ms`, and `do_double`, the 64-bit subtraction guard
;    `rem = max_ms - cur_ms` produces the exact 128-bit `min(max_ms, cur_ms * 2)` or
;    `min(max_ms, cur_ms + 2000)` without 64-bit unsigned wraparound.
(push)
(declare-const cur64 (_ BitVec 64))
(declare-const max64 (_ BitVec 64))
(declare-const dbl Bool)

(define-fun impl_retry_step ((c (_ BitVec 64)) (m (_ BitVec 64)) (d Bool)) (_ BitVec 64)
  (ite (bvuge c m)
       m
       (let ((rem (bvsub m c)))
         (ite d
              (ite (bvule c rem) (bvadd c c) m)
              (ite (bvule (_ bv2000 64) rem) (bvadd c (_ bv2000 64)) m)))))

(define-fun spec_retry_step_128 ((c (_ BitVec 64)) (m (_ BitVec 64)) (d Bool)) (_ BitVec 64)
  (let ((c128 ((_ zero_extend 64) c))
        (m128 ((_ zero_extend 64) m)))
    (let ((cand128 (ite d (bvadd c128 c128) (bvadd c128 (_ bv2000 128)))))
      (let ((clamped128 (ite (bvule cand128 m128) cand128 m128)))
        ((_ extract 63 0) clamped128)))))

(assert (not (= (impl_retry_step cur64 max64 dbl)
                (spec_retry_step_128 cur64 max64 dbl))))
(check-sat)
(pop)

; 2. 64-bit Cron `FieldSet` Bitmask Membership & `next_from` Bitwise Masking (`cron.rs:12-28`):
;    `(mask >> v) << v` clears bits `< v` and preserves all bits `>= v` for `v < 64`,
;    so `((mask >> v) << v) != 0` iff there exists an allowed bit `k` with `v <= k < 64`.
(push)
(declare-const mask64 (_ BitVec 64))
(declare-const v64 (_ BitVec 64))
(declare-const k64 (_ BitVec 64))
(assert (bvult v64 (_ bv64 64)))
(assert (bvult k64 (_ bv64 64)))

(define-fun above_mask ((m (_ BitVec 64)) (v (_ BitVec 64))) (_ BitVec 64)
  (bvshl (bvlshr m v) v))

(define-fun bit_set ((m (_ BitVec 64)) (b (_ BitVec 64))) Bool
  (= (bvand (bvlshr m b) (_ bv1 64)) (_ bv1 64)))

(assert (not (= (bit_set (above_mask mask64 v64) k64)
                (and (bvuge k64 v64) (bit_set mask64 k64)))))
(check-sat)
(pop)

; 3. Vixie Cron Day-Match Law (`cron.rs:278-290`):
;    When both `dom_restricted` and `dow_restricted` are true, EITHER `dom` OR `dow` matches;
;    when only one is restricted, ONLY that field applies; when neither is restricted (`* *`),
;    every calendar day matches.
(push)
(declare-const dom_hit Bool)
(declare-const dow_hit Bool)
(declare-const dom_res Bool)
(declare-const dow_res Bool)

(define-fun impl_vixie_day ((dm Bool) (dw Bool) (dm_r Bool) (dw_r Bool)) Bool
  (ite (and dm_r dw_r) (or dm dw)
  (ite dm_r dm
  (ite dw_r dw true))))

(define-fun spec_vixie_day ((dm Bool) (dw Bool) (dm_r Bool) (dw_r Bool)) Bool
  (and (=> (and (not dm_r) (not dw_r)) true)
       (=> (and dm_r (not dw_r)) dm)
       (=> (and (not dm_r) dw_r) dw)
       (=> (and dm_r dw_r) (or dm dw))))

(assert (not (= (impl_vixie_day dom_hit dow_hit dom_res dow_res)
                (spec_vixie_day dom_hit dow_hit dom_res dow_res))))
(check-sat)
(pop)

; 4. Runner `<decimal_byte_len>\n` 32-bit Frame Length Accumulator Overflow Freedom:
;    Whenever `cur_len <= 16777216` (`16 MiB`) and `digit <= 9`, `cur_len * 10 + digit`
;    never overflows 32-bit unsigned arithmetic (`<= 167772169 < 2^32`) and matches 64-bit math.
(push)
(declare-const cur32 (_ BitVec 32))
(declare-const dig32 (_ BitVec 32))
(assert (bvule cur32 (_ bv16777216 32)))
(assert (bvule dig32 (_ bv9 32)))

(define-fun acc32 ((c (_ BitVec 32)) (d (_ BitVec 32))) (_ BitVec 64)
  ((_ zero_extend 32) (bvadd (bvmul c (_ bv10 32)) d)))

(define-fun acc64 ((c (_ BitVec 32)) (d (_ BitVec 32))) (_ BitVec 64)
  (bvadd (bvmul ((_ zero_extend 32) c) (_ bv10 64)) ((_ zero_extend 32) d)))

(assert (not (= (acc32 cur32 dig32) (acc64 cur32 dig32))))
(check-sat)
(pop)

; 5. Two-Phase Outbox Admission Subtraction Guard (`femu_fn_outbox_can_admit`):
;    64-bit subtraction check `active <= CAP /\ add <= CAP - active` is bit-exact with
;    128-bit overflow-free `active + add <= CAP`.
(push)
(declare-const act_r (_ BitVec 32))
(declare-const add_r (_ BitVec 32))
(declare-const act_b (_ BitVec 64))
(declare-const add_b (_ BitVec 64))

(declare-const record_limit (_ BitVec 32))
(declare-const byte_limit (_ BitVec 64))

(define-fun impl_admit ((ar (_ BitVec 32)) (dr (_ BitVec 32)) (ab (_ BitVec 64)) (db (_ BitVec 64))) Bool
  (and (bvule ar record_limit)
       (bvule dr (bvsub record_limit ar))
       (bvule ab byte_limit)
       (bvule db (bvsub byte_limit ab))))

(define-fun spec_admit_128 ((ar (_ BitVec 32)) (dr (_ BitVec 32)) (ab (_ BitVec 64)) (db (_ BitVec 64))) Bool
  (and (bvule (bvadd ((_ zero_extend 32) ar) ((_ zero_extend 32) dr)) ((_ zero_extend 32) record_limit))
       (bvule (bvadd ((_ zero_extend 64) ab) ((_ zero_extend 64) db)) ((_ zero_extend 64) byte_limit))))

(assert (not (= (impl_admit act_r add_r act_b add_b)
                (spec_admit_128 act_r add_r act_b add_b))))
(check-sat)
(pop)

; The position update agrees with a widened modular sum on the runtime half.
(push)
(declare-const position (_ BitVec 64))
(declare-const step (_ BitVec 64))
(define-fun span () (_ BitVec 64) (_ bv5000000000000 64))
(assert (and (bvult position span) (bvult step span)))
(define-fun total () (_ BitVec 64) (bvadd position step))
(define-fun reduced () (_ BitVec 64) (ite (bvuge total span) (bvsub total span) total))
(define-fun wide () (_ BitVec 65) (bvadd ((_ zero_extend 1) position) ((_ zero_extend 1) step)))
(assert (not (= ((_ zero_extend 1) reduced) (bvurem wide ((_ zero_extend 1) span)))))
(check-sat)
(pop)

; For a reduced odd multiplier divisible by five, adding two stays inside the span.
; Ten divides the span, so an odd multiple of five has the form 10*k+5.
(push)
(declare-const k (_ BitVec 64))
(assert (bvult k (_ bv500000000000 64)))
(define-fun multiple () (_ BitVec 64) (bvadd (bvmul k (_ bv10 64)) (_ bv5 64)))
(define-fun adjusted () (_ BitVec 64) (bvadd multiple (_ bv2 64)))
(assert (or (bvuge adjusted (_ bv5000000000000 64))
            (bvule adjusted multiple)
            (= ((_ extract 0 0) adjusted) #b0)))
(check-sat)
(pop)
