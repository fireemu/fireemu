; Exhaustive pure bit-vector (QF_BV) proof that the 80-bit (10-byte) Firestore Number
; Memcomparable Key (`encode_i64_key` and `encode_f64_key`) is strictly order-isomorphic
; to Firestore's exact cross-numeric ordering (`value.rs:339-380`) across:
;   1-2. ALL 2^64 x 2^64 pairs of `int64_t` (`<` and `==`)
;   3-4. ALL pairs of non-NaN IEEE-754 binary64 `double` (`<` and `==`, including `-0.0 == +0.0`, subnormals, `±Inf`)
;   5-6. ALL 2^64 x (~2^64) pairs of `(int64_t, non-NaN double)` (`<` and `==`, including
;        subnormals, fractions, `±2^53 ± 1`, `INT64_MIN == -2^63`, `INT64_MAX < 2^63`)
(set-logic QF_BV)

(define-fun clz64 ((x (_ BitVec 64))) (_ BitVec 64)
  (ite (= ((_ extract 63 63) x) #b1) (_ bv0 64)
  (ite (= ((_ extract 62 62) x) #b1) (_ bv1 64)
  (ite (= ((_ extract 61 61) x) #b1) (_ bv2 64)
  (ite (= ((_ extract 60 60) x) #b1) (_ bv3 64)
  (ite (= ((_ extract 59 59) x) #b1) (_ bv4 64)
  (ite (= ((_ extract 58 58) x) #b1) (_ bv5 64)
  (ite (= ((_ extract 57 57) x) #b1) (_ bv6 64)
  (ite (= ((_ extract 56 56) x) #b1) (_ bv7 64)
  (ite (= ((_ extract 55 55) x) #b1) (_ bv8 64)
  (ite (= ((_ extract 54 54) x) #b1) (_ bv9 64)
  (ite (= ((_ extract 53 53) x) #b1) (_ bv10 64)
  (ite (= ((_ extract 52 52) x) #b1) (_ bv11 64)
  (ite (= ((_ extract 51 51) x) #b1) (_ bv12 64)
  (ite (= ((_ extract 50 50) x) #b1) (_ bv13 64)
  (ite (= ((_ extract 49 49) x) #b1) (_ bv14 64)
  (ite (= ((_ extract 48 48) x) #b1) (_ bv15 64)
  (ite (= ((_ extract 47 47) x) #b1) (_ bv16 64)
  (ite (= ((_ extract 46 46) x) #b1) (_ bv17 64)
  (ite (= ((_ extract 45 45) x) #b1) (_ bv18 64)
  (ite (= ((_ extract 44 44) x) #b1) (_ bv19 64)
  (ite (= ((_ extract 43 43) x) #b1) (_ bv20 64)
  (ite (= ((_ extract 42 42) x) #b1) (_ bv21 64)
  (ite (= ((_ extract 41 41) x) #b1) (_ bv22 64)
  (ite (= ((_ extract 40 40) x) #b1) (_ bv23 64)
  (ite (= ((_ extract 39 39) x) #b1) (_ bv24 64)
  (ite (= ((_ extract 38 38) x) #b1) (_ bv25 64)
  (ite (= ((_ extract 37 37) x) #b1) (_ bv26 64)
  (ite (= ((_ extract 36 36) x) #b1) (_ bv27 64)
  (ite (= ((_ extract 35 35) x) #b1) (_ bv28 64)
  (ite (= ((_ extract 34 34) x) #b1) (_ bv29 64)
  (ite (= ((_ extract 33 33) x) #b1) (_ bv30 64)
  (ite (= ((_ extract 32 32) x) #b1) (_ bv31 64)
  (ite (= ((_ extract 31 31) x) #b1) (_ bv32 64)
  (ite (= ((_ extract 30 30) x) #b1) (_ bv33 64)
  (ite (= ((_ extract 29 29) x) #b1) (_ bv34 64)
  (ite (= ((_ extract 28 28) x) #b1) (_ bv35 64)
  (ite (= ((_ extract 27 27) x) #b1) (_ bv36 64)
  (ite (= ((_ extract 26 26) x) #b1) (_ bv37 64)
  (ite (= ((_ extract 25 25) x) #b1) (_ bv38 64)
  (ite (= ((_ extract 24 24) x) #b1) (_ bv39 64)
  (ite (= ((_ extract 23 23) x) #b1) (_ bv40 64)
  (ite (= ((_ extract 22 22) x) #b1) (_ bv41 64)
  (ite (= ((_ extract 21 21) x) #b1) (_ bv42 64)
  (ite (= ((_ extract 20 20) x) #b1) (_ bv43 64)
  (ite (= ((_ extract 19 19) x) #b1) (_ bv44 64)
  (ite (= ((_ extract 18 18) x) #b1) (_ bv45 64)
  (ite (= ((_ extract 17 17) x) #b1) (_ bv46 64)
  (ite (= ((_ extract 16 16) x) #b1) (_ bv47 64)
  (ite (= ((_ extract 15 15) x) #b1) (_ bv48 64)
  (ite (= ((_ extract 14 14) x) #b1) (_ bv49 64)
  (ite (= ((_ extract 13 13) x) #b1) (_ bv50 64)
  (ite (= ((_ extract 12 12) x) #b1) (_ bv51 64)
  (ite (= ((_ extract 11 11) x) #b1) (_ bv52 64)
  (ite (= ((_ extract 10 10) x) #b1) (_ bv53 64)
  (ite (= ((_ extract 9 9) x) #b1) (_ bv54 64)
  (ite (= ((_ extract 8 8) x) #b1) (_ bv55 64)
  (ite (= ((_ extract 7 7) x) #b1) (_ bv56 64)
  (ite (= ((_ extract 6 6) x) #b1) (_ bv57 64)
  (ite (= ((_ extract 5 5) x) #b1) (_ bv58 64)
  (ite (= ((_ extract 4 4) x) #b1) (_ bv59 64)
  (ite (= ((_ extract 3 3) x) #b1) (_ bv60 64)
  (ite (= ((_ extract 2 2) x) #b1) (_ bv61 64)
  (ite (= ((_ extract 1 1) x) #b1) (_ bv62 64)
  (ite (= ((_ extract 0 0) x) #b1) (_ bv63 64)
       (_ bv64 64))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))

; --- Production key encoders under verification ---

(define-fun f64_order_u64 ((bits (_ BitVec 64))) (_ BitVec 64)
  (let ((norm (ite (= (bvand bits #x7fffffffffffffff) #x0000000000000000)
                   #x0000000000000000
                   bits)))
    (ite (= ((_ extract 63 63) norm) #b1)
         (bvnot norm)
         (bvxor norm #x8000000000000000))))

(define-fun encode_f64_key ((bits (_ BitVec 64))) (_ BitVec 80)
  (concat (f64_order_u64 bits) #x0000))

(define-fun encode_i64_key ((i (_ BitVec 64))) (_ BitVec 80)
  (ite (= i #x0000000000000000)
    (concat #x8000000000000000 #x0000)
    (ite (bvsgt i #x0000000000000000)
      (let ((msb (bvsub (_ bv63 64) (clz64 i))))
        (let ((exp (bvadd msb (_ bv1023 64))))
          (ite (bvule msb (_ bv52 64))
            (let ((mant (bvand (bvshl i (bvsub (_ bv52 64) msb)) #x000fffffffffffff)))
              (let ((bits (bvor (bvshl exp (_ bv52 64)) mant)))
                (concat (bvxor bits #x8000000000000000) #x0000)))
            (let ((shift (bvsub msb (_ bv52 64))))
              (let ((mant (bvand (bvlshr i shift) #x000fffffffffffff))
                    (rem  (bvand i (bvsub (bvshl (_ bv1 64) shift) (_ bv1 64)))))
                (let ((bits (bvor (bvshl exp (_ bv52 64)) mant)))
                  (concat (bvxor bits #x8000000000000000) ((_ extract 15 0) rem))))))))
      (let ((mag (bvneg i)))
        (let ((msb (bvsub (_ bv63 64) (clz64 mag))))
          (let ((exp (bvadd msb (_ bv1023 64))))
            (ite (bvule msb (_ bv52 64))
              (let ((mant (bvand (bvshl mag (bvsub (_ bv52 64) msb)) #x000fffffffffffff)))
                (let ((bits (bvor #x8000000000000000 (bvor (bvshl exp (_ bv52 64)) mant))))
                  (concat (bvnot bits) #x0000)))
              (let ((shift (bvsub msb (_ bv52 64))))
                (let ((mant (bvand (bvlshr mag shift) #x000fffffffffffff))
                      (rem  (bvand mag (bvsub (bvshl (_ bv1 64) shift) (_ bv1 64)))))
                  (ite (= rem #x0000000000000000)
                    (let ((bits (bvor #x8000000000000000 (bvor (bvshl exp (_ bv52 64)) mant))))
                      (concat (bvnot bits) #x0000))
                    (let ((exp_mant_ceil (bvadd (bvor (bvshl exp (_ bv52 64)) mant) (_ bv1 64)))
                          (delta (bvsub (bvshl (_ bv1 64) shift) rem)))
                      (let ((bits (bvor #x8000000000000000 exp_mant_ceil)))
                        (concat (bvnot bits) ((_ extract 15 0) delta))))))))))))))

; --- Independent IEEE-754 binary64 reference semantics in pure QF_BV ---

(define-fun fp_sign ((b (_ BitVec 64))) (_ BitVec 1) ((_ extract 63 63) b))
(define-fun fp_exp  ((b (_ BitVec 64))) (_ BitVec 64) ((_ zero_extend 53) ((_ extract 62 52) b)))
(define-fun fp_mant ((b (_ BitVec 64))) (_ BitVec 64) ((_ zero_extend 12) ((_ extract 51 0) b)))
(define-fun fp_mag  ((b (_ BitVec 64))) (_ BitVec 64) (bvand b #x7fffffffffffffff))

(define-fun fp_is_nan ((b (_ BitVec 64))) Bool
  (and (= (fp_exp b) (_ bv2047 64)) (not (= (fp_mant b) (_ bv0 64)))))

(define-fun fp_is_zero ((b (_ BitVec 64))) Bool
  (= (fp_mag b) (_ bv0 64)))

; Reference IEEE-754 `<` and `==` on non-NaN doubles (`-0.0 == +0.0`, `-Inf < finite < +Inf`)
(define-fun spec_f64_eq ((a (_ BitVec 64)) (b (_ BitVec 64))) Bool
  (ite (and (fp_is_zero a) (fp_is_zero b))
       true
       (= a b)))

(define-fun spec_f64_lt ((a (_ BitVec 64)) (b (_ BitVec 64))) Bool
  (ite (and (fp_is_zero a) (fp_is_zero b))
       false
       (ite (not (= (fp_sign a) (fp_sign b)))
            (= (fp_sign a) #b1)
            (ite (= (fp_sign a) #b0)
                 (bvult (fp_mag a) (fp_mag b))
                 (bvugt (fp_mag a) (fp_mag b))))))

; Exact decomposition of `|d|` for `d` with biased exponent `exp` and mantissa `mant`:
; Returns `(int_mag, has_frac)` when `|d| < 2^64` (i.e., `exp <= 1086`).
;   - If `exp == 0` (zero or subnormal): `int_mag = 0`, `has_frac = (mant != 0)`
;   - If `1 <= exp < 1023` (`0 < |d| < 1`): `int_mag = 0`, `has_frac = true`
;   - If `1023 <= exp <= 1075` (`unbiased = exp - 1023 in [0..52]`):
;       full 53-bit significand `sig = (1 << 52) | mant`;
;       `rshift = 52 - unbiased`;
;       `int_mag = sig >> rshift`, `has_frac = ((sig & ((1 << rshift) - 1)) != 0)`
;   - If `1076 <= exp <= 1086` (`unbiased = exp - 1023 in [53..63]`):
;       `int_mag = sig << (unbiased - 52)`, `has_frac = false`
(define-fun fp_abs_int_mag ((b (_ BitVec 64))) (_ BitVec 64)
  (let ((e (fp_exp b))
        (sig (bvor #x0010000000000000 (fp_mant b))))
    (ite (bvult e (_ bv1023 64))
         (_ bv0 64)
         (let ((u (bvsub e (_ bv1023 64))))
           (ite (bvule u (_ bv52 64))
                (bvlshr sig (bvsub (_ bv52 64) u))
                (bvshl sig (bvsub u (_ bv52 64))))))))

(define-fun fp_abs_has_frac ((b (_ BitVec 64))) Bool
  (let ((e (fp_exp b))
        (m (fp_mant b))
        (sig (bvor #x0010000000000000 (fp_mant b))))
    (ite (= e (_ bv0 64))
         (not (= m (_ bv0 64)))
         (ite (bvult e (_ bv1023 64))
              true
              (let ((u (bvsub e (_ bv1023 64))))
                (ite (bvule u (_ bv52 64))
                     (let ((rshift (bvsub (_ bv52 64) u)))
                       (not (= (bvand sig (bvsub (bvshl (_ bv1 64) rshift) (_ bv1 64))) (_ bv0 64))))
                     false))))))

; Exact translation of `cmp_int_double(i, d)` (`fireemu-core-firestore/src/value.rs:349-380`)
(define-fun spec_i64_lt_f64 ((i (_ BitVec 64)) (d (_ BitVec 64))) Bool
  (ite (fp_is_zero d)
       (bvslt i (_ bv0 64))
       (ite (= (fp_sign d) #b0)
            ; d > 0: if mag(d) >= +2^63 (bits >= 0x43e0000000000000), every i64 < d
            (ite (bvuge (fp_mag d) #x43e0000000000000)
                 true
                 (let ((t (fp_abs_int_mag d))
                       (frac (fp_abs_has_frac d)))
                   (or (bvslt i t) (and (= i t) frac))))
            ; d < 0: if mag(d) > 2^63 (bits > 0x43e0000000000000, i.e., d < -2^63), d < every i64 so i < d is false.
            ; If mag(d) == 2^63 (d == -2^63 == INT64_MIN), no i64 is strictly less than INT64_MIN so false.
            (ite (bvuge (fp_mag d) #x43e0000000000000)
                 false
                 (let ((t (bvneg (fp_abs_int_mag d))))
                   ; Since d < 0 and trunc(d) = t, if d has a fractional part then d < t, so i < d iff i < t (when i == t, i > d!).
                   (bvslt i t))))))

(define-fun spec_i64_eq_f64 ((i (_ BitVec 64)) (d (_ BitVec 64))) Bool
  (ite (fp_is_zero d)
       (= i (_ bv0 64))
       (ite (= (fp_sign d) #b0)
            (ite (bvuge (fp_mag d) #x43e0000000000000)
                 false
                 (and (= i (fp_abs_int_mag d)) (not (fp_abs_has_frac d))))
            (ite (bvugt (fp_mag d) #x43e0000000000000)
                 false
                 (ite (= (fp_mag d) #x43e0000000000000)
                      (= i #x8000000000000000)
                      (and (= i (bvneg (fp_abs_int_mag d))) (not (fp_abs_has_frac d))))))))

(declare-const i1 (_ BitVec 64))
(declare-const i2 (_ BitVec 64))
(declare-const d1 (_ BitVec 64))
(declare-const d2 (_ BitVec 64))

; Theorem 1: i64 vs i64 `<`
(push 1)
(assert (not (= (bvslt i1 i2) (bvult (encode_i64_key i1) (encode_i64_key i2)))))
(check-sat)
(pop 1)

; Theorem 2: i64 vs i64 `==`
(push 1)
(assert (not (= (= i1 i2) (= (encode_i64_key i1) (encode_i64_key i2)))))
(check-sat)
(pop 1)

; Theorem 3: non-NaN f64 vs non-NaN f64 `<`
(push 1)
(assert (not (fp_is_nan d1)))
(assert (not (fp_is_nan d2)))
(assert (not (= (spec_f64_lt d1 d2) (bvult (encode_f64_key d1) (encode_f64_key d2)))))
(check-sat)
(pop 1)

; Theorem 4: non-NaN f64 vs non-NaN f64 `==`
(push 1)
(assert (not (fp_is_nan d1)))
(assert (not (fp_is_nan d2)))
(assert (not (= (spec_f64_eq d1 d2) (= (encode_f64_key d1) (encode_f64_key d2)))))
(check-sat)
(pop 1)

; Theorem 5: i64 vs non-NaN f64 `<` across all 2^128 pairs
(push 1)
(assert (not (fp_is_nan d1)))
(assert (not (= (spec_i64_lt_f64 i1 d1) (bvult (encode_i64_key i1) (encode_f64_key d1)))))
(check-sat)
(pop 1)

; Theorem 6: i64 vs non-NaN f64 `==` across all 2^128 pairs
(push 1)
(assert (not (fp_is_nan d1)))
(assert (not (= (spec_i64_eq_f64 i1 d1) (= (encode_i64_key i1) (encode_f64_key d1)))))
(check-sat)
(pop 1)
