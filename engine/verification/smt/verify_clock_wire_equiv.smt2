; Exhaustive QF_BV equivalence proofs for Milestone 3 (`femu-io` 128-bit LogicalInstant & `femu-wire` HTTP/2 framing)
(set-logic QF_BV)

; ---------------------------------------------------------------------------
; 1. 128-bit Two's-Complement Signed Comparison (`femu_i128_cmp`)
;    Proves across all 2^256 pairs `(hi_a, lo_a)` and `(hi_b, lo_b)` that
;    comparing signed `hi` first and unsigned `lo` on tie equals 128-bit `bvslt` / `=`.
; ---------------------------------------------------------------------------
(push)
(declare-const hi_a (_ BitVec 64))
(declare-const lo_a (_ BitVec 64))
(declare-const hi_b (_ BitVec 64))
(declare-const lo_b (_ BitVec 64))

(define-fun full_a () (_ BitVec 128) (concat hi_a lo_a))
(define-fun full_b () (_ BitVec 128) (concat hi_b lo_b))

; Encode ordering as 2-bit tag: #b00 = lt, #b01 = eq, #b10 = gt
(define-fun cmp_ref () (_ BitVec 2)
  (ite (bvslt full_a full_b) #b00
    (ite (= full_a full_b) #b01 #b10)))

(define-fun cmp_split () (_ BitVec 2)
  (ite (bvslt hi_a hi_b) #b00
    (ite (bvsgt hi_a hi_b) #b10
      (ite (bvult lo_a lo_b) #b00
        (ite (bvugt lo_a lo_b) #b10 #b01)))))

(assert (distinct cmp_ref cmp_split))
(check-sat) ; unsat (1/4)
(pop)

; ---------------------------------------------------------------------------
; 2. 128-bit Checked Signed Addition (`femu_i128_checked_add`)
;    Proves across all 2^256 inputs `(a, b)` that limb carry + sign-overflow
;    formula `((~(hi_a ^ hi_b)) & (hi_a ^ sum_hi)) >> 63` matches exact 129-bit signed range.
; ---------------------------------------------------------------------------
(push)
(declare-const add_hi_a (_ BitVec 64))
(declare-const add_lo_a (_ BitVec 64))
(declare-const add_hi_b (_ BitVec 64))
(declare-const add_lo_b (_ BitVec 64))

(define-fun a128 () (_ BitVec 128) (concat add_hi_a add_lo_a))
(define-fun b128 () (_ BitVec 128) (concat add_hi_b add_lo_b))
(define-fun sum129 () (_ BitVec 129)
  (bvadd ((_ sign_extend 1) a128) ((_ sign_extend 1) b128)))
(define-fun ref_add_ovf () Bool
  (distinct ((_ extract 128 128) sum129) ((_ extract 127 127) sum129)))

(define-fun sum_lo () (_ BitVec 64) (bvadd add_lo_a add_lo_b))
(define-fun carry () (_ BitVec 64) (ite (bvult sum_lo add_lo_a) #x0000000000000001 #x0000000000000000))
(define-fun sum_hi () (_ BitVec 64) (bvadd (bvadd add_hi_a add_hi_b) carry))
(define-fun impl_add_ovf () Bool
  (= ((_ extract 63 63) (bvand (bvnot (bvxor add_hi_a add_hi_b)) (bvxor add_hi_a sum_hi))) #b1))

(assert (or
  (distinct ref_add_ovf impl_add_ovf)
  (and (not ref_add_ovf) (distinct (concat sum_hi sum_lo) (bvadd a128 b128)))))
(check-sat) ; unsat (2/4)
(pop)

; ---------------------------------------------------------------------------
; 3. 128-bit Checked Signed Subtraction (`femu_i128_checked_sub`)
;    Proves across all 2^256 inputs `(a, b)` that limb borrow + sign-overflow
;    formula `((hi_a ^ hi_b) & (hi_a ^ diff_hi)) >> 63` matches exact 129-bit signed range.
; ---------------------------------------------------------------------------
(push)
(declare-const sub_hi_a (_ BitVec 64))
(declare-const sub_lo_a (_ BitVec 64))
(declare-const sub_hi_b (_ BitVec 64))
(declare-const sub_lo_b (_ BitVec 64))

(define-fun sa128 () (_ BitVec 128) (concat sub_hi_a sub_lo_a))
(define-fun sb128 () (_ BitVec 128) (concat sub_hi_b sub_lo_b))
(define-fun diff129 () (_ BitVec 129)
  (bvsub ((_ sign_extend 1) sa128) ((_ sign_extend 1) sb128)))
(define-fun ref_sub_ovf () Bool
  (distinct ((_ extract 128 128) diff129) ((_ extract 127 127) diff129)))

(define-fun borrow () (_ BitVec 64) (ite (bvult sub_lo_a sub_lo_b) #x0000000000000001 #x0000000000000000))
(define-fun diff_lo () (_ BitVec 64) (bvsub sub_lo_a sub_lo_b))
(define-fun diff_hi () (_ BitVec 64) (bvsub (bvsub sub_hi_a sub_hi_b) borrow))
(define-fun impl_sub_ovf () Bool
  (= ((_ extract 63 63) (bvand (bvxor sub_hi_a sub_hi_b) (bvxor sub_hi_a diff_hi))) #b1))

(assert (or
  (distinct ref_sub_ovf impl_sub_ovf)
  (and (not ref_sub_ovf) (distinct (concat diff_hi diff_lo) (bvsub sa128 sb128)))))
(check-sat) ; unsat (3/4)
(pop)

; ---------------------------------------------------------------------------
; 4. RFC 9113 §4.1 9-Byte HTTP/2 Frame Header Roundtrip & Reserved-Bit Masking
;    Proves across all 24-bit lengths, 8-bit types/flags, 31-bit stream IDs, and
;    incoming reserved bit `r_in` that encoding clears bit 31 and decoding masks bit 31.
; ---------------------------------------------------------------------------
(push)
(declare-const f_len24 (_ BitVec 24))
(declare-const f_type8 (_ BitVec 8))
(declare-const f_flags8 (_ BitVec 8))
(declare-const f_sid31 (_ BitVec 31))
(declare-const r_in (_ BitVec 1))

(define-fun len_u32 () (_ BitVec 32) ((_ zero_extend 8) f_len24))
(define-fun sid_u32 () (_ BitVec 32) ((_ zero_extend 1) f_sid31))

(define-fun b0 () (_ BitVec 8) ((_ extract 23 16) len_u32))
(define-fun b1 () (_ BitVec 8) ((_ extract 15 8) len_u32))
(define-fun b2 () (_ BitVec 8) ((_ extract 7 0) len_u32))
(define-fun b3 () (_ BitVec 8) f_type8)
(define-fun b4 () (_ BitVec 8) f_flags8)
(define-fun b5_enc () (_ BitVec 8) (bvand ((_ extract 31 24) sid_u32) #x7f))
(define-fun b6 () (_ BitVec 8) ((_ extract 23 16) sid_u32))
(define-fun b7 () (_ BitVec 8) ((_ extract 15 8) sid_u32))
(define-fun b8 () (_ BitVec 8) ((_ extract 7 0) sid_u32))

; Perturb incoming reserved bit `r_in` on byte 5
(define-fun b5_wire () (_ BitVec 8) (concat r_in ((_ extract 6 0) b5_enc)))

(define-fun dec_len () (_ BitVec 32)
  (bvor (bvshl ((_ zero_extend 24) b0) #x00000010)
        (bvor (bvshl ((_ zero_extend 24) b1) #x00000008) ((_ zero_extend 24) b2))))
(define-fun dec_sid () (_ BitVec 32)
  (bvor (bvshl ((_ zero_extend 24) (bvand b5_wire #x7f)) #x00000018)
        (bvor (bvshl ((_ zero_extend 24) b6) #x00000010)
              (bvor (bvshl ((_ zero_extend 24) b7) #x00000008) ((_ zero_extend 24) b8)))))

(assert (or
  (distinct ((_ extract 7 7) b5_enc) #b0)
  (distinct dec_len len_u32)
  (distinct b3 f_type8)
  (distinct b4 f_flags8)
  (distinct dec_sid sid_u32)))
(check-sat) ; unsat (4/4)
(pop)
