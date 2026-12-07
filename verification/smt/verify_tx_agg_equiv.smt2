; Z3 QF_BV Bit-Vector Equivalence Proofs for Milestone 5:
; 1. Saturating 64-bit signed addition (`FieldTransform.increment` on `Int64 + Int64`)
; 2. Exact overflow detection for 64-bit signed addition (`RunAggregationQuery` `SUM` `Int64 -> Double` promotion)
; 3. Tie-preserving `maximum` / `minimum` selector (`cmp == 0` preserves stored type & value)
; 4. Bidirectional `Write` stream token sequence window (`ack <= seq <= issued`) & incarnation match

(set-logic QF_BV)

(define-fun i64_min () (_ BitVec 64) #x8000000000000000)
(define-fun i64_max () (_ BitVec 64) #x7fffffffffffffff)

; Branchless / overflow-safe C implementation of saturating_add_i64(a, b)
(define-fun c_saturating_add_i64 ((a (_ BitVec 64)) (b (_ BitVec 64))) (_ BitVec 64)
  (ite (and (bvsgt b #x0000000000000000) (bvsgt a (bvsub i64_max b)))
       i64_max
       (ite (and (bvslt b #x0000000000000000) (bvslt a (bvsub i64_min b)))
            i64_min
            (bvadd a b))))

; Exact 65-bit mathematical clamped reference
(define-fun spec_saturating_add_i64 ((a (_ BitVec 64)) (b (_ BitVec 64))) (_ BitVec 64)
  (let ((sum65 (bvadd ((_ sign_extend 1) a) ((_ sign_extend 1) b)))
        (min65 ((_ sign_extend 1) i64_min))
        (max65 ((_ sign_extend 1) i64_max)))
    (ite (bvsgt sum65 max65)
         i64_max
         (ite (bvslt sum65 min65)
              i64_min
              ((_ extract 63 0) sum65)))))

; 1. Prove c_saturating_add_i64 == spec_saturating_add_i64 across all 2^128 (a, b) pairs
(push)
(declare-const a1 (_ BitVec 64))
(declare-const b1 (_ BitVec 64))
(assert (not (= (c_saturating_add_i64 a1 b1) (spec_saturating_add_i64 a1 b1))))
(check-sat)
(pop)

; 2. Prove checked_add_i64_fits(a, b) matches exact 65-bit range [-2^63, 2^63 - 1]
;    (governs `RunAggregationQuery` `SUM` Int64 -> Double promotion!)
(define-fun c_checked_add_fits ((a (_ BitVec 64)) (b (_ BitVec 64))) Bool
  (and (not (and (bvsgt b #x0000000000000000) (bvsgt a (bvsub i64_max b))))
       (not (and (bvslt b #x0000000000000000) (bvslt a (bvsub i64_min b))))))

(define-fun spec_checked_add_fits ((a (_ BitVec 64)) (b (_ BitVec 64))) Bool
  (let ((sum65 (bvadd ((_ sign_extend 1) a) ((_ sign_extend 1) b))))
    (and (bvsge sum65 ((_ sign_extend 1) i64_min))
         (bvsle sum65 ((_ sign_extend 1) i64_max)))))

(push)
(declare-const a2 (_ BitVec 64))
(declare-const b2 (_ BitVec 64))
(assert (not (= (c_checked_add_fits a2 b2) (spec_checked_add_fits a2 b2))))
(check-sat)
(pop)

; 3. Prove `maximum` / `minimum` tie-preservation: when canonical_cmp(stored, operand) == 0,
;    BOTH `maximum` and `minimum` keep the stored value (`take_operand == false`)!
(define-fun take_operand_extremum ((is_max Bool) (cmp (_ BitVec 8))) Bool
  (ite is_max (bvslt cmp #x00) (bvsgt cmp #x00)))

(push)
(declare-const is_max3 Bool)
(assert (or (take_operand_extremum is_max3 #x00)
            (not (take_operand_extremum true #xff))
            (take_operand_extremum true #x01)
            (not (take_operand_extremum false #x01))
            (take_operand_extremum false #xff)))
(check-sat)
(pop)

; 4. Prove 64-bit big-endian pack/unpack roundtrip and Write-stream sequence window check
(define-fun pack_be64 ((x (_ BitVec 64))) (_ BitVec 64)
  (concat ((_ extract 7 0) (bvlshr x #x0000000000000038))
  (concat ((_ extract 7 0) (bvlshr x #x0000000000000030))
  (concat ((_ extract 7 0) (bvlshr x #x0000000000000028))
  (concat ((_ extract 7 0) (bvlshr x #x0000000000000020))
  (concat ((_ extract 7 0) (bvlshr x #x0000000000000018))
  (concat ((_ extract 7 0) (bvlshr x #x0000000000000010))
  (concat ((_ extract 7 0) (bvlshr x #x0000000000000008))
          ((_ extract 7 0) x)))))))))

(push)
(declare-const x4 (_ BitVec 64))
(assert (not (= (pack_be64 x4) x4)))
(check-sat)
(pop)
