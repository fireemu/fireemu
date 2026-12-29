(set-logic QF_BV)
; femu_align_up_u64: enumerate the five alignments allowed by the PAL contract.
; Constant divisors avoid bit-blasting a general 64-bit unsigned divider.
(declare-const av (_ BitVec 64))
(define-fun mismatch ((al (_ BitVec 64))) Bool
  (let ((mask (bvsub al (_ bv1 64))) (rem (bvurem av al)))
    (and (bvule av (bvsub #xffffffffffffffff mask))
         (not (= (ite (= rem (_ bv0 64)) av (bvadd av (bvsub al rem)))
                 (bvand (bvadd av mask) (bvnot mask)))))))
(assert (or (mismatch (_ bv1 64)) (mismatch (_ bv2 64)) (mismatch (_ bv4 64))
            (mismatch (_ bv8 64)) (mismatch (_ bv16 64))))
(check-sat)
