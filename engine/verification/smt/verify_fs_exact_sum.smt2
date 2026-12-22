(set-logic QF_BV)

(declare-const hi (_ BitVec 64))
(declare-const lo (_ BitVec 64))
(declare-const value (_ BitVec 64))
(define-fun next_lo () (_ BitVec 64) (bvadd lo value))
(define-fun carry () (_ BitVec 64)
  (ite (bvult next_lo lo) (_ bv1 64) (_ bv0 64)))
(define-fun sign () (_ BitVec 64)
  (ite (bvslt value (_ bv0 64)) (_ bv1 64) (_ bv0 64)))
(define-fun next_hi () (_ BitVec 64) (bvadd hi (bvsub carry sign)))
(define-fun next () (_ BitVec 128) (concat next_hi next_lo))

; Limb update agrees with a sign-extended integer contribution.
(push)
(assert (distinct next (bvadd (concat hi lo) ((_ sign_extend 64) value))))
(check-sat)
(pop)

; The finished type depends only on whether the final 128-bit sum fits i64.
(push)
(define-fun fits () Bool
  (= next_hi (ite (bvule next_lo #x7fffffffffffffff) #x0000000000000000 #xffffffffffffffff)))
(assert (distinct fits (= next ((_ sign_extend 64) next_lo))))
(check-sat)
(pop)

; Inductive prefix bounds. The sharp sum bounds for n terms are
; -n*2^63 <= prefix <= n*(2^63-1). A fold can add while n < UINT64_MAX.
(declare-const count (_ BitVec 64))
(define-fun lower ((n (_ BitVec 64))) (_ BitVec 128)
  (bvneg (bvshl ((_ zero_extend 64) n) (_ bv63 128))))
(define-fun upper ((n (_ BitVec 64))) (_ BitVec 128)
  (bvsub (bvneg (lower n)) ((_ zero_extend 64) n)))
(define-fun prefix () (_ BitVec 128) (concat hi lo))
(assert (distinct count #xffffffffffffffff))
(assert (bvsle (lower count) prefix))
(assert (bvsle prefix (upper count)))
(assert (or (= hi #x8000000000000000)
            (= hi #x7fffffffffffffff)
            (bvslt next (lower (bvadd count (_ bv1 64))))
            (bvsgt next (upper (bvadd count (_ bv1 64))))))
(check-sat)
