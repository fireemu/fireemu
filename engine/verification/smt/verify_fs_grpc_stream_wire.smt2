; The PAL contracts describe integer arithmetic. Compare it to the original stream encoders on all bit patterns.
(set-logic QF_BV)

; Four-byte length prefix.
(declare-const length (_ BitVec 32))
(define-fun limb ((unit (_ BitVec 32))) (_ BitVec 8)
  ((_ extract 7 0) (bvurem (bvudiv length unit) #x00000100)))
(push)
(assert (not (= (concat (limb #x01000000) (limb #x00010000) (limb #x00000100) (limb #x00000001)) length)))
(check-sat)
(pop)

; Protobuf uses a sign-extended 64-bit varint for a negative int32.
(declare-const id (_ BitVec 32))
(define-fun signed-id () (_ BitVec 64) ((_ sign_extend 32) id))
(define-fun minus-one () (_ BitVec 64) #xffffffffffffffff)
(push)
(assert (not (= (ite (bvsge id #x00000000)
                     ((_ zero_extend 32) id)
                     (bvsub minus-one (bvsub minus-one signed-id)))
                signed-id)))
(check-sat)
(pop)

; Converting the high half of the unsigned range to seconds preserves the low 64 bits.
(declare-const raw (_ BitVec 64))
(push)
(assert (not (= (ite (bvule raw #x7fffffffffffffff)
                     raw
                     (bvsub minus-one (bvsub minus-one raw)))
                raw)))
(check-sat)
(pop)

; The old Base64 accumulator may have any preceding digits. Only the last two sextets can affect an output byte.
(declare-const old (_ BitVec 32))
(declare-const digit6 (_ BitVec 6))
(define-fun digit () (_ BitVec 32) ((_ zero_extend 26) digit6))
(define-fun previous () (_ BitVec 32) (bvurem old #x00000040))
(define-fun acc () (_ BitVec 32) (bvor (bvshl old #x00000006) digit))
(define-fun old-byte ((shift (_ BitVec 32))) (_ BitVec 32)
  (bvurem (bvlshr acc shift) #x00000100))
(push)
(assert (or
  (not (= (old-byte #x00000004) (bvadd (bvmul previous #x00000004) (bvudiv digit #x00000010))))
  (not (= (old-byte #x00000002) (bvadd (bvmul (bvurem previous #x00000010) #x00000010) (bvudiv digit #x00000004))))
  (not (= (old-byte #x00000000) (bvadd (bvmul (bvurem previous #x00000004) #x00000040) digit)))))
(check-sat)
(pop)
