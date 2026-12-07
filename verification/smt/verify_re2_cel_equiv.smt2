; Exhaustive QF_BV equivalence & algebraic proofs for Milestone 4 (`femu-re2` Thompson NFA & `femu-cel` CEL VM)
(set-logic QF_BV)

; ---------------------------------------------------------------------------
; 1. 256-bit ASCII Character-Class Bitset Lookup (`uint64_t words[4]`)
;    Proves across all 256 byte values `b` and all 2^256 4-limb bitmaps `(w0..w3)`
;    that `(words[b >> 6] >> (b & 63)) & 1` equals bit `b` of the 256-bit vector.
; ---------------------------------------------------------------------------
(push)
(declare-const w0 (_ BitVec 64))
(declare-const w1 (_ BitVec 64))
(declare-const w2 (_ BitVec 64))
(declare-const w3 (_ BitVec 64))
(declare-const b8 (_ BitVec 8))

(define-fun full256 () (_ BitVec 256) (concat w3 (concat w2 (concat w1 w0))))
(define-fun shift256 () (_ BitVec 256) ((_ zero_extend 248) b8))
(define-fun ref_bit () (_ BitVec 1) ((_ extract 0 0) (bvlshr full256 shift256)))

(define-fun idx2 () (_ BitVec 2) ((_ extract 7 6) b8))
(define-fun bit6 () (_ BitVec 64) ((_ zero_extend 58) ((_ extract 5 0) b8)))
(define-fun sel_word () (_ BitVec 64)
  (ite (= idx2 #b00) w0
    (ite (= idx2 #b01) w1
      (ite (= idx2 #b10) w2 w3))))
(define-fun impl_bit () (_ BitVec 1) ((_ extract 0 0) (bvlshr sel_word bit6)))

(assert (distinct ref_bit impl_bit))
(check-sat) ; unsat (1/5)
(pop)

; ---------------------------------------------------------------------------
; 2. ASCII Case-Insensitive (`(?i)`) Character-Class Bitset Closure
;    Proves for all 256 input bytes `ch` and target byte `pat` that setting both
;    `pat` and `ascii_swap_case(pat)` matches iff `ascii_lower(ch) == ascii_lower(pat)`.
; ---------------------------------------------------------------------------
(push)
(declare-const pat (_ BitVec 8))
(declare-const ch (_ BitVec 8))

(define-fun is_upper ((x (_ BitVec 8))) Bool (and (bvuge x #x41) (bvule x #x5a)))
(define-fun is_lower ((x (_ BitVec 8))) Bool (and (bvuge x #x61) (bvule x #x7a)))
(define-fun ascii_lower ((x (_ BitVec 8))) (_ BitVec 8)
  (ite (is_upper x) (bvadd x #x20) x))
(define-fun ascii_swap ((x (_ BitVec 8))) (_ BitVec 8)
  (ite (is_upper x) (bvadd x #x20)
    (ite (is_lower x) (bvsub x #x20) x)))

(define-fun bit256 ((x (_ BitVec 8))) (_ BitVec 256)
  (bvshl ((_ zero_extend 255) #b1) ((_ zero_extend 248) x)))

(define-fun ci_bitmap () (_ BitVec 256)
  (bvor (bit256 pat) (bit256 (ascii_swap pat))))

(define-fun ci_hit () Bool
  (= ((_ extract 0 0) (bvlshr ci_bitmap ((_ zero_extend 248) ch))) #b1))

(assert (distinct ci_hit (= (ascii_lower ch) (ascii_lower pat))))
(check-sat) ; unsat (2/5)
(pop)

; ---------------------------------------------------------------------------
; 3. CEL 4-Valued Boolean Algebra (`#b00=False, #b01=True, #b10=SoftErr, #b11=HardErr`)
;    Proves:
;    (a) On `{False, True, SoftErr}`, `cel_or` & `cel_and` are commutative, associative,
;        absorb `SoftErr` on deciding values (`True || SoftErr == SoftErr || True == True`,
;        `False && SoftErr == SoftErr && False == False`), and satisfy De Morgan's laws.
;    (b) `HardErr` (budget exhaustion) is NEVER absorbed when evaluated!
; ---------------------------------------------------------------------------
(push)
(declare-const va (_ BitVec 2))
(declare-const vb (_ BitVec 2))
(declare-const vc (_ BitVec 2))

(define-fun cel_not ((x (_ BitVec 2))) (_ BitVec 2)
  (ite (= x #b00) #b01
    (ite (= x #b01) #b00 x)))

; Sequential left-to-right CEL `||` with short-circuit on True (#b01) & HardErr (#b11) stop
(define-fun cel_or ((x (_ BitVec 2)) (y (_ BitVec 2))) (_ BitVec 2)
  (ite (= x #b11) #b11
    (ite (= x #b01) #b01
      (ite (= y #b11) #b11
        (ite (= y #b01) #b01
          (ite (= x #b10) #b10
            (ite (= y #b10) #b10 #b00)))))))

; Sequential left-to-right CEL `&&` with short-circuit on False (#b00) & HardErr (#b11) stop
(define-fun cel_and ((x (_ BitVec 2)) (y (_ BitVec 2))) (_ BitVec 2)
  (ite (= x #b11) #b11
    (ite (= x #b00) #b00
      (ite (= y #b11) #b11
        (ite (= y #b00) #b00
          (ite (= x #b10) #b10
            (ite (= y #b10) #b10 #b01)))))))

(define-fun in_kleene3 ((x (_ BitVec 2))) Bool (distinct x #b11))

(assert (or
  ; Kleene 3-valued commutativity, associativity, absorption, and De Morgan
  (and (in_kleene3 va) (in_kleene3 vb) (distinct (cel_or va vb) (cel_or vb va)))
  (and (in_kleene3 va) (in_kleene3 vb) (distinct (cel_and va vb) (cel_and vb va)))
  (and (in_kleene3 va) (in_kleene3 vb) (in_kleene3 vc)
       (distinct (cel_or (cel_or va vb) vc) (cel_or va (cel_or vb vc))))
  (and (in_kleene3 va) (in_kleene3 vb) (in_kleene3 vc)
       (distinct (cel_and (cel_and va vb) vc) (cel_and va (cel_and vb vc))))
  (and (in_kleene3 va) (in_kleene3 vb)
       (distinct (cel_not (cel_and va vb)) (cel_or (cel_not va) (cel_not vb))))
  (distinct (cel_or #b10 #b01) #b01)
  (distinct (cel_and #b10 #b00) #b00)
  ; HardErr non-absorption
  (distinct (cel_or #b11 vb) #b11)
  (distinct (cel_and #b11 vb) #b11)
  (and (distinct va #b01) (distinct (cel_or va #b11) #b11))
  (and (distinct va #b00) (distinct (cel_and va #b11) #b11))))
(check-sat) ; unsat (3/5)
(pop)

; ---------------------------------------------------------------------------
; 4. CEL Checked 64-bit Signed Division / Modulo / Negation Overflow Guard
;    Proves across all 2^128 signed 64-bit pairs `(x, y)` that `y == 0` or
;    `(x == INT64_MIN && y == -1)` characterizes 100% of 65-bit quotient traps,
;    and `x == INT64_MIN` characterizes 100% of 65-bit unary negation overflows.
; ---------------------------------------------------------------------------
(push)
(declare-const sx (_ BitVec 64))
(declare-const sy (_ BitVec 64))

(define-fun sx65 () (_ BitVec 65) ((_ sign_extend 1) sx))
(define-fun sy65 () (_ BitVec 65) ((_ sign_extend 1) sy))
(define-fun q65 () (_ BitVec 65) (bvsdiv sx65 sy65))
(define-fun neg65 () (_ BitVec 65) (bvneg sx65))

(define-fun div_bad_guard () Bool
  (or (= sy #x0000000000000000)
      (and (= sx #x8000000000000000) (= sy #xffffffffffffffff))))

(define-fun ref_div_ovf () Bool
  (or (= sy #x0000000000000000)
      (distinct ((_ extract 64 64) q65) ((_ extract 63 63) q65))))

(define-fun ref_neg_ovf () Bool
  (distinct ((_ extract 64 64) neg65) ((_ extract 63 63) neg65)))

(assert (or
  (distinct div_bad_guard ref_div_ovf)
  (distinct (= sx #x8000000000000000) ref_neg_ovf)))
(check-sat) ; unsat (4/5)
(pop)

; ---------------------------------------------------------------------------
; 5. Thompson NFA State-Set Step Linearity & Duplicate-Thread Idempotence
;    Proves that deduplicating active NFA threads (`s | s == s` and
;    `step(s1 | s2) == step(s1) | step(s2)`) yields the exact same next-state set.
; ---------------------------------------------------------------------------
(push)
(declare-const s1 (_ BitVec 8))
(declare-const s2 (_ BitVec 8))
(declare-const t0 (_ BitVec 8))
(declare-const t1 (_ BitVec 8))
(declare-const t2 (_ BitVec 8))
(declare-const t3 (_ BitVec 8))
(declare-const t4 (_ BitVec 8))
(declare-const t5 (_ BitVec 8))
(declare-const t6 (_ BitVec 8))
(declare-const t7 (_ BitVec 8))

(define-fun nfa_step ((active (_ BitVec 8))) (_ BitVec 8)
  (bvor
    (bvor
      (bvor (ite (= ((_ extract 0 0) active) #b1) t0 #x00)
            (ite (= ((_ extract 1 1) active) #b1) t1 #x00))
      (bvor (ite (= ((_ extract 2 2) active) #b1) t2 #x00)
            (ite (= ((_ extract 3 3) active) #b1) t3 #x00)))
    (bvor
      (bvor (ite (= ((_ extract 4 4) active) #b1) t4 #x00)
            (ite (= ((_ extract 5 5) active) #b1) t5 #x00))
      (bvor (ite (= ((_ extract 6 6) active) #b1) t6 #x00)
            (ite (= ((_ extract 7 7) active) #b1) t7 #x00)))))

(assert (or
  (distinct (nfa_step (bvor s1 s2)) (bvor (nfa_step s1) (nfa_step s2)))
  (distinct (nfa_step (bvor s1 s1)) (nfa_step s1))))
(check-sat) ; unsat (5/5)
(pop)
