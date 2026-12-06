; Exhaustive QF_BV equivalence & roundtrip proofs for Milestone 2:
;   1. B+Tree 8-byte zero-padded big-endian prefix order soundness (`femu_btree_key_prefix_be64`).
;   2. Base64url 24-bit, 16-bit, and 8-bit quantum bit-packing roundtrips & canonical pad-bit checks.
;   3. SHA-256 `Ch` and `Maj` round bitwise algebra vs. boolean specifications across all 2^96 inputs.
;   4. ARMv8 `CRC32CX` (`__crc32cd`) 64-bit hardware step vs. 8 sequential `femu_crc32c_byte_sw` calls across all 2^96 inputs.
(set-logic QF_BV)

; --- Theorem 1: 8-byte zero-padded big-endian prefix soundness (`p1 < p2 ==> lex_lt(k1, k2)`) ---
; Model symbolic variable-length keys `k1`, `k2` of lengths `len1, len2 in [0..10]`.
(push 1)
(declare-const a0 (_ BitVec 8)) (declare-const a1 (_ BitVec 8)) (declare-const a2 (_ BitVec 8))
(declare-const a3 (_ BitVec 8)) (declare-const a4 (_ BitVec 8)) (declare-const a5 (_ BitVec 8))
(declare-const a6 (_ BitVec 8)) (declare-const a7 (_ BitVec 8)) (declare-const a8 (_ BitVec 8))
(declare-const a9 (_ BitVec 8))
(declare-const b0 (_ BitVec 8)) (declare-const b1 (_ BitVec 8)) (declare-const b2 (_ BitVec 8))
(declare-const b3 (_ BitVec 8)) (declare-const b4 (_ BitVec 8)) (declare-const b5 (_ BitVec 8))
(declare-const b6 (_ BitVec 8)) (declare-const b7 (_ BitVec 8)) (declare-const b8 (_ BitVec 8))
(declare-const b9 (_ BitVec 8))
(declare-const len1 (_ BitVec 8))
(declare-const len2 (_ BitVec 8))
(assert (bvule len1 (_ bv10 8)))
(assert (bvule len2 (_ bv10 8)))

(define-fun zbyte ((v (_ BitVec 8)) (idx (_ BitVec 8)) (ln (_ BitVec 8))) (_ BitVec 8)
  (ite (bvult idx ln) v #x00))

(define-fun pfx1 () (_ BitVec 64)
  (concat (zbyte a0 (_ bv0 8) len1) (zbyte a1 (_ bv1 8) len1)
          (zbyte a2 (_ bv2 8) len1) (zbyte a3 (_ bv3 8) len1)
          (zbyte a4 (_ bv4 8) len1) (zbyte a5 (_ bv5 8) len1)
          (zbyte a6 (_ bv6 8) len1) (zbyte a7 (_ bv7 8) len1)))

(define-fun pfx2 () (_ BitVec 64)
  (concat (zbyte b0 (_ bv0 8) len2) (zbyte b1 (_ bv1 8) len2)
          (zbyte b2 (_ bv2 8) len2) (zbyte b3 (_ bv3 8) len2)
          (zbyte b4 (_ bv4 8) len2) (zbyte b5 (_ bv5 8) len2)
          (zbyte b6 (_ bv6 8) len2) (zbyte b7 (_ bv7 8) len2)))

(define-fun step_lex ((idx (_ BitVec 8)) (x (_ BitVec 8)) (y (_ BitVec 8)) (rest (_ BitVec 2))) (_ BitVec 2)
  (let ((in1 (bvult idx len1))
        (in2 (bvult idx len2)))
    (ite (and (not in1) (not in2)) #b00
    (ite (and (not in1) in2) #b11
    (ite (and in1 (not in2)) #b01
    (ite (bvult x y) #b11
    (ite (bvugt x y) #b01 rest)))))))

(define-fun full_lex () (_ BitVec 2)
  (step_lex (_ bv0 8) a0 b0
  (step_lex (_ bv1 8) a1 b1
  (step_lex (_ bv2 8) a2 b2
  (step_lex (_ bv3 8) a3 b3
  (step_lex (_ bv4 8) a4 b4
  (step_lex (_ bv5 8) a5 b5
  (step_lex (_ bv6 8) a6 b6
  (step_lex (_ bv7 8) a7 b7
  (step_lex (_ bv8 8) a8 b8
  (step_lex (_ bv9 8) a9 b9 #b00)))))))))))

(assert (or (and (bvult pfx1 pfx2) (not (= full_lex #b11)))
            (and (bvugt pfx1 pfx2) (not (= full_lex #b01)))))
(check-sat)
(pop 1)

; --- Theorem 2: Base64 24-bit, 16-bit, and 8-bit quantum bit-packing roundtrips & injectivity ---
(push 1)
(declare-const r0 (_ BitVec 8))
(declare-const r1 (_ BitVec 8))
(declare-const r2 (_ BitVec 8))

; 3-byte quantum -> 4 sextets -> 3-byte quantum
(define-fun q3_bits () (_ BitVec 32)
  (bvor (bvshl ((_ zero_extend 24) r0) (_ bv16 32))
        (bvor (bvshl ((_ zero_extend 24) r1) (_ bv8 32))
              ((_ zero_extend 24) r2))))
(define-fun q3_s0 () (_ BitVec 8) ((_ extract 7 0) (bvand (bvlshr q3_bits (_ bv18 32)) (_ bv63 32))))
(define-fun q3_s1 () (_ BitVec 8) ((_ extract 7 0) (bvand (bvlshr q3_bits (_ bv12 32)) (_ bv63 32))))
(define-fun q3_s2 () (_ BitVec 8) ((_ extract 7 0) (bvand (bvlshr q3_bits (_ bv6 32))  (_ bv63 32))))
(define-fun q3_s3 () (_ BitVec 8) ((_ extract 7 0) (bvand q3_bits (_ bv63 32))))
(define-fun q3_dec () (_ BitVec 32)
  (bvor (bvshl ((_ zero_extend 24) q3_s0) (_ bv18 32))
        (bvor (bvshl ((_ zero_extend 24) q3_s1) (_ bv12 32))
              (bvor (bvshl ((_ zero_extend 24) q3_s2) (_ bv6 32))
                    ((_ zero_extend 24) q3_s3)))))

; 2-byte tail -> 3 sextets (with `(s2 & 0x03) == 0`) -> 2-byte tail
(define-fun q2_bits () (_ BitVec 32)
  (bvor (bvshl ((_ zero_extend 24) r0) (_ bv16 32))
        (bvshl ((_ zero_extend 24) r1) (_ bv8 32))))
(define-fun q2_s0 () (_ BitVec 8) ((_ extract 7 0) (bvand (bvlshr q2_bits (_ bv18 32)) (_ bv63 32))))
(define-fun q2_s1 () (_ BitVec 8) ((_ extract 7 0) (bvand (bvlshr q2_bits (_ bv12 32)) (_ bv63 32))))
(define-fun q2_s2 () (_ BitVec 8) ((_ extract 7 0) (bvand (bvlshr q2_bits (_ bv6 32))  (_ bv63 32))))
(define-fun q2_dec () (_ BitVec 32)
  (bvor (bvshl ((_ zero_extend 24) q2_s0) (_ bv12 32))
        (bvor (bvshl ((_ zero_extend 24) q2_s1) (_ bv6 32))
              ((_ zero_extend 24) q2_s2))))

; 1-byte tail -> 2 sextets (with `(s1 & 0x0F) == 0`) -> 1-byte tail
(define-fun q1_bits () (_ BitVec 32) (bvshl ((_ zero_extend 24) r0) (_ bv16 32)))
(define-fun q1_s0 () (_ BitVec 8) ((_ extract 7 0) (bvand (bvlshr q1_bits (_ bv18 32)) (_ bv63 32))))
(define-fun q1_s1 () (_ BitVec 8) ((_ extract 7 0) (bvand (bvlshr q1_bits (_ bv12 32)) (_ bv63 32))))
(define-fun q1_dec0 () (_ BitVec 8) (bvor (bvshl q1_s0 (_ bv2 8)) (bvlshr q1_s1 (_ bv4 8))))

(assert (or
  (not (= ((_ extract 23 16) q3_dec) r0))
  (not (= ((_ extract 15 8)  q3_dec) r1))
  (not (= ((_ extract 7 0)   q3_dec) r2))
  (not (= (bvand q2_s2 #x03) #x00))
  (not (= ((_ extract 17 10) q2_dec) r0))
  (not (= ((_ extract 9 2)   q2_dec) r1))
  (not (= (bvand q1_s1 #x0f) #x00))
  (not (= q1_dec0 r0))))
(check-sat)
(pop 1)

; --- Theorem 3: SHA-256 `Ch` and `Maj` round bitwise formulas vs. boolean bit-by-bit specs ---
(push 1)
(declare-const wx (_ BitVec 32))
(declare-const wy (_ BitVec 32))
(declare-const wz (_ BitVec 32))
(define-fun sha_ch_fast () (_ BitVec 32)
  (bvxor (bvand wx wy) (bvand (bvnot wx) wz)))
(define-fun sha_maj_fast () (_ BitVec 32)
  (bvxor (bvxor (bvand wx wy) (bvand wx wz)) (bvand wy wz)))
; Alternate reference forms: `Ch = wz ^ (wx & (wy ^ wz))`, `Maj = (wx & wy) | (wz & (wx | wy))`
(define-fun sha_ch_spec () (_ BitVec 32)
  (bvxor wz (bvand wx (bvxor wy wz))))
(define-fun sha_maj_spec () (_ BitVec 32)
  (bvor (bvand wx wy) (bvand wz (bvor wx wy))))
(assert (or (not (= sha_ch_fast sha_ch_spec))
            (not (= sha_maj_fast sha_maj_spec))))
(check-sat)
(pop 1)

; --- Theorem 4: ARMv8 `CRC32CX` (`__crc32cd`) 64-bit hardware instruction == 8 `femu_crc32c_byte_sw` steps ---
; First check `crc_bit_ite(c) == crc_bit_gf2(c)`, then prove full 64-bit (8-byte) equivalence over GF(2)!
(push 1)
(declare-const init_crc (_ BitVec 32))
(declare-const d0 (_ BitVec 8)) (declare-const d1 (_ BitVec 8))
(declare-const d2 (_ BitVec 8)) (declare-const d3 (_ BitVec 8))
(declare-const d4 (_ BitVec 8)) (declare-const d5 (_ BitVec 8))
(declare-const d6 (_ BitVec 8)) (declare-const d7 (_ BitVec 8))

(define-fun crc_bit_ite ((c (_ BitVec 32))) (_ BitVec 32)
  (ite (= (bvand c #x00000001) #x00000001)
       (bvxor (bvlshr c (_ bv1 32)) #x82f63b78)
       (bvlshr c (_ bv1 32))))

(define-fun crc_bit_gf2 ((c (_ BitVec 32))) (_ BitVec 32)
  (bvxor (bvlshr c (_ bv1 32))
         (bvand ((_ sign_extend 31) ((_ extract 0 0) c)) #x82f63b78)))

(define-fun crc32c_byte_sw ((crc (_ BitVec 32)) (b (_ BitVec 8))) (_ BitVec 32)
  (let ((c0 (bvxor crc ((_ zero_extend 24) b))))
    (crc_bit_gf2 (crc_bit_gf2 (crc_bit_gf2 (crc_bit_gf2
    (crc_bit_gf2 (crc_bit_gf2 (crc_bit_gf2 (crc_bit_gf2 c0))))))))))

(define-fun sw_8bytes () (_ BitVec 32)
  (crc32c_byte_sw (crc32c_byte_sw (crc32c_byte_sw (crc32c_byte_sw
  (crc32c_byte_sw (crc32c_byte_sw (crc32c_byte_sw (crc32c_byte_sw init_crc d0) d1) d2) d3)
  d4) d5) d6) d7))

(define-fun hw_feed_bit ((c (_ BitVec 32)) (in_bit (_ BitVec 1))) (_ BitVec 32)
  (let ((lsb (bvxor ((_ extract 0 0) c) in_bit)))
    (bvxor (bvlshr c (_ bv1 32))
           (bvand ((_ sign_extend 31) lsb) #x82f63b78))))

(define-fun hw_feed_byte ((c (_ BitVec 32)) (b (_ BitVec 8))) (_ BitVec 32)
  (hw_feed_bit (hw_feed_bit (hw_feed_bit (hw_feed_bit
  (hw_feed_bit (hw_feed_bit (hw_feed_bit (hw_feed_bit c
    ((_ extract 0 0) b)) ((_ extract 1 1) b)) ((_ extract 2 2) b)) ((_ extract 3 3) b))
    ((_ extract 4 4) b)) ((_ extract 5 5) b)) ((_ extract 6 6) b)) ((_ extract 7 7) b)))

(define-fun hw_crc32cd () (_ BitVec 32)
  (hw_feed_byte (hw_feed_byte (hw_feed_byte (hw_feed_byte
  (hw_feed_byte (hw_feed_byte (hw_feed_byte (hw_feed_byte init_crc d0) d1) d2) d3)
  d4) d5) d6) d7))

(assert (or (not (= (crc_bit_ite init_crc) (crc_bit_gf2 init_crc)))
            (not (= sw_8bytes hw_crc32cd))))
(check-sat)
(pop 1)
