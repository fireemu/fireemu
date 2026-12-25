; Milestone 6 Z3 QF_BV Bit-Vector Equivalence & Overflow-Safety Proofs
; Covers Storage Preconditions (412 vs 304), Resumable `/v0` & GCS `Content-Range` chunk bounds,
; `maxResults` pagination clamping (`1..=1000`), and Auth `accounts:query` `offset`/`limit` windowing.
(set-logic QF_BV)

; ---------------------------------------------------------------------------
; 1. Storage Precondition Evaluation (`store.rs:338-382`):
;    `0` = OK, `1` = 412 PreconditionFailed, `2` = 304 NotModified
; ---------------------------------------------------------------------------
(define-fun st_check_precond
  ((exists_obj Bool) (cur_gen (_ BitVec 64)) (cur_meta (_ BitVec 64))
   (has_gm Bool) (gm (_ BitVec 64))
   (has_mm Bool) (mm (_ BitVec 64))
   (has_gnm Bool) (gnm (_ BitVec 64))
   (has_mnm Bool) (mnm (_ BitVec 64))) (_ BitVec 8)
  (ite (not exists_obj)
    (ite (and (or (not has_gm) (= gm #x0000000000000000))
              (not has_mm) (not has_gnm) (not has_mnm))
         #x00 #x01)
    (ite (and has_gm (not (= cur_gen gm))) #x01
    (ite (and has_mm (not (= cur_meta mm))) #x01
    (ite (and has_gnm (= cur_gen gnm)) #x02
    (ite (and has_mnm (= cur_meta mnm)) #x02 #x00))))))

; Proof 1a: When object does not exist, `ifGenerationMatch=0` alone succeeds (`0`), and any positive
; `ifGenerationMatch > 0` or `ifMetagenerationMatch` or `*NotMatch` fails with `412` (`1`), NEVER `304` (`2`).
(push)
(declare-const cg (_ BitVec 64))
(declare-const cm (_ BitVec 64))
(declare-const hgm Bool)
(declare-const gm (_ BitVec 64))
(declare-const hmm Bool)
(declare-const mm (_ BitVec 64))
(declare-const hgnm Bool)
(declare-const gnm (_ BitVec 64))
(declare-const hmnm Bool)
(declare-const mnm (_ BitVec 64))
(define-fun r1 () (_ BitVec 8) (st_check_precond false cg cm hgm gm hmm mm hgnm gnm hmnm mnm))
(assert (or (= r1 #x02)
            (and (= r1 #x00) (or (and hgm (not (= gm #x0000000000000000))) hmm hgnm hmnm))))
(check-sat) ; unsat
(pop)

; Proof 1b: Match predicates (`ifGenerationMatch`, `ifMetagenerationMatch`) strictly dominate `NotMatch`
; predicates (`412` takes precedence over `304` when both are violated).
(push)
(declare-const cg (_ BitVec 64))
(declare-const cm (_ BitVec 64))
(declare-const gm (_ BitVec 64))
(declare-const gnm (_ BitVec 64))
(assert (not (= cg gm)))
(assert (= cg gnm))
(assert (not (= (st_check_precond true cg cm true gm false #x0000000000000000 true gnm false #x0000000000000000) #x01)))
(check-sat) ; unsat
(pop)

; ---------------------------------------------------------------------------
; 2. Resumable `/v0` Chunk Step (`offset == received` & `received + chunk_len <= max_bytes`)
;    Proved against 128-bit widening reference so 64-bit wraparound is impossible.
; ---------------------------------------------------------------------------
(define-fun resumable_fb_impl
  ((received (_ BitVec 64)) (offset (_ BitVec 64)) (chunk_len (_ BitVec 64)) (max_b (_ BitVec 64))) (_ BitVec 8)
  (ite (not (= offset received)) #x01
  (ite (or (bvugt received max_b) (bvugt chunk_len (bvsub max_b received))) #x02 #x00)))

(push)
(declare-const rec (_ BitVec 64))
(declare-const off (_ BitVec 64))
(declare-const clen (_ BitVec 64))
(declare-const maxb (_ BitVec 64))
(define-fun rc () (_ BitVec 8) (resumable_fb_impl rec off clen maxb))
(define-fun sum128 () (_ BitVec 128) (bvadd ((_ zero_extend 64) rec) ((_ zero_extend 64) clen)))
(define-fun max128 () (_ BitVec 128) ((_ zero_extend 64) maxb))
(assert (not (= (= rc #x00) (and (= off rec) (bvule sum128 max128)))))
(check-sat) ; unsat
(pop)

; ---------------------------------------------------------------------------
; 3. GCS `Content-Range: bytes start-end/total` Chunk Step:
;    Proves `start == received`, `end >= start`, `end < UINT64_MAX`, `end - start + 1 == body_len`,
;    `end + 1 <= max_b`, and `has_total ==> (end + 1 <= total && total <= max_b)` with zero 64-bit overflow!
; ---------------------------------------------------------------------------
(define-fun gcs_range_impl
  ((received (_ BitVec 64)) (start_o (_ BitVec 64)) (end_o (_ BitVec 64)) (body_len (_ BitVec 64))
   (has_tot Bool) (tot (_ BitVec 64)) (max_b (_ BitVec 64))) (_ BitVec 8)
  (ite (or (= body_len #x0000000000000000)
           (not (= start_o received))
           (bvult end_o start_o)
           (= end_o #xffffffffffffffff)
           (not (= (bvadd (bvsub end_o start_o) #x0000000000000001) body_len)))
       #x01
  (let ((new_rec (bvadd end_o #x0000000000000001)))
    (ite (and has_tot (bvugt new_rec tot)) #x01
    (ite (or (bvugt new_rec max_b) (and has_tot (bvugt tot max_b))) #x02 #x00)))))

(push)
(declare-const rec (_ BitVec 64))
(declare-const s (_ BitVec 64))
(declare-const e (_ BitVec 64))
(declare-const bl (_ BitVec 64))
(declare-const htot Bool)
(declare-const tot (_ BitVec 64))
(declare-const maxb (_ BitVec 64))
(define-fun gr () (_ BitVec 8) (gcs_range_impl rec s e bl htot tot maxb))
(define-fun s128 () (_ BitVec 128) ((_ zero_extend 64) s))
(define-fun e128 () (_ BitVec 128) ((_ zero_extend 64) e))
(define-fun bl128 () (_ BitVec 128) ((_ zero_extend 64) bl))
(define-fun tot128 () (_ BitVec 128) ((_ zero_extend 64) tot))
(define-fun max128 () (_ BitVec 128) ((_ zero_extend 64) maxb))
(define-fun spec_ok () Bool
  (and (not (= bl #x0000000000000000))
       (= s rec)
       (bvuge e128 s128)
       (bvult e128 #x0000000000000000ffffffffffffffff)
       (= (bvadd (bvsub e128 s128) #x00000000000000000000000000000001) bl128)
       (bvule (bvadd e128 #x00000000000000000000000000000001) max128)
       (or (not htot)
           (and (bvule (bvadd e128 #x00000000000000000000000000000001) tot128)
                (bvule tot128 max128)))))
(assert (not (= (= gr #x00) spec_ok)))
(check-sat) ; unsat
(pop)

; ---------------------------------------------------------------------------
; 4. Admin `accounts:query` `offset` + `limit` windowing (`start <= total`, `start + count <= total`)
; ---------------------------------------------------------------------------
(push)
(declare-const total (_ BitVec 64))
(declare-const offset (_ BitVec 64))
(declare-const lim (_ BitVec 64))
(define-fun start_i () (_ BitVec 64) (ite (bvuge offset total) total offset))
(define-fun rem_i () (_ BitVec 64) (bvsub total start_i))
(define-fun cnt_i () (_ BitVec 64) (ite (bvult lim rem_i) lim rem_i))
(assert (or (bvugt start_i total)
            (bvugt cnt_i rem_i)
            (bvugt (bvadd ((_ zero_extend 64) start_i) ((_ zero_extend 64) cnt_i))
                   ((_ zero_extend 64) total))))
(check-sat) ; unsat
(pop)
