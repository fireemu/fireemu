#define FEMU_SCALAR_SCANS 1
#define FEMU_ARENA_MIN_CHUNK_CAP 64ULL
#define FEMU_ARENA_MAX_TOTAL_BYTES 64ULL
#define FEMU_ARENA_MAX_CHECKPOINTS 2U
#define FEMU_RE2_MAX_STATES 8U
#define FEMU_RE2_MAX_CLASSES 2U
#define FEMU_RE2_MAX_CLASS_RANGES 2U
#define FEMU_RE2_MAX_GROUPS 1U
#define FEMU_RE2_SMALL_STACK_CPS 4U

#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#undef memcpy
#undef memmove
#undef memset

#include "../../native/base/femu_arena.c"
#include "../../native/base/femu_utf8.c"
#include "../../native/re2/generated/FemuRe2Spec.c"
#include "../../native/re2/femu_re2.c"
#include "../../native/cel/generated/FemuCelSpec.c"

/* Pull in only the PAL-verified pure CEL header & step kernel without `<math.h>` / `<stdio.h>` */
#define C2PULSE 1
#include "../../native/cel/femu_cel.c"
#undef C2PULSE

uint8_t nondet_u8(void);
uint16_t nondet_u16(void);
uint32_t nondet_u32(void);
int64_t nondet_i64(void);
_Bool nondet_bool(void);

/* Harness 1: Linear-time Thompson/PikeVM sparse-set NFA execution & OOM-safe compilation */
void proof_re2_sparse_and_nfa(void) {
  /* 1. Symbolic sparse-set insertion (`FemuRe2Spec_re2_sparse_add`): idempotence & capacity bound */
  uint32_t dense[4] = {nondet_u32(), nondet_u32(), nondet_u32(), nondet_u32()};
  uint32_t sparse[4] = {0U, 0U, 0U, 0U};
  uint32_t cnt = nondet_u32();
  uint32_t pc = nondet_u32();
  uint32_t gen = nondet_u32();
  __CPROVER_assume(cnt <= 4U && pc < 4U);

  uint32_t c1 = FemuRe2Spec_re2_sparse_add(dense, sparse, 4U, cnt, pc, gen);
  assert(c1 >= cnt && c1 <= 4U);
  if (cnt < 4U) {
    assert(dense[pc] == gen);
    /* Second insertion of the same `pc` at the same `gen` MUST be a strict no-op */
    uint32_t c2 = FemuRe2Spec_re2_sparse_add(dense, sparse, 4U, c1, pc, gen);
    assert(c2 == c1);
  }

  /* 2. `alloc_heap_scratch` / `free_heap_scratch` 11-way OOM rollback under `--malloc-may-fail` */
  uint32_t ns = nondet_u32();
  uint32_t nslots = nondet_u32();
  __CPROVER_assume(ns >= 1U && ns <= 4U && nslots <= 2U);
  femu_re2_scratch_t heap_sc;
  if (alloc_heap_scratch(ns, nslots, &heap_sc)) {
    assert(heap_sc.cap_states == ns);
    assert(heap_sc.visited_dense != NULL && heap_sc.clist != NULL && heap_sc.nlist != NULL);
    if (nslots > 0U) {
      assert(heap_sc.cur_caps != NULL && heap_sc.next_caps != NULL);
    }
    free_heap_scratch(&heap_sc);
  } else {
    assert(heap_sc.visited_dense == NULL && heap_sc.cur_caps == NULL);
  }

  /* 3. Symbolic PikeVM full-match over `^a*b$` on stack scratch (exact oracle equivalence) */
  femu_re2_inst_t insts[4];
  memset(insts, 0, sizeof(insts));
  insts[0].op = FEMU_RE2_OP_SPLIT; insts[0].out = 1U; insts[0].out1 = 2U;
  insts[1].op = FEMU_RE2_OP_CHAR;  insts[1].cp = 'a'; insts[1].out = 0U;
  insts[2].op = FEMU_RE2_OP_CHAR;  insts[2].cp = 'b'; insts[2].out = 3U;
  insts[3].op = FEMU_RE2_OP_MATCH; insts[3].out = 3U;

  femu_re2_prog_t prog;
  memset(&prog, 0, sizeof(prog));
  prog.num_states = 4U;
  prog.start_pc = 0U;
  prog.insts = insts;

  uint32_t v_dense[4] = {0}, v_sparse[4] = {0}, clist[4] = {0}, nlist[4] = {0};
  uint32_t dfs_pc[12] = {0}, dfs_slot[12] = {0};
  uint8_t dfs_kind[12] = {0}, eps_blk[4] = {0};
  int32_t dfs_val[12] = {0};
  femu_re2_scratch_t sc;
  memset(&sc, 0, sizeof(sc));
  sc.cap_states = 4U;
  sc.visited_dense = v_dense;
  sc.visited_sparse = v_sparse;
  sc.clist = clist;
  sc.nlist = nlist;
  sc.dfs_pc = dfs_pc;
  sc.dfs_kind = dfs_kind;
  sc.dfs_slot = dfs_slot;
  sc.dfs_val = dfs_val;
  sc.eps_blocked = eps_blk;

  uint32_t slen = nondet_u32();
  __CPROVER_assume(slen <= 2U);
  uint8_t subj[2] = {nondet_u8(), nondet_u8()};
  __CPROVER_assume(subj[0] < 128U && subj[1] < 128U);

  bool expected = (slen == 1U && subj[0] == 'b') ||
                  (slen == 2U && subj[0] == 'a' && subj[1] == 'b');
  bool matched = false;
  femu_re2_err_t merr = femu_re2_is_full_match_with_scratch(
      &prog, femu_slice_from_bytes(subj, slen), &sc, &matched);
  assert(merr == FEMU_RE2_OK);
  assert(matched == expected);
}

/* Harness 2: CEL 4-valued Kleene algebra, expression budget, & 64-bit signed arithmetic guards */
void proof_cel_kleene_and_budget(void) {
  uint64_t hits = (uint64_t)nondet_i64();
  uint64_t next = femu_cel_count_hit(hits);
  assert(next >= hits && (hits == UINT64_MAX ? next == hits : next == hits + 1U));
  uint8_t a = nondet_u8();
  uint8_t b = nondet_u8();
  uint8_t c = nondet_u8();
  __CPROVER_assume(a <= 3U && b <= 3U && c <= 3U);

  /* Exact equivalence between post-short-circuit PAL combiner `femu_cel_step_kleene_binop`
   * and Pulse-extracted `FemuCelSpec` (`cel_or4` short-circuits before RHS when `a == 1U`,
   * `cel_and4` short-circuits before RHS when `a == 0U`). */
  uint8_t or_pal = femu_cel_step_kleene_binop(true, a, b);
  uint8_t or_fst = FemuCelSpec_cel_or4(a, b);
  uint8_t and_pal = femu_cel_step_kleene_binop(false, a, b);
  uint8_t and_fst = FemuCelSpec_cel_and4(a, b);
  if (a == 1U) {
    assert(or_fst == 1U);
  } else {
    assert(or_pal == or_fst);
  }
  if (a == 0U) {
    assert(and_fst == 0U);
  } else {
    assert(and_pal == and_fst);
  }

  /* HardErr (`3`) is non-absorbable when evaluated on either side of `step_kleene_binop` */
  if (a == 3U || b == 3U) {
    assert(or_pal == 3U && and_pal == 3U);
  }

  /* Over `{False=0, True=1, SoftErr=2}`, Kleene `||` and `&&` are commutative, associative, & De Morgan */
  if (a <= 2U && b <= 2U && c <= 2U) {
    assert(FemuCelSpec_cel_or4(a, b) == FemuCelSpec_cel_or4(b, a));
    assert(FemuCelSpec_cel_and4(a, b) == FemuCelSpec_cel_and4(b, a));
    assert(FemuCelSpec_cel_or4(FemuCelSpec_cel_or4(a, b), c) ==
           FemuCelSpec_cel_or4(a, FemuCelSpec_cel_or4(b, c)));
    assert(FemuCelSpec_cel_and4(FemuCelSpec_cel_and4(a, b), c) ==
           FemuCelSpec_cel_and4(a, FemuCelSpec_cel_and4(b, c)));
    assert(FemuCelSpec_cel_not4(FemuCelSpec_cel_and4(a, b)) ==
           FemuCelSpec_cel_or4(FemuCelSpec_cel_not4(a), FemuCelSpec_cel_not4(b)));
  }

  /* Signed 64-bit division, modulo, and negation UB checks at `INT64_MIN`/`-1`/`0` + symbolic range
   * (full 2^128 bit-vector proof is discharged in `verification/smt/verify_re2_cel_equiv.smt2` & PAL) */
  int64_t x = nondet_i64();
  int64_t y = nondet_i64();
  __CPROVER_assume((x == INT64_MIN || x == INT64_MAX || (x >= -8LL && x <= 8LL)) &&
                   (y == INT64_MIN || y == -1LL || y == 0LL || y == 1LL || (y >= -8LL && y <= 8LL)));
  if (femu_cel_i64_div_safe(x, y)) {
    int64_t q = x / y;
    int64_t r = x % y;
    (void)q;
    (void)r;
  }
  if (femu_cel_i64_neg_safe(x)) {
    int64_t nx = -x;
    assert(-nx == x);
  }

  /* Budget charge monotonicity & hard cap (`RULES-EXPRESSIONS-PER-REQUEST = 1000`) */
  uint32_t used = nondet_u32();
  uint32_t delta = nondet_u32();
  uint32_t out_used = 0U;
  bool ok = femu_cel_budget_charge(used, delta, 1000U, &out_used);
  if (ok) {
    assert(used <= 1000U && delta <= 1000U - used && out_used == used + delta && out_used <= 1000U);
  } else {
    assert(out_used == 1000U);
  }

  /* Method bitmask & UTF-16 asymmetric slice invariant */
  uint8_t m_id = nondet_u8();
  __CPROVER_assume(m_id <= 4U);
  assert(FemuCelSpec_cel_rule_covers_method(0x03U, m_id) == (m_id == 0U || m_id == 1U));
  assert(FemuCelSpec_cel_rule_covers_method(0x1CU, m_id) == (m_id >= 2U && m_id <= 4U));

  uint32_t sl = nondet_u32(), lo = nondet_u32(), hi = nondet_u32();
  if (FemuCelSpec_cel_valid_utf16_slice(sl, lo, hi)) {
    assert(lo < sl && hi > 0U && hi <= sl && lo <= hi);
  }
}
