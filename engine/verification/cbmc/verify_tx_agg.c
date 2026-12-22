#include <assert.h>
#include <stdbool.h>
#include <stdint.h>

#include "FemuTxAggSpec.c"
#include "femu_tx_pal.h"

int64_t nondet_i64(void);
uint64_t nondet_u64(void);
uint8_t nondet_u8(void);
bool nondet_bool(void);

void proof_tx_agg_and_pal_kernels(void) {
  /* 1. Big-endian 64-bit token field pack/unpack exact roundtrip */
  uint64_t v = nondet_u64();
  uint8_t buf[8];
  femu_tx_pack_u64_be(buf, v);
  uint64_t u = femu_tx_unpack_u64_be(buf);
  assert(u == v);

  /* 2. Saturating `increment` vs checked `SUM` addition invariants across all 64-bit pairs */
  int64_t a = nondet_i64();
  int64_t b = nondet_i64();
  int64_t sat = FemuTxAggSpec_tx_i64_saturating_add(a, b);
  int64_t chk = 0LL;
  bool fits = FemuTxAggSpec_tx_i64_checked_add(a, b, &chk);
  if (fits) {
    assert(sat == chk);
  } else {
    assert(chk == 0LL);
    assert(sat == INT64_MAX || sat == INT64_MIN);
  }

  /* 3. `maximum` / `minimum` tie preservation: `cmp_tag == 1` (`Equal`) NEVER replaces stored value */
  bool is_max = nondet_bool();
  uint8_t cmp_tag = nondet_u8();
  __CPROVER_assume(cmp_tag <= 2U);
  bool take = FemuTxAggSpec_tx_extremum_take_operand(is_max, cmp_tag);
  if (cmp_tag == 1U) {
    assert(!take);
  } else if (is_max) {
    assert(take == (cmp_tag == 0U));
  } else {
    assert(take == (cmp_tag == 2U));
  }

  /* 4. `COUNT(up_to)` clamping, `FindNearest.limit` bounds, `Write` stream token window, & TTL */
  uint64_t matched = nondet_u64();
  __CPROVER_assume(matched <= (uint64_t)INT64_MAX);
  bool has_up_to = nondet_bool();
  int64_t up_to = nondet_i64();
  bool is_count = nondet_bool();
  assert(femu_agg_is_zero_count(is_count, has_up_to, up_to) == (is_count && has_up_to && up_to == 0));
  __CPROVER_assume(!has_up_to || up_to >= 0LL);
  int64_t clamped = femu_agg_clamp_up_to(matched, has_up_to, up_to);
  assert(clamped == (has_up_to && up_to < (int64_t)matched ? up_to : (int64_t)matched));
  if (femu_agg_is_zero_count(is_count, has_up_to, up_to)) {
    assert(clamped == 0LL);
  }
  assert(clamped >= 0LL && (uint64_t)clamped <= matched);
  if (has_up_to) {
    assert(clamped <= up_to);
  }

  int64_t fn_lim = nondet_i64();
  assert(femu_find_nearest_valid_limit(fn_lim) == (fn_lim >= 1LL && fn_lim <= 1000LL));

  uint64_t ack = nondet_u64();
  uint64_t issued = nondet_u64();
  uint64_t got = nondet_u64();
  assert(FemuTxAggSpec_tx_write_seq_valid(ack, issued, got) ==
         (ack >= 1ULL && got >= ack && got <= issued));

  int64_t now_s = nondet_i64();
  int64_t dl_s = nondet_i64();
  assert(FemuTxAggSpec_tx_is_expired(now_s, dl_s) == (now_s >= dl_s));

  uint64_t tinc = nondet_u64();
  uint64_t linc = nondet_u64();
  assert(femu_tx_incarnation_matches(tinc, linc) == (linc >= 1ULL && tinc == linc));
}
