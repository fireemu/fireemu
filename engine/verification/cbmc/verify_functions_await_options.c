#include <assert.h>
#include "femu_fn_await_options.h"

bool nondet_bool(void);
uint32_t nondet_u32(void);
uint64_t nondet_u64(void);
int32_t nondet_i32(void);
int64_t nondet_i64(void);
size_t nondet_size(void);

void proof_functions_await_options(void) {
  const uint32_t kind = nondet_u32();
  __CPROVER_assume(kind <= 4U);
  const bool present_b = nondet_bool(), present_c = nondet_bool();
  const bool flag_b = nondet_bool(), flag_c = nondet_bool();
  const bool valid_b = nondet_bool(), valid_c = nondet_bool();
  const femu_json_val_t scope = {.kind = kind == 4U ? FEMU_JSON_NULL : FEMU_JSON_STRING,
      .u.str_val = femu_slice_from_cstr((kind == 1U || kind == 4U) ? "all" : kind == 2U ? "runnable" : "other")};
  const femu_json_val_t broker = {.kind = valid_b ? FEMU_JSON_BOOL : FEMU_JSON_NULL, .u.bool_val = flag_b};
  const femu_json_val_t compact = {.kind = valid_c ? FEMU_JSON_BOOL : FEMU_JSON_STRING, .u.bool_val = flag_c};
  const femu_fn_await_options_t original = {nondet_bool(), nondet_bool(), nondet_bool()};
  femu_fn_await_options_t opts = original;
  const uint32_t err = femu_fn_await_decode(kind ? &scope : NULL, present_b ? &broker : NULL,
                                           present_c ? &compact : NULL, &opts);
  assert((err == 1U) == (kind > 2U));
  assert((err == 2U) == (kind <= 2U && present_b && !valid_b));
  assert((err == 3U) == (kind <= 2U && (!present_b || valid_b) && present_c && !valid_c));
  assert((err == 0U) == (kind <= 2U && (!present_b || valid_b) && (!present_c || valid_c)));
  if (err == 0U) {
    assert(opts.all == (kind != 2U));
    assert(opts.broker == (present_b && flag_b));
    assert(opts.compact == (present_c && flag_c));
  } else {
    assert(opts.all == original.all && opts.broker == original.broker && opts.compact == original.compact);
  }

  const bool all = nondet_bool(), leased = nondet_bool();
  const int64_t due = nondet_i64(), now = nondet_i64();
  assert(femu_fn_await_push_blocks(all, leased, due, now) == (leased || all || now >= due));
  const size_t total = nondet_size();
  const size_t listed = femu_fn_await_listed(total);
  assert(listed <= 32U && listed <= total && (listed == 32U || listed == total));
  assert(total - listed == (total > 32U ? total - 32U : 0U));

  const bool active = nondet_bool(), backoff = nondet_bool(), scheduled = nondet_bool();
  const bool saturated = nondet_bool(), limited = nondet_bool();
  const uint32_t reason = femu_fn_await_reason(active, backoff, scheduled, saturated, limited);
  assert((reason == FEMU_FN_AWAIT_HTTP) == active);
  assert((reason == FEMU_FN_AWAIT_RETRY) == (!active && backoff));
  assert((reason == FEMU_FN_AWAIT_SCHEDULE) == (!active && !backoff && scheduled));
  assert((reason == FEMU_FN_AWAIT_CONCURRENCY) == (!active && !backoff && !scheduled && saturated));
  assert((reason == FEMU_FN_AWAIT_RATE) == (!active && !backoff && !scheduled && !saturated && limited));
  assert((reason == FEMU_FN_AWAIT_READY) == (!active && !backoff && !scheduled && !saturated && !limited));
  assert(reason <= FEMU_FN_AWAIT_RATE);
  assert(femu_fn_await_excluded(all, total) == (all ? 0U : total));

  const int32_t queue = nondet_i32();
  const bool retry = nondet_bool(), other_retry = nondet_bool();
  const uint64_t seq = nondet_u64(), other_seq = nondet_u64();
  assert(femu_fn_await_before(queue, retry, seq, other_retry, other_seq) ==
         (queue < 0 || (queue == 0 && ((!retry && other_retry) || (retry == other_retry && seq < other_seq)))));
}
