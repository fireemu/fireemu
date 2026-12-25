#ifndef FEMU_FN_AWAIT_OPTIONS_H
#define FEMU_FN_AWAIT_OPTIONS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* First invalid option in the order used by await_idle_for_session. */
static inline uint32_t femu_fn_await_error(bool scope_valid, bool broker_valid, bool compact_valid)
  _ensures(return == (!scope_valid ? 1U : !broker_valid ? 2U : !compact_valid ? 3U : 0U))
{
  if (!scope_valid) return 1U;
  if (!broker_valid) return 2U;
  return compact_valid ? 0U : 3U;
}

/* An in-flight push cannot be excluded, even if another delivery is deferred. */
static inline bool femu_fn_await_push_blocks(bool all, bool in_flight, int64_t due, int64_t now)
  _ensures(return == (all || in_flight || due <= now))
{
  return all || in_flight || due <= now;
}

#define FEMU_FN_AWAIT_LIMIT 32U

static inline size_t femu_fn_await_listed(size_t count)
  _ensures(return <= 32 && return <= count)
  _ensures(return == (count < 32 ? count : 32))
{
  return count < FEMU_FN_AWAIT_LIMIT ? count : FEMU_FN_AWAIT_LIMIT;
}

/* The scheduler visits queues by name, then pending tasks before retrying tasks, each in admission order. */
static inline bool femu_fn_await_before(int32_t queue_cmp, bool retry, uint64_t seq, bool other_retry, uint64_t other_seq)
  _ensures(return == (queue_cmp < 0 || (queue_cmp == 0 && ((!retry && other_retry) ||
                         (retry == other_retry && seq < other_seq)))))
{
  if (queue_cmp != 0) return queue_cmp < 0;
  if (retry != other_retry) return !retry;
  return seq < other_seq;
}

#define FEMU_FN_AWAIT_READY 0U
#define FEMU_FN_AWAIT_HTTP 1U
#define FEMU_FN_AWAIT_RETRY 2U
#define FEMU_FN_AWAIT_SCHEDULE 3U
#define FEMU_FN_AWAIT_CONCURRENCY 4U
#define FEMU_FN_AWAIT_RATE 5U

/* Pending tasks report a future schedule before queue saturation and rate limits. */
static inline uint32_t femu_fn_await_reason(bool active, bool backoff, bool scheduled, bool saturated, bool limited)
  _ensures(return <= 5U)
  _ensures(return == (active ? 1U : backoff ? 2U : scheduled ? 3U : saturated ? 4U : limited ? 5U : 0U))
{
  if (active) return FEMU_FN_AWAIT_HTTP;
  if (backoff) return FEMU_FN_AWAIT_RETRY;
  if (scheduled) return FEMU_FN_AWAIT_SCHEDULE;
  if (saturated) return FEMU_FN_AWAIT_CONCURRENCY;
  return limited ? FEMU_FN_AWAIT_RATE : FEMU_FN_AWAIT_READY;
}

static inline size_t femu_fn_await_excluded(bool all, size_t future)
  _ensures(return == (all ? 0 : future))
{
  return all ? 0U : future;
}

#ifndef C2PULSE
#include "femu_json.h"

typedef struct {
  bool all;
  bool broker;
  bool compact;
} femu_fn_await_options_t;

static inline uint32_t femu_fn_await_decode(const femu_json_val_t *scope, const femu_json_val_t *broker,
                                           const femu_json_val_t *compact, femu_fn_await_options_t *options) {
  bool text = scope != NULL && scope->kind == FEMU_JSON_STRING;
  bool all = scope == NULL || (text && femu_slice_eq(scope->u.str_val, femu_slice_from_cstr("all")));
  bool runnable = text && femu_slice_eq(scope->u.str_val, femu_slice_from_cstr("runnable"));
  uint32_t err = femu_fn_await_error(all || runnable, broker == NULL || broker->kind == FEMU_JSON_BOOL,
                                    compact == NULL || compact->kind == FEMU_JSON_BOOL);
  if (err == 0U) {
    options->all = all;
    options->broker = broker != NULL && broker->u.bool_val;
    options->compact = compact != NULL && compact->u.bool_val;
  }
  return err;
}
#endif

#endif
