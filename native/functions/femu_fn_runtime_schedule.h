#ifndef FEMU_FN_RUNTIME_SCHEDULE_H
#define FEMU_FN_RUNTIME_SCHEDULE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

#define FEMU_FN_RT_NS_PAIR(hi, lo) ((_specint)hi * 18446744073709551616 + (_specint)lo)

/* A strictly positive delay until a token becomes available, including a borrow across the two words. */
static inline bool femu_fn_rt_token_delay(uint64_t period_hi, uint64_t period_lo, uint64_t budget_hi, uint64_t budget_lo,
                                          _out uint64_t *hi, _out uint64_t *lo)
  _ensures(return == (FEMU_FN_RT_NS_PAIR(period_hi, period_lo) > FEMU_FN_RT_NS_PAIR(budget_hi, budget_lo)))
  _ensures(return ==> FEMU_FN_RT_NS_PAIR(*hi, *lo) ==
                       FEMU_FN_RT_NS_PAIR(period_hi, period_lo) - FEMU_FN_RT_NS_PAIR(budget_hi, budget_lo))
  _ensures(!return ==> (*hi == 0 && *lo == 0))
{
  *hi = 0U;
  *lo = 0U;
  if (period_hi < budget_hi || (period_hi == budget_hi && period_lo <= budget_lo)) return false;
  if (period_lo < budget_lo) {
    *hi = period_hi - budget_hi - 1U;
    *lo = UINT64_MAX - budget_lo + period_lo + 1U;
  } else {
    *hi = period_hi - budget_hi;
    *lo = period_lo - budget_lo;
  }
  return true;
}

#define FEMU_FN_RT_DELAY(strict, ph, pl, bh, bl) ((strict) ? FEMU_FN_RT_NS_PAIR(ph, pl) - FEMU_FN_RT_NS_PAIR(bh, bl) : 1000000000)

/* The emulator adds one second. Strict mode uses the remaining token delay. Zero denotes no future wakeup or an unrepresentable deadline. */
static inline bool rt_await_refill(uint64_t last_hi, uint64_t last_lo, uint64_t period_hi, uint64_t period_lo,
                                   uint64_t budget_hi, uint64_t budget_lo, bool strict, _out uint64_t *hi, _out uint64_t *lo)
  _ensures(return == (FEMU_FN_RT_DELAY(strict, period_hi, period_lo, budget_hi, budget_lo) > 0 &&
                      FEMU_FN_RT_NS_PAIR(last_hi, last_lo) + FEMU_FN_RT_DELAY(strict, period_hi, period_lo, budget_hi, budget_lo)
                      < 340282366920938463463374607431768211456))
  _ensures(return ==> FEMU_FN_RT_NS_PAIR(*hi, *lo) ==
                       FEMU_FN_RT_NS_PAIR(last_hi, last_lo) + FEMU_FN_RT_DELAY(strict, period_hi, period_lo, budget_hi, budget_lo))
  _ensures(!return ==> (*hi == 0 && *lo == 0))
{
  *hi = 0U;
  *lo = 0U;
  uint64_t dh = 0U, dl = 1000000000U;
  if (strict) {
    if (!femu_fn_rt_token_delay(period_hi, period_lo, budget_hi, budget_lo, &dh, &dl)) return false;
  }
  if (dh > UINT64_MAX - last_hi) return false;
  uint64_t top = last_hi + dh;
  if (dl > UINT64_MAX - last_lo) {
    if (top == UINT64_MAX) return false;
    *hi = top + 1U;
    *lo = dl - (UINT64_MAX - last_lo) - 1U;
  } else {
    *hi = top;
    *lo = last_lo + dl;
  }
  return true;
}

/* Every successor lookup narrows the search interval. A miss retains the last occurrence already found. */
static inline void femu_fn_rt_window_step(bool found, int64_t next, int64_t probe, int64_t *left, int64_t *right, int64_t *latest)
  _requires(*left < probe && probe < *right)
  _ensures(*left == (found && next <= _old(*right) ? probe : _old(*left)))
  _ensures(*right == (found && next <= _old(*right) ? _old(*right) : probe))
  _ensures(*latest == (found && next <= _old(*right) ? next : _old(*latest)))
  _ensures(*left < *right && (_specint)*right - (_specint)*left < (_specint)_old(*right) - (_specint)_old(*left))
{
  if (found && next <= *right) {
    *latest = next;
    *left = probe;
  } else {
    *right = probe;
  }
}

/* Only forward catch-up sweeps with explicit limits or a common merge need to sample retained records. */
static inline uint32_t femu_fn_rt_sweep_budget(uint32_t configured, uint32_t fallback, bool forward, uint32_t catch_up,
                                               bool ordered, _out bool *measure)
  _requires(fallback > 0)
  _ensures(return > 0 && return == (configured == 0 ? fallback : configured))
  _ensures(*measure == (forward && catch_up == 0 && (configured != 0 || ordered)))
{
  *measure = forward && catch_up == 0U && (configured != 0U || ordered);
  return configured == 0U ? fallback : configured;
}

/* A new job or a backwards clock movement sets the cursor without emitting an occurrence. */
static inline bool femu_fn_rt_open_cursor(bool forward, int64_t now, bool *initialized, int64_t *cursor)
  _ensures(*initialized && *cursor == (forward && _old(*initialized) ? _old(*cursor) : now))
  _ensures(return == (forward && _old(*initialized) && now > _old(*cursor)))
  _ensures(return ==> *cursor < now)
{
  if (!*initialized || !forward) {
    *initialized = true;
    *cursor = now;
    return false;
  }
  return now > *cursor;
}

/* Pay for one admitted occurrence. Keep the next head even when this consumes the last slot, so a later job cannot pass it. */
static inline bool femu_fn_rt_commit_occurrence(int64_t at, bool found, int64_t next, int64_t now, uint32_t *remaining,
                                                 _out int64_t *cursor)
  _requires(*remaining > 0)
  _ensures(*remaining + 1 == _old(*remaining))
  _ensures(return == (found && next <= now))
  _ensures(*cursor == (return ? at : now))
{
  *remaining -= 1U;
  if (found && next <= now) {
    *cursor = at;
    return true;
  }
  *cursor = now;
  return false;
}

/* Optional preallocation never wraps a sum of two borrowed fields and a fixed envelope. Zero defers allocation to the first append. */
static inline size_t femu_fn_rt_allocation_hint(size_t first, size_t second, size_t pad, size_t limit)
  _ensures(return <= limit)
  _ensures((_specint)first + (_specint)second + (_specint)pad <= (_specint)limit ==>
           (_specint)return == (_specint)first + (_specint)second + (_specint)pad)
  _ensures((_specint)first + (_specint)second + (_specint)pad > (_specint)limit ==> return == 0)
{
  if (first > limit || second > limit - first || pad > limit - first - second) return 0U;
  return first + second + pad;
}

/* A suspended wait retains the project array and a publish request reserves a slot for each message. */
static inline bool femu_fn_rt_array_size(uint64_t count, uint64_t width, uint64_t limit, _out uint64_t *bytes)
  _ensures(return == ((_specint)count * (_specint)width <= (_specint)limit))
  _ensures(return ==> (*bytes <= limit && (_specint)*bytes == (_specint)count * (_specint)width))
  _ensures(!return ==> *bytes == 0)
{
  *bytes = 0U;
  if (width == 0U) return true;
  if (count > limit / width) return false;
  *bytes = count * width;
  return true;
}

/* A GET passes the suffix to the view resolver. A manual run requires the leading slash and passes the bytes after it. */
static inline uint32_t femu_fn_rt_control_path(_array const uint8_t *path, size_t n, size_t prefix, bool matched, bool get,
                                               bool post, _out size_t *offset, _out size_t *len)
  _requires(n <= path._length)
  _ensures(return == (!matched || prefix > n ? 0 : (get ? 1 : (post && prefix < n && path[prefix] == 47 ? 2 : 0))))
  _ensures(return == 0 ==> (*offset == 0 && *len == 0))
  _ensures(return != 0 ==> (*offset == (return == 1 ? prefix : prefix + 1) && *offset <= n && *len == n - *offset))
{
  *offset = 0U;
  *len = 0U;
  if (!matched || prefix > n) return 0U;
  if (get) {
    *offset = prefix;
    *len = n - prefix;
    return 1U;
  }
  if (!post || prefix == n || path[prefix] != 47U) return 0U;
  *offset = prefix + 1U;
  *len = n - *offset;
  return 2U;
}

/* A broker message ID must fit with its terminating NUL. Leave the destination untouched on failure. */
static inline bool femu_fn_rt_message_id(_array const uint8_t *src, size_t n, _array uint8_t *dst, size_t cap)
  _requires(n <= src._length && cap <= dst._length)
  _ensures(return == (n < cap))
  _ensures(dst._length == _old(dst._length))
  _ensures(return ==> (dst[n] == 0 && _forall(size_t j, j < n ==> dst[j] == src[j])))
  _ensures(_forall(size_t j, (j < cap && (!return || n < j)) ==> dst[j] == _old(dst[j])))
{
  if (n >= cap) return false;
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n < cap && n <= src._length && cap <= dst._length && dst._length == _old(dst._length))
    _invariant(_forall(size_t j, j < i ==> dst[j] == src[j]))
    _invariant(_forall(size_t j, (i <= j && j < cap) ==> dst[j] == _old(dst[j])))
    _decreases(n - i)
  {
    dst[i] = src[i];
    i++;
  }
  dst[n] = 0U;
  return true;
}

#endif
