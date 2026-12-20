#ifndef FEMU_UI_SPANS_H
#define FEMU_UI_SPANS_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "pal.h"

/* Reserve a sentinel entry as well as the discovered slices. */
static inline uint64_t femu_ui_name_slots(uint64_t count, uint64_t width, uint64_t limit)
  _requires(width > 0)
  _ensures((return == 0) == (count >= limit / width))
  _ensures(return != 0 ==> (return == count + 1 && return <= limit / width))
{
  uint64_t slots = limit / width;
  if (count >= slots) return 0U;
  return count + 1U;
}

/* Never include a truncated snprintf result or its NUL in the response length. */
static inline uint64_t femu_ui_alert_size(uint64_t prefix, uint64_t cap, int written)
  _requires(prefix > 0 && prefix < cap)
  _ensures((return == 0) == (written < 0 || written >= cap - prefix))
  _ensures(return != 0 ==> (return == prefix + written && return < cap))
{
  if (written < 0) return 0U;
  if ((uint64_t)written >= cap - prefix) return 0U;
  return prefix + (uint64_t)written;
}

/* The two action suffixes have different lengths. Reject overlapping prefix and suffix spans. */
static inline uint64_t femu_ui_action_size(uint64_t n, bool enqueue, _out uint64_t *start)
  _requires(n >= 10)
  _ensures(*start == (n < (enqueue ? 18 : 17) ? 0 : 10))
  _ensures(*start == 0 ==> return == 0)
  _ensures(*start == 10 ==> (return == n - (enqueue ? 18 : 17) && return <= n - *start))
{
  *start = 0U;
  uint64_t suffix = enqueue ? 8U : 7U;
  if (n - 10U < suffix) return 0U;
  *start = 10U;
  return n - 10U - suffix;
}

/* Keep the subsecond part truncated to milliseconds. Saturate only beyond the clock representation. */
static inline uint64_t femu_ui_milliseconds(uint64_t sec, uint64_t ns)
  _requires(ns < 1000000000)
  _ensures(return == ((_specint)sec * 1000 + ns / 1000000 > 18446744073709551615 ? 18446744073709551615 : (_specint)sec * 1000 + ns / 1000000))
{
  uint64_t ms = ns / 1000000U;
  if (sec > (18446744073709551615ULL - ms) / 1000U) return 18446744073709551615ULL;
  return sec * 1000U + ms;
}

/* Consuming six bits produces either one byte or none. */
static inline uint32_t femu_ui_residual_bits(uint32_t bits, _out bool *emit)
  _requires(bits < 8)
  _ensures(*emit == (bits + 6 >= 8))
  _ensures(return < 8 && return == (bits + 6) % 8)
{
  uint32_t total = bits + 6U;
  *emit = total >= 8U;
  return total >= 8U ? total - 8U : total;
}

/* Unknown parameter names are compacted into the already consumed query prefix. */
static inline uint64_t femu_ui_compact_end(uint64_t used, uint64_t key, uint64_t cap)
  _requires(used <= cap)
  _ensures((return == 0) == (key >= cap - used))
  _ensures(return != 0 ==> (return == used + key + 1 && return <= cap))
{
  if (key >= cap - used) return 0U;
  return used + key + 1U;
}
#endif
