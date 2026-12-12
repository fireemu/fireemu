#ifndef FEMU_FUNCTIONS_CONTROL_VIEW_H
#define FEMU_FUNCTIONS_CONTROL_VIEW_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

#define FEMU_FN_VIEW_MISSING 0U
#define FEMU_FN_VIEW_STATUS  1U
#define FEMU_FN_VIEW_LOGS    2U
#define FEMU_FN_VIEW_HISTORY 3U

/* Match the full suffix before any percent decoding or custom-method parsing. */
static inline bool femu_fn_control_matches(_array const uint8_t *tail, size_t len,
                                           _array const uint8_t *literal, size_t expected)
  _requires(len <= tail._length && expected <= literal._length)
  _ensures(return == (len == expected && _forall(size_t k, k < len ==> tail[k] == literal[k])))
{
  if (len != expected) return false;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len == expected && len <= tail._length && expected <= literal._length)
    _invariant(_forall(size_t k, k < i ==> tail[k] == literal[k]))
    _decreases(len - i)
  {
    if (tail[i] != literal[i]) return false;
    size_t next = i + 1U;
    _assert(next > i);
    i = next;
  }
  return true;
}

#ifndef C2PULSE
static inline uint8_t femu_fn_control_view(const uint8_t *tail, size_t len) {
  static const uint8_t logs[] = "/logs";
  static const uint8_t history[] = "/history";
  if (len == 0U) return FEMU_FN_VIEW_STATUS;
  if (femu_fn_control_matches(tail, len, logs, sizeof(logs) - 1U)) return FEMU_FN_VIEW_LOGS;
  if (femu_fn_control_matches(tail, len, history, sizeof(history) - 1U)) return FEMU_FN_VIEW_HISTORY;
  return FEMU_FN_VIEW_MISSING;
}
#endif

#endif
