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

#define FEMU_FN_VIEW_LOGS_AT(t, n) (n == 5 && t[0] == 47 && t[1] == 108 && t[2] == 111 && t[3] == 103 && t[4] == 115)
#define FEMU_FN_VIEW_HISTORY_AT(t, n) (n == 8 && t[0] == 47 && t[1] == 104 && t[2] == 105 && t[3] == 115 && \
  t[4] == 116 && t[5] == 111 && t[6] == 114 && t[7] == 121)

/* The control view a path suffix names: the status for none, `/logs`, `/history`, or missing for anything else. */
static inline uint8_t femu_fn_control_view(_array const uint8_t *tail, size_t len)
  _requires(len <= tail._length)
  _ensures(return == (len == 0 ? 1 : (FEMU_FN_VIEW_LOGS_AT(tail, len) ? 2 : (FEMU_FN_VIEW_HISTORY_AT(tail, len) ? 3 : 0))))
{
  if (len == 0U) return FEMU_FN_VIEW_STATUS;
  if (len == 5U) {
    if (tail[0] == 47U && tail[1] == 108U && tail[2] == 111U && tail[3] == 103U && tail[4] == 115U) return FEMU_FN_VIEW_LOGS;
    return FEMU_FN_VIEW_MISSING;
  }
  if (len != 8U) return FEMU_FN_VIEW_MISSING;
  if (tail[0] != 47U || tail[1] != 104U || tail[2] != 105U || tail[3] != 115U) return FEMU_FN_VIEW_MISSING;
  if (tail[4] != 116U || tail[5] != 111U || tail[6] != 114U || tail[7] != 121U) return FEMU_FN_VIEW_MISSING;
  return FEMU_FN_VIEW_HISTORY;
}

#endif
