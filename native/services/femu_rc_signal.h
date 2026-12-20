#ifndef FEMU_RC_SIGNAL_H
#define FEMU_RC_SIGNAL_H

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include "pal.h"
#include "femu_cli_only.h"

#define FEMU_RC_WS1(a) (((a) >= 9 && (a) <= 13) || (a) == 32)
#define FEMU_RC_WS2(a, b) ((a) == 194 && ((b) == 133 || (b) == 160))
#define FEMU_RC_WS3(a, b, c) (((a) == 225 && (b) == 154 && (c) == 128) || ((a) == 226 && (b) == 128 && (((c) >= 128 && (c) <= 138) || (c) == 168 || (c) == 169 || (c) == 175)) || ((a) == 226 && (b) == 129 && (c) == 159) || ((a) == 227 && (b) == 128 && (c) == 128))
#define FEMU_RC_SPACE_AT(s, n, i) (FEMU_RC_WS1(s[i]) || (n - i >= 2 && FEMU_RC_WS2(s[i], s[i + 1])) || (n - i >= 3 && FEMU_RC_WS3(s[i], s[i + 1], s[i + 2])))

#define FEMU_RC_SPACE_BYTE(s, lo, hi, j) (FEMU_RC_SPACE_AT(s, hi, j) || \
    (j > lo && FEMU_RC_WS2(s[j - 1], s[j])) || \
    (j > lo && hi - j >= 2 && FEMU_RC_WS3(s[j - 1], s[j], s[j + 1])) || \
    (j - lo >= 2 && FEMU_RC_WS3(s[j - 2], s[j - 1], s[j])))
#define FEMU_RC_SPACE_BEFORE(s, lo, hi) ((hi > lo && FEMU_RC_WS1(s[hi - 1])) || \
    (hi - lo >= 2 && FEMU_RC_WS2(s[hi - 2], s[hi - 1])) || \
    (hi - lo >= 3 && FEMU_RC_WS3(s[hi - 3], s[hi - 2], s[hi - 1])))

/* A truncated prefix never counts as Unicode White_Space. */
static inline size_t femu_rc_signal_space(_array const uint8_t *s, size_t len, size_t at)
  _requires(at < len && len <= s._length)
  _ensures(return <= 3 && return <= len - at)
  _ensures((return == 1) == FEMU_RC_WS1(s[at]))
  _ensures((return == 2) == (len - at >= 2 && FEMU_RC_WS2(s[at], s[at + 1])))
  _ensures((return == 3) == (len - at >= 3 && FEMU_RC_WS3(s[at], s[at + 1], s[at + 2])))
  _ensures((return > 0) == FEMU_RC_SPACE_AT(s, len, at))
{
  uint8_t b = len - at >= 2U ? s[at + 1U] : 0U;
  uint8_t c = len - at >= 3U ? s[at + 2U] : 0U;
  return (size_t)femu_only_space_width(s[at], b, c);
}

/* Stop at the first byte that does not start another complete whitespace character. */
static inline size_t femu_rc_trim_start(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return <= len)
  _ensures(return < len ==> !FEMU_RC_SPACE_AT(s, len, return))
  _ensures(_forall(size_t j, j < return ==> FEMU_RC_SPACE_BYTE(s, 0, return, j)))
{
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length)
    _invariant(_forall(size_t j, j < i ==> FEMU_RC_SPACE_BYTE(s, 0, i, j)))
    _decreases(len - i)
  {
    size_t n = femu_rc_signal_space(s, len, i);
    if (n == 0U) return i;
    i += n;
  }
  return len;
}

/* A complete White_Space suffix occupies at most three bytes per character. Never discard a lone continuation byte. */
static inline size_t femu_rc_trim_end(_array const uint8_t *s, size_t start, size_t len)
  _requires(start <= len && len <= s._length)
  _ensures(start <= return && return <= len)
  _ensures(!FEMU_RC_SPACE_BEFORE(s, start, return))
  _ensures(_forall(size_t j, (return <= j && j < len) ==> FEMU_RC_SPACE_BYTE(s, return, len, j)))
{
  size_t i = len;
  while (i > start)
    _invariant(start <= i && i <= len && len <= s._length)
    _invariant(_forall(size_t j, (i <= j && j < len) ==> FEMU_RC_SPACE_BYTE(s, i, len, j)))
    _decreases(i - start)
  {
    uint8_t last = s[i - 1U];
    if (FEMU_RC_WS1(last)) i--;
    else if (i - start >= 2U && FEMU_RC_WS2(s[i - 2U], last)) i -= 2U;
    else if (i - start >= 3U && FEMU_RC_WS3(s[i - 3U], s[i - 2U], last)) i -= 3U;
    else return i;
  }
  return i;
}

/* Prefer a two-byte operator. Bare '!' and '=' are never comparisons. */
enum { RC_LE, RC_GE, RC_EQ, RC_NE, RC_LT, RC_GT, RC_NO_OPERATOR };
static inline uint32_t femu_rc_operator(uint8_t first, uint8_t second, _out size_t *bytes)
  _ensures(return == (first == 60 ? (second == 61 ? 0 : 4) : first == 62 ? (second == 61 ? 1 : 5) :
                      second != 61 ? 6 : first == 61 ? 2 : first == 33 ? 3 : 6))
  _ensures(*bytes == (return < 4 ? 2 : return < 6 ? 1 : 0))
{
  if (second == 61U) {
    *bytes = 2U;
    if (first == 60U) return 0U;
    if (first == 62U) return 1U;
    if (first == 61U) return 2U;
    if (first == 33U) return 3U;
  }
  *bytes = 1U;
  if (first == 60U) return 4U;
  if (first == 62U) return 5U;
  *bytes = 0U;
  return 6U;
}

/* The signal conversion accepts finite numbers only, so a three-way order is sufficient. */
static inline bool femu_rc_compare(uint32_t op, int order)
  _ensures(return == (op == 0 ? order <= 0 : op == 1 ? order >= 0 : op == 2 ? order == 0 : op == 3 ? order != 0 :
                     op == 4 ? order < 0 : op == 5 && order > 0))
{
  if (op == 0U) return order <= 0;
  if (op == 1U) return order >= 0;
  if (op == 2U) return order == 0;
  if (op == 3U) return order != 0;
  if (op == 4U) return order < 0;
  return op == 5U && order > 0;
}

enum { RC_SIGNAL_REJECT, RC_SIGNAL_TEXT, RC_SIGNAL_JSON };
static inline uint32_t femu_rc_signal_action(uint32_t kind)
  _ensures(return == (kind == 0 || kind == 5 || kind == 6 || kind == 8 ? 0 : kind == 4 ? 1 : 2))
{
  if (kind == 0U || kind == 5U || kind == 6U || kind == 8U) return 0U;
  return kind == 4U ? 1U : 2U;
}

#endif
