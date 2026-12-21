#ifndef FEMU_RTDB_RULES_OUTPUT_SCAN_H
#define FEMU_RTDB_RULES_OUTPUT_SCAN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The report cap is optional. Check the mathematical sum, including at the exact limit. */
static inline bool femu_rtdb_report_fits(size_t used, size_t extra, size_t limit)
  _ensures(return == (limit == 0 || (_specint)used + (_specint)extra <= limit))
{
  return limit == 0U || (extra <= limit && used <= limit - extra);
}

/* The report stores UTF-8 text and an end position even for an empty rule. */
static inline size_t femu_rtdb_report_utf8_cap(size_t points, size_t limit)
  _ensures((return == 0) == (4 * (_specint)points + 1 > limit))
  _ensures(return != 0 ==> (return <= limit && (_specint)return == 4 * (_specint)points + 1))
{
  if (limit == 0U || points > (limit - 1U) / 4U) return 0U;
  return points * 4U + 1U;
}

#define FEMU_RTDB_REPORT_RAW(b, ascii) ((b) >= 32 && (b) != 34 && (b) != 92 && (!(ascii) || (b) < 127))

/* A maximal run copied verbatim. The tree dump additionally escapes DEL and every byte outside ASCII. */
static inline size_t femu_rtdb_report_raw_end(_array const uint8_t *s, size_t len, size_t start, bool ascii)
  _requires(s._length == len && start <= len)
  _ensures(start <= return && return <= len)
  _ensures(return < len ==> !FEMU_RTDB_REPORT_RAW(s[return], ascii))
  _ensures(_forall(size_t j, (start <= j && j < return) ==> FEMU_RTDB_REPORT_RAW(s[j], ascii)))
{
  size_t i = start;
  while (i < len)
    _invariant(start <= i && i <= len && s._length == len)
    _invariant(_forall(size_t j, (start <= j && j < i) ==> FEMU_RTDB_REPORT_RAW(s[j], ascii)))
    _decreases(len - i)
  {
    uint8_t b = s[i];
    if (b < 32U || b == 34U || b == 92U || (ascii && b >= 127U)) return i;
    i++;
  }
  return i;
}

#define FEMU_RTDB_REPORT_CODE(b) ((b) == 8 ? 98 : (b) == 12 ? 102 : (b) == 10 ? 110 : (b) == 13 ? 114 : (b) == 9 ? 116 : (b) == 34 || (b) == 92 ? (b) : 117)
#define FEMU_RTDB_REPORT_HEX(n) ((n) < 10 ? 48 + (n) : 87 + (n))

/* The one-letter JSON escapes, or 'u' for a Unicode escape. */
static inline uint8_t femu_rtdb_report_code(uint8_t byte)
  _ensures(return == FEMU_RTDB_REPORT_CODE(byte))
{
  switch (byte) {
    case 8: return 98U;
    case 9: return 116U;
    case 10: return 110U;
    case 12: return 102U;
    case 13: return 114U;
    case 34:
    case 92: return byte;
    default: return 117U;
  }
}

static inline uint8_t femu_rtdb_report_hex(uint8_t digit)
  _requires(digit <= 15)
  _ensures(return == FEMU_RTDB_REPORT_HEX(digit))
{
  return (uint8_t)(digit < 10U ? 48U + digit : 87U + digit);
}

/* Encode the byte following a raw run. A short escape leaves the four unused bytes unchanged. */
static inline size_t femu_rtdb_report_escape(uint8_t byte, _array uint8_t *out)
  _requires(out._length == 6)
  _ensures(out._length == 6 && out[0] == 92 && out[1] == FEMU_RTDB_REPORT_CODE(byte))
  _ensures(return == (FEMU_RTDB_REPORT_CODE(byte) == 117 ? 6 : 2))
  _ensures(return == 2 ==> _forall(size_t j, (2 <= j && j < 6) ==> out[j] == _old(out[j])))
  _ensures(return == 6 ==> (out[2] == 48 && out[3] == 48 && out[4] == FEMU_RTDB_REPORT_HEX(byte / 16) && out[5] == FEMU_RTDB_REPORT_HEX(byte % 16)))
{
  uint8_t code = femu_rtdb_report_code(byte);
  out[0] = 92U;
  out[1] = code;
  if (code != 117U) return 2U;
  out[2] = 48U;
  out[3] = 48U;
  out[4] = femu_rtdb_report_hex((uint8_t)(byte / 16U));
  out[5] = femu_rtdb_report_hex((uint8_t)(byte % 16U));
  return 6U;
}

/* A diagnostic interval must have a first and a last code point. The end offset itself may be the sentinel. */
static inline bool femu_rtdb_report_span(uint32_t start, uint32_t end, size_t points)
  _ensures(return == (start < end && (_specint)end <= (_specint)points))
{
  return start < end && end <= points;
}

/* Each operand after the first pair adds an inner node to a flattened left-associative expression. */
static inline uint32_t femu_rtdb_report_nested(bool chain, uint32_t count)
  _ensures(return == (chain && count > 2 ? count - 2 : 0))
{
  if (!chain || count < 3U) return 0U;
  return count - 2U;
}

/* The first operand has no prefix result. The last operand's result belongs to the outer node. */
static inline bool femu_rtdb_report_prefix(bool chain, uint32_t child, uint32_t first, uint32_t last)
  _ensures(return == (chain && child != first && child != last))
{
  return chain && child != first && child != last;
}

/* Keep the actual bytes produced by vsnprintf, excluding the terminator and any truncated suffix. */
static inline size_t femu_rtdb_rules_printed(int n, size_t cap)
  _requires(cap > 0)
  _ensures((_specint)return == (n <= 0 ? 0 : (_specint)n < (_specint)cap ? (_specint)n : (_specint)cap - 1))
{
  if (n <= 0) return 0U;
  if ((uint32_t)n >= cap) return cap - 1U;
  return (size_t)n;
}

#endif
