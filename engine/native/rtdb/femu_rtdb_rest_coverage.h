#ifndef FEMU_RTDB_REST_COVERAGE_H
#define FEMU_RTDB_REST_COVERAGE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* An embedded report must quote angle brackets, ampersands and the two JavaScript line separators. */
#define FEMU_RTDB_COVERAGE_U20(t, n, i) (n - i >= 3 && (t)[i] == 226 && (t)[i + 1] == 128 && ((t)[i + 2] == 168 || (t)[i + 2] == 169))
static inline int rest_html_escape(_array const uint8_t *text, size_t len, size_t i, _out size_t *next)
  _requires(i < len && len <= text._length)
  _ensures(i < *next && *next <= len && *next == i + (FEMU_RTDB_COVERAGE_U20(text, len, i) ? 3 : 1))
  _ensures(return == (text[i] == 60 ? 1 : (text[i] == 38 ? 2 :
                     (FEMU_RTDB_COVERAGE_U20(text, len, i) ? (text[i + 2] == 168 ? 3 : 4) : 0))))
{
  *next = i + 1U;
  if (text[i] == '<') return 1;
  if (text[i] == '&') return 2;
  if (len - i >= 3U && text[i] == 0xe2U && text[i + 1U] == 0x80U &&
      (text[i + 2U] == 0xa8U || text[i + 2U] == 0xa9U)) {
    *next = i + 3U;
    return text[i + 2U] == 0xa8U ? 3 : 4;
  }
  return 0;
}
#undef FEMU_RTDB_COVERAGE_U20

/* The longest raw run ends immediately before a control byte, quote or reverse solidus. */
#define FEMU_RTDB_COVERAGE_RAW(b) ((b) >= 32 && (b) != 34 && (b) != 92)
static inline size_t rest_json_run(_array const uint8_t *text, size_t len, size_t start)
  _requires(start <= len && len <= text._length)
  _ensures(start <= return && return <= len)
  _ensures(return < len ==> !FEMU_RTDB_COVERAGE_RAW(text[return]))
  _ensures(_forall(size_t j, (start <= j && j < return) ==> FEMU_RTDB_COVERAGE_RAW(text[j])))
{
  size_t i = start;
  while (i < len)
    _invariant(start <= i && i <= len && len <= text._length)
    _invariant(_forall(size_t j, (start <= j && j < i) ==> FEMU_RTDB_COVERAGE_RAW(text[j])))
    _decreases(len - i)
  {
    uint8_t b = text[i];
    if (b < 0x20U || b == '"' || b == 92U) return i;
    i++;
  }
  return len;
}

/* The five short control escapes, quote and reverse solidus have a two-byte spelling. */
#define FEMU_RTDB_COVERAGE_SHORT(b) ((b) == 34 || (b) == 92 || (b) == 8 || (b) == 12 || (b) == 10 || (b) == 13 || (b) == 9)
static inline size_t rest_json_escape(uint8_t b, _array uint8_t *out)
  _requires(!FEMU_RTDB_COVERAGE_RAW(b) && out._length == 6)
  _ensures(out._length == 6 && return == (FEMU_RTDB_COVERAGE_SHORT(b) ? 2 : 6) && out[0] == 92)
  _ensures(return == 2 ==> out[1] == (b == 8 ? 98 : (b == 12 ? 102 : (b == 10 ? 110 : (b == 13 ? 114 : (b == 9 ? 116 : b))))))
  _ensures(return == 2 ==> _forall(size_t j, (2 <= j && j < 6) ==> out[j] == _old(out[j])))
  _ensures(return == 6 ==> (b < 32 && out[1] == 117 && out[2] == 48 && out[3] == 48 && out[4] == 48 + b / 16 &&
                            out[5] == (b % 16 < 10 ? 48 + b % 16 : 87 + b % 16)))
{
  out[0] = 92U;
  if (b == '"' || b == 92U) out[1] = b;
  else if (b == 8U) out[1] = 'b';
  else if (b == 12U) out[1] = 'f';
  else if (b == 10U) out[1] = 'n';
  else if (b == 13U) out[1] = 'r';
  else if (b == 9U) out[1] = 't';
  else {
    uint8_t lo = (uint8_t)(b % 16U);
    out[1] = 'u';
    out[2] = '0';
    out[3] = '0';
    out[4] = (uint8_t)(48U + b / 16U);
    out[5] = (uint8_t)(lo < 10U ? 48U + lo : 87U + lo);
    return 6U;
  }
  return 2U;
}
#undef FEMU_RTDB_COVERAGE_RAW
#undef FEMU_RTDB_COVERAGE_SHORT

static inline int rest_coverage_result(bool ok, bool too_large)
  _ensures(return == (ok ? 0 : (too_large ? 1 : -1)))
{
  if (ok) return 0;
  return too_large ? 1 : -1;
}

/* Reject a wrong method or an unknown inspector before checking the owner requirement. */
static inline int rest_inspector(bool get, bool html, bool json, bool listing, bool guarded, bool owner)
  _ensures(return == (!get ? 405 : (!html && !json && !listing ? 404 : (guarded && !owner ? 401 : (html ? 2 : (json ? 1 : 0))))))
{
  if (!get) return 405;
  if (!html && !json && !listing) return 404;
  if (guarded && !owner) return 401;
  if (html) return 2;
  return json ? 1 : 0;
}

/* The listing uses one pointer, one member and a pair of nodes per namespace. */
static inline bool rest_listing_size(size_t count, size_t pointers, size_t members, size_t nodes, _out size_t *pairs)
  _ensures(return == (count <= pointers && count <= members && (_specint)count * 2 <= nodes))
  _ensures((_specint)*pairs == (return ? (_specint)count * 2 : 0) && *pairs <= nodes)
{
  if (count > pointers || count > members || count > nodes / 2U) {
    *pairs = 0U;
    return false;
  }
  *pairs = count * 2U;
  return true;
}

/* Each object refers only to the text node immediately preceding it in the reserved array. */
static inline size_t rest_listing_nodes(size_t i, size_t count, size_t pairs, _out size_t *object)
  _requires(i < count && (_specint)count * 2 == pairs)
  _ensures(return == 2 * i && *object == return + 1 && *object < pairs)
{
  (void)count;
  (void)pairs;
  size_t at = i * 2U;
  *object = at + 1U;
  return at;
}

#endif
