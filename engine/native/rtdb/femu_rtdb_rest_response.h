#ifndef FEMU_RTDB_REST_RESPONSE_H
#define FEMU_RTDB_REST_RESPONSE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* A response header lookup can supply either spelling, including a mixed-case search key. */
#define FEMU_RTDB_RESPONSE_FOLD(b) (((b) >= 65 && (b) <= 90) ? (b) + 32 : (b))
static inline bool rest_header_equal(_array const uint8_t *a, size_t n, _array const uint8_t *b, size_t m)
  _requires(n <= a._length && m <= b._length)
  _ensures(return == (n == m && _forall(size_t k, k < n ==> FEMU_RTDB_RESPONSE_FOLD(a[k]) == FEMU_RTDB_RESPONSE_FOLD(b[k]))))
{
  if (n != m) return false;
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n == m && n <= a._length && m <= b._length)
    _invariant(_forall(size_t k, k < i ==> FEMU_RTDB_RESPONSE_FOLD(a[k]) == FEMU_RTDB_RESPONSE_FOLD(b[k])))
    _decreases(n - i)
  {
    uint8_t x = a[i], y = b[i];
    if (x >= 'A' && x <= 'Z') x = (uint8_t)(x + 32U);
    if (y >= 'A' && y <= 'Z') y = (uint8_t)(y + 32U);
    if (x != y) return false;
    i++;
  }
  return true;
}
#undef FEMU_RTDB_RESPONSE_FOLD

/* A status of zero is the allocation failure sentinel, even for a plain refusal. */
static inline int rest_refusal(uint16_t status, bool plain)
  _ensures(return == (status == 0 ? -1 : (plain ? 1 : 0)))
{
  if (status == 0U) return -1;
  return plain ? 1 : 0;
}

/* Only a malformed escape before the first question mark gets the production binary response. */
static inline size_t rest_path_end(_array const uint8_t *target, size_t len)
  _requires(len <= target._length)
  _ensures(return <= len && (return == len || target[return] == 63))
  _ensures(_forall(size_t j, j < return ==> target[j] != 63))
{
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= target._length)
    _invariant(_forall(size_t j, j < i ==> target[j] != 63))
    _decreases(len - i)
  {
    if (target[i] == '?') return i;
    i++;
  }
  return len;
}

/* JSONP takes precedence over an attachment. */
static inline int rest_content(bool callback, bool download)
  _ensures(return == (callback ? 1 : (download ? 2 : 0)))
{
  if (callback) return 1;
  return download ? 2 : 0;
}

/* The attachment reserves room for an unmodified filename, its closing quote and the terminator. */
static inline size_t rest_attachment_size(size_t prefix, size_t len, size_t limit)
  _ensures(return <= limit)
  _ensures((_specint)return == ((_specint)prefix + len + 2 <= limit ? (_specint)prefix + len + 2 : 0))
{
  if (prefix > limit || len > limit - prefix) return 0U;
  if (limit - prefix - len < 2U) return 0U;
  return prefix + len + 2U;
}

/* The step consumes both bytes of U+0080 through U+009F. Otherwise it discards a quote, a C0 control or DEL, or appends the byte. */
#define FEMU_RTDB_ATTACHMENT_C1(t, n, i) ((t)[i] == 194 && i + 1 < n && (t)[i + 1] >= 128 && (t)[i + 1] <= 159)
#define FEMU_RTDB_ATTACHMENT_KEEP(t, n, i) ((t)[i] >= 32 && (t)[i] != 34 && (t)[i] != 127 && !FEMU_RTDB_ATTACHMENT_C1(t, n, i))
static inline size_t rest_attachment_step(_array const uint8_t *text, size_t len, size_t at,
                                         _array uint8_t *out, size_t used, _out size_t *next)
  _requires(at < len && len <= text._length && used < out._length)
  _requires((_specint)used + len + 2 <= (_specint)out._length + at)
  _ensures(out._length == _old(out._length) && at < return && return <= len)
  _ensures(return == at + (FEMU_RTDB_ATTACHMENT_C1(text, len, at) ? 2 : 1))
  _ensures(*next == used + (FEMU_RTDB_ATTACHMENT_KEEP(text, len, at) ? 1 : 0))
  _ensures((_specint)*next + len + 2 <= (_specint)out._length + return)
  _ensures(*next != used ==> out[used] == text[at])
  _ensures(_forall(size_t k, (k < out._length && (k != used || *next == used)) ==> out[k] == _old(out[k])))
{
  uint8_t b = text[at];
  *next = used;
  if (b == '"' || b < 0x20U || b == 0x7FU) return at + 1U;
  if (b == 0xC2U && at + 1U < len && text[at + 1U] >= 0x80U && text[at + 1U] <= 0x9FU) return at + 2U;
  out[used] = b;
  *next = used + 1U;
  return at + 1U;
}
#undef FEMU_RTDB_ATTACHMENT_KEEP
#undef FEMU_RTDB_ATTACHMENT_C1

static inline void rest_attachment_finish(_array uint8_t *out, size_t used)
  _requires((_specint)used + 2 <= out._length)
  _ensures(out._length == _old(out._length) && out[used] == 34 && out[used + 1] == 0)
  _ensures(_forall(size_t k, (k < out._length && k != used && k != used + 1) ==> out[k] == _old(out[k])))
{
  out[used] = '"';
  out[used + 1U] = 0U;
}

/* Truncate the ETag if necessary, always leaving the copied portion NUL-terminated. */
static inline void rest_etag(_array const uint8_t *src, size_t len, _array uint8_t *out, size_t cap)
  _requires(len <= src._length && cap > 0 && cap <= out._length)
  _ensures(out._length == _old(out._length) && out[len < cap ? len : cap - 1] == 0)
  _ensures(_forall(size_t k, (k < len && k < cap - 1) ==> out[k] == src[k]))
  _ensures(_forall(size_t k, (k < out._length && (k > len || k >= cap)) ==> out[k] == _old(out[k])))
{
  size_t end = len < cap ? len : cap - 1U;
  size_t i = 0U;
  while (i < end)
    _invariant(i <= end && end <= len && len <= src._length && end < cap && cap <= out._length && out._length == _old(out._length))
    _invariant(end == (len < cap ? len : cap - 1))
    _invariant(_forall(size_t k, k < i ==> out[k] == src[k]))
    _invariant(_forall(size_t k, (i <= k && k < out._length) ==> out[k] == _old(out[k])))
    _decreases(end - i)
  {
    out[i] = src[i];
    i++;
  }
  out[end] = 0U;
}

/* Spoken answers override silent output. A silent JSONP response keeps its headers but has no wrapper or body. */
static inline uint16_t rest_reply(uint16_t status, bool silent, bool spoken, bool callback, bool pretty,
                                  _out bool *body, _out bool *jsonp, _out bool *newline)
  _ensures(return == (silent && !spoken ? 204 : status))
  _ensures(*body == (!silent || spoken) && *jsonp == (*body && callback) && *newline == (*body && pretty))
{
  bool emit = !silent || spoken;
  *body = emit;
  *jsonp = emit && callback;
  *newline = emit && pretty;
  return emit ? status : 204U;
}

#endif
