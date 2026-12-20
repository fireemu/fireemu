#ifndef FEMU_APPCHECK_TEXT_OUT_H
#define FEMU_APPCHECK_TEXT_OUT_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Text App Check writes out (hex ids, request labels), proved with PAL. */

#define FEMU_AC_HEX_CHAR(v) ((v) < 10 ? (v) + 48 : (v) + 87)
#define FEMU_AC_LABEL_PLAIN(c) \
  (((c) >= 97 && (c) <= 122) || ((c) >= 65 && (c) <= 90) || ((c) >= 48 && (c) <= 57) || (c) == 46 || (c) == 95 || \
   (c) == 45 || (c) == 58)

/* `len` bytes as lowercase hex, two digits each (high nibble first), then a NUL. */
static inline void femu_appcheck_hex(_array const uint8_t *bytes, size_t len, _array uint8_t *out, size_t out_len)
  _requires(len <= bytes._length && len < 1073741824 && out._length == out_len && 2 * len + 1 <= out_len)
  _ensures(out._length == out_len)
  _ensures(_forall(size_t k, k < len ==> (out[2 * k] == FEMU_AC_HEX_CHAR(bytes[k] / 16) &&
                                          out[2 * k + 1] == FEMU_AC_HEX_CHAR(bytes[k] % 16))))
  _ensures(out[2 * len] == 0)
{
#ifndef C2PULSE
  (void)out_len;
#endif
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= bytes._length && len < 1073741824 && out._length == out_len && 2 * len + 1 <= out_len)
    _invariant(_forall(size_t k, k < i ==> (out[2 * k] == FEMU_AC_HEX_CHAR(bytes[k] / 16) &&
                                            out[2 * k + 1] == FEMU_AC_HEX_CHAR(bytes[k] % 16))))
    _decreases(len - i)
  {
    uint8_t hi = (uint8_t)(bytes[i] / 16U);
    uint8_t lo = (uint8_t)(bytes[i] % 16U);
    out[2U * i] = hi < 10U ? (uint8_t)(hi + 48U) : (uint8_t)(hi + 87U);
    out[2U * i + 1U] = lo < 10U ? (uint8_t)(lo + 48U) : (uint8_t)(lo + 87U);
    i++;
  }
  out[2U * len] = 0U;
}

/* A request-chosen label as a stored observation keeps it: at most `cap - 1` bytes, each letter, digit, `.`, `_`, `-`
 * and `:` as it is and every other byte (control and markup bytes too) as `_`, then a NUL. Returns the length. */
static inline size_t femu_appcheck_copy_label(_array const uint8_t *src, size_t len, _array uint8_t *dst, size_t cap)
  _requires(len <= src._length && cap >= 1 && dst._length == cap)
  _ensures(dst._length == cap)
  _ensures(return == (len < cap - 1 ? len : cap - 1))
  _ensures(dst[return] == 0)
  _ensures(_forall(size_t k, k < return ==> dst[k] == (FEMU_AC_LABEL_PLAIN(src[k]) ? src[k] : 95)))
{
  size_t n = len < cap - 1U ? len : cap - 1U;
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n < cap && n <= len && len <= src._length && dst._length == cap)
    _invariant(n == (len < cap - 1 ? len : cap - 1))
    _invariant(_forall(size_t k, k < i ==> dst[k] == (FEMU_AC_LABEL_PLAIN(src[k]) ? src[k] : 95)))
    _decreases(n - i)
  {
    uint8_t c = src[i];
    bool plain = (c >= 97U && c <= 122U) || (c >= 65U && c <= 90U) || (c >= 48U && c <= 57U) || c == 46U || c == 95U ||
                 c == 45U || c == 58U;
    dst[i] = plain ? c : 95U;
    i++;
  }
  dst[n] = 0U;
  return n;
}

#endif
