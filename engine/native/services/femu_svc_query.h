#ifndef FEMU_SVC_QUERY_H
#define FEMU_SVC_QUERY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

#define FEMU_SVC_HEX_VALUE(c) (((c) >= 48 && (c) <= 57) ? (_specint)c - 48 : \
                               ((c) >= 65 && (c) <= 70) ? (_specint)c - 55 : \
                               ((c) >= 97 && (c) <= 102) ? (_specint)c - 87 : -1)

static inline int femu_svc_hex_nibble(uint8_t c)
  _ensures((_specint)return == FEMU_SVC_HEX_VALUE(c))
  _ensures(-1 <= return && return < 16)
{
  if (c >= 48U && c <= 57U) return (int)c - 48;
  if (c >= 65U && c <= 70U) return (int)c - 55;
  if (c >= 97U && c <= 102U) return (int)c - 87;
  return -1;
}

static inline uint8_t femu_svc_upper_hex(uint8_t digit)
  _requires(digit < 16)
  _ensures((_specint)return == (_specint)digit + (digit < 10 ? 48 : 55))
{
  return (uint8_t)(digit + (digit < 10U ? 48U : 55U));
}

static inline bool femu_svc_unreserved(uint8_t c)
  _ensures(return == ((65 <= c && c <= 90) || (97 <= c && c <= 122) || (48 <= c && c <= 57) ||
                      c == 45 || c == 95 || c == 46 || c == 126))
{
  return (c >= 65U && c <= 90U) || (c >= 97U && c <= 122U) || (c >= 48U && c <= 57U) ||
         c == 45U || c == 95U || c == 46U || c == 126U;
}

/* Reject a truncated or malformed percent escape before consuming any part of it. */
static inline int femu_svc_form_octet(_array const uint8_t *s, size_t at, size_t len, bool plus_as_space)
  _requires(at < len && len <= s._length)
  _ensures(-1 <= return && return <= 255)
  _ensures(s[at] != 37 ==> (_specint)return == (plus_as_space && s[at] == 43 ? 32 : (_specint)s[at]))
  _ensures((s[at] == 37 && len - at < 3) ==> return == -1)
  _ensures((s[at] == 37 && len - at >= 3) ==> (_specint)return ==
           (FEMU_SVC_HEX_VALUE(s[at + 1]) < 0 || FEMU_SVC_HEX_VALUE(s[at + 2]) < 0 ? -1 :
            16 * FEMU_SVC_HEX_VALUE(s[at + 1]) + FEMU_SVC_HEX_VALUE(s[at + 2])))
{
  uint8_t c = s[at];
  if (c != 37U) return plus_as_space && c == 43U ? 32 : (int)c;
  if (len - at < 3U) return -1;
  int hi = femu_svc_hex_nibble(s[at + 1U]);
  int lo = femu_svc_hex_nibble(s[at + 2U]);
  if (hi < 0 || lo < 0) return -1;
  return hi * 16 + lo;
}

static inline size_t femu_svc_form_start(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return <= len)
  _ensures(return < len ==> s[return] != 38)
  _ensures(_forall(size_t j, j < return ==> s[j] == 38))
{
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length)
    _invariant(_forall(size_t j, j < i ==> s[j] == 38))
    _decreases(len - i)
  {
    if (s[i] != 38U) return i;
    i++;
  }
  return len;
}

_include_pulse(SvcForm,
  let rec pairs (s: Seq.seq FStar.UInt8.t) (k: nat) : Tot nat (decreases k) =
    if k = 0 || k > Seq.length s then 0
    else pairs s (k - 1) +
      (if FStar.UInt8.v (Seq.index s (k - 1)) <> 38 &&
          (k = 1 || FStar.UInt8.v (Seq.index s (k - 2)) = 38) then 1 else 0)
)
#define FEMU_SVC_PAIRS(k) ((_specint)_inline_pulse(SvcForm.pairs (reveal val_s) (SizeT.v $(k))))

/* Count starts, so repeated ampersands and a trailing separator never reserve an extra entry. */
static inline size_t femu_svc_form_count(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return <= len && (_specint)return == FEMU_SVC_PAIRS(len))
{
  size_t i = 0U;
  size_t count = 0U;
  while (i < len)
    _invariant(count <= i && i <= len && len <= s._length)
    _invariant((_specint)count == FEMU_SVC_PAIRS(i))
    _decreases(len - i)
  {
    if (s[i] != 38U && (i == 0U || s[i - 1U] == 38U)) count++;
    i++;
  }
  return count;
}

#endif
