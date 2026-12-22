#ifndef FEMU_SVC_BYTES_H
#define FEMU_SVC_BYTES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* A partial quantum needs at most two bytes. Keep the decoder's extra three bytes even on exact multiples. */
static inline uint64_t femu_svc_bytes_capacity(uint64_t length)
  _ensures((_specint)return == (_specint)length / 4 * 3 + 3)
  _ensures((_specint)return >= (_specint)length * 3 / 4)
  _ensures(length >= 12 ==> return <= length)
{
  return length / 4U * 3U + 3U;
}

/* Both alphabets represent the same values. Padding and line breaks never feed the accumulator. */
static inline uint32_t femu_svc_sextet(uint8_t c)
  _ensures(return <= 64)
  _ensures((_specint)return == (65 <= c && c <= 90 ? (_specint)c - 65 :
           97 <= c && c <= 122 ? (_specint)c - 71 : 48 <= c && c <= 57 ? (_specint)c + 4 :
           c == 43 || c == 45 ? 62 : c == 47 || c == 95 ? 63 : 64))
{
  if (65U <= c && c <= 90U) return (uint32_t)c - 65U;
  if (97U <= c && c <= 122U) return (uint32_t)c - 71U;
  if (48U <= c && c <= 57U) return (uint32_t)c + 4U;
  if (c == 43U || c == 45U) return 62U;
  if (c == 47U || c == 95U) return 63U;
  return 64U;
}

/* Only the last two sextets affect an output octet. The first sextet in each group emits the sentinel 256. */
static inline uint32_t femu_svc_bytes_push(uint32_t previous, uint32_t sextet, uint32_t held, _out uint32_t *remaining)
  _requires(previous < 64 && sextet < 64 && (held == 0 || held == 2 || held == 4 || held == 6))
  _ensures(*remaining == (held + 6) % 8)
  _ensures(return <= 256 && (return == 256) == (held == 0))
  _ensures((_specint)return == (held == 0 ? 256 : held == 6 ? (_specint)previous * 4 + sextet / 16 :
                               held == 4 ? ((_specint)previous % 16) * 16 + sextet / 4 :
                                           ((_specint)previous % 4) * 64 + sextet))
{
  *remaining = (held + 6U) % 8U;
  if (held == 0U) return 256U;
  if (held == 6U) return previous * 4U + sextet / 16U;
  if (held == 4U) return (previous % 16U) * 16U + sextet / 4U;
  return (previous % 4U) * 64U + sextet;
}

#define FEMU_SVC_HAS_PAIR(n,a,b) _exists(size_t j, j < (n) && (s[j] == (a) || s[j] == (b)))

/* Typed writes and cursors reject mixed alphabets and line breaks even though the general decoder accepts them. */
static inline bool femu_svc_typed_bytes_problem(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == (FEMU_SVC_HAS_PAIR(len, 10, 13) ||
                      (FEMU_SVC_HAS_PAIR(len, 43, 47) && FEMU_SVC_HAS_PAIR(len, 45, 95))))
{
  bool standard = false;
  bool url = false;
  bool line = false;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length)
    _invariant(standard == FEMU_SVC_HAS_PAIR(i, 43, 47))
    _invariant(url == FEMU_SVC_HAS_PAIR(i, 45, 95))
    _invariant(line == FEMU_SVC_HAS_PAIR(i, 10, 13))
    _decreases(len - i)
  {
    uint8_t c = s[i];
    if (c == 43U || c == 47U) standard = true;
    if (c == 45U || c == 95U) url = true;
    if (c == 10U || c == 13U) line = true;
    i++;
  }
  return line || (standard && url);
}

#endif
