#ifndef FEMU_FS_INDEX_ID_H
#define FEMU_FS_INDEX_ID_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The value of a URL-safe base64 digit, 64 for any other byte. */
#define FEMU_FS_B64URL(c)                                     \
  (((c) >= 65 && (c) <= 90)    ? (_specint)(c) - 65           \
   : ((c) >= 97 && (c) <= 122) ? (_specint)(c) - 71           \
   : ((c) >= 48 && (c) <= 57)  ? (_specint)(c) + 4            \
   : (c) == 45                 ? 62                           \
   : (c) == 95                 ? 63                           \
                               : 64)
/* The same in C arithmetic. */
#define FEMU_FS_B64URL_C(c)                                   \
  (((c) >= 65U && (c) <= 90U)    ? (uint32_t)(c) - 65U        \
   : ((c) >= 97U && (c) <= 122U) ? (uint32_t)(c) - 71U        \
   : ((c) >= 48U && (c) <= 57U)  ? (uint32_t)(c) + 4U         \
   : (c) == 45U                  ? 62U                        \
   : (c) == 95U                  ? 63U                        \
                                 : 64U)
/* The bit at `p` (0 the highest) of the bytes `s` decodes to, as a multiple of 6 bits plus 0, 2 or 4. */
#define FEMU_FS_B64URL_BIT(s, p) \
  ((FEMU_FS_B64URL((s)[(p) / 6]) / ((p) % 6 == 0 ? 32 : (p) % 6 == 2 ? 8 : 2)) % 2)

/* Firestore's index ids (`is_index_id`): URL-safe base64 without padding of bytes that start with 0x08 and end with a
 * varint's last byte (high bit clear), at least two of them. A length of 1 modulo 4 is no base64. */
static inline bool femu_fs_index_id_ok(_array const uint8_t *s, size_t len)
  _requires(len <= s._length && len <= 1000000000000)
  _ensures(return == (len >= 3 && len % 4 != 1 && _forall(size_t k, k < len ==> FEMU_FS_B64URL(s[k]) < 64) &&
                      FEMU_FS_B64URL(s[0]) == 2 && FEMU_FS_B64URL(s[1]) < 16 &&
                      FEMU_FS_B64URL_BIT(s, 8 * ((6 * len) / 8) - 8) == 0))
{
  if (len < 3U || len % 4U == 1U) return false;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length)
    _invariant(_forall(size_t k, k < i ==> FEMU_FS_B64URL(s[k]) < 64))
    _decreases(len - i)
  {
    uint8_t c = s[i];
    if (FEMU_FS_B64URL_C(c) >= 64U) return false;
    i++;
  }
  uint8_t c0 = s[0], c1 = s[1];
  if (FEMU_FS_B64URL_C(c0) != 2U || FEMU_FS_B64URL_C(c1) >= 16U) return false;
  uint64_t len64 = (uint64_t)len;
  uint64_t six = len64 * 6U;
  _assert((_specint)six == 6 * (_specint)len);
  uint64_t bytes = six / 8U;
  _assert((_specint)bytes == (6 * (_specint)len) / 8 && bytes >= 2 && bytes <= len);
  uint64_t p = 8U * bytes - 8U;
  _assert((_specint)p == 8 * ((6 * (_specint)len) / 8) - 8 && p / 6 < len);
  size_t q = (size_t)(p / 6U);
  uint8_t last = s[q];
  uint64_t r = p % 6U;
  _assert(r == 0 || r == 2 || r == 4);
  _assert(last == s[p / 6] && (_specint)q == (_specint)p / 6);
  return (FEMU_FS_B64URL_C(last) / (r == 0U ? 32U : r == 2U ? 8U : 2U)) % 2U == 0U;
}

#endif
