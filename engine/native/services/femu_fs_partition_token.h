#ifndef FEMU_FS_PARTITION_TOKEN_H
#define FEMU_FS_PARTITION_TOKEN_H
/* A PartitionQuery page token as this emulator writes it, `version:bound:index`, three decimal `u64`. The token comes
 * back from the client, so every byte is checked. Proved against the decimal value of each field. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_fs_number.h"
#include "femu_fs_value_limits.h"

/* A field after the colon at `at`. */
#define FEMU_FS_U64_AFTER(at, hi) \
  (FEMU_FS_ALL_DIGITS(s, at + 1, hi) && _forall(size_t k, (at + 1 < k && k <= hi) ==> FEMU_FS_VALUE_AFTER(at, k) <= 18446744073709551615))
#define FEMU_FS_U64_FIRST(hi) \
  (FEMU_FS_ALL_DIGITS(s, 0, hi) && _forall(size_t k, (0 < k && k <= hi) ==> FEMU_FS_VALUE_FROM(0, k) <= 18446744073709551615))

/* Reads the three fields; `*first` and `*second` are the first two colons (or `n`). The three values are written even on
 * failure (zero), so pass locals and use them only on success. */
static inline bool femu_fs_partition_token(_array const uint8_t *s, size_t n, _out size_t *first, _out size_t *second,
                                           _out uint64_t *version, _out uint64_t *bound, _out uint64_t *index)
  _requires(n <= s._length)
  _ensures(*first <= n && (*first < n ==> s[*first] == 58) && _forall(size_t j, j < *first ==> s[j] != 58))
  _ensures(*first < n ==> (*first < *second && *second <= n && (*second < n ==> s[*second] == 58) &&
                           _forall(size_t j, (*first < j && j < *second) ==> s[j] != 58)))
  _ensures(return == (*first < n && *second < n && FEMU_FS_U64_FIRST(*first) && FEMU_FS_U64_AFTER(*first, *second) &&
                      FEMU_FS_U64_AFTER(*second, n)))
  _ensures(return ==> ((_specint)*version == FEMU_FS_VALUE_FROM(0, *first) && (_specint)*bound == FEMU_FS_VALUE_AFTER(*first, *second) &&
                       (_specint)*index == FEMU_FS_VALUE_AFTER(*second, n)))
{
  *version = 0U;
  *bound = 0U;
  *index = 0U;
  size_t a = femu_fs_byte_at(s, n, 0U, 58U);
  *first = a;
  *second = n;
  if (a == n) return false;
  size_t b = femu_fs_byte_at(s, n, a + 1U, 58U);
  *second = b;
  if (b == n) return false;
  uint64_t v1;
  uint64_t v2;
  uint64_t v3;
  if (!femu_fs_decimal_value(s, a, 0U, 18446744073709551615ULL, &v1)) return false;
  if (!femu_fs_decimal_value(s, b, a + 1U, 18446744073709551615ULL, &v2)) return false;
  if (!femu_fs_decimal_value(s, n, b + 1U, 18446744073709551615ULL, &v3)) return false;
  *version = v1;
  *bound = v2;
  *index = v3;
  return true;
}

#endif
