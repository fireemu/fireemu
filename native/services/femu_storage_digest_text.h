#ifndef FEMU_STORAGE_DIGEST_TEXT_H
#define FEMU_STORAGE_DIGEST_TEXT_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_storage_pal.h"

/* A digest written as lowercase hex in signed text (femu_storage_xml.c, femu_storage_v4_body_matches). */

#define FEMU_STORAGE_HEX_IS(ch, digit) \
  (((digit) < 10 && (ch) == 48 + (digit)) || ((digit) >= 10 && (digit) < 16 && (ch) == 87 + (digit)))

/* The bytes from `lo` to `hi` are the `dn` bytes of `digest` in lowercase hex, high nibble first. */
static inline bool femu_storage_hex_digest_eq(_array const uint8_t *s, size_t lo, size_t hi, _array const uint8_t *digest,
                                              size_t dn)
  _requires(lo <= hi && hi <= s._length && dn <= digest._length && (_specint)hi - (_specint)lo == 2 * (_specint)dn)
  _ensures(return == _forall(size_t i, i < dn ==> (FEMU_STORAGE_HEX_IS(s[lo + 2 * i], digest[i] / 16) &&
                                                     FEMU_STORAGE_HEX_IS(s[lo + 2 * i + 1], digest[i] % 16))))
{
  (void)hi;
  size_t i = 0U;
  while (i < dn)
    _invariant(i <= dn && lo <= hi && hi <= s._length && dn <= digest._length && (_specint)hi - (_specint)lo == 2 * (_specint)dn)
    _invariant(_forall(size_t j, j < i ==> (FEMU_STORAGE_HEX_IS(s[lo + 2 * j], digest[j] / 16) &&
                                             FEMU_STORAGE_HEX_IS(s[lo + 2 * j + 1], digest[j] % 16))))
    _decreases(dn - i)
  {
    uint8_t d = digest[i];
    size_t at = lo + 2U * i;
    if (!femu_storage_hex_matches(s[at], (uint8_t)(d / 16U))) return false;
    if (!femu_storage_hex_matches(s[at + 1U], (uint8_t)(d % 16U))) return false;
    i++;
  }
  return true;
}

#endif
