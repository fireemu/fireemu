#ifndef FEMU_STORAGE_BUCKET_PLACE_H
#define FEMU_STORAGE_BUCKET_PLACE_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Where a bucket is and how it stores: the `location` and `storageClass` a creation names (femu_storage_strict_ops.inc,
 * se_gcs_bucket) and the `locationType` that follows from the location. */

#define FEMU_STORAGE_PLACE_MAX 64

#define FEMU_STORAGE_PLACE_CHAR(c) \
  ((c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c == 45 || c == 95)

static inline bool femu_storage_place_char(uint8_t c)
  _ensures(return == FEMU_STORAGE_PLACE_CHAR(c))
{
  if (c >= 48U && c <= 57U) return true;
  if (c >= 65U && c <= 90U) return true;
  if (c >= 97U && c <= 122U) return true;
  return c == 45U || c == 95U;
}

/* A location or a storage class: 1 to 64 letters, digits, `-` and `_`. */
static inline bool femu_storage_place_word(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == (len >= 1 && len <= 64 && _forall(size_t j, j < len ==> FEMU_STORAGE_PLACE_CHAR(s[j]))))
{
  if (len == 0U || len > 64U) return false;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length && len >= 1 && len <= 64)
    _invariant(_forall(size_t j, j < i ==> FEMU_STORAGE_PLACE_CHAR(s[j])))
    _decreases(len - i)
  {
    if (!femu_storage_place_char(s[i])) return false;
    i++;
  }
  return true;
}

#define FEMU_STORAGE_PLACE_UPPER(c) ((c >= 97 && c <= 122) ? c - 32 : c)

static inline uint8_t femu_storage_place_upper(uint8_t c)
  _ensures((_specint)return == FEMU_STORAGE_PLACE_UPPER((_specint)c))
{
  return c >= 97U && c <= 122U ? (uint8_t)(c - 32U) : c;
}

/* Production answers both words in upper case, however the creation spells them. */
static inline void femu_storage_place_copy(_array const uint8_t *s, size_t len, _array uint8_t *out)
  _requires(len <= s._length && len <= out._length)
  _ensures(out._length == _old(out._length))
  _ensures(_forall(size_t j, j < len ==> (_specint)out[j] == FEMU_STORAGE_PLACE_UPPER((_specint)s[j])))
{
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length && len <= out._length && out._length == _old(out._length))
    _invariant(_forall(size_t j, j < i ==> (_specint)out[j] == FEMU_STORAGE_PLACE_UPPER((_specint)s[j])))
    _decreases(len - i)
  {
    out[i] = femu_storage_place_upper(s[i]);
    i++;
  }
}

/* The form of a region's name: a hyphen and a last digit, as in `US-CENTRAL1`. Regions are added over time, so none is
 * listed here. */
static inline bool femu_storage_region_form(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures((!return) == (len == 0 || s[len - 1] < 48 || s[len - 1] > 57 || _forall(size_t j, j < len ==> s[j] != 45)))
{
  if (len == 0U || s[len - 1U] < 48U || s[len - 1U] > 57U) return false;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length && len >= 1)
    _invariant(s[len - 1] >= 48 && s[len - 1] <= 57)
    _invariant(_forall(size_t j, j < i ==> s[j] != 45))
    _decreases(len - i)
  {
    if (s[i] == 45U) return true;
    i++;
  }
  return false;
}

#define FEMU_STORAGE_PLACE_US(s, n) (n == 2 && s[0] == 85 && s[1] == 83)
#define FEMU_STORAGE_PLACE_EU(s, n) (n == 2 && s[0] == 69 && s[1] == 85)
#define FEMU_STORAGE_PLACE_ASIA(s, n) (n == 4 && s[0] == 65 && s[1] == 83 && s[2] == 73 && s[3] == 65)
#define FEMU_STORAGE_PLACE_ASIA1(s, n) \
  (n == 5 && s[0] == 65 && s[1] == 83 && s[2] == 73 && s[3] == 65 && s[4] == 49)
#define FEMU_STORAGE_PLACE_NAM4(s, n) (n == 4 && s[0] == 78 && s[1] == 65 && s[2] == 77 && s[3] == 52)
/* `EUR4`, `EUR5`, `EUR7` and `EUR8`. */
#define FEMU_STORAGE_PLACE_EUR(s, n) \
  (n == 4 && s[0] == 69 && s[1] == 85 && s[2] == 82 && (s[3] == 52 || s[3] == 53 || s[3] == 55 || s[3] == 56))

/* The `locationType` of an upper-case location: 1 `multi-region`, 2 `dual-region` (the predefined pairs), 0 `region`. */
static inline uint32_t femu_storage_location_type(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures((return == 1) == (FEMU_STORAGE_PLACE_US(s, len) || FEMU_STORAGE_PLACE_EU(s, len) || FEMU_STORAGE_PLACE_ASIA(s, len)))
  _ensures((return == 2) == (FEMU_STORAGE_PLACE_ASIA1(s, len) || FEMU_STORAGE_PLACE_NAM4(s, len) || FEMU_STORAGE_PLACE_EUR(s, len)))
  _ensures(return <= 2)
{
  if (len == 2U) {
    if (s[0] == 85U) return s[1] == 83U ? 1U : 0U;
    return s[0] == 69U && s[1] == 85U ? 1U : 0U;
  }
  if (len == 5U) return s[0] == 65U && s[1] == 83U && s[2] == 73U && s[3] == 65U && s[4] == 49U ? 2U : 0U;
  if (len != 4U) return 0U;
  if (s[0] == 65U) return s[1] == 83U && s[2] == 73U && s[3] == 65U ? 1U : 0U;
  if (s[0] == 78U) return s[1] == 65U && s[2] == 77U && s[3] == 52U ? 2U : 0U;
  if (s[0] != 69U || s[1] != 85U || s[2] != 82U) return 0U;
  return s[3] == 52U || s[3] == 53U || s[3] == 55U || s[3] == 56U ? 2U : 0U;
}

#endif
