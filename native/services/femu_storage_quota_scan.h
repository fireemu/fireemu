#ifndef FEMU_STORAGE_QUOTA_SCAN_H
#define FEMU_STORAGE_QUOTA_SCAN_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_svc_decimal.h"

/* The decisions of `storage.maxStoredBytes` (femu_storage_quota.h): the verdict on a write, and the size a stored
 * object record names. */

#define FEMU_STORAGE_QUOTA_SAT(x) (x > 18446744073709551615 ? 18446744073709551615 : x)

/* Whether a write of `size` bytes that frees `freed` may go ahead in a store holding `stored` bytes under `limit`
 * (`0`: no bound). A write that does not grow the total always may. */
static inline bool femu_storage_quota_admits(uint64_t limit, uint64_t stored, uint64_t freed, uint64_t size)
  _ensures(return == (limit == 0 || size <= freed ||
                      FEMU_STORAGE_QUOTA_SAT((stored > freed ? (_specint)stored - (_specint)freed : 0) + (_specint)size) <=
                          (_specint)limit))
{
  if (limit == 0U || size <= freed) return true;
  uint64_t kept = stored > freed ? stored - freed : 0U;
  uint64_t after = size > 18446744073709551615ULL - kept ? 18446744073709551615ULL : kept + size;
  return after <= limit;
}

/* The bytes `"size":"` at `at`. */
#define FEMU_STORAGE_QUOTA_KEY_AT(r, at)                                                                             \
  (r[at] == 34 && r[at + 1] == 115 && r[at + 2] == 105 && r[at + 3] == 122 && r[at + 4] == 101 && r[at + 5] == 34 && \
   r[at + 6] == 58 && r[at + 7] == 34)

static inline bool femu_storage_quota_key_at(_array const uint8_t *record, size_t at)
  _requires(at < record._length && record._length - at >= 8)
  _ensures(return == FEMU_STORAGE_QUOTA_KEY_AT(record, at))
{
  return record[at] == 34U && record[at + 1U] == 115U && record[at + 2U] == 105U && record[at + 3U] == 122U &&
         record[at + 4U] == 101U && record[at + 5U] == 34U && record[at + 6U] == 58U && record[at + 7U] == 34U;
}

/* Where the first `"size":"` of the record starts, or `len` when there is none. */
static inline size_t femu_storage_quota_key_find(_array const uint8_t *record, size_t len)
  _requires(len <= record._length)
  _ensures(return <= len)
  _ensures(return < len ==> (len - return >= 8 && FEMU_STORAGE_QUOTA_KEY_AT(record, return)))
  _ensures(_forall(size_t p, (p < return && p < len && len - p >= 8) ==> !FEMU_STORAGE_QUOTA_KEY_AT(record, p)))
  _ensures(return == len ==> _forall(size_t p, (p < len && len - p >= 8) ==> !FEMU_STORAGE_QUOTA_KEY_AT(record, p)))
{
  size_t at = 0U;
  while (at < len && len - at >= 8U)
    _invariant(at <= len && len <= record._length)
    _invariant(_forall(size_t p, (p < at && len - p >= 8) ==> !FEMU_STORAGE_QUOTA_KEY_AT(record, p)))
    _decreases(len - at)
  {
    if (femu_storage_quota_key_at(record, at)) return at;
    at++;
  }
  return len;
}

/* Past the decimal digits that start at `at`. */
static inline size_t femu_storage_quota_digits_end(_array const uint8_t *record, size_t len, size_t at)
  _requires(len <= record._length && at <= len)
  _ensures(at <= return && return <= len)
  _ensures(_forall(size_t j, (at <= j && j < return) ==> FEMU_SVC_DIGIT(record[j])))
  _ensures(return < len ==> !FEMU_SVC_DIGIT(record[return]))
{
  size_t i = at;
  while (i < len)
    _invariant(at <= i && i <= len && len <= record._length)
    _invariant(_forall(size_t j, (at <= j && j < i) ==> FEMU_SVC_DIGIT(record[j])))
    _decreases(len - i)
  {
    if (record[i] < 48U || record[i] > 57U) return i;
    i++;
  }
  return len;
}

/* The size whose digits start at `at` (just past `"size":"`): the number the digits spell when at least one digit is
 * there, a `"` closes them and the number fits 64 bits; 0 otherwise. */
static inline uint64_t femu_storage_quota_size_value(_array const uint8_t *record, size_t len, size_t at)
  _requires(len <= record._length && at <= len)
  _ensures(_forall(size_t e, (at <= e && e <= len && _forall(size_t j, (at <= j && j < e) ==> FEMU_SVC_DIGIT(record[j])) &&
                              (e == len || !FEMU_SVC_DIGIT(record[e]))) ==>
                             (_specint)return == ((e > at && e < len && record[e] == 34 &&
                                                  FEMU_SVC_DECIMAL(record, at, e) <= 18446744073709551615)
                                                     ? FEMU_SVC_DECIMAL(record, at, e) : 0)))
{
  size_t end = femu_storage_quota_digits_end(record, len, at);
  if (end == len || record[end] != 34U) return 0U;
  uint64_t value = 0U;
  if (!femu_svc_decimal_bounded(record, at, end, 18446744073709551615ULL, &value)) return 0U;
  return value;
}

/* Whether a record at `key` holds object data the bound counts: a live (`obj/`) or noncurrent (`ver/`) generation. */
static inline bool femu_storage_quota_counted(_array const uint8_t *key, size_t len)
  _requires(len <= key._length)
  _ensures(return == (len >= 4 && key[3] == 47 &&
                      ((key[0] == 111 && key[1] == 98 && key[2] == 106) || (key[0] == 118 && key[1] == 101 && key[2] == 114))))
{
  if (len < 4U || key[3] != 47U) return false;
  return (key[0] == 111U && key[1] == 98U && key[2] == 106U) || (key[0] == 118U && key[1] == 101U && key[2] == 114U);
}

#endif
