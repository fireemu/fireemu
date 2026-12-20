#ifndef FEMU_FS_ADMIN_SCALAR_H
#define FEMU_FS_ADMIN_SCALAR_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Scalar and text decisions of the Firestore admin service (femu_firestore_admin.c). */

/* The wait before a deleted database id may be used again, kept within 0 and `most`. */
static inline int64_t femu_fs_cooldown_seconds(int64_t seconds, int64_t most)
  _requires(most >= 0)
  _ensures(return == (seconds < 0 ? 0 : seconds > most ? most : seconds))
{
  if (seconds < 0) return 0;
  return seconds > most ? most : seconds;
}

/* The next capacity of a growing array: 8 items, then twice as many, at most `most`. */
static inline size_t femu_fs_next_capacity(size_t cap, size_t most)
  _requires(cap <= most)
  _ensures((_specint)return == (cap == 0 ? (most < 8 ? (_specint)most : 8)
                                         : (2 * (_specint)cap > (_specint)most ? (_specint)most : 2 * (_specint)cap)))
{
  if (cap == 0U) return most < 8U ? most : 8U;
  return cap > most - cap ? most : cap + cap;
}

/* `span` nanoseconds have passed since `start` on the monotonic clock; a clock behind `start` counts as passed. */
static inline bool femu_fs_span_over(uint64_t now, uint64_t start, uint64_t span)
  _ensures(return == (now < start || (_specint)now - (_specint)start >= (_specint)span))
{
  return now < start || now - start >= span;
}

/* Why a composite index of `count` fields is refused: 0 not refused, 1 too many fields, 2 more than one array field, 3 a
 * single field that the single-field controls cover. */
static inline uint32_t femu_fs_composite_refusal(size_t count, size_t most, size_t arrays, bool names_document, bool vector,
                                                 bool necessary)
  _ensures(return == (count > most ? 1 : arrays > 1 ? 2 : (necessary && count < 2 && !names_document && !vector) ? 3 : 0))
{
  if (count > most) return 1U;
  if (arrays > 1U) return 2U;
  return necessary && count < 2U && !names_document && !vector ? 3U : 0U;
}

/* A vector dimension as 32 bits: a larger number reads as 0, which is refused later. */
static inline uint32_t femu_fs_dimension_value(uint64_t value)
  _ensures((_specint)return == (value <= 4294967295 ? (_specint)value : 0))
{
  return value <= 4294967295ULL ? (uint32_t)value : 0U;
}

/* An override's field path covers `path`: it is empty (the collection default), the same path, or a parent of it. */
static inline bool femu_fs_field_covers(_array const uint8_t *path, size_t len, _array const uint8_t *field, size_t n)
  _requires(len <= path._length && n <= field._length)
  _ensures(return == (n == 0 || (n <= len && _forall(size_t j, j < n ==> path[j] == field[j]) && (n == len || path[n] == 46))))
{
  if (n == 0U) return true;
  if (n > len) return false;
  if (n < len && path[n] != 46U) return false;
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n <= len && len <= path._length && n <= field._length)
    _invariant(_forall(size_t j, j < i ==> path[j] == field[j]))
    _decreases(n - i)
  {
    if (path[i] != field[i]) return false;
    i++;
  }
  return true;
}

/* Where the decimal digits from `lo` end. */
static inline size_t femu_fs_digits_end(_array const uint8_t *s, size_t lo, size_t hi)
  _requires(lo <= hi && hi <= s._length)
  _ensures(lo <= return && return <= hi)
  _ensures(_forall(size_t j, (lo <= j && j < return) ==> (s[j] >= 48 && s[j] <= 57)))
  _ensures(return < hi ==> (s[return] < 48 || s[return] > 57))
{
  size_t i = lo;
  while (i < hi)
    _invariant(lo <= i && i <= hi && hi <= s._length)
    _invariant(_forall(size_t j, (lo <= j && j < i) ==> (s[j] >= 48 && s[j] <= 57)))
    _decreases(hi - i)
  {
    if (s[i] < 48U || s[i] > 57U) return i;
    i++;
  }
  return hi;
}

/* Every byte from `lo` to `hi` is `0`. */
static inline bool femu_fs_all_zeros(_array const uint8_t *s, size_t lo, size_t hi)
  _requires(lo <= hi && hi <= s._length)
  _ensures(return == _forall(size_t j, (lo <= j && j < hi) ==> s[j] == 48))
{
  size_t i = lo;
  while (i < hi)
    _invariant(lo <= i && i <= hi && hi <= s._length)
    _invariant(_forall(size_t j, (lo <= j && j < i) ==> s[j] == 48))
    _decreases(hi - i)
  {
    if (s[i] != 48U) return false;
    i++;
  }
  return true;
}

/* The high and low halves of a version 4 UUID (RFC 9562) made from random bits: the version is 4, the variant is 10. */
static inline uint64_t femu_fs_uuid_high(uint64_t bits)
  _ensures((_specint)return / 65536 == (_specint)bits / 65536 && (_specint)return % 4096 == (_specint)bits % 4096)
  _ensures(((_specint)return / 4096) % 16 == 4)
{
  return (bits / 65536U) * 65536U + 16384U + bits % 4096U;
}

static inline uint64_t femu_fs_uuid_low(uint64_t bits)
  _ensures((_specint)return % 4611686018427387904 == (_specint)bits % 4611686018427387904)
  _ensures((_specint)return / 4611686018427387904 == 2)
{
  return bits % 4611686018427387904ULL + 9223372036854775808ULL;
}

/* The number inside an index id: the low 56 bits with bit 49 set, so that its varint always has eight bytes. */
static inline uint64_t femu_fs_index_number(uint64_t bits)
  _ensures((_specint)return % 562949953421312 == (_specint)bits % 562949953421312)
  _ensures((_specint)return / 1125899906842624 == ((_specint)bits / 1125899906842624) % 64)
  _ensures(((_specint)return / 562949953421312) % 2 == 1)
{
  uint64_t top = (bits / 1125899906842624ULL) % 64U;
  return top * 1125899906842624ULL + 562949953421312ULL + bits % 562949953421312ULL;
}

#endif
