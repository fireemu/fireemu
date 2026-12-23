#ifndef FEMU_FS_VALUE_LIMITS_H
#define FEMU_FS_VALUE_LIMITS_H
/* Firestore's limits on values, documents and request numbers, as decisions over scalars and bytes. Proved. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

static inline uint32_t femu_fs_request_nanos(uint32_t nanos, bool emulator)
  _requires(nanos < 1000000000)
  _ensures(return == (emulator ? nanos / 1000000 * 1000000 : nanos / 1000 * 1000))
  _ensures(return <= nanos)
{
  uint32_t unit = emulator ? 1000000U : 1000U;
  return nanos / unit * unit;
}

/* `0001-01-01T00:00:00Z` ..= `9999-12-31T23:59:59Z` in seconds. */
static inline bool femu_fs_timestamp_seconds_ok(int64_t seconds)
  _ensures(return == (seconds >= -62135596800 && seconds <= 253402300799))
{
  return seconds >= -62135596800LL && seconds <= 253402300799LL;
}

/* A string or bytes value reserves 89 bytes of the edition’s document budget. */
static inline bool femu_fs_value_bytes_ok(size_t len, bool enterprise)
  _ensures(return == (len <= (enterprise ? 16777127 : 1048487)))
{
  return len <= (enterprise ? 16777127U : 1048487U);
}

/* A value may sit at most 20 levels deep. */
static inline bool femu_fs_value_depth_ok(uint32_t depth)
  _ensures(return == (depth <= 20))
{
  return depth <= 20U;
}

/* An array or map at `depth` may hold values only above the deepest level, and an array may not sit in an array
 * ("Nested arrays are not allowed"). */
static inline bool femu_fs_container_ok(uint32_t depth, bool array, bool inside_array)
  _ensures(return == (depth < 20 && !(array && inside_array)))
{
  if (array && inside_array) return false;
  return depth < 20U;
}

/* A document's size is its name's, 32, and its fields'; it may be at most 1 MiB (Standard) or 16 MiB (Enterprise). */
static inline bool femu_fs_document_fits(uint64_t name_size, uint64_t fields_size, bool enterprise)
  _ensures(return == ((_specint)name_size + 32 + (_specint)fields_size <= (enterprise ? 16777216 : 1048576)))
{
  uint64_t budget = enterprise ? 16777184U : 1048544U;
  if (name_size > budget) return false;
  return fields_size <= budget - name_size;
}

/* What a reference or document name costs from `start` (the first byte after `/documents/`, or zero): one byte per
 * byte of each segment and one per segment, plus 16. Every byte is either in a segment or ends one with its slash, so
 * the sum is 17 plus the bytes after `start`. */
static inline uint64_t femu_fs_name_charge(_array const uint8_t *s, size_t n, size_t start)
  _requires(start <= n && n <= s._length && n < 9223372036854775807)
  _ensures(return == 17 + n - start)
{
  uint64_t size = 16U;
  uint64_t segment = 0U;
  size_t i = start;
  while (i < n)
    _invariant(start <= i && i <= n && n <= s._length && n < 9223372036854775807)
    _invariant(size + segment == 16 + i - start)
    _decreases(n - i)
  {
    if (s[i] == 47U) {
      size = size + segment + 1U;
      segment = 0U;
    } else {
      segment = segment + 1U;
    }
    i = i + 1U;
  }
  return size + segment + 1U;
}

/* A list request's page size: none (zero) means 100, a negative one or one beyond `int32` is refused, and a positive
 * `max_page` caps it. `*out` is zero on failure, so pass a local and use it only on success. */
static inline bool femu_fs_page_size(int64_t requested, size_t max_page, _out size_t *out)
  _ensures(return == (requested >= 0 && requested <= 2147483647))
  _ensures((return && requested == 0 && (max_page == 0 || max_page >= 100)) ==> *out == 100)
  _ensures((return && requested == 0 && max_page > 0 && max_page < 100) ==> *out == max_page)
  _ensures((return && requested > 0 && (max_page == 0 || (_specint)max_page >= (_specint)requested)) ==> (_specint)*out == (_specint)requested)
  _ensures((return && requested > 0 && max_page > 0 && (_specint)max_page < (_specint)requested) ==> *out == max_page)
{
  *out = 0U;
  if (requested < 0 || requested > 2147483647LL) return false;
  size_t size = 100U;
  if (requested != 0) size = (size_t)requested;
  if (max_page > 0U && size > max_page) size = max_page;
  *out = size;
  return true;
}

/* An `int32` field given as a JSON integer. */
static inline bool femu_fs_int32_ok(int64_t value)
  _ensures(return == (value >= -2147483648 && value <= 2147483647))
{
  return value >= -2147483648LL && value <= 2147483647LL;
}

/* An `int32` protobuf field: the low 32 bits of the varint, read as two's complement. */
static inline int64_t femu_fs_pb_int32(uint64_t varint)
  _ensures(varint % 4294967296 < 2147483648 ==> return == varint % 4294967296)
  _ensures(varint % 4294967296 >= 2147483648 ==> return == varint % 4294967296 - 4294967296)
{
  uint64_t low = varint % 4294967296ULL;
  if (low < 2147483648ULL) return (int64_t)low;
  return (int64_t)low - 4294967296LL;
}

/* Production keeps timestamps to the microsecond. */
static inline bool femu_fs_nanos_below_micros(uint32_t nanos)
  _ensures(return == (nanos % 1000 != 0))
{
  return nanos % 1000U != 0U;
}

/* An `IN` or `ARRAY_CONTAINS_ANY` filter compares at most 30 values. */
static inline bool femu_fs_in_values_overfull(size_t count)
  _ensures(return == (count > 30))
{
  return count > 30U;
}

/* How wide the Unicode white space at `s[0]` is (Rust's `char::is_whitespace`), or zero. */
#define FEMU_FS_SPACE1(c) ((c) == 32 || ((c) >= 9 && (c) <= 13))
#define FEMU_FS_SPACE2(s) ((s)[0] == 194 && ((s)[1] == 133 || (s)[1] == 160))
#define FEMU_FS_SPACE3(s)                                                                                             \
  (((s)[0] == 225 && (s)[1] == 154 && (s)[2] == 128) ||                                                               \
   ((s)[0] == 226 && (s)[1] == 128 &&                                                                                 \
    (((s)[2] >= 128 && (s)[2] <= 138) || (s)[2] == 168 || (s)[2] == 169 || (s)[2] == 175)) ||                         \
   ((s)[0] == 226 && (s)[1] == 129 && (s)[2] == 159) || ((s)[0] == 227 && (s)[1] == 128 && (s)[2] == 128))
static inline size_t femu_fs_space_width(_array const uint8_t *s, size_t n)
  _requires(n >= 1 && n <= s._length)
  _ensures(return == 0 || return == 1 || return == 2 || return == 3)
  _ensures((return == 1) == FEMU_FS_SPACE1(s[0]))
  _ensures((return == 2) == (n >= 2 && FEMU_FS_SPACE2(s)))
  _ensures((return == 3) == (n >= 3 && FEMU_FS_SPACE3(s)))
{
  uint8_t c = s[0];
  if (c == 32U || (c >= 9U && c <= 13U)) return 1U;
  if (n >= 2U && c == 194U && (s[1] == 133U || s[1] == 160U)) return 2U;
  if (n < 3U) return 0U;
  uint8_t b = s[1];
  uint8_t d = s[2];
  if (c == 225U && b == 154U && d == 128U) return 3U;
  if (c == 226U && b == 128U && ((d >= 128U && d <= 138U) || d == 168U || d == 169U || d == 175U)) return 3U;
  if (c == 226U && b == 129U && d == 159U) return 3U;
  if (c == 227U && b == 128U && d == 128U) return 3U;
  return 0U;
}

/* ASCII letters folded to lower case. */
#define FEMU_FS_LOWER(c) (((c) >= 65 && (c) <= 90) ? (c) + 32 : (c))
#define FEMU_FS_TRUE_WORD(s, n)                                                                                       \
  ((n == 1 && (FEMU_FS_LOWER((s)[0]) == 116 || FEMU_FS_LOWER((s)[0]) == 121 || (s)[0] == 49)) ||                      \
   (n == 3 && FEMU_FS_LOWER((s)[0]) == 121 && FEMU_FS_LOWER((s)[1]) == 101 && FEMU_FS_LOWER((s)[2]) == 115) ||        \
   (n == 4 && FEMU_FS_LOWER((s)[0]) == 116 && FEMU_FS_LOWER((s)[1]) == 114 && FEMU_FS_LOWER((s)[2]) == 117 &&         \
    FEMU_FS_LOWER((s)[3]) == 101))
#define FEMU_FS_FALSE_WORD(s, n)                                                                                      \
  ((n == 1 && (FEMU_FS_LOWER((s)[0]) == 102 || FEMU_FS_LOWER((s)[0]) == 110 || (s)[0] == 48)) ||                      \
   (n == 2 && FEMU_FS_LOWER((s)[0]) == 110 && FEMU_FS_LOWER((s)[1]) == 111) ||                                        \
   (n == 5 && FEMU_FS_LOWER((s)[0]) == 102 && FEMU_FS_LOWER((s)[1]) == 97 && FEMU_FS_LOWER((s)[2]) == 108 &&          \
    FEMU_FS_LOWER((s)[3]) == 115 && FEMU_FS_LOWER((s)[4]) == 101))

static inline uint8_t femu_fs_lower(uint8_t c)
  _ensures(return == FEMU_FS_LOWER(c))
{
  if (c >= 65U && c <= 90U) return (uint8_t)(c + 32U);
  return c;
}

/* Whether `p[0..len)` spells `lower[0..m)` with ASCII letters in any case (`lower` is in lower case). */
static inline bool femu_fs_ascii_ieq(_array const uint8_t *p, size_t len, _array const uint8_t *lower, size_t m)
  _requires(len <= p._length && m <= lower._length)
  _ensures(return == (len == m && _forall(size_t j, j < len ==> FEMU_FS_LOWER(p[j]) == lower[j])))
{
  if (len != m) return false;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len == m && len <= p._length && m <= lower._length)
    _invariant(_forall(size_t j, j < i ==> FEMU_FS_LOWER(p[j]) == lower[j]))
    _decreases(len - i)
  {
    if (femu_fs_lower(p[i]) != lower[i]) return false;
    i++;
  }
  return true;
}

/* A boolean query parameter: `true`, `t`, `yes`, `y`, `1` or `false`, `f`, `no`, `n`, `0`, in any case. `*out` is
 * false on failure, so pass a local and copy it only on success. */
static inline bool femu_fs_bool_param(_array const uint8_t *s, size_t n, _out bool *out)
  _requires(n <= s._length)
  _ensures(return == (FEMU_FS_TRUE_WORD(s, n) || FEMU_FS_FALSE_WORD(s, n)))
  _ensures(return ==> *out == FEMU_FS_TRUE_WORD(s, n))
{
  *out = false;
  if (n == 0U || n > 5U) return false;
  uint8_t a = femu_fs_lower(s[0]);
  if (n == 1U) {
    *out = a == 116U || a == 121U || a == 49U;
    return *out || a == 102U || a == 110U || a == 48U;
  }
  uint8_t b = femu_fs_lower(s[1]);
  if (n == 2U) return a == 110U && b == 111U;
  uint8_t c = femu_fs_lower(s[2]);
  if (n == 3U) {
    *out = a == 121U && b == 101U && c == 115U;
    return *out;
  }
  uint8_t d = femu_fs_lower(s[3]);
  if (n == 4U) {
    *out = a == 116U && b == 114U && c == 117U && d == 101U;
    return *out;
  }
  uint8_t e = femu_fs_lower(s[4]);
  return a == 102U && b == 97U && c == 108U && d == 115U && e == 101U;
}

/* The first `c` in `s[from..n)`, or `n`. */
static inline size_t femu_fs_byte_at(_array const uint8_t *s, size_t n, size_t from, uint8_t c)
  _requires(from <= n && n <= s._length)
  _ensures(from <= return && return <= n)
  _ensures(return < n ==> s[return] == c)
  _ensures(_forall(size_t j, (from <= j && j < return) ==> s[j] != c))
{
  size_t i = from;
  while (i < n)
    _invariant(from <= i && i <= n && n <= s._length)
    _invariant(_forall(size_t j, (from <= j && j < i) ==> s[j] != c))
    _decreases(n - i)
  {
    if (s[i] == c) return i;
    i++;
  }
  return n;
}

/* Whether `s[lo..hi)` is all `0`. */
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

/* Ten digits after `d`. */
#define FEMU_FS_TS_DIGIT(c) ((c) >= 48 && (c) <= 57)
#define FEMU_FS_TS_TEN_DIGITS(s, d) \
  (FEMU_FS_TS_DIGIT((s)[d + 1]) && FEMU_FS_TS_DIGIT((s)[d + 2]) && FEMU_FS_TS_DIGIT((s)[d + 3]) && \
   FEMU_FS_TS_DIGIT((s)[d + 4]) && FEMU_FS_TS_DIGIT((s)[d + 5]) && FEMU_FS_TS_DIGIT((s)[d + 6]) && \
   FEMU_FS_TS_DIGIT((s)[d + 7]) && FEMU_FS_TS_DIGIT((s)[d + 8]) && FEMU_FS_TS_DIGIT((s)[d + 9]) && \
   FEMU_FS_TS_DIGIT((s)[d + 10]))
/* More than nine digits after the `.` at `d`. */
#define FEMU_FS_TS_LONG_FRACTION(s, n, d) (d < n && n - d > 10 && FEMU_FS_TS_TEN_DIGITS(s, d))
/* The year before the first `-` at `dash`, after an optional `+`, is made of zeros only. */
#define FEMU_FS_TS_ZERO_YEAR(s, dash) \
  (((dash > 0 && (s)[0] == 43) ==> (1 < dash && _forall(size_t j, (1 <= j && j < dash) ==> (s)[j] == 48))) && \
   (!(dash > 0 && (s)[0] == 43) ==> (0 < dash && _forall(size_t j, j < dash ==> (s)[j] == 48))))

/* Whether more than nine digits follow the `.` at `d` (`d == n` when there is none). */
static inline bool femu_fs_long_fraction(_array const uint8_t *s, size_t n, size_t d)
  _requires(d <= n && n <= s._length)
  _ensures(return == FEMU_FS_TS_LONG_FRACTION(s, n, d))
{
  if (n - d <= 10U) return false;
  return FEMU_FS_TS_TEN_DIGITS(s, d);
}

/* Production's refusal of a timestamp text the strict decoder could not read: 0 none, 1 no `Z` and no `+hh:mm` or
 * `-hh:mm` at the end, 2 beyond its limits: a year of more than four bytes before the first `-`, the year zero (zeros
 * only, after an optional `+`), or more than nine digits after the first `.`. `*dash` and `*dot` are the first `-` and
 * the first `.` (or `n`). */
#define FEMU_FS_TS_OFFSET(s, n) ((n > 0 && (s)[n - 1] == 90) || (n > 6 && ((s)[n - 6] == 43 || (s)[n - 6] == 45) && (s)[n - 3] == 58))
static inline uint32_t femu_fs_timestamp_text_problem(_array const uint8_t *s, size_t n, _out size_t *dash, _out size_t *dot)
  _requires(n <= s._length)
  _ensures(return <= 2)
  _ensures(*dash <= n && (*dash < n ==> s[*dash] == 45) && _forall(size_t j, j < *dash ==> s[j] != 45))
  _ensures(*dot <= n && (*dot < n ==> s[*dot] == 46) && _forall(size_t j, j < *dot ==> s[j] != 46))
  _ensures((return == 1) == !FEMU_FS_TS_OFFSET(s, n))
  _ensures((return == 2) == (FEMU_FS_TS_OFFSET(s, n) && (*dash > 4 || FEMU_FS_TS_ZERO_YEAR(s, *dash) ||
                                                          FEMU_FS_TS_LONG_FRACTION(s, n, *dot))))
{
  size_t year_len = femu_fs_byte_at(s, n, 0U, 45U);
  size_t first_dot = femu_fs_byte_at(s, n, 0U, 46U);
  *dash = year_len;
  *dot = first_dot;
  bool offset_ok = (n > 0U && s[n - 1U] == 90U) || (n > 6U && (s[n - 6U] == 43U || s[n - 6U] == 45U) && s[n - 3U] == 58U);
  if (!offset_ok) return 1U;
  size_t first = (year_len > 0U && s[0] == 43U) ? 1U : 0U;
  /* Zeros are digits, so a year of zeros alone is the year zero. */
  bool zeros = femu_fs_all_zeros(s, first, year_len);
  bool year_zero = first < year_len && zeros;
  bool long_fraction = femu_fs_long_fraction(s, n, first_dot);
  if (year_len > 4U) return 2U;
  if (year_zero) return 2U;
  if (long_fraction) return 2U;
  return 0U;
}

#endif
