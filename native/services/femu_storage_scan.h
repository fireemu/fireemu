#ifndef FEMU_STORAGE_SCAN_H
#define FEMU_STORAGE_SCAN_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_svc_ascii.h"
#include "femu_svc_decimal.h"

/* The checks of Storage names, header values, byte ranges and numbers that requests carry. */

/* How many commas the bytes before `hi` hold. */
_include_pulse(FemuStorageList,
  let rec commas (s: Seq.seq FStar.UInt8.t) (hi: nat) : Tot nat (decreases hi) =
    if hi = 0 || hi > Seq.length s then 0
    else commas s (hi - 1) + (if FStar.UInt8.v (Seq.index s (hi - 1)) = 44 then 1 else 0)

  let commas_step (s: Seq.seq FStar.UInt8.t) (k: nat)
    : Lemma (requires k < Seq.length s)
            (ensures commas s (k + 1) == commas s k + (if FStar.UInt8.v (Seq.index s k) = 44 then 1 else 0)) = ()
)

#define FEMU_STORAGE_COMMAS(s, hi) ((_specint)_inline_pulse(FemuStorageList.commas (reveal val_##s) $((_specint)(hi))))
#define FEMU_STORAGE_CONTROL(c) ((c) < 32 || (c) == 127)
#define FEMU_STORAGE_U64_MAX 18446744073709551615ULL

/* A bucket named in a Firebase path: 1 to 222 bytes, no slash, no space, control or DEL byte. */
static inline bool femu_storage_bucket_name_ok(_array const uint8_t *name, size_t len)
  _requires(len <= name._length)
  _ensures(return == (len >= 1 && len <= 222 && _forall(size_t j, j < len ==> (name[j] != 47 && name[j] > 32 && name[j] != 127))))
{
  if (len == 0U || len > 222U) return false;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= name._length && len <= 222)
    _invariant(_forall(size_t j, j < i ==> (name[j] != 47 && name[j] > 32 && name[j] != 127)))
    _decreases(len - i)
  {
    uint8_t c = name[i];
    if (c == 47U || c <= 32U || c == 127U) return false;
    i++;
  }
  return true;
}

/* A value that can go into a response header: no control byte but the tab, and no DEL. */
static inline bool femu_storage_header_safe(_array const uint8_t *value, size_t len)
  _requires(len <= value._length)
  _ensures(return == _forall(size_t j, j < len ==> ((value[j] >= 32 || value[j] == 9) && value[j] != 127)))
{
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= value._length)
    _invariant(_forall(size_t j, j < i ==> ((value[j] >= 32 || value[j] == 9) && value[j] != 127)))
    _decreases(len - i)
  {
    uint8_t c = value[i];
    if ((c < 32U && c != 9U) || c == 127U) return false;
    i++;
  }
  return true;
}

/* A path that starts or ends with a slash or holds two slashes in a row. */
static inline bool femu_storage_empty_segment(_array const uint8_t *path, size_t len)
  _requires(len <= path._length)
  _ensures(return == (len > 0 && (path[0] == 47 || path[len - 1] == 47 ||
                                  _exists(size_t j, j + 1 < len && path[j] == 47 && path[j + 1] == 47))))
{
  if (len == 0U) return false;
  if (path[0] == 47U || path[len - 1U] == 47U) return true;
  size_t i = 0U;
  while (i + 1U < len)
    _invariant(i < len && len <= path._length)
    _invariant(_forall(size_t j, j < i ==> !(path[j] == 47 && path[j + 1] == 47)))
    _decreases(len - i)
  {
    if (path[i] == 47U && path[i + 1U] == 47U) return true;
    i++;
  }
  return false;
}

/* A name that no stored object can have: longer than 1024 bytes or holding a line feed. */
static inline bool femu_storage_unreadable_name(_array const uint8_t *name, size_t len)
  _requires(len <= name._length)
  _ensures(return == (len > 1024 || _exists(size_t j, j < len && name[j] == 10)))
{
  if (len > 1024U) return true;
  return femu_svc_find(name, 0U, len, 10U) < len;
}

/* No control byte and no DEL. */
static inline bool femu_storage_no_control(_array const uint8_t *text, size_t len)
  _requires(len <= text._length)
  _ensures(return == _forall(size_t j, j < len ==> !FEMU_STORAGE_CONTROL(text[j])))
{
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= text._length)
    _invariant(_forall(size_t j, j < i ==> !FEMU_STORAGE_CONTROL(text[j])))
    _decreases(len - i)
  {
    if (text[i] < 32U || text[i] == 127U) return false;
    i++;
  }
  return true;
}

/* An object name in a Firebase path (`utf8` says whether it is valid UTF-8): 1 to 1024 bytes, no slash at either end,
 * no control byte, DEL or two slashes in a row. */
static inline bool femu_storage_object_name_ok(_array const uint8_t *name, size_t len, bool utf8)
  _requires(len <= name._length)
  _ensures(return == (len >= 1 && len <= 1024 && name[0] != 47 && name[len - 1] != 47 && utf8 &&
                      _forall(size_t j, j < len ==> !FEMU_STORAGE_CONTROL(name[j])) &&
                      !_exists(size_t j, j + 1 < len && name[j] == 47 && name[j + 1] == 47)))
{
  if (len == 0U || len > 1024U) return false;
  if (name[0] == 47U || name[len - 1U] == 47U) return false;
  if (!utf8) return false;
  if (!femu_storage_no_control(name, len)) return false;
  return !femu_storage_empty_segment(name, len);
}

/* Why the JSON API refuses an object name: 0 it does not, 1 empty, 2 longer than 1024 bytes, 3 malformed UTF-8 or a
 * control byte, 4 `.` or `..`, 5 it starts with the `reserved_len` bytes of `reserved`. */
static inline uint32_t femu_storage_object_name_violation(_array const uint8_t *name, size_t len, bool utf8,
                                                          _array const uint8_t *reserved, size_t reserved_len)
  _requires(len <= name._length && reserved_len <= reserved._length)
  _ensures(return <= 5)
  _ensures((return == 1) == (len == 0))
  _ensures((return == 2) == (len > 1024))
  _ensures((return == 3) == (len >= 1 && len <= 1024 &&
                             (!utf8 || _exists(size_t j, j < len && FEMU_STORAGE_CONTROL(name[j])))))
  _ensures((return == 4) == (len >= 1 && len <= 2 && utf8 && name[0] == 46 && name[len - 1] == 46))
  _ensures(return == 5 ==> (reserved_len <= len && _forall(size_t j, j < reserved_len ==> name[j] == reserved[j])))
  _ensures((return == 0 && reserved_len <= len) ==> !_forall(size_t j, j < reserved_len ==> name[j] == reserved[j]))
{
  if (len == 0U) return 1U;
  if (len > 1024U) return 2U;
  if (!utf8 || !femu_storage_no_control(name, len)) return 3U;
  if (len <= 2U && name[0] == 46U && name[len - 1U] == 46U) return 4U;
  if (femu_svc_prefix(name, len, reserved, reserved_len)) return 5U;
  return 0U;
}

/* The bytes from `lo` to `hi` spell an optional plus sign, then digits of at most `limit`. */
#define FEMU_STORAGE_PLUS_DECIMAL(s, lo, hi, limit) \
  (((lo) < (hi) && s[lo] == 43 && (lo) + 1 < (hi) && \
    _forall(size_t k, ((lo) + 1 <= k && k < (hi)) ==> FEMU_SVC_DIGIT(s[k])) && \
    FEMU_SVC_DECIMAL(s, (lo) + 1, hi) <= (_specint)(limit)) || \
   ((lo) < (hi) && s[lo] != 43 && _forall(size_t k, ((lo) <= k && k < (hi)) ==> FEMU_SVC_DIGIT(s[k])) && \
    FEMU_SVC_DECIMAL(s, lo, hi) <= (_specint)(limit)))

/* An optional plus sign, then decimal digits of at most `limit`, from `lo` to `hi` (Rust's `usize::from_str`). */
static inline bool femu_storage_plus_decimal(_array const uint8_t *s, size_t lo, size_t hi, uint64_t limit,
                                             _out uint64_t *value)
  _requires(lo <= hi && hi <= s._length)
  _ensures(return == ((lo < hi && s[lo] == 43 && lo + 1 < hi &&
                       _forall(size_t j, (lo + 1 <= j && j < hi) ==> FEMU_SVC_DIGIT(s[j])) &&
                       FEMU_SVC_DECIMAL(s, lo + 1, hi) <= (_specint)limit) ||
                      (lo < hi && s[lo] != 43 && _forall(size_t j, (lo <= j && j < hi) ==> FEMU_SVC_DIGIT(s[j])) &&
                       FEMU_SVC_DECIMAL(s, lo, hi) <= (_specint)limit)))
  _ensures((_specint)*value ==
           (!return ? 0 : (s[lo] == 43 ? FEMU_SVC_DECIMAL(s, lo + 1, hi) : FEMU_SVC_DECIMAL(s, lo, hi))))
{
  size_t first = (lo < hi && s[lo] == 43U) ? lo + 1U : lo;
  return femu_svc_decimal_bounded(s, first, hi, limit, value);
}

/* What a `Range: bytes=` header asks of an object of `size` bytes once its numbers are read (`ParsedRange`): 0 nothing to
 * honour (a reversed range), 1 the bytes from `*start` to `*end`, 2 an unsatisfiable range, 3 a nonzero suffix of an
 * empty object. A suffix range (`bytes=-N`) gives N in `last`; otherwise `first` is the first byte and `last`, when
 * `last_given`, the last one. */
static inline uint32_t femu_storage_range_window(bool suffix, uint64_t first, bool last_given, uint64_t last,
                                                 uint64_t size, _out uint64_t *start, _out uint64_t *end)
  _ensures(return <= 3)
  _ensures(return == 1 ==> (*start <= *end && *end < size))
  _ensures(return != 1 ==> (*start == 0 && *end == 0))
  _ensures(suffix ==> (return == (last == 0 ? 2 : (size == 0 ? 3 : 1))))
  _ensures((suffix && return == 1) ==> ((_specint)*start == (last >= size ? 0 : (_specint)size - last) &&
                                        (_specint)*end == (_specint)size - 1))
  _ensures(!suffix ==> (return == ((last_given && last < first) ? 0 : (first >= size ? 2 : 1))))
  _ensures((!suffix && return == 1) ==> (*start == first &&
                                         (_specint)*end == ((last_given && last < size) ? (_specint)last : (_specint)size - 1)))
{
  *start = 0U;
  *end = 0U;
  if (suffix) {
    if (last == 0U) return 2U;
    if (size == 0U) return 3U;
    *start = last >= size ? 0U : size - last;
    *end = size - 1U;
    return 1U;
  }
  if (last_given && last < first) return 0U;
  if (first >= size) return 2U;
  *start = first;
  *end = (last_given && last < size) ? last : size - 1U;
  return 1U;
}

/* `Range: bytes=FIRST-LAST`, `bytes=FIRST-` or `bytes=-SUFFIX` with spaces and tabs around the header and the numbers,
 * read against an object of `size` bytes: what `femu_storage_range_window` answers, or 0 when the header is not one
 * range. */
static inline uint32_t femu_storage_range(_array const uint8_t *header, size_t len, uint64_t size,
                                          _out uint64_t *start, _out uint64_t *end)
  _requires(len <= header._length)
  _ensures(return <= 3)
  _ensures(return == 1 ==> (*start <= *end && *end < size))
  _ensures(return != 1 ==> (*start == 0 && *end == 0))
  _ensures(return == 3 ==> size == 0)
  _ensures(_forall(size_t j, j < len ==> header[j] != 45) ==> return == 0)
  _ensures(_exists(size_t j, j < len && header[j] == 44) ==> return == 0)
{
  *start = 0U;
  *end = 0U;
  size_t lo = femu_svc_blank_end(header, 0U, len);
  size_t hi = femu_svc_blank_start(header, lo, len);
  if (hi - lo < 6U || header[lo] != 98U || header[lo + 1U] != 121U || header[lo + 2U] != 116U ||
      header[lo + 3U] != 101U || header[lo + 4U] != 115U || header[lo + 5U] != 61U) {
    return 0U;
  }
  size_t spec = lo + 6U;
  if (femu_svc_find(header, 0U, len, 44U) < len) return 0U;
  size_t dash = femu_svc_find(header, spec, hi, 45U);
  if (dash == hi) return 0U;
  size_t first_lo = femu_svc_blank_end(header, spec, dash);
  size_t first_hi = femu_svc_blank_start(header, first_lo, dash);
  size_t last_lo = femu_svc_blank_end(header, dash + 1U, hi);
  size_t last_hi = femu_svc_blank_start(header, last_lo, hi);
  uint64_t first = 0U;
  uint64_t last = 0U;
  bool suffix = first_lo == first_hi;
  bool last_given = last_lo < last_hi;
  if (!suffix && !femu_svc_decimal_bounded(header, first_lo, first_hi, FEMU_STORAGE_U64_MAX, &first)) return 0U;
  if ((suffix || last_given) && !femu_svc_decimal_bounded(header, last_lo, last_hi, FEMU_STORAGE_U64_MAX, &last)) return 0U;
  return femu_storage_range_window(suffix, first, last_given, last, size, start, end);
}

/* Exactly one `*` from `lo` to `hi`. */
static inline bool femu_storage_star(_array const uint8_t *s, size_t lo, size_t hi)
  _requires(lo <= hi && hi <= s._length)
  _ensures(return == (hi == lo + 1 && s[lo] == 42))
{
  return hi - lo == 1U && s[lo] == 42U;
}

/* A resumable upload's `Content-Range: bytes FIRST-LAST/TOTAL` (the unit in any case, `*` for an unknown total) with
 * spaces and tabs around the header and after the unit: 0 it is none, 1 a status probe (`bytes STAR/TOTAL`), 2 the
 * close of an empty upload (`bytes STAR/0`), 3 a span from `*start` to `*end`. `*has_total` says whether a total was
 * given. */
static inline uint32_t femu_storage_content_range(_array const uint8_t *header, size_t len, _out uint64_t *start,
                                                  _out uint64_t *end, _out bool *has_total, _out uint64_t *total)
  _requires(len <= header._length)
  _ensures(return <= 3)
  _ensures(return == 2 ==> (*has_total && *total == 0))
  _ensures(return == 1 ==> !(*has_total && *total == 0))
  _ensures(!*has_total ==> *total == 0)
  _ensures(return != 3 ==> (*start == 0 && *end == 0))
  _ensures(_forall(size_t j, j < len ==> header[j] != 47) ==> return == 0)
{
  *start = 0U;
  *end = 0U;
  *has_total = false;
  *total = 0U;
  size_t lo = femu_svc_blank_end(header, 0U, len);
  size_t hi = femu_svc_blank_start(header, lo, len);
  if (hi - lo < 7U || femu_svc_lower(header[lo]) != 98U || femu_svc_lower(header[lo + 1U]) != 121U ||
      femu_svc_lower(header[lo + 2U]) != 116U || femu_svc_lower(header[lo + 3U]) != 101U ||
      femu_svc_lower(header[lo + 4U]) != 115U || header[lo + 5U] != 32U) {
    return 0U;
  }
  size_t rest = femu_svc_blank_end(header, lo + 6U, hi);
  size_t rest_end = femu_svc_blank_start(header, rest, hi);
  size_t slash = femu_svc_find(header, rest, rest_end, 47U);
  if (slash == rest || slash + 1U >= rest_end) return 0U;
  if (!femu_storage_star(header, slash + 1U, rest_end)) {
    uint64_t declared = 0U;
    if (!femu_svc_decimal_bounded(header, slash + 1U, rest_end, FEMU_STORAGE_U64_MAX, &declared)) return 0U;
    *has_total = true;
    *total = declared;
  }
  if (femu_storage_star(header, rest, slash)) return (*has_total && *total == 0U) ? 2U : 1U;
  size_t dash = femu_svc_find(header, rest, slash, 45U);
  if (dash == rest || dash + 1U >= slash) return 0U;
  uint64_t first = 0U;
  uint64_t last = 0U;
  if (!femu_svc_decimal_bounded(header, rest, dash, FEMU_STORAGE_U64_MAX, &first)) return 0U;
  if (!femu_svc_decimal_bounded(header, dash + 1U, slash, FEMU_STORAGE_U64_MAX, &last)) return 0U;
  *start = first;
  *end = last;
  return 3U;
}

/* `Content-Range: bytes FIRST-STAR/STAR` or `bytes FIRST-STAR/TOTAL`, the unit in lower case, spaces and tabs allowed
 * around the header, FIRST and TOTAL: a span with no stated end, which carries the rest of the object. */
static inline bool femu_storage_open_range(_array const uint8_t *header, size_t len, _out uint64_t *start,
                                           _out bool *has_total, _out uint64_t *total)
  _requires(len <= header._length)
  _ensures(!return ==> (*start == 0 && !*has_total && *total == 0))
  _ensures(!*has_total ==> *total == 0)
  _ensures(return ==> _exists(size_t j, j + 2 < len && header[j] == 45 && header[j + 1] == 42 && header[j + 2] == 47))
{
  *start = 0U;
  *has_total = false;
  *total = 0U;
  size_t lo = femu_svc_blank_end(header, 0U, len);
  size_t hi = femu_svc_blank_start(header, lo, len);
  if (hi - lo < 7U || header[lo] != 98U || header[lo + 1U] != 121U || header[lo + 2U] != 116U ||
      header[lo + 3U] != 101U || header[lo + 4U] != 115U || header[lo + 5U] != 32U) {
    return false;
  }
  size_t span = lo + 6U;
  size_t slash = femu_svc_find(header, span, hi, 47U);
  if (slash - span < 3U || slash + 1U >= hi || header[slash - 1U] != 42U || header[slash - 2U] != 45U) return false;
  uint64_t first = 0U;
  size_t first_lo = femu_svc_blank_end(header, span, slash - 2U);
  size_t first_hi = femu_svc_blank_start(header, first_lo, slash - 2U);
  if (!femu_svc_decimal_bounded(header, first_lo, first_hi, FEMU_STORAGE_U64_MAX, &first)) return false;
  bool declared = !femu_storage_star(header, slash + 1U, hi);
  uint64_t size = 0U;
  if (declared) {
    size_t total_lo = femu_svc_blank_end(header, slash + 1U, hi);
    size_t total_hi = femu_svc_blank_start(header, total_lo, hi);
    if (!femu_svc_decimal_bounded(header, total_lo, total_hi, FEMU_STORAGE_U64_MAX, &size)) return false;
  }
  *start = first;
  *has_total = declared;
  *total = size;
  return true;
}

/* The number of entries of a comma-separated list such as the download tokens: none when it is empty. */
static inline uint64_t femu_storage_csv_count(_array const uint8_t *csv, size_t len)
  _requires(len <= csv._length && (_specint)len <= 4611686018427387903)
  _ensures((_specint)return == (len == 0 ? 0 : FEMU_STORAGE_COMMAS(csv, len) + 1))
{
  if (len == 0U) return 0U;
  uint64_t commas = 0U;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= csv._length && (_specint)len <= 4611686018427387903 && (_specint)commas <= (_specint)i)
    _invariant((_specint)commas == FEMU_STORAGE_COMMAS(csv, i))
    _decreases(len - i)
  {
    _ghost_stmt(FemuStorageList.commas_step (reveal val_csv) (SizeT.v $(i)));
    if (csv[i] == 44U) commas++;
    i++;
  }
  return commas + 1U;
}

#endif
