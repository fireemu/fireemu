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
#define FEMU_STORAGE_CONTROL(c) ((c) == 0 || (c) == 10 || (c) == 13)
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

/* No NUL, LF or CR byte. */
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
    if (text[i] == 0U || text[i] == 10U || text[i] == 13U) return false;
    i++;
  }
  return true;
}

/* An object name in a Firebase path (`utf8` says whether it is valid UTF-8): 1 to 1024 bytes, no slash at either end,
 * no NUL, LF, CR or two slashes in a row. */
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
 * NUL, LF or CR byte, 4 `.` or `..`, 5 it starts with the `reserved_len` bytes of `reserved`. */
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

/* The header starts with `bytes` and then `sep` (`=` for Range, a space for Content-Range). */
#define FEMU_STORAGE_BYTES_UNIT(s, sep) \
  (s[0] == 98 && s[1] == 121 && s[2] == 116 && s[3] == 101 && s[4] == 115 && s[5] == (sep))

/* The bytes from `lo` to `hi` are decimal digits, at least one, of a number that fits in 64 bits. */
#define FEMU_STORAGE_U64_DIGITS(s, lo, hi) \
  ((lo) < (hi) && _forall(_specint k, ((lo) <= k && k < (hi)) ==> FEMU_SVC_DIGIT(s[k])) && \
   FEMU_SVC_DECIMAL(s, lo, hi) <= (_specint)FEMU_STORAGE_U64_MAX)

/* The bytes from `lo` to `hi` are one `*`. */
#define FEMU_STORAGE_STAR_AT(s, lo, hi) ((hi) == (lo) + 1 && s[lo] == 42)

/* A `Content-Range` TOTAL from `lo` to `hi`: `*` for an unknown one, or decimal digits. */
#define FEMU_STORAGE_TOTAL_FORM(s, lo, hi) (FEMU_STORAGE_STAR_AT(s, lo, hi) || FEMU_STORAGE_U64_DIGITS(s, lo, hi))

/* What that TOTAL gives: whether there is one, and its number. */
#define FEMU_STORAGE_TOTAL_READ(s, lo, hi, has_total, total) \
  ((has_total) == !FEMU_STORAGE_STAR_AT(s, lo, hi) && \
   (_specint)(total) == (FEMU_STORAGE_STAR_AT(s, lo, hi) ? 0 : FEMU_SVC_DECIMAL(s, lo, hi)))

/* After the spaces and tabs that start the header, at `at`, the unit `bytes` and then `sep`. */
#define FEMU_STORAGE_LEADS_WITH_UNIT(s, len, sep) \
  _exists(size_t at, (at) + 6 <= (len) && _forall(size_t j, j < at ==> FEMU_SVC_BLANK(s[j])) && \
          s[at] == 98 && s[at + 1] == 121 && s[at + 2] == 116 && s[at + 3] == 101 && s[at + 4] == 115 && \
          s[at + 5] == (sep))

/* The same with the unit in any case. */
#define FEMU_STORAGE_LEADS_WITH_ANY_CASE_UNIT(s, len, sep) \
  _exists(size_t at, (at) + 6 <= (len) && _forall(size_t j, j < at ==> FEMU_SVC_BLANK(s[j])) && \
          FEMU_SVC_LOWER(s[at]) == 98 && FEMU_SVC_LOWER(s[at + 1]) == 121 && FEMU_SVC_LOWER(s[at + 2]) == 116 && \
          FEMU_SVC_LOWER(s[at + 3]) == 101 && FEMU_SVC_LOWER(s[at + 4]) == 115 && s[at + 5] == (sep))

/* `FIRST-LAST/TOTAL` from `lo` to `hi`, the dash at `d` and the slash at `slash`: FIRST and LAST decimal digits, TOTAL
 * `*` or decimal digits. */
#define FEMU_STORAGE_SPAN_HEAD(s, lo, d, slash, hi) \
  ((lo) < (d) && (d) + 1 < (slash) && (slash) + 1 < (hi) && s[d] == 45 && s[slash] == 47 && \
   FEMU_STORAGE_U64_DIGITS(s, lo, d) && FEMU_STORAGE_U64_DIGITS(s, (d) + 1, slash))
#define FEMU_STORAGE_SPAN_FORM(s, lo, d, slash, hi) \
  (FEMU_STORAGE_SPAN_HEAD(s, lo, d, slash, hi) && FEMU_STORAGE_TOTAL_FORM(s, (slash) + 1, hi))

/* `STAR/TOTAL` from `lo` to `hi`, the slash at `slash`, TOTAL `*` or decimal digits. */
#define FEMU_STORAGE_PROBE_HEAD(s, lo, slash, hi) ((slash) == (lo) + 1 && (slash) + 1 < (hi) && s[lo] == 42 && s[slash] == 47)
#define FEMU_STORAGE_PROBE_FORM(s, lo, slash, hi) \
  (FEMU_STORAGE_PROBE_HEAD(s, lo, slash, hi) && FEMU_STORAGE_TOTAL_FORM(s, (slash) + 1, hi))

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
  /* Nothing is read from a header that does not start with the unit (`items=0-5`). */
  _ensures(return != 0 ==> FEMU_STORAGE_LEADS_WITH_UNIT(header, len, 61))
  /* `bytes=FIRST-LAST` and `bytes=FIRST-` are read: what is asked is what `femu_storage_range_window` answers. */
  _ensures(_forall(size_t d, (6 < d && d < len && FEMU_STORAGE_BYTES_UNIT(header, 61) && header[d] == 45 &&
                              FEMU_STORAGE_U64_DIGITS(header, 6, d) &&
                              (d + 1 == len || FEMU_STORAGE_U64_DIGITS(header, d + 1, len))) ==>
                             (return == ((d + 1 < len && FEMU_SVC_DECIMAL(header, d + 1, len) < FEMU_SVC_DECIMAL(header, 6, d)) ? 0 :
                                         (FEMU_SVC_DECIMAL(header, 6, d) >= (_specint)size ? 2 : 1)) &&
                              (return == 1 ==> ((_specint)*start == FEMU_SVC_DECIMAL(header, 6, d) &&
                                                (_specint)*end == ((d + 1 < len && FEMU_SVC_DECIMAL(header, d + 1, len) < (_specint)size) ?
                                                                   FEMU_SVC_DECIMAL(header, d + 1, len) : (_specint)size - 1))))))
  /* `bytes=-SUFFIX` is read: the last SUFFIX bytes. */
  _ensures((7 < len && FEMU_STORAGE_BYTES_UNIT(header, 61) && header[6] == 45 && FEMU_STORAGE_U64_DIGITS(header, 7, len)) ==>
           (return == (FEMU_SVC_DECIMAL(header, 7, len) == 0 ? 2 : (size == 0 ? 3 : 1)) &&
            (return == 1 ==> ((_specint)*start == (FEMU_SVC_DECIMAL(header, 7, len) >= (_specint)size ? 0 :
                                                   (_specint)size - FEMU_SVC_DECIMAL(header, 7, len)) &&
                              (_specint)*end == (_specint)size - 1))))
{
  *start = 0U;
  *end = 0U;
  size_t lo = femu_svc_blank_end(header, 0U, len);
  size_t hi = femu_svc_blank_start(header, lo, len);
  if (hi - lo < 6U || header[lo] != 98U || header[lo + 1U] != 121U || header[lo + 2U] != 116U ||
      header[lo + 3U] != 101U || header[lo + 4U] != 115U || header[lo + 5U] != 61U) {
    return 0U;
  }
  _assert(_exists(size_t at = lo, (at) + 6 <= len && _forall(size_t j, j < at ==> FEMU_SVC_BLANK(header[j])) &&
                  header[at] == 98 && header[at + 1] == 121 && header[at + 2] == 116 && header[at + 3] == 101 &&
                  header[at + 4] == 115 && header[at + 5] == 61));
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

/* The total of a `Content-Range` from `lo` to `hi`: `*` for an unknown one, or decimal digits. */
static inline bool femu_storage_declared_total(_array const uint8_t *header, size_t lo, size_t hi, _out bool *has_total,
                                               _out uint64_t *total)
  _requires(lo <= hi && hi <= header._length)
  _ensures(return == ((hi == lo + 1 && header[lo] == 42) ||
                      (lo < hi && _forall(size_t k, (lo <= k && k < hi) ==> FEMU_SVC_DIGIT(header[k])) &&
                       FEMU_SVC_DECIMAL(header, lo, hi) <= (_specint)FEMU_STORAGE_U64_MAX)))
  _ensures(*has_total == (return && !(hi == lo + 1 && header[lo] == 42)))
  _ensures((_specint)*total == (*has_total ? FEMU_SVC_DECIMAL(header, lo, hi) : 0))
  _ensures(FEMU_STORAGE_U64_DIGITS(header, lo, hi) ==> (return && *has_total))
  _ensures(FEMU_STORAGE_STAR_AT(header, lo, hi) ==> (return && !*has_total))
{
  *has_total = false;
  *total = 0U;
  if (femu_storage_star(header, lo, hi)) return true;
  uint64_t declared = 0U;
  if (!femu_svc_decimal_bounded(header, lo, hi, FEMU_STORAGE_U64_MAX, &declared)) return false;
  *has_total = true;
  *total = declared;
  return true;
}

/* `FIRST-LAST` from `lo` to `hi`, both numbers decimal digits. */
static inline bool femu_storage_span(_array const uint8_t *header, size_t lo, size_t hi, _out uint64_t *start,
                                     _out uint64_t *end)
  _requires(lo <= hi && hi <= header._length)
  _ensures(!return ==> (*start == 0 && *end == 0))
  _ensures(_forall(size_t d, (lo < d && d + 1 < hi && header[d] == 45 && FEMU_STORAGE_U64_DIGITS(header, lo, d) &&
                              FEMU_STORAGE_U64_DIGITS(header, d + 1, hi)) ==>
                             (return && (_specint)*start == FEMU_SVC_DECIMAL(header, lo, d) &&
                              (_specint)*end == FEMU_SVC_DECIMAL(header, d + 1, hi))))
{
  *start = 0U;
  *end = 0U;
  size_t dash = femu_svc_find(header, lo, hi, 45U);
  if (dash == lo || hi - dash < 2U) return false;
  uint64_t first = 0U;
  uint64_t last = 0U;
  if (!femu_svc_decimal_bounded(header, lo, dash, FEMU_STORAGE_U64_MAX, &first)) return false;
  if (!femu_svc_decimal_bounded(header, dash + 1U, hi, FEMU_STORAGE_U64_MAX, &last)) return false;
  *start = first;
  *end = last;
  return true;
}

/* What follows the unit of a `Content-Range`, from `lo` to `hi`: `STAR/TOTAL` (1 a status probe, 2 the close of an
 * empty upload when TOTAL is 0), `FIRST-LAST/TOTAL` (3 a span from `*start` to `*end`), or 0 neither. TOTAL is `*` or
 * decimal digits, and `*has_total` says which. */
static inline uint32_t femu_storage_content_spec(_array const uint8_t *header, size_t lo, size_t hi, _out uint64_t *start,
                                                 _out uint64_t *end, _out bool *has_total, _out uint64_t *total)
  _requires(lo <= hi && hi <= header._length)
  _ensures(return <= 3)
  _ensures(return == 2 ==> (*has_total && *total == 0))
  _ensures(return == 1 ==> !(*has_total && *total == 0))
  _ensures(!*has_total ==> *total == 0)
  _ensures(return != 3 ==> (*start == 0 && *end == 0))
  _ensures(_forall(size_t j, (lo <= j && j < hi) ==> header[j] != 47) ==> return == 0)
  _ensures(_forall(size_t d, _forall(size_t slash, FEMU_STORAGE_SPAN_FORM(header, lo, d, slash, hi) ==>
             (return == 3 && (_specint)*start == FEMU_SVC_DECIMAL(header, lo, d) &&
              (_specint)*end == FEMU_SVC_DECIMAL(header, d + 1, slash) &&
              FEMU_STORAGE_TOTAL_READ(header, slash + 1, hi, *has_total, *total)))))
  /* The slash is named so that the prover has its position. */
  _ensures(_forall(size_t slash, FEMU_STORAGE_PROBE_FORM(header, lo, slash, hi) ==>
             (return == ((*has_total && *total == 0) ? 2 : 1) &&
              FEMU_STORAGE_TOTAL_READ(header, slash + 1, hi, *has_total, *total))))
{
  *start = 0U;
  *end = 0U;
  *has_total = false;
  *total = 0U;
  size_t slash = femu_svc_find(header, lo, hi, 47U);
  if (slash == lo || hi - slash < 2U) return 0U;
  _assert(lo <= slash && slash < hi);
  _assert(header[slash] == 47);
  _assert(_exists(size_t j, lo <= j && j < hi && header[j] == 47));
  bool declared = false;
  uint64_t size = 0U;
  if (!femu_storage_declared_total(header, slash + 1U, hi, &declared, &size)) return 0U;
  *has_total = declared;
  *total = size;
  /* Hints for the probe: the slash found is the one after a leading star, and its total was read. */
  _assert(_forall(size_t at, (at == lo + 1 && at < hi && header[lo] == 42 && header[at] == 47) ==> at == slash));
  _assert(FEMU_STORAGE_U64_DIGITS(header, slash + 1, hi) ==>
          (declared && (_specint)size == FEMU_SVC_DECIMAL(header, slash + 1, hi)));
  _assert(FEMU_STORAGE_STAR_AT(header, slash + 1, hi) ==> (!declared && size == 0));
  if (femu_storage_star(header, lo, slash)) return (declared && size == 0U) ? 2U : 1U;
  uint64_t first = 0U;
  uint64_t last = 0U;
  if (!femu_storage_span(header, lo, slash, &first, &last)) return 0U;
  *start = first;
  *end = last;
  return 3U;
}

/* The bytes from `lo` to `hi` start with the unit `bytes` in any case and a space, and go on after it. */
static inline bool femu_storage_any_case_unit(_array const uint8_t *header, size_t lo, size_t hi)
  _requires(lo <= hi && hi <= header._length)
  _ensures(return == (hi - lo >= 7 && FEMU_SVC_LOWER(header[lo]) == 98 && FEMU_SVC_LOWER(header[lo + 1]) == 121 &&
                      FEMU_SVC_LOWER(header[lo + 2]) == 116 && FEMU_SVC_LOWER(header[lo + 3]) == 101 &&
                      FEMU_SVC_LOWER(header[lo + 4]) == 115 && header[lo + 5] == 32))
{
  return hi - lo >= 7U && femu_svc_lower(header[lo]) == 98U && femu_svc_lower(header[lo + 1U]) == 121U &&
         femu_svc_lower(header[lo + 2U]) == 116U && femu_svc_lower(header[lo + 3U]) == 101U &&
         femu_svc_lower(header[lo + 4U]) == 115U && header[lo + 5U] == 32U;
}

/* A resumable upload's `Content-Range: bytes FIRST-LAST/TOTAL` (the unit in any case, `*` for an unknown total) with
 * spaces and tabs around the header and after the unit: what `femu_storage_content_spec` answers for the rest. */
static inline uint32_t femu_storage_content_range(_array const uint8_t *header, size_t len, _out uint64_t *start,
                                                  _out uint64_t *end, _out bool *has_total, _out uint64_t *total)
  _requires(len <= header._length)
  _ensures(return <= 3)
  _ensures(return == 2 ==> (*has_total && *total == 0))
  _ensures(return == 1 ==> !(*has_total && *total == 0))
  _ensures(!*has_total ==> *total == 0)
  _ensures(return != 3 ==> (*start == 0 && *end == 0))
  _ensures(_forall(size_t j, j < len ==> header[j] != 47) ==> return == 0)
  /* Nothing is read from a header that does not start with the unit (`foo/bar`). */
  _ensures(return != 0 ==> FEMU_STORAGE_LEADS_WITH_ANY_CASE_UNIT(header, len, 32))
  /* `bytes FIRST-LAST/TOTAL` is read as a span with its numbers, with TOTAL in digits or `*`. */
  _ensures(_forall(size_t d, _forall(size_t slash,
             (FEMU_STORAGE_BYTES_UNIT(header, 32) && FEMU_STORAGE_SPAN_HEAD(header, 6, d, slash, len) &&
              FEMU_STORAGE_U64_DIGITS(header, slash + 1, len)) ==>
             (return == 3 && (_specint)*start == FEMU_SVC_DECIMAL(header, 6, d) &&
              (_specint)*end == FEMU_SVC_DECIMAL(header, d + 1, slash) && *has_total &&
              (_specint)*total == FEMU_SVC_DECIMAL(header, slash + 1, len)))))
  _ensures(_forall(size_t d, _forall(size_t slash,
             (FEMU_STORAGE_BYTES_UNIT(header, 32) && FEMU_STORAGE_SPAN_HEAD(header, 6, d, slash, len) &&
              FEMU_STORAGE_STAR_AT(header, slash + 1, len)) ==>
             (return == 3 && (_specint)*start == FEMU_SVC_DECIMAL(header, 6, d) &&
              (_specint)*end == FEMU_SVC_DECIMAL(header, d + 1, slash) && !*has_total))))
  /* `bytes STAR/TOTAL` is read as a probe, or as the close of an empty upload when TOTAL is 0; `bytes STAR/STAR` as a
   * probe with no total. */
  _ensures(_forall(size_t slash, (FEMU_STORAGE_BYTES_UNIT(header, 32) && FEMU_STORAGE_PROBE_HEAD(header, 6, slash, len) &&
                                  FEMU_STORAGE_U64_DIGITS(header, slash + 1, len)) ==>
             (return == (FEMU_SVC_DECIMAL(header, slash + 1, len) == 0 ? 2 : 1) && *has_total &&
              (_specint)*total == FEMU_SVC_DECIMAL(header, slash + 1, len))))
  _ensures(_forall(size_t slash, (FEMU_STORAGE_BYTES_UNIT(header, 32) && FEMU_STORAGE_PROBE_HEAD(header, 6, slash, len) &&
                                  FEMU_STORAGE_STAR_AT(header, slash + 1, len)) ==>
             (return == 1 && !*has_total)))
{
  *start = 0U;
  *end = 0U;
  *has_total = false;
  *total = 0U;
  size_t lo = femu_svc_blank_end(header, 0U, len);
  size_t hi = femu_svc_blank_start(header, lo, len);
  /* Hints: a header with no blanks around it is read whole. */
  _assert(_forall(size_t d, _forall(size_t slash,
            (FEMU_STORAGE_BYTES_UNIT(header, 32) && FEMU_STORAGE_SPAN_FORM(header, 6, d, slash, len)) ==>
            (lo == 0 && hi == len))));
  _assert(_forall(size_t slash, (FEMU_STORAGE_BYTES_UNIT(header, 32) && FEMU_STORAGE_PROBE_FORM(header, 6, slash, len)) ==>
                                (lo == 0 && hi == len)));
  if (!femu_storage_any_case_unit(header, lo, hi)) return 0U;
  _assert(_exists(size_t at = lo, (at) + 6 <= len && _forall(size_t j, j < at ==> FEMU_SVC_BLANK(header[j])) &&
                  FEMU_SVC_LOWER(header[at]) == 98 && FEMU_SVC_LOWER(header[at + 1]) == 121 &&
                  FEMU_SVC_LOWER(header[at + 2]) == 116 && FEMU_SVC_LOWER(header[at + 3]) == 101 &&
                  FEMU_SVC_LOWER(header[at + 4]) == 115 && header[at + 5] == 32));
  size_t rest = femu_svc_blank_end(header, lo + 6U, hi);
  size_t rest_end = femu_svc_blank_start(header, rest, hi);
  /* Hints: a header with no blanks around it or after the unit is read whole. */
  _assert(_forall(size_t d, _forall(size_t slash,
            (FEMU_STORAGE_BYTES_UNIT(header, 32) && FEMU_STORAGE_SPAN_FORM(header, 6, d, slash, len)) ==>
            (lo == 0 && hi == len && rest == 6 && rest_end == len))));
  _assert(_forall(size_t slash, (FEMU_STORAGE_BYTES_UNIT(header, 32) && FEMU_STORAGE_PROBE_FORM(header, 6, slash, len)) ==>
                                (lo == 0 && hi == len && rest == 6 && rest_end == len)));
  _assert(_forall(size_t d, _forall(size_t slash,
            (FEMU_STORAGE_BYTES_UNIT(header, 32) && FEMU_STORAGE_SPAN_FORM(header, 6, d, slash, len)) ==>
            FEMU_STORAGE_SPAN_FORM(header, rest, d, slash, rest_end))));
  _assert(_forall(size_t slash, (FEMU_STORAGE_BYTES_UNIT(header, 32) && FEMU_STORAGE_PROBE_FORM(header, 6, slash, len)) ==>
                                FEMU_STORAGE_PROBE_FORM(header, rest, slash, rest_end)));
  return femu_storage_content_spec(header, rest, rest_end, start, end, has_total, total);
}

/* `Content-Range: bytes FIRST-STAR/STAR` or `bytes FIRST-STAR/TOTAL`, the unit in lower case, spaces and tabs allowed
 * around the header, FIRST and TOTAL: a span with no stated end, which carries the rest of the object. The outputs are
 * written only when it is one. */
static inline bool femu_storage_open_range(_array const uint8_t *header, size_t len, uint64_t *start, bool *has_total,
                                           uint64_t *total)
  _requires(len <= header._length)
  _ensures(!return ==> (*start == _old(*start) && *has_total == _old(*has_total) && *total == _old(*total)))
  _ensures((return && !*has_total) ==> *total == 0)
  _ensures(return ==> _exists(size_t j, j + 2 < len && header[j] == 45 && header[j + 1] == 42 && header[j + 2] == 47))
  /* Nothing is read from a header that does not start with the unit (`foo-STAR/bar`). */
  _ensures(return ==> FEMU_STORAGE_LEADS_WITH_UNIT(header, len, 32))
  /* `bytes FIRST-STAR/TOTAL`, TOTAL `*` or decimal digits, is read with its numbers. */
  _ensures(_forall(size_t slash, (8 < slash && slash + 1 < len && FEMU_STORAGE_BYTES_UNIT(header, 32) &&
                                  header[slash - 2] == 45 && header[slash - 1] == 42 && header[slash] == 47 &&
                                  FEMU_STORAGE_U64_DIGITS(header, 6, slash - 2) &&
                                  FEMU_STORAGE_TOTAL_FORM(header, slash + 1, len)) ==>
                                 (return && (_specint)*start == FEMU_SVC_DECIMAL(header, 6, slash - 2) &&
                                  FEMU_STORAGE_TOTAL_READ(header, slash + 1, len, *has_total, *total))))
{
  size_t lo = femu_svc_blank_end(header, 0U, len);
  size_t hi = femu_svc_blank_start(header, lo, len);
  if (hi - lo < 7U || header[lo] != 98U || header[lo + 1U] != 121U || header[lo + 2U] != 116U ||
      header[lo + 3U] != 101U || header[lo + 4U] != 115U || header[lo + 5U] != 32U) {
    return false;
  }
  _assert(_exists(size_t at = lo, (at) + 6 <= len && _forall(size_t j, j < at ==> FEMU_SVC_BLANK(header[j])) &&
                  header[at] == 98 && header[at + 1] == 121 && header[at + 2] == 116 && header[at + 3] == 101 &&
                  header[at + 4] == 115 && header[at + 5] == 32));
  size_t span = lo + 6U;
  size_t slash = femu_svc_find(header, span, hi, 47U);
  if (slash - span < 3U || hi - slash < 2U || header[slash - 1U] != 42U || header[slash - 2U] != 45U) return false;
  uint64_t first = 0U;
  size_t first_lo = femu_svc_blank_end(header, span, slash - 2U);
  size_t first_hi = femu_svc_blank_start(header, first_lo, slash - 2U);
  if (!femu_svc_decimal_bounded(header, first_lo, first_hi, FEMU_STORAGE_U64_MAX, &first)) return false;
  bool declared = !femu_storage_star(header, slash + 1U, hi);
  uint64_t size = 0U;
  if (declared) {
    size_t total_lo = femu_svc_blank_end(header, slash + 1U, hi);
    size_t total_hi = femu_svc_blank_start(header, total_lo, hi);
    /* Hints: TOTAL is not a star here, so digits are read whole. */
    _assert(!FEMU_STORAGE_STAR_AT(header, slash + 1, hi));
    _assert(FEMU_STORAGE_U64_DIGITS(header, slash + 1, hi) ==> (total_lo == slash + 1 && total_hi == hi));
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
