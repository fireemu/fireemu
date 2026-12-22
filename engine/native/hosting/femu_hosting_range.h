#ifndef FEMU_HOSTING_RANGE_H
#define FEMU_HOSTING_RANGE_H
/* The Range header of a Hosting file request, proved with C-with-PAL (scripts/verify-pal.sh). */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_hosting_decide.h"
#include "femu_hosting_request_scan.h"
#include "femu_hosting_scan.h"
#include "femu_svc_decimal.h"

/* A decimal at `at` (one digit at least, at most UINT64_MAX) and the spaces after it: whether there is one, its
 * `value` and the position `next` after the spaces. */
static inline bool hosting_range_number(_array const uint8_t *s, size_t len, size_t at, _out uint64_t *value,
                                        _out size_t *next)
  _requires(at <= len && len == s._length)
  _ensures(return ==> (at < *next && *next <= len && FEMU_SVC_DIGIT(s[at])))
  _ensures(return ==> (*next == len || !FEMU_HD_SPACE(s[*next])))
  _ensures((at == len || !FEMU_SVC_DIGIT(s[at])) ==> !return)
  _ensures((at < len && FEMU_SVC_DIGIT(s[at]) && (at + 1 == len || !FEMU_SVC_DIGIT(s[at + 1]))) ==>
           (return && (_specint)*value == s[at] - 48))
  _ensures((at < len && FEMU_SVC_DIGIT(s[at]) &&
            (at + 1 == len || (!FEMU_SVC_DIGIT(s[at + 1]) && !FEMU_HD_SPACE(s[at + 1])))) ==> *next == at + 1)
  _ensures(!return ==> (*value == 0 && *next == at))
{
  *value = 0U;
  *next = at;
  if (at == len) return false;
  size_t end = femu_hosting_digits(s, len, at);
  _assert(_forall(size_t j, (at <= j && j < end) ==> FEMU_SVC_DIGIT(s[j])));
  _assert(FEMU_SVC_DIGIT(s[at]) ==> at < end);
  size_t second = at + 1U; /* names the position for the prover, which then applies the digits fact to it */
  (void)second;
  _assert(second == at + 1 && second <= len);
  _assert(_forall(size_t j, (j == second && j < end) ==> FEMU_SVC_DIGIT(s[j])));
  uint64_t v = 0U;
  if (!femu_svc_decimal_bounded(s, at, end, 18446744073709551615ULL, &v)) return false;
  *value = v;
  *next = hosting_skip_space(s, end, len);
  return true;
}

#define HOSTING_RANGE_HEAD(s) \
  ((s)[0] == 98 && (s)[1] == 121 && (s)[2] == 116 && (s)[3] == 101 && (s)[4] == 115 && (s)[5] == 61)

/* Whether the text starts with `bytes=`. */
static inline bool hosting_range_head(_array const uint8_t *s, size_t len)
  _requires(len == s._length)
  _ensures(return == (len >= 6 && HOSTING_RANGE_HEAD(s)))
{
  if (len < 6U) return false;
  return HOSTING_RANGE_HEAD(s);
}

/* The range after `bytes=` (from `from`): `first-last`, `first-` (`last` is UINT64_MAX) or `-suffix` (`suffix`, with
 * `first` 0 and `last` the suffix), with spaces allowed before and after each number and after `-`. False for any other
 * text and for `last` below `first`. The contract gives the whole answer for one-digit numbers without spaces. */
static inline bool hosting_range_parse(_array const uint8_t *s, size_t len, size_t from, _out uint64_t *first,
                                       _out uint64_t *last, _out bool *suffix)
  _requires(len == s._length && from <= len)
  _ensures(return ==> (from < len && *first <= *last && (*suffix ==> *first == 0)))
  _ensures((len - from == 2 && s[from] == 45 && FEMU_SVC_DIGIT(s[from + 1])) ==>
           (return && *suffix && (_specint)*last == s[from + 1] - 48))
  _ensures((len - from == 2 && FEMU_SVC_DIGIT(s[from]) && s[from + 1] == 45) ==>
           (return && !*suffix && (_specint)*first == s[from] - 48 && *last == 18446744073709551615ULL))
  _ensures((len - from == 3 && FEMU_SVC_DIGIT(s[from]) && s[from + 1] == 45 && FEMU_SVC_DIGIT(s[from + 2])) ==>
           (return == (s[from] <= s[from + 2]) &&
            (return ==> (!*suffix && (_specint)*first == s[from] - 48 && (_specint)*last == s[from + 2] - 48))))
{
  *first = 0U;
  *last = 18446744073709551615ULL;
  *suffix = false;
  uint64_t low = 0U;
  uint64_t high = 18446744073709551615ULL;
  size_t at = hosting_skip_space(s, from, len);
  bool tail = at < len && s[at] == 45U;
  size_t after = at;
  if (!tail) {
    if (!hosting_range_number(s, len, at, &low, &after)) return false;
    at = after;
  }
  if (at >= len || s[at] != 45U) return false;
  at = hosting_skip_space(s, at + 1U, len);
  if (tail || at < len) {
    if (!hosting_range_number(s, len, at, &high, &after)) return false;
    at = after;
  }
  if (at < len || high < low) return false;
  *first = low;
  *last = high;
  *suffix = tail;
  return true;
}

/* The answer to `Range: <s>` for a file of `size` bytes: 206 with the part (`offset`, `length`) for one
 * `bytes=first-last`, `bytes=first-` or `bytes=-suffix` range, 416 when it cannot be served, and 200 (the whole file)
 * for any other text. */
static inline uint32_t hosting_byte_range(_array const uint8_t *s, size_t len, uint64_t size, _out uint64_t *offset,
                                          _out uint64_t *length)
  _requires(len == s._length)
  _ensures(return == 200 || return == 206 || return == 416)
  _ensures(return != 200 ==> (len >= 7 && HOSTING_RANGE_HEAD(s)))
  _ensures(return == 206 ==> ((_specint)*offset + (_specint)*length <= (_specint)size && *length > 0))
  _ensures(return != 206 ==> (*offset == 0 && *length == 0))
  _ensures((len == 8 && HOSTING_RANGE_HEAD(s) && s[6] == 45 && FEMU_SVC_DIGIT(s[7])) ==>
           (return == ((size == 0 || s[7] == 48) ? 416 : 206) &&
            (return == 206 ==> ((_specint)*length == ((_specint)size <= s[7] - 48 ? (_specint)size : s[7] - 48) &&
                                (_specint)*offset + (_specint)*length == (_specint)size))))
{
  *offset = 0U;
  *length = 0U;
  if (!hosting_range_head(s, len)) return 200U;
  uint64_t first = 0U;
  uint64_t last = 0U;
  bool suffix = false;
  if (!hosting_range_parse(s, len, 6U, &first, &last, &suffix)) return 200U;
  uint64_t part_offset = 0U;
  uint64_t part_length = 0U;
  uint32_t status = hosting_range_resolve(first, last, suffix, size, &part_offset, &part_length);
  if (status != 206U) return status;
  *offset = part_offset;
  *length = part_length;
  return 206U;
}

#endif
