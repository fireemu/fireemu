#ifndef FEMU_SVC_REQUEST_H
#define FEMU_SVC_REQUEST_H

#include "femu_fs_number.h"

/* Record the precise diagnostic, including an unavailable detail, and fail the current parse. */
static inline bool femu_svc_request_refuse(_out const char **diagnostic, _nullable const char *text)
  _ensures(!return && *diagnostic == text)
{
  *diagnostic = text;
  return false;
}

/* Consume a matching failure exactly once and leave other failure sites armed. */
static inline bool femu_svc_take_failure(unsigned *pending, unsigned site)
  _ensures(return == (_old(*pending) == site))
  _ensures(*pending == (return ? 0 : _old(*pending)))
{
  if (*pending != site) return false;
  *pending = 0U;
  return true;
}

/* The query grammar accepts at most 24 bytes and does not allow a leading plus. Reject without changing the destination. */
static inline bool femu_svc_request_integer(_array const uint8_t *s, size_t n, int64_t *out)
  _requires(n <= s._length)
  _ensures((n == 0 || n > 24 || s[0] == 43) ==> !return)
  _ensures((n > 0 && n <= 24 && s[0] != 43 && !FEMU_FS_NEGATIVE(s, n)) ==>
           (return == (FEMU_FS_ALL_DIGITS(s, 0, n) && FEMU_FS_PREFIXES_WITHIN(0, n, 9223372036854775807))))
  _ensures((n <= 24 && FEMU_FS_NEGATIVE(s, n)) ==>
           (return == (FEMU_FS_ALL_DIGITS(s, 1, n) && FEMU_FS_PREFIXES_WITHIN(1, n, 9223372036854775808))))
  _ensures((return && !FEMU_FS_NEGATIVE(s, n)) ==> (_specint)*out == FEMU_FS_VALUE_FROM(0, n))
  _ensures((return && FEMU_FS_NEGATIVE(s, n)) ==> (_specint)*out == -FEMU_FS_VALUE_FROM(1, n))
  _ensures(!return ==> *out == _old(*out))
{
  if (!n || n > 24U || s[0] == 43U) return false;
  int64_t value;
  if (!femu_fs_parse_int(s, n, 9223372036854775808ULL, 9223372036854775807ULL, &value)) return false;
  *out = value;
  return true;
}

#endif
