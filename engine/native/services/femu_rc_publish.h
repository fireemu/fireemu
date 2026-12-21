#ifndef FEMU_RC_PUBLISH_H
#define FEMU_RC_PUBLISH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Rollback versions may be nonnegative signed JSON integers or decimal strings. */
enum { RC_SOURCE_BAD, RC_SOURCE_INTEGER, RC_SOURCE_STRING };
static inline uint32_t femu_rc_source(uint32_t kind, int64_t number, _out uint64_t *source)
  _ensures(return == (kind == 2 && number >= 0 ? 1 : kind == 4 ? 2 : 0))
  _ensures((_specint)*source == (return == 1 ? (_specint)number : 0))
{
  if (kind == 2U && number >= 0LL) {
    *source = (uint64_t)number;
    return 1U;
  }
  *source = 0ULL;
  return kind == 4U ? 2U : 0U;
}

/* A failed write precondition always carries HTTP status 412. Only the generic message also uses 412 in the JSON body. */
enum { RC_ETAG_GENERIC, RC_ETAG_VERSION, RC_ETAG_FORMAT };
static inline uint32_t femu_rc_stale_reason(bool server, bool numeric, uint64_t expected, uint64_t supplied)
  _ensures(return == (server || (numeric && supplied != expected) ? 0 : numeric ? 1 : 2))
{
  if (server || (numeric && supplied != expected)) return 0U;
  return numeric ? 1U : 2U;
}

enum { RC_MATCH_ACCEPT, RC_MATCH_FORCE, RC_MATCH_MISSING, RC_MATCH_STALE };
static inline uint32_t femu_rc_precondition(bool rollback, bool present, bool wildcard, bool nonempty, bool equal)
  _ensures(return == (rollback ? 0 : !present ? 2 : wildcard ? 1 : nonempty && equal ? 0 : 3))
{
  if (rollback) return 0U;
  if (!present) return 2U;
  if (wildcard) return 1U;
  return nonempty && equal ? 0U : 3U;
}

static inline bool femu_rc_next_version(uint64_t head, bool validate, _out uint64_t *number)
  _ensures(return == (validate || head < 18446744073709551615))
  _ensures((_specint)*number == (validate ? (_specint)head : return ? (_specint)head + 1 : 0))
{
  if (validate) {
    *number = head;
    return true;
  }
  if (head == UINT64_MAX) {
    *number = 0ULL;
    return false;
  }
  *number = head + 1ULL;
  return true;
}

/* Trim the RFC 3339 fractional part to zero, three or six digits. The returned position is relative to the decimal point. */
#define FEMU_RC_ZERO_MILLIS(s) (s[1] == 48 && s[2] == 48 && s[3] == 48)
#define FEMU_RC_ZERO_MICROS(s) (s[4] == 48 && s[5] == 48 && s[6] == 48)
static inline size_t femu_rc_precision(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == (len <= 8 ? len : !FEMU_RC_ZERO_MICROS(s) ? 7 : FEMU_RC_ZERO_MILLIS(s) ? 0 : 4))
  _ensures(return <= len && (return != len ==> return + 2 <= len))
{
  if (len <= 8U) return len;
  if (!FEMU_RC_ZERO_MICROS(s)) return 7U;
  return FEMU_RC_ZERO_MILLIS(s) ? 0U : 4U;
}

/* Publication is the final step, after the response is ready and both event deliveries have been admitted. */
enum { RC_DISCARD, RC_NOTIFY, RC_APPEND, RC_SATURATED, RC_UNAVAILABLE };
static inline uint32_t femu_rc_publication(bool validate, uint16_t status, bool notified, int failure)
  _ensures(return == (validate || status != 200 ? 0 : !notified ? 1 : failure == 0 ? 2 : failure == 429 ? 3 : 4))
  _ensures(return == 2 ==> (!validate && status == 200 && notified && failure == 0))
{
  if (validate || status != 200U) return 0U;
  if (!notified) return 1U;
  if (failure == 0) return 2U;
  return failure == 429 ? 3U : 4U;
}

/* A future last-known value must still cause an invalidation for the current version. */
static inline uint64_t femu_rc_stream_cursor(uint64_t observed, uint64_t last)
  _ensures(return <= observed)
  _ensures(return == (observed == 0 || last == observed ? observed : observed - 1))
  _ensures(observed != 0 && last != observed ==> (_specint)return + 1 == observed)
{
  if (observed == 0ULL || last == observed) return observed;
  return observed - 1ULL;
}

#endif
