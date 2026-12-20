#ifndef FEMU_AUTHCFG_AC_NUMBER_H
#define FEMU_AUTHCFG_AC_NUMBER_H

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include "pal.h"

/* An embedded number is a nonempty decimal string. Only a registry project number has a length limit and rejects a leading zero. */
static inline bool femu_authcfg_ac_digits(_array const uint8_t *s, size_t start, size_t end)
  _requires(start <= end && end <= s._length)
  _ensures(return == (start < end && _forall(size_t k, (start <= k && k < end) ==> (s[k] >= 48 && s[k] <= 57))))
{
  size_t i = start;
  while (i < end)
    _invariant(start <= i && i <= end && end <= s._length)
    _invariant(_forall(size_t k, (start <= k && k < i) ==> (s[k] >= 48 && s[k] <= 57)))
    _decreases(end - i)
  {
    if (s[i] < '0' || s[i] > '9') return false;
    i++;
  }
  return end > start;
}

static inline bool femu_authcfg_ac_project_number(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == (len > 0 && len <= 32 && s[0] != 48 && _forall(size_t k, k < len ==> (s[k] >= 48 && s[k] <= 57))))
{
  if (len == 0U || len > 32U || s[0] == '0') return false;
  return femu_authcfg_ac_digits(s, 0U, len);
}

#define FEMU_AUTHCFG_AC_DELIMITER(s, first, end, len) \
  ((first) <= (end) && (end) <= (len) && ((end) < (len) ==> s[end] == 58) && \
   _forall(size_t k, ((first) <= k && k < (end)) ==> s[k] != 58))

/* The first colon from start or len, including empty segments at either end. */
static inline size_t femu_authcfg_ac_delimiter(_array const uint8_t *s, size_t start, size_t len)
  _requires(start <= len && len <= s._length)
  _ensures(FEMU_AUTHCFG_AC_DELIMITER(s, start, return, len))
{
  size_t i = start;
  while (i < len && s[i] != ':')
    _invariant(start <= i && i <= len && len <= s._length)
    _invariant(_forall(size_t k, (start <= k && k < i) ==> s[k] != 58))
    _decreases(len - i)
  {
    i++;
  }
  return i;
}

typedef struct {
  size_t number;
  size_t platform;
  size_t suffix;
  bool valid;
} femu_authcfg_ac_segments_t;

#define FEMU_AUTHCFG_AC_PREFIX(s, len) ((len) >= 2 && s[0] == 49 && s[1] == 58)
#define FEMU_AUTHCFG_AC_AFTER(i, len) ((i) == (len) ? (len) : (i) + 1)

/* A standard app ID has exactly three colons. The platform and final component may be empty. */
static inline femu_authcfg_ac_segments_t femu_authcfg_ac_segments(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return.number <= return.platform && return.platform <= return.suffix && return.suffix <= len)
  _ensures(!FEMU_AUTHCFG_AC_PREFIX(s, len) ==> (!return.valid && return.number == len))
  _ensures(FEMU_AUTHCFG_AC_PREFIX(s, len) ==> FEMU_AUTHCFG_AC_DELIMITER(s, 2, return.number, len))
  _ensures(FEMU_AUTHCFG_AC_DELIMITER(s, FEMU_AUTHCFG_AC_AFTER(return.number, len), return.platform, len))
  _ensures(FEMU_AUTHCFG_AC_DELIMITER(s, FEMU_AUTHCFG_AC_AFTER(return.platform, len), return.suffix, len))
  _ensures(return.valid == (FEMU_AUTHCFG_AC_PREFIX(s, len) && return.number > 2 && return.number < len &&
           return.platform < len && return.suffix == len &&
           _forall(size_t k, (2 <= k && k < return.number) ==> (s[k] >= 48 && s[k] <= 57))))
{
  femu_authcfg_ac_segments_t result = {len, len, len, false};
  if (len < 2U || s[0] != '1' || s[1] != ':') return result;
  result.number = femu_authcfg_ac_delimiter(s, 2U, len);
  if (result.number == len) return result;
  result.platform = femu_authcfg_ac_delimiter(s, result.number + 1U, len);
  if (result.platform == len) return result;
  result.suffix = femu_authcfg_ac_delimiter(s, result.platform + 1U, len);
  result.valid = result.suffix == len && femu_authcfg_ac_digits(s, 2U, result.number);
  return result;
}

#undef FEMU_AUTHCFG_AC_AFTER
#undef FEMU_AUTHCFG_AC_PREFIX
#undef FEMU_AUTHCFG_AC_DELIMITER
#endif
