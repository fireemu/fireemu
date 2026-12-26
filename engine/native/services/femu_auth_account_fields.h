#ifndef FEMU_AUTH_ACCOUNT_FIELDS_H
#define FEMU_AUTH_ACCOUNT_FIELDS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Distance from the floor second, including instants before the Unix epoch. */
static inline uint32_t femu_auth_millis_remainder(int64_t ms)
  _ensures(return < 1000 && (_specint)return == (_specint)ms % 1000)
{
  int64_t rest = ms % 1000LL;
  if (rest < 0) rest += 1000LL;
  return (uint32_t)rest;
}

static inline uint32_t femu_auth_refresh_nanos(int64_t ms, uint32_t sub_ms)
  _requires(sub_ms < 1000000)
  _ensures(return < 1000000000 && (_specint)return == ((_specint)ms % 1000) * 1000000 + (_specint)sub_ms)
{
  return femu_auth_millis_remainder(ms) * 1000000U + sub_ms;
}

/* Strict validSince is a high-water mark. The emulator assigns the current second unconditionally. */
static inline void auth_advance_valid_since(bool *present, int64_t *stored, int64_t second, bool replace)
  _ensures(*present && *stored == (replace || !_old(*present) || second > _old(*stored) ? second : _old(*stored)))
{
  if (replace || !*present || second > *stored) *stored = second;
  *present = true;
}

/* The latest token issuance is a lexicographic maximum, including the nanoseconds below one millisecond. */
static inline void femu_auth_record_refresh(bool *present, int64_t *stored_ms, uint32_t *stored_ns, int64_t ms, uint32_t ns)
  _ensures(*present)
  _ensures(*stored_ms == (!_old(*present) || ms > _old(*stored_ms) ? ms : _old(*stored_ms)))
  _ensures(*stored_ns == (!_old(*present) || ms > _old(*stored_ms) || (ms == _old(*stored_ms) && ns > _old(*stored_ns)) ?
                          ns : _old(*stored_ns)))
{
  if (!*present || ms > *stored_ms || (ms == *stored_ms && ns > *stored_ns)) {
    *stored_ms = ms;
    *stored_ns = ns;
  }
  *present = true;
}

/* A whole UTC timestamp is complete only when it fits including its NUL. Append four characters for a millisecond fraction. */
static inline size_t femu_auth_display_time_size(size_t whole, size_t capacity, bool omit_zero, uint32_t millis)
  _ensures((_specint)return == (whole < 2 || (_specint)whole + (omit_zero && millis == 0 ? 0 : 4) >= (_specint)capacity ?
                                0 : (_specint)whole + (omit_zero && millis == 0 ? 0 : 4)))
{
  size_t extra = omit_zero && millis == 0U ? 0U : 4U;
  if (whole < 2U || whole >= capacity || extra >= capacity - whole) return 0U;
  return whole + extra;
}

/* Explicit empty values and omitted profile members have distinct wire representations. */
static inline bool femu_auth_stored_empty(bool marked, size_t length)
  _ensures(return == (marked && length == 0))
{
  return marked && length == 0U;
}

static inline bool femu_auth_profile_field(size_t length, bool set_empty)
  _ensures(return == (length != 0 || set_empty))
{
  return length > 0U || set_empty;
}

/* A nonpositive or missing refresh epoch falls back to the account's version. */
static inline uint64_t femu_auth_positive_version(int64_t value, uint64_t fallback)
  _ensures((_specint)return == (value > 0 ? (_specint)value : (_specint)fallback))
{
  return value > 0 ? (uint64_t)value : fallback;
}

/* A malformed provider must never consume one of the available slots. */
static inline bool femu_auth_provider_slot(size_t used, size_t capacity, bool provider, bool raw_id)
  _ensures(return == (used < capacity && provider && raw_id))
{
  return used < capacity && provider && raw_id;
}

/* 0 omits the array, 1 copies its replacement JSON verbatim, 2 serializes the parsed array. */
static inline uint32_t femu_auth_factor_source(bool replaced, size_t length, bool parsed)
  _ensures(return == (replaced ? (length == 0 ? 0 : 1) : (parsed ? 2 : 0)))
{
  if (replaced) return length > 0U ? 1U : 0U;
  return parsed ? 2U : 0U;
}

/* A stored attribute string permits the attribute encoder to preserve otherwise out-of-range numbers. */
static inline bool femu_auth_retry_attributes(bool number_range, bool has_text)
  _ensures(return == (number_range && has_text))
{
  return number_range && has_text;
}

/* 0 omits the list, 1 writes only phone and federated entries, 2 appends the password identity. */
static inline uint32_t femu_auth_provider_list(size_t phone, size_t providers, size_t email, size_t password)
  _ensures(return == (email != 0 && password != 0 ? 2 : (phone != 0 || providers != 0 ? 1 : 0)))
{
  if (email != 0U && password != 0U) return 2U;
  return phone != 0U || providers != 0U ? 1U : 0U;
}

/* 0 omits the password, 1 redacts it, 2 emits both download fields and version zero. */
static inline uint32_t femu_auth_password_view(size_t password, bool hash, bool salt)
  _ensures(return == (password == 0 ? 0 : (hash && salt ? 2 : 1)))
{
  if (password == 0U) return 0U;
  return hash && salt ? 2U : 1U;
}

/* 0 omits emailVerified, 1 reports false, 2 reports true, even without an address. */
static inline uint32_t femu_auth_email_verification(bool email, bool verified, bool recorded)
  _ensures(return == (verified ? 2 : (email || recorded ? 1 : 0)))
{
  if (verified) return 2U;
  return email || recorded ? 1U : 0U;
}

/* Whether an update leaves the account's sessions marked as revoked. An administrator's `validSince` marks them in both
 * profiles, except that the number 0 takes the mark away in the emulator profile (`before` is what the account had).
 * A new password or address marks them in the strict profile only. */
static inline bool femu_auth_since_marked(bool strict, bool before, bool credentials, bool admin_since, bool number_zero)
  _ensures(return == (strict ? (before || credentials || admin_since) : admin_since ? !number_zero : before))
{
  if (strict) return before || credentials || admin_since;
  return admin_since ? !number_zero : before;
}

static inline bool femu_auth_report_since(bool present, bool password, bool custom, bool admin, bool revoked, bool federated)
  _ensures(return == (present && (password || custom || admin || revoked || federated)))
{
  return present && (password || custom || admin || revoked || federated);
}

/* Admin SDKs send wall time for a revocation requested now. */
static inline int64_t femu_auth_revoke_now(int64_t requested, int64_t wall, int64_t now, bool realtime)
  _ensures(return == ((realtime || wall < 6 || wall > 9223372036854775802 || now < 0) ? requested :
                      ((requested < wall - 5 || requested > wall + 5) ? requested :
                      (requested - wall < 0 - now ? 0 :
                       (requested - wall > 9223372036854775807 - now ? 9223372036854775807 : now + (requested - wall))))))
{
  if (realtime || wall < 6 || wall > 9223372036854775802 || now < 0) return requested;
  if (requested < wall - 5 || requested > wall + 5) return requested;
  int64_t offset = requested - wall;
  if (offset < 0 - now) return 0;
  if (offset > 9223372036854775807 - now) return 9223372036854775807;
  return now + offset;
}

#endif
