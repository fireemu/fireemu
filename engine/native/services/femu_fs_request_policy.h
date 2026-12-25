#ifndef FEMU_FS_REQUEST_POLICY_H
#define FEMU_FS_REQUEST_POLICY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Anonymous, malformed, owner, or a nonempty token. The scheme is case sensitive. */
#define FEMU_FS_AUTH_PREFIX(p, n) \
  ((n) >= 8 && (p)[0] == 66 && (p)[1] == 101 && (p)[2] == 97 && (p)[3] == 114 && (p)[4] == 101 && (p)[5] == 114 && (p)[6] == 32)
#define FEMU_FS_AUTH_OWNER(p, n) \
  ((n) == 12 && (p)[7] == 111 && (p)[8] == 119 && (p)[9] == 110 && (p)[10] == 101 && (p)[11] == 114)

static inline uint32_t femu_fs_bearer_kind(_array const uint8_t *p, size_t n)
  _requires(n <= p._length)
  _ensures(return == (n == 0 ? 0 : !FEMU_FS_AUTH_PREFIX(p, n) ? 1 : FEMU_FS_AUTH_OWNER(p, n) ? 2 : 3))
  _ensures(return == 3 ==> n > 7)
{
  if (n == 0U) return 0U;
  if (n < 8U || p[0] != 'B' || p[1] != 'e' || p[2] != 'a' || p[3] != 'r' || p[4] != 'e' || p[5] != 'r' || p[6] != ' ') return 1U;
  if (n == 12U && p[7] == 'o' && p[8] == 'w' && p[9] == 'n' && p[10] == 'e' && p[11] == 'r') return 2U;
  return 3U;
}

/* Classify the first three dot positions, using n when a dot is absent. Only a final second dot permits the SDK fallback. */
static inline uint32_t femu_fs_jwt_shape(size_t n, size_t first, size_t second, size_t third)
  _ensures(return == (first >= second || second >= n || third != n ? 0 : second + 1 == n ? 2 : 1))
  _ensures(return != 0 ==> (first < second && second < n && third == n))
{
  if (first >= second || second >= n || third != n) return 0U;
  return second + 1U == n ? 2U : 1U;
}

/* With a valid issuer and tenant, distinguish invalid claims, accepted claims and expiration, in that order of priority for a missing exp. */
static inline uint32_t femu_fs_unsigned_times(int64_t now, bool has_exp, int64_t exp, bool has_iat, int64_t iat,
                                               bool subject, bool has_auth, int64_t auth)
  _ensures(return == (!has_exp ? 0 : (_specint)now >= (_specint)exp + 30 ? 2 :
                      has_iat && iat <= now && subject && has_auth && auth <= now ? 1 : 0))
{
  if (!has_exp) return 0U;
  if (exp <= 9223372036854775777LL && now >= exp + 30LL) return 2U;
  if (!has_iat || iat > now || !subject || !has_auth || auth > now) return 0U;
  return 1U;
}

/* Store or arena failure takes precedence over both permission denial and success. */
static inline uint32_t femu_fs_credential_result(bool accepted, bool no_store, bool oom)
  _ensures(return == (no_store || oom ? 1 : accepted ? 0 : 7))
{
  if (no_store || oom) return 1U;
  return accepted ? 0U : 7U;
}

/* Ownership of the subject string and token map is established by the caller. */
static inline uint32_t femu_fs_claim_result(uint32_t verdict, bool materialized)
  _ensures(return == (verdict != 0 ? verdict : materialized ? 0 : 1))
{
  if (verdict != 0U) return verdict;
  return materialized ? 0U : 1U;
}

static inline bool femu_fs_mock_allowed(bool permitted, uint32_t shape, bool header_matches, bool audience, bool subject)
  _ensures(return == (permitted && shape == 2 && header_matches && audience && subject))
{
  return permitted && shape == 2U && header_matches && audience && subject;
}

/* Check the combined length by subtraction before taking a suffix of the issuer. */
static inline bool femu_fs_issuer_span(size_t issuer, size_t prefix, size_t project)
  _ensures(return == ((_specint)issuer == (_specint)prefix + (_specint)project))
  _ensures(return ==> (prefix <= issuer && project <= issuer))
{
  return issuer >= prefix && issuer - prefix == project;
}

/* Bypass, verified, verified with a generic refusal, or the emulator policy. */
static inline uint32_t femu_fs_routed_auth(bool bypass, bool verified, bool allow_unsigned)
  _ensures(return == (bypass ? 0 : verified ? 1 : !allow_unsigned ? 2 : 3))
{
  if (bypass) return 0U;
  if (verified) return 1U;
  return allow_unsigned ? 3U : 2U;
}

/* Listen probes can fail before a request names its database. */
static inline bool femu_fs_note_refusal(bool probe, bool noted, bool strict, bool allow_cross)
  _ensures(return == (!probe && !noted && strict && !allow_cross))
{
  return !probe && !noted && strict && !allow_cross;
}

static inline bool femu_fs_project_route(size_t count, bool version, bool projects, size_t project_size)
  _ensures(return == (count >= 3 && version && projects && project_size > 0))
{
  return count >= 3U && version && projects && project_size != 0U;
}

/* The bytes after the project must name a database, not just the separator. */
static inline bool femu_fs_database_suffix(size_t n, size_t at, size_t separator)
  _ensures(return == ((_specint)at + (_specint)separator < (_specint)n))
{
  return at < n && n - at > separator;
}

/* Preserve write, read and BeginTransaction priority even if a route is listed more than once. */
static inline uint32_t femu_fs_fault_category(bool begin, bool read, bool write)
  _ensures(return == (write ? 3 : read ? 2 : begin ? 1 : 0))
{
  if (write) return 3U;
  if (read) return 2U;
  return begin ? 1U : 0U;
}

/* No fault, reported fault or dropped transport. A WebChannel stays open. */
static inline uint32_t femu_fs_fault_action(bool fault, bool drop, bool webchannel)
  _ensures(return == (!fault ? 0 : drop && !webchannel ? 2 : 1))
{
  if (!fault) return 0U;
  return drop && !webchannel ? 2U : 1U;
}

/* A foreign query can be rechecked only for a decoded token rejected by issuer or audience. */
static inline bool femu_fs_other_audience(bool valid_target, bool decoded, uint32_t verdict)
  _ensures(return == (valid_target && decoded && (verdict == 5 || verdict == 6)))
{
  return valid_target && decoded && (verdict == 5U || verdict == 6U);
}

static inline bool femu_fs_foreign_route(size_t count, bool documents, bool run_query)
  _ensures(return == (count >= 6 && documents && run_query))
{
  return count >= 6U && documents && run_query;
}

#endif
