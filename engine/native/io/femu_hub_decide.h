#ifndef FEMU_HUB_DECIDE_H
#define FEMU_HUB_DECIDE_H
/* Decisions of the Emulator Hub endpoints (locator, export, CORS preflight) over scalars and bytes, proved with
 * C-with-PAL (scripts/verify-pal.sh). femu_hub.c keeps the files, the process probe and the JSON text. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_bytes_decide.h"

/* Optional white space (RFC 9110 5.6.3). */
#define FEMU_HUB_OWS(c) ((c) == 32 || (c) == 9)

/* The first `,` at or after `from`, or `len`. */
static inline size_t femu_hub_next_comma(_array const uint8_t *s, size_t len, size_t from)
  _requires(s._length == len && from <= len)
  _ensures(from <= return && return <= len)
  _ensures(return < len ==> s[return] == 44)
  _ensures(_forall(size_t j, (from <= j && j < return) ==> s[j] != 44))
{
  size_t j = from;
  while (j < len)
    _invariant(s._length == len && from <= j && j <= len)
    _invariant(_forall(size_t k, (from <= k && k < j) ==> s[k] != 44))
    _decreases(len - j)
  {
    if (s[j] == 44U) return j;
    j = j + 1U;
  }
  return len;
}

/* `s[start..end)` without leading and trailing optional white space: `[*lo, *hi)`. */
static inline void femu_hub_trim(_array const uint8_t *s, size_t len, size_t start, size_t end, _out size_t *lo,
                                 _out size_t *hi)
  _requires(s._length == len && start <= end && end <= len)
  _ensures(start <= *lo && *lo <= *hi && *hi <= end)
  _ensures(_forall(size_t j, (start <= j && j < *lo) ==> FEMU_HUB_OWS(s[j])))
  _ensures(_forall(size_t j, (*hi <= j && j < end) ==> FEMU_HUB_OWS(s[j])))
  _ensures(*lo < *hi ==> (!FEMU_HUB_OWS(s[*lo]) && !FEMU_HUB_OWS(s[*hi - 1])))
{
  (void)len;
  size_t a = start;
  while (a < end && (s[a] == 32U || s[a] == 9U))
    _invariant(s._length == len && start <= a && a <= end && end <= len)
    _invariant(_forall(size_t j, (start <= j && j < a) ==> FEMU_HUB_OWS(s[j])))
    _decreases(end - a)
  {
    a = a + 1U;
  }
  size_t b = end;
  while (a < b && (s[b - 1U] == 32U || s[b - 1U] == 9U))
    _invariant(s._length == len && start <= a && a <= b && b <= end && end <= len)
    _invariant(_forall(size_t j, (start <= j && j < a) ==> FEMU_HUB_OWS(s[j])))
    _invariant(_forall(size_t j, (b <= j && j < end) ==> FEMU_HUB_OWS(s[j])))
    _invariant(a < end ==> !FEMU_HUB_OWS(s[a]))
    _decreases(b - a)
  {
    b = b - 1U;
  }
  *lo = a;
  *hi = b;
}

/* Whether `s[lo..hi)` is the lowercase ASCII name `t` up to letter case. */
#define FEMU_HUB_CI(c, l) ((c) == (l) || ((l) >= 97 && (l) <= 122 && (c) == (l) - 32))
static inline bool femu_hub_ci_eq(_array const uint8_t *s, size_t len, size_t lo, size_t hi, _array const uint8_t *t,
                                  size_t n)
  _requires(s._length == len && lo <= hi && hi <= len && t._length == n)
  _ensures(return == (hi - lo == n && _forall(size_t j, j < n ==> FEMU_HUB_CI(s[lo + j], t[j]))))
{
  (void)len;
  if (hi - lo != n) return false;
  size_t j = 0U;
  while (j < n)
    _invariant(s._length == len && t._length == n && lo <= hi && hi <= len && hi - lo == n && j <= n)
    _invariant(_forall(size_t k, k < j ==> FEMU_HUB_CI(s[lo + k], t[k])))
    _decreases(n - j)
  {
    uint8_t c = s[lo + j];
    uint8_t l = t[j];
    if (!FEMU_HUB_CI(c, l)) return false;
    j = j + 1U;
  }
  return true;
}

/* One step of the preflight header list (one or two distinct allowed names): with the name found before (`first`, 0
 * for none) and this one (`name`), and whether the list ends here: 0 refuse, 1 `authorization`, 2 `content-type`,
 * 3 `authorization, content-type`, 4 `content-type, authorization`, 5 go on with `name` as the first. */
static inline uint8_t femu_hub_cors_step(uint8_t first, uint8_t name, bool at_end)
  _requires(first <= 2 && name <= 2)
  _ensures(name == 0 ==> return == 0)
  _ensures((name != 0 && first != 0) ==> return == ((!at_end || first == name) ? 0 : (first == 1 ? 3 : 4)))
  _ensures((name != 0 && first == 0) ==> return == (at_end ? name : 5))
{
  if (name == 0U) return 0U;
  if (first != 0U) {
    if (!at_end || first == name) return 0U;
    if (first == 1U) return 3U;
    return 4U;
  }
  if (at_end) return name;
  return 5U;
}

/* Whether an old locator file may be read: a regular file owned by this user, not writable by group or others, of at
 * most 64 KiB. */
static inline bool femu_hub_locator_trusted(bool regular, bool own, uint32_t mode, int64_t size)
  _ensures(return == (regular && own && mode % 32 < 16 && (mode / 2) % 2 == 0 && size >= 0 && size <= 65536))
{
  /* 022 is bits 1 and 4 (S_IWOTH 2 and S_IWGRP 16). */
  if (!regular || !own) return false;
  if (mode % 32U >= 16U || (mode / 2U) % 2U != 0U) return false;
  return size >= 0 && size <= 65536;
}

/* Whether a locator names a process that may still run (its `pid` is a positive int32), so the caller asks the
 * kernel about it; a parse that ran out of memory decides nothing. */
static inline bool femu_hub_pid_plausible(bool is_int, int64_t pid)
  _ensures(return == (is_int && pid > 0 && pid <= 2147483647))
{
  return is_int && pid > 0 && pid <= 2147483647;
}

/* Whether an old locator is withdrawn: its parse did not run out of memory, and it names no plausible process or a
 * process that no longer exists. */
static inline bool femu_hub_locator_stale(bool out_of_memory, bool plausible, bool gone)
  _ensures(return == (!out_of_memory && (!plausible || gone)))
{
  return !out_of_memory && (!plausible || gone);
}

/* An export request the product listener refused to frame: no consumed bytes, a body over `limit`, or a
 * Transfer-Encoding header. */
static inline bool femu_hub_export_refused(uint64_t consumed, uint64_t body_len, uint64_t limit, bool chunked)
  _ensures(return == (consumed == 0 || body_len > limit || chunked))
{
  return consumed == 0U || body_len > limit || chunked;
}

/* Why an export path is refused before the export runs: 1 empty, 2 the root directory `/`, 3 it holds a NUL byte,
 * 0 none. */
static inline uint8_t femu_hub_export_path(_array const uint8_t *p, size_t len)
  _requires(p._length == len)
  _ensures(return <= 3)
  _ensures((return == 1) == (len == 0))
  _ensures((return == 2) == (len == 1 && p[0] == 47))
  _ensures((return == 3) == (len > 0 && !(len == 1 && p[0] == 47) && _exists(size_t j, j < len && p[j] == 0)))
{
  if (len == 0U) return 1U;
  if (len == 1U && p[0] == 47U) return 2U;
  size_t j = 0U;
  while (j < len)
    _invariant(p._length == len && j <= len)
    _invariant(!_exists(size_t k, k < j && p[k] == 0))
    _decreases(len - j)
  {
    if (p[j] == 0U) return 3U;
    j = j + 1U;
  }
  return 0U;
}

/* Whether an export lost Storage state the report must name: any count of omitted noncurrent generations, versioned
 * buckets, labeled buckets or publicRead objects. */
static inline bool femu_hub_storage_lost(uint64_t noncurrent, uint64_t versioned, uint64_t labeled, uint64_t public_read)
  _ensures(return == (noncurrent != 0 || versioned != 0 || labeled != 0 || public_read != 0))
{
  return noncurrent != 0U || versioned != 0U || labeled != 0U || public_read != 0U;
}

/* Whether an export left out identity provider configurations: OIDC, inbound SAML or default provider entries. */
static inline bool femu_hub_providers_lost(uint64_t oidc, uint64_t saml, uint64_t default_idps)
  _ensures(return == (oidc != 0 || saml != 0 || default_idps != 0))
{
  return oidc != 0U || saml != 0U || default_idps != 0U;
}

#endif
