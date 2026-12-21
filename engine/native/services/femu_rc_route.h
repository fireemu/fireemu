#ifndef FEMU_RC_ROUTE_H
#define FEMU_RC_ROUTE_H

#include "femu_rc_scan.h"

/* The profile may override this twelve-digit fallback. It is FNV-1a over the project ID bytes. */
_include_pulse(FemuRcProject,
  let rec hash (s: Seq.seq FStar.UInt8.t) (i: nat) : Tot FStar.UInt64.t (decreases i) =
    if i = 0 || i > Seq.length s then 14695981039346656037uL
    else let b = FStar.UInt64.uint_to_t (FStar.UInt8.v (Seq.index s (i - 1))) in
      FStar.UInt64.mul_mod (FStar.UInt64.logxor (hash s (i - 1)) b) 1099511628211uL
)
#define FEMU_RC_HASH(s, i) ((_specint)_inline_pulse(FStar.UInt64.v (FemuRcProject.hash (reveal val_##s) (SizeT.v $(i)))))

static inline uint64_t femu_rc_number_for_id(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return >= 100000000000 && return < 1000000000000)
  _ensures((_specint)return == 100000000000 + FEMU_RC_HASH(s, len) % 900000000000)
{
  uint64_t hash = 14695981039346656037ULL;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length)
    _invariant((_specint)hash == FEMU_RC_HASH(s, i))
    _decreases(len - i)
  {
    hash = (hash ^ (uint64_t)s[i]) * 1099511628211ULL;
    i++;
  }
  return 100000000000ULL + hash % 900000000000ULL;
}

enum { RC_NOT_CLIENT, RC_FETCH, RC_STREAM };
static inline uint32_t femu_rc_client_route(bool ui, bool post, bool fetch, bool stream)
  _ensures(return == (ui || !post ? 0 : fetch ? 1 : stream ? 2 : 0))
{
  if (ui || !post) return 0U;
  if (fetch) return 1U;
  return stream ? 2U : 0U;
}

/* A bare unauthorized GET has a distinct credentials-missing response. Admin methods also reject duplicate credentials. */
enum { RC_ACCESS_OK, RC_ACCESS_MISSING, RC_ACCESS_DENIED };
static inline uint32_t femu_rc_access(bool ui, bool get, bool admin, bool client, bool authorized, size_t credentials)
  _ensures(return == (!ui && get && admin && !authorized && credentials == 0 ? 1 :
                      !client && (!authorized || (!ui && credentials > 1)) ? 2 : 0))
{
  if (!ui && get && admin && !authorized && credentials == 0U) return 1U;
  if (!client && (!authorized || (!ui && credentials > 1U))) return 2U;
  return 0U;
}

/* Numeric aliases are valid only on client endpoints and unqualified administration reads without a query. */
static inline bool femu_rc_project_allowed(bool named, bool ui, uint64_t number, bool numeric, bool client,
                                           bool namespaced, bool admin, bool get, size_t query)
  _ensures(return == (named || (!ui && number != 0 && numeric && (client || (!namespaced && admin && get && query == 0)))))
{
  if (named) return true;
  if (ui || number == 0ULL || !numeric) return false;
  return client || (!namespaced && admin && get && query == 0U);
}

/* Check the payload bound before duplicate If-Match headers and namespace validation. */
enum { RC_REQUEST_OK, RC_REQUEST_LARGE, RC_REQUEST_DUPLICATE, RC_REQUEST_NAMESPACE };
static inline uint32_t femu_rc_request_problem(size_t body, bool client, bool ui, size_t matches, bool server, bool standard)
  _ensures(return == (body > 262144 ? 1 : !client && !ui && matches > 1 ? 2 : !server && !standard ? 3 : 0))
{
  if (body > 262144U) return 1U;
  if (!client && !ui && matches > 1U) return 2U;
  return !server && !standard ? 3U : 0U;
}

/* Map a recognized admin route and method to its query grammar. */
enum { RC_METHOD_BAD, RC_QUERY_VERSION, RC_QUERY_VALIDATE, RC_QUERY_LIST, RC_QUERY_FORMAT, RC_QUERY_NONE };
static inline uint32_t femu_rc_method(bool get, bool put, bool post, bool admin, bool list, bool rollback, bool defaults, bool plane)
  _ensures(return == (admin && get ? 1 : admin && put ? 2 : list && get ? 3 : defaults && get ? 4 :
                      (rollback && post) || (plane && get) ? 5 : 0))
{
  if (admin && get) return 1U;
  if (admin && put) return 2U;
  if (list && get) return 3U;
  if (defaults && get) return 4U;
  return (rollback && post) || (plane && get) ? 5U : 0U;
}

/* Canonical aliases have the same index. Check membership before updating the seen mask. */
#define FEMU_RC_OPTION(mode, option) (((mode) == 1 && (option) == 2) || ((mode) == 2 && (option) == 6) || ((mode) == 4 && (option) == 7) || ((mode) == 3 && (option) < 6 && (option) != 2))
static inline bool femu_rc_option(uint32_t mode, size_t option, bool seen)
  _ensures(return == (!seen && FEMU_RC_OPTION(mode, option)))
{
  if (seen) return false;
  if (mode == 3U) return option < 6U && option != 2U;
  if (mode == 1U) return option == 2U;
  if (mode == 2U) return option == 6U;
  return mode == 4U && option == 7U;
}

/* Google field violations are reserved for bytes outside the digit and minus alphabet. */
static inline bool femu_rc_integer_alphabet(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == _forall(size_t j, j < len ==> (s[j] == 45 || FEMU_RC_DIGIT(s[j]))))
{
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length)
    _invariant(_forall(size_t j, j < i ==> (s[j] == 45 || FEMU_RC_DIGIT(s[j]))))
    _decreases(len - i)
  {
    if (s[i] != 45U && !FEMU_RC_DIGIT(s[i])) return false;
    i++;
  }
  return true;
}

/* Negative versions within the signed range are interpreted as a request for the current template. */
static inline bool femu_rc_version_request(bool parsed, bool negative, uint64_t magnitude, _out uint64_t *version)
  _ensures(return == (parsed && magnitude <= (negative ? 9223372036854775808 : 9223372036854775807)))
  _ensures(*version == (return && !negative ? magnitude : 0))
{
  *version = 0ULL;
  if (!parsed) return false;
  if (negative) return magnitude <= 9223372036854775808ULL;
  if (magnitude > 9223372036854775807ULL) return false;
  *version = magnitude;
  return true;
}

#endif
