#ifndef FEMU_RTDB_REST_WRITE_H
#define FEMU_RTDB_REST_WRITE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* Both PUT and PATCH distinguish an exhausted store and a priority on an absent node from a malformed write. */
static inline int rest_write_problem(uint32_t error)
  _ensures(return == (error == 13 ? -1 : (error == 10 ? 1 : 0)))
{
  if (error == 13U) return -1;
  return error == 10U ? 1 : 0;
}

/* A numeric or string priority is echoed as supplied. Other priority writes read back the resolved value. */
static inline int rest_written_shape(bool priority, uint32_t kind, bool silent)
  _ensures(return == (priority ? (kind == 2 || kind == 3 ? 1 : 2) : (silent ? 0 : 3)))
{
  if (priority) return kind == 2U || kind == 3U ? 1 : 2;
  return silent ? 0 : 3;
}

/* If-Match has precedence. Refused and accepted writes have different rules for including an ETag. */
static inline bool rest_write_condition(bool match, bool none, bool equal, bool wanted, _out bool *tag)
  _ensures(return == (match ? equal : (!none || !equal)))
  _ensures(*tag == (wanted || (return ? !match && none : match)))
{
  bool accepted = match ? equal : (!none || !equal);
  *tag = wanted || (accepted ? !match && none : match);
  return accepted;
}

/* Only a write with a representable notification path and an interested party needs a private candidate. */
static inline bool rest_observe_write(bool has_path, bool sockets, bool committed, bool admission)
  _ensures(return == (has_path && (sockets || committed || admission)))
{
  return has_path && (sockets || committed || admission);
}

/* A virtual clock before the epoch gives the first representable push timestamp. */
static inline uint64_t rest_push_time(int64_t now)
  _ensures((_specint)return == (now < 0 ? 0 : (_specint)now))
{
  return now < 0 ? 0U : (uint64_t)now;
}

/* No declared rules means the rules mode decides before any namespace can be created. A privileged request skips the trial. */
static inline int rest_patch_route(bool privileged, bool loaded, bool allow)
  _ensures(return == (privileged ? 0 : (loaded ? 1 : (allow ? 0 : -1))))
{
  if (privileged) return 0;
  if (loaded) return 1;
  return allow ? 0 : -1;
}

/* A trial failure takes priority over permission checks. An empty patch has no write path to authorize. */
static inline int rest_patch_trial(uint32_t error, size_t count, bool allowed)
  _ensures(return == (error != 0 ? -1 : (count == 0 || allowed ? 1 : 0)))
{
  if (error != 0U) return -1;
  return count == 0U || allowed ? 1 : 0;
}

/* A rule-checked patch publishes only after a complete, bounded reply. */
static inline bool rest_patch_ready(uint16_t status, bool within_limit)
  _ensures(return == ((status == 200 || status == 204) && within_limit))
{
  return within_limit && (status == 200U || status == 204U);
}

/* -1 fails allocation, 0 rechecks listeners, 1 restores the trial directly, 2 asks the observer to admit it first. */
static inline int rest_patch_commit(bool tree, size_t count, bool observed)
  _ensures(return == (!tree ? -1 : (count == 0 ? 0 : (observed ? 2 : 1))))
{
  if (!tree) return -1;
  if (count == 0U) return 0;
  return observed ? 2 : 1;
}

/* Empty input has its own error. For invalid UTF-8 choose the PATCH or ordinary parse diagnostic. */
static inline int rest_body_action(uint32_t error, uint32_t method)
  _ensures(return == (error == 0 ? 0 : (error == 1 ? 1 : (error == 2 ? (method == 2 ? 3 : 2) : -1))))
{
  if (error == 0U) return 0;
  if (error == 1U) return 1;
  if (error == 2U) return method == 2U ? 3 : 2;
  return -1;
}

/* Keep leading and trailing slash runs out of the raw settings route. */
static inline size_t rest_trim_slashes(_array const uint8_t *path, size_t len, size_t start)
  _requires(start <= len && len <= path._length)
  _ensures(start <= return && return <= len)
  _ensures(return == start || path[return - 1] != 47)
  _ensures(_forall(size_t k, (return <= k && k < len) ==> path[k] == 47))
{
  size_t end = len;
  while (end > start && path[end - 1U] == '/')
    _invariant(start <= end && end <= len && len <= path._length)
    _invariant(_forall(size_t k, (end <= k && k < len) ==> path[k] == 47))
    _decreases(end - start)
  {
    end--;
  }
  return end;
}

/* Check authority and the exact route before disclosing the supported methods. */
static inline int rest_settings_action(bool admin, bool route, bool get, bool put)
  _ensures(return == (!admin || !route ? 403 : (get ? 1 : (put ? 2 : 405))))
{
  if (!admin || !route) return 403;
  if (get) return 1;
  return put ? 2 : 405;
}

/* Only a successful replacement notifies existing listeners. */
static inline uint16_t rest_rules_result(uint32_t result, _out bool *recheck)
  _ensures(*recheck == (result == 0))
  _ensures(return == (result == 0 ? 200 : (result == 1 ? 400 : 500)))
{
  *recheck = result == 0U;
  if (result == 0U) return 200U;
  return result == 1U ? 400U : 500U;
}

#endif
