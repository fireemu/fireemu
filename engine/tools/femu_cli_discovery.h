#ifndef FEMU_CLI_DISCOVERY_H
#define FEMU_CLI_DISCOVERY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

#define CLI_OWNER_DENY 0U
#define CLI_OWNER_DIRECT 1U
#define CLI_OWNER_SUDO 2U

/* Check the invoking user's environment only for root inspecting a different user's file. */
static inline uint32_t cli_owner_scope(uint64_t owner, uint64_t effective)
  _ensures(return == (owner == 0 || owner == effective ? 1 : effective == 0 ? 2 : 0))
  _ensures((return == 2) == (owner != 0 && effective == 0))
{
  if (!owner || owner == effective) return CLI_OWNER_DIRECT;
  return effective == 0U ? CLI_OWNER_SUDO : CLI_OWNER_DENY;
}

/* Reject signs, whitespace and empty values before converting the decimal UID. */
static inline bool cli_decimal_uid(_array const char *text, size_t len)
  _requires(len <= text._length)
  _ensures(return == (len > 0 && _forall(size_t k, k < len ==> 48 <= text[k] && text[k] <= 57)))
{
  size_t at = 0U;
  while (at < len)
    _invariant(at <= len && len <= text._length)
    _invariant(_forall(size_t k, k < at ==> 48 <= text[k] && text[k] <= 57))
    _decreases(len - at)
  {
    if (text[at] < '0' || text[at] > '9') return false;
    at++;
  }
  return len > 0U;
}

/* Return the last slash index, or len for a root or a path with no parent. Retain the leading slash when the parent is root. */
static inline size_t cli_parent_slash(_array const char *path, size_t len)
  _requires(len <= path._length)
  _ensures(return <= len)
  _ensures(return < len ==> len > 1 && path[return] == 47)
  _ensures(_forall(size_t k, (return < k && k < len) ==> path[k] != 47))
  _ensures((return == len && len > 1) ==> _forall(size_t k, k < len ==> path[k] != 47))
{
  if (len <= 1U) return len;
  size_t i = len;
  while (i > 0U)
    _invariant(i <= len && len <= path._length)
    _invariant(_forall(size_t k, (i <= k && k < len) ==> path[k] != 47))
    _decreases(i)
  {
    i--;
    if (path[i] == '/') return i;
  }
  return len;
}

#define CLI_LOCAL_NONE 0U
#define CLI_LOCAL_TOML 1U
#define CLI_LOCAL_JSON 2U
#define CLI_LOCAL_CONFLICT 3U

/* A conflict stops discovery. Only the absence of both local files permits the Firebase ancestor search. */
static inline uint32_t cli_local_config(bool toml, bool json)
  _ensures(return == (toml ? (json ? 3 : 1) : (json ? 2 : 0)))
  _ensures((return == 0) == (!toml && !json))
  _ensures((return == 3) == (toml && json))
{
  if (toml) return json ? CLI_LOCAL_CONFLICT : CLI_LOCAL_TOML;
  return json ? CLI_LOCAL_JSON : CLI_LOCAL_NONE;
}

#define CLI_PATH_ACCEPT 0U
#define CLI_PATH_WRITABLE 1U
#define CLI_PATH_OWNER 2U

/* Only the starting directory is exempt from the owner test. A file displays the owner warning before the permission warning. */
static inline uint32_t cli_discovery_problem(bool working_dir, bool trusted_owner, bool writable_by_all)
  _ensures(return == (!working_dir && !trusted_owner ? 2 : writable_by_all ? 1 : 0))
  _ensures((return == 0) == ((working_dir || trusted_owner) && !writable_by_all))
{
  if (!working_dir && !trusted_owner) return CLI_PATH_OWNER;
  if (writable_by_all) return CLI_PATH_WRITABLE;
  return CLI_PATH_ACCEPT;
}

/* Whether the file given as `--config` is a firebase.json. `schemaVersion` marks a fireemu configuration whatever its
 * name. Without it, the name or a section that only firebase.json starts from decides. */
static inline bool cli_config_is_firebase(bool named, bool versioned, bool section)
  _ensures(return == (!versioned && (named || section)))
{
  return !versioned && (named || section);
}

#endif
