#ifndef FEMU_AUTH_ADMIN_BATCH_H
#define FEMU_AUTH_ADMIN_BATCH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* A conflicting email owner is reported before a duplicate local ID, with different messages for sanity checks. */
static inline uint32_t femu_auth_batch_conflict(bool indexed, bool same, bool sanity, bool exists, bool overwrite)
  _ensures(return == (indexed && !same ? (sanity ? 1 : 2) : (exists && !overwrite ? 3 : 0)))
{
  if (indexed && !same) return sanity ? 1U : 2U;
  return exists && !overwrite ? 3U : 0U;
}

/* The required list error takes precedence over an invalid allowOverwrite value. */
static inline uint32_t femu_auth_batch_input(bool array, size_t count, bool option)
  _ensures(return == (!array || count == 0 ? 1 : (!option ? 2 : 0)))
{
  if (!array || count == 0U) return 1U;
  return option ? 0U : 2U;
}

/* A serialized factor list is visited only after successful parsing and the fixed-array bound check. */
static inline uint32_t femu_auth_batch_factor_result(bool parsed, bool array, size_t count, size_t capacity)
  _ensures(return == (!parsed || !array ? 1 : (count > capacity ? 2 : 0)))
  _ensures(return == 0 ==> (parsed && array && count <= capacity))
{
  if (!parsed || !array) return 1U;
  return count > capacity ? 2U : 0U;
}

/* An empty refusal aborts the batch. A nonempty refusal records a row error and continues. */
static inline uint32_t femu_auth_batch_row_result(bool refused, bool empty)
  _ensures(return == (!refused ? 0 : (empty ? 1 : 2)))
{
  if (!refused) return 0U;
  return empty ? 1U : 2U;
}

/* Strict imports compare whole seconds. The emulator retains the row's flag. */
static inline bool femu_auth_batch_revoked(bool strict, bool original, bool valid_since, bool created, int64_t since, int64_t second)
  _ensures(return == (strict ? (valid_since && created && since > second) : original))
{
  return strict ? valid_since && created && since > second : original;
}

/* An explicit phone number supersedes the unsupported TOTP diagnostic. Its syntax is checked before the name. */
static inline uint32_t femu_auth_admin_enrollment(bool phone, bool totp, bool valid_number, bool name_text)
  _ensures(return == (!phone ? (totp ? 1 : 2) : (!valid_number ? 3 : (!name_text ? 4 : 0))))
{
  if (!phone) return totp ? 1U : 2U;
  if (!valid_number) return 3U;
  return name_text ? 0U : 4U;
}

/* Removing all phone factors is allowed on a disabled account. Nonempty lists also count the existing TOTP factors. */
static inline uint32_t femu_auth_admin_factor_limit(size_t count, size_t totp, size_t capacity, bool disabled)
  _ensures(return == (count == 0 ? 0 : (disabled ? 1 : ((_specint)count + (_specint)totp > (_specint)capacity ? 2 : 3))))
  _ensures(return == 3 ==> (count > 0 && count <= capacity && totp <= capacity - count))
{
  if (count == 0U) return 0U;
  if (disabled) return 1U;
  if (count > capacity || totp > capacity - count) return 2U;
  return 3U;
}

/* The initial JSON reservation must fit even when the input count does not fit in a signed integer. */
static inline size_t femu_auth_admin_factor_capacity(size_t count, size_t limit)
  _ensures((_specint)return == ((_specint)count * 128 <= (_specint)limit ? (_specint)count * 128 : 0))
{
  if (count > limit / 128U) return 0U;
  return count * 128U;
}

/* A present non-array reports a type error. Missing, empty and oversized arrays report the list limit. */
static inline uint32_t femu_auth_batch_delete_input(bool present, bool array, size_t count, size_t maximum)
  _ensures(return == (present && !array ? 1 : (!present || count == 0 || count > maximum ? 2 : 0)))
  _ensures(return == 0 ==> (array && count > 0 && count <= maximum))
{
  if (present && !array) return 1U;
  return !present || count == 0U || count > maximum ? 2U : 0U;
}

/* Failed lookups and absent accounts produce no row action. Enabled users require an explicit force flag. */
static inline uint32_t femu_auth_batch_delete_row(bool failed, bool found, bool disabled, bool force)
  _ensures(return == (failed || !found ? 0 : (!disabled && !force ? 1 : 2)))
  _ensures((return == 2) == (!failed && found && (disabled || force)))
{
  if (failed || !found) return 0U;
  return !disabled && !force ? 1U : 2U;
}

#endif
