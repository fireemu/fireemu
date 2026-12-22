#ifndef FEMU_RTDB_SERVER_PROFILE_H
#define FEMU_RTDB_SERVER_PROFILE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* A default operation excludes every named owner, including projects claimed after capture. */
static inline bool port_scope_selected(bool single, bool matches, bool named)
  _ensures(return == (single ? matches : !named))
{
  return single ? matches : !named;
}

/* Reserve the suffix only for deletion. Reset and restore never drop configuration. */
static inline bool port_delete_suffix(bool deleting, size_t len, size_t capacity)
  _ensures(return == (deleting && len > 0 && (_specint)len + 13 <= capacity))
{
  return deleting && len > 0U && capacity >= 13U && len <= capacity - 13U;
}

/* The rules mode follows the default lock. A strict profile also protects the inspector when the default is open. */
static inline uint32_t port_profile(bool strict, bool locked, _out bool *inspector)
  _ensures(return == (locked ? 1 : 0) && *inspector == (strict || locked))
{
  *inspector = strict || locked;
  return locked ? 1U : 0U;
}

/* Reserve the seven-byte scheme with its space and the same spare byte as the service adapter. */
static inline size_t port_token_capacity(size_t bytes, size_t limit)
  _ensures(return <= limit)
  _ensures((_specint)return == ((_specint)bytes + 8 <= limit ? (_specint)bytes + 8 : 0))
{
  if (limit < 8U || bytes > limit - 8U) return 0U;
  return bytes + 8U;
}

/* A failed allocation outranks the lookup result. Only a verified user context supplies claims. */
static inline uint32_t port_token_result(bool exhausted, bool valid, bool admin, bool present)
  _ensures(return == (exhausted ? 2 : (valid && !admin && present ? 0 : 1)))
{
  if (exhausted) return 2U;
  if (!valid || admin || !present) return 1U;
  return 0U;
}

/* Whether a token of a project can name an account: the project is the daemon's own or a named session's, or the
 * session's signature binds the token to it. Any other project has no accounts here. */
static inline bool port_has_accounts(bool signs, bool own, bool named)
  _ensures(return == (signs || own || named))
{
  return signs || own || named;
}

/* The SDK's unsigned mock token is a user only where unsigned tokens are allowed and tokens are not signed. After a
 * failed allocation nobody is. */
static inline bool port_mock_fallback(bool exhausted, bool allow_unsigned, bool signs)
  _ensures(return == (!exhausted && allow_unsigned && !signs))
{
  return !exhausted && allow_unsigned && !signs;
}

/* Keep only an owned namespace in a subscription. A long name never leaves a partially overwritten buffer. */
static inline bool port_copy_name(_array const uint8_t *src, size_t len, _array uint8_t *dst, size_t cap)
  _requires(len <= src._length && cap <= dst._length)
  _ensures(return == (len <= cap) && dst._length == _old(dst._length))
  _ensures(_forall(size_t k, (return && k < len) ==> dst[k] == src[k]))
  _ensures(_forall(size_t k, (k < dst._length && (!return || k >= len)) ==> dst[k] == _old(dst[k])))
{
  if (len > cap) return false;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= src._length && len <= cap && cap <= dst._length && dst._length == _old(dst._length))
    _invariant(_forall(size_t k, k < i ==> dst[k] == src[k]))
    _invariant(_forall(size_t k, (k < dst._length && k >= i) ==> dst[k] == _old(dst[k])))
    _decreases(len - i)
  {
    dst[i] = src[i];
    ++i;
  }
  return true;
}

#endif
