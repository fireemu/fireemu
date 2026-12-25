#ifndef FEMU_FS_MANAGED_POLICY_H
#define FEMU_FS_MANAGED_POLICY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Only a daemon with an explicitly configured strict project consults its set of named sessions. */
static inline bool femu_fs_project_restricted(bool strict, bool refuse_unknown, size_t configured)
  _ensures(return == (strict && refuse_unknown && configured != 0))
{
  return configured > 0U && strict && refuse_unknown;
}

/* Use the catalog's state codes. Existence checks count either incompatible mode as live. A deleted database hides a default or declared name, but does not otherwise make an unknown name special. */
static inline uint32_t femu_fs_catalog_action(uint32_t state, bool check_mode, bool declared)
  _ensures(return == (state == 1 || state == 5 ? 1 : state == 2 && declared ? 2 :
                      state == 3 || state == 4 ? (check_mode ? state : 1) : 0))
{
  if (state == 3U || state == 4U) return check_mode ? state : 1U;
  if (state == 2U && declared) return 2U;
  return state == 1U || state == 5U ? 1U : 0U;
}

/* The data plane can open a database implicitly. Managed operations need evidence that it was already opened. */
static inline bool femu_fs_database_available(bool valid, bool declared, bool implicit, bool timeline, bool managed)
  _ensures(return == (valid && (declared || (implicit && (!managed || timeline)))))
{
  if (!valid) return false;
  if (declared) return true;
  return implicit && (!managed || timeline);
}

/* Database declarations and method tables compare complete, case-sensitive keys. */
static inline bool femu_fs_byte_key_matches(_array const uint8_t *stored, size_t n, _array const uint8_t *id, size_t len)
  _requires(n <= stored._length && len <= id._length)
  _ensures(return == (n == len && _forall(size_t j, j < n ==> stored[j] == id[j])))
{
  if (n != len) return false;
  size_t i = 0U;
  while (i < n)
    _invariant(i <= n && n == len && n <= stored._length && len <= id._length)
    _invariant(_forall(size_t j, j < i ==> stored[j] == id[j]))
    _decreases(n - i)
  {
    if (stored[i] != id[i]) return false;
    i++;
  }
  return true;
}

/* Return the number of bytes to keep, including the slash that separates a source database prefix from the relative name. */
static inline size_t femu_fs_reference_suffix(_array const uint8_t *name, size_t n, _array const uint8_t *prefix, size_t len)
  _requires(n <= name._length && len <= prefix._length)
  _ensures(return <= n)
  _ensures(return > 0 ==> (len < n && name[len] == 47 && return == n - len && _forall(size_t j, j < len ==> name[j] == prefix[j])))
  _ensures((len < n && name[len] == 47 && _forall(size_t j, j < len ==> name[j] == prefix[j])) ==> return == n - len)
{
  if (len >= n || name[len] != 47U) return 0U;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len < n && n <= name._length && len <= prefix._length && name[len] == 47)
    _invariant(_forall(size_t j, j < i ==> name[j] == prefix[j]))
    _decreases(len - i)
  {
    if (name[i] != prefix[i]) return 0U;
    i++;
  }
  return n - len;
}

/* Retarget references and descend through arrays and maps. The reference at depth 20 still belongs to the import. */
static inline uint32_t femu_fs_import_action(uint32_t kind, uint32_t depth)
  _ensures(return == (depth <= 20 && (kind == 7 || kind == 9 || kind == 11) ? kind : 0))
{
  if (depth > 20U) return 0U;
  if (kind == 7U || kind == 9U || kind == 11U) return kind;
  return 0U;
}

/* snprintf reports the required length without its terminator, even on truncation. */
static inline size_t femu_fs_import_prefix_length(int32_t written)
  _ensures(return == (written > 0 && written < 320 ? written : 0))
{
  if (written <= 0 || written >= 320) return 0U;
  return (size_t)written;
}

/* Both document names and rewritten references need a trailing NUL. A reference suffix already includes its leading slash. */
static inline size_t femu_fs_import_name_bytes(size_t prefix, size_t suffix, bool add_slash, size_t limit)
  _ensures(return <= limit)
  _ensures((_specint)return == ((_specint)prefix + (_specint)suffix + (add_slash ? 2 : 1) <= (_specint)limit ?
                               (_specint)prefix + (_specint)suffix + (add_slash ? 2 : 1) : 0))
{
  size_t extra = add_slash ? 2U : 1U;
  if (extra > limit || prefix > limit - extra || suffix > limit - extra - prefix) return 0U;
  return prefix + suffix + extra;
}
#endif
