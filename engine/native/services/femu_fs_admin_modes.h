#ifndef FEMU_FS_ADMIN_MODES_H
#define FEMU_FS_ADMIN_MODES_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_firestore_admin.h"

/* PAL group: femu_fs_admin_modes */

/* Mode membership includes the collection scope and vector dimension. This relation is shared by parsing and delta generation. */
static inline bool fsa_has_mode(_array const femu_fs_sf_mode_t *modes, size_t count, femu_fs_sf_mode_t m)
  _requires(count <= modes._length)
  _ensures(return == _exists(size_t j, j < count && modes[j].mode == m.mode && modes[j].group == m.group && modes[j].dimension == m.dimension))
{
  size_t i = 0U;
  while (i < count)
    _invariant(i <= count && count <= modes._length)
    _invariant(_forall(size_t j, j < i ==> (modes[j].mode != m.mode || modes[j].group != m.group || modes[j].dimension != m.dimension)))
    _decreases(count - i)
  {
    if (modes[i].mode == m.mode && modes[i].group == m.group && modes[i].dimension == m.dimension) {
      _assert(_exists(size_t j = i, j < count && modes[j].mode == m.mode && modes[j].group == m.group && modes[j].dimension == m.dimension));
      return true;
    }
    i++;
  }
  return false;
}

/* Two supported scopes times three public modes give a fixed six-slot output. A duplicate consumes no space. */
static inline uint32_t femu_fs_mode_insert(bool duplicate, size_t *count, _out size_t *slot)
  _ensures(return == (duplicate ? 1 : _old(*count) < 6 ? 2 : 0))
  _ensures(*slot == _old(*count) && (return == 2 ==> *slot < 6))
  _ensures((_specint)*count == (_specint)*slot + (return == 2 ? 1 : 0))
{
  *slot = *count;
  if (duplicate) return 1U;
  if (*count >= 6U) return 0U;
  *count = *count + 1U;
  return 2U;
}

/* Missing scope means COLLECTION. A present but unknown scope must be reported before any field errors. */
static inline uint32_t femu_fs_mode_scope(bool present, bool collection, bool group)
  _ensures(return == (!present ? 1 : group ? 2 : collection ? 1 : 0))
{
  if (!present) return 1U;
  if (group) return 2U;
  return collection ? 1U : 0U;
}

/* Exactly one of order and arrayConfig must be specified. Zero is an invalid or unsupported value. */
static inline uint32_t femu_fs_mode_value(bool order, bool array, bool ascending, bool descending, bool contains)
  _ensures(return == (order == array ? 0 : order ? (ascending ? 1 : descending ? 2 : 0) : contains ? 3 : 0))
  _ensures(return <= 3)
{
  if (order == array) return 0U;
  if (!order) return contains ? 3U : 0U;
  if (ascending) return 1U;
  return descending ? 2U : 0U;
}

#endif
