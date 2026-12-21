#ifndef FEMU_FSI_BILLING_H
#define FEMU_FSI_BILLING_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

#include "femu_fs_index_charge.h"

/* The stored document length is the saturating sum of its name, the fixed document charge and all fields. */
static inline uint64_t fsu_stored_bytes(uint64_t name, uint64_t fields)
  _ensures((_specint)return == FEMU_FS_SAT((_specint)name + 32 + (_specint)fields))
{
  return femu_fs_charge_add(femu_fs_charge_add(name, 32U), fields);
}

#define FEMU_FSI_ENTRY FEMU_FS_SAT((_specint)name + (_specint)values + (scope == 0 || scope == 2 ? (_specint)parent : 0) + (scope == 0 || scope == 1 ? (_specint)field : 0) + (scope == 1 ? 48 : 32))
#define FEMU_FSI_LIMIT (scope == 0 ? 5530 : scope == 1 ? 5999 : scope == 2 ? 6499 : 18446744073709551615)

/* Keep the mutable totals separate from the document tree. The entry count has priority over the size limit. */
static inline bool fsu_add(femu_fs_index_usage_t *usage, _out femu_fs_charge_t *verdict, femu_fs_entry_scope_t scope,
                           uint64_t name, uint64_t parent, uint64_t field, uint64_t values, uint64_t count)
  _ensures((_specint)usage->entries == FEMU_FS_SAT((_specint)_old(usage->entries) + (_specint)count))
  _ensures((_specint)usage->total_bytes == FEMU_FS_SAT((_specint)_old(usage->total_bytes) + FEMU_FS_SAT(FEMU_FSI_ENTRY * (_specint)count)))
  _ensures((_specint)usage->maximum_entry_bytes == (FEMU_FSI_ENTRY > (_specint)_old(usage->maximum_entry_bytes) ? FEMU_FSI_ENTRY : (_specint)_old(usage->maximum_entry_bytes)))
  _ensures(usage->charged_bytes == _old(usage->charged_bytes))
  _ensures(*verdict == (usage->entries > 40000 ? 1 : FEMU_FSI_ENTRY > FEMU_FSI_LIMIT ? 2 : 0))
  _ensures(return == (*verdict == 0))
{
  uint64_t bytes = femu_fs_entry_bytes(scope, name, parent, field, values);
  *verdict = femu_fs_usage_add(usage, bytes, count, femu_fs_entry_limit(scope));
  return *verdict == FEMU_FS_CHARGE_OK;
}

#undef FEMU_FSI_LIMIT
#undef FEMU_FSI_ENTRY

#endif
