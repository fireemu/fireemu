#ifndef FEMU_FSI_EXTRA_STEPS_H
#define FEMU_FSI_EXTRA_STEPS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

#include "femu_fs_index_charge.h"
#include "femu_fsi_billing.h"
#include "femu_fsi_fee_rules.h"
#include "femu_fsi_filter_plan.h"
#include "femu_fsi_plan_buffers.h"
#include "femu_fsi_planning.h"

/* Delete transaction refusal verdict combining stored document bytes with total index bytes. */
static inline femu_fs_charge_t femu_fsi_delete_charge_verdict(femu_fs_write_route_t route, uint64_t total_bytes,
                                                              uint64_t name_bytes, uint64_t field_bytes)
  _ensures(return == ((route == 2 || route == 3 || route == 4) &&
                      FEMU_FS_SAT((_specint)total_bytes + FEMU_FS_SAT((_specint)name_bytes + 32 + (_specint)field_bytes)) >= 25757329
                      ? 3
                      : (route == 1 || route == 5) &&
                        FEMU_FS_SAT((_specint)total_bytes + FEMU_FS_SAT((_specint)name_bytes + 32 + (_specint)field_bytes)) >= 25755203
                        ? 3
                        : 0))
{
  uint64_t create = femu_fs_charge_add(total_bytes, fsu_stored_bytes(name_bytes, field_bytes));
  return femu_fs_delete_charge(route, create);
}

/* Finalize document index usage with the stored document size and return the transaction verdict. */
static inline femu_fs_charge_t femu_fsi_usage_finish_verdict(femu_fs_index_usage_t *usage, uint64_t name_bytes,
                                                             uint64_t field_bytes)
  _ensures((_specint)usage->charged_bytes ==
           FEMU_FS_SAT((_specint)_old(usage->total_bytes) + FEMU_FS_SAT((_specint)name_bytes + 32 + (_specint)field_bytes)))
  _ensures(usage->entries == _old(usage->entries) && usage->total_bytes == _old(usage->total_bytes))
  _ensures(usage->maximum_entry_bytes == _old(usage->maximum_entry_bytes))
  _ensures(return == (usage->charged_bytes > 29652400 ? 3 : 0))
{
  return femu_fs_usage_finish(usage, fsu_stored_bytes(name_bytes, field_bytes));
}

#define FEMU_FSI_COMPOSITE_SKIP 0U
#define FEMU_FSI_COMPOSITE_OMIT 1U
#define FEMU_FSI_COMPOSITE_VALUE 2U
#define FEMU_FSI_COMPOSITE_ARRAY 3U

/* One field step of composite index charging: skip __name__, omit on missing/non-array, accumulate value bytes or defer array. */
static inline uint32_t femu_fsi_composite_step(bool is_name, bool present, uint32_t mode, uint32_t kind,
                                               uint64_t indexed_bytes, uint64_t values, uint64_t count,
                                               _out uint64_t *next_values, _out uint64_t *next_count)
  _ensures(return == (is_name ? 0 : !present ? 1 : mode != 3 ? 2 : kind == 9 ? 3 : 1))
  _ensures((_specint)*next_values == (return == 2 ? FEMU_FS_SAT((_specint)values + (_specint)indexed_bytes) : (_specint)values))
  _ensures(*next_count == (return == 0 ? count : return == 1 ? 0 : 1))
{
  if (is_name) {
    *next_values = values;
    *next_count = count;
    return FEMU_FSI_COMPOSITE_SKIP;
  }
  uint64_t step_count;
  uint32_t action = femu_fsi_charge_action(present, mode, kind, true, &step_count);
  if (action == FEMU_FSI_OMIT_ENTRY) {
    *next_values = values;
    *next_count = 0U;
    return FEMU_FSI_COMPOSITE_OMIT;
  }
  if (action == FEMU_FSI_CHARGE_ARRAY) {
    *next_values = values;
    *next_count = step_count;
    return FEMU_FSI_COMPOSITE_ARRAY;
  }
  *next_values = femu_fs_charge_add(values, indexed_bytes);
  *next_count = step_count;
  return FEMU_FSI_COMPOSITE_VALUE;
}

/* Finalize plan kind along with whether scans are kept and whether a recorded display link should be computed. */
static inline uint32_t femu_fsi_plan_outcome(bool has_missing, bool has_assumed, bool any_merge, bool nearest,
                                             _out bool *keep_scans, _out bool *compute_link)
  _ensures(return == (has_missing ? 2 : has_assumed ? 3 : any_merge ? 1 : 0))
  _ensures(*keep_scans == !has_missing)
  _ensures(*compute_link == (has_missing && !nearest))
{
  uint32_t kind = femu_fsi_finish_plan(has_missing, has_assumed, any_merge);
  *keep_scans = kind != 2U;
  *compute_link = kind == 2U && !nearest;
  return kind;
}

/* Accumulate flattened filter capacity, splicing same-kind composites and saturating at limit. */
static inline size_t femu_fsi_flatten_cap(uint32_t kind, bool conjunction, size_t child_count, size_t cap, size_t limit)
  _ensures((_specint)return ==
           ((_specint)cap + (((kind == 2 && conjunction) || (kind == 3 && !conjunction)) ? (_specint)child_count : 1) >= (_specint)limit
            ? (_specint)limit
            : (_specint)cap + (((kind == 2 && conjunction) || (kind == 3 && !conjunction)) ? (_specint)child_count : 1)))
  _ensures(return <= limit)
{
  uint32_t action = femu_fsi_flatten(kind, conjunction, child_count);
  size_t more = action == FEMU_FSI_SPLICE ? child_count : 1U;
  return femu_fsi_terms(cap, more, limit);
}

#endif
