#ifndef FEMU_TAIL_PATHS_TTL_H
#define FEMU_TAIL_PATHS_TTL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* `fs_next_field_segment` mode & raw slice length: 0=fail, 1=raw slice ok, 2=unescape into scratch. */
static inline uint32_t femu_tail_field_seg_action(uint32_t mode, size_t lo, size_t hi, _out size_t *raw_len)
  _requires(lo <= hi)
  _ensures(*raw_len == hi - lo)
  _ensures(return == (mode == 2 ? 2 : mode == 1 ? 1 : 0))
{
  *raw_len = hi - lo;
  if (mode == 2U) return 2U;
  if (mode == 1U) return 1U;
  return 0U;
}

/* Remaining scratch room for `fs_split_segments`. */
static inline size_t femu_tail_split_scratch_room(size_t used, size_t cap, bool has_scratch)
  _requires(used <= cap)
  _ensures(return == (has_scratch ? cap - used : 0))
{
  return has_scratch ? cap - used : 0U;
}

/* Loop guard for `fs_split_segments`: 0=done (end of input), 1=continue, 2=capacity full. */
static inline uint32_t femu_tail_split_loop_guard(size_t pos, size_t fp_len, size_t count, size_t capacity)
  _ensures(return == (pos >= fp_len ? 0 : count >= capacity ? 2 : 1))
{
  if (pos >= fp_len) return 0U;
  if (count >= capacity) return 2U;
  return 1U;
}

/* Node validation during `lookup_field_path`: 1=descend into map, 0=abort/not found. */
static inline uint32_t femu_tail_lookup_node_action(bool cur_nonnull, uint32_t cur_kind, uint32_t map_kind)
  _ensures(return == (cur_nonnull && cur_kind == map_kind ? 1 : 0))
{
  return (cur_nonnull && cur_kind == map_kind) ? 1U : 0U;
}

/* TTL field readiness check in `femu_fs_ttl_expired`: 1=timestamp eligible, 0=not expired/ignored. */
static inline uint32_t femu_tail_ttl_field_ready(bool has_val, uint32_t val_kind, uint32_t ts_kind)
  _ensures(return == (has_val && val_kind == ts_kind ? 1 : 0))
{
  return (has_val && val_kind == ts_kind) ? 1U : 0U;
}

/* `femu_fs_admin_ttl_sweep` guard: 0=disabled, 1=delete cap reached, 2=continue sweeping. */
static inline uint32_t femu_tail_ttl_sweep_step(bool has_admin, bool has_store, size_t deleted, size_t max_deletes)
  _ensures(return == ((!has_admin || !has_store) ? 0 : deleted >= max_deletes ? 1 : 2))
{
  if (!has_admin || !has_store) return 0U;
  if (deleted >= max_deletes) return 1U;
  return 2U;
}

/* After a batch: 0 = schedule next interval, 1 = repeat, 2 = yield with the current deadline still due. */
static inline uint32_t femu_tail_ttl_batch_action(bool ok, size_t deleted, size_t cap, uint32_t batches)
  _ensures(return == (ok && cap > 0 && deleted == cap ? (batches < 4 ? 1 : 2) : 0))
{
  if (!ok || cap == 0U || deleted != cap) return 0U;
  return batches < 4U ? 1U : 2U;
}

/* Entry precondition check for `map_set_path`: non-empty segment list and map target. */
static inline bool femu_tail_map_set_guard(size_t seg_cnt, bool map_nonnull, uint32_t map_kind, uint32_t expected_kind)
  _ensures(return == (seg_cnt > 0 && map_nonnull && map_kind == expected_kind))
{
  return seg_cnt > 0U && map_nonnull && map_kind == expected_kind;
}

/* Post-recursion decision in `map_set_child`: 0=fail, 1=unchanged (no-op), 2=update parent entry. */
static inline uint32_t femu_tail_map_child_outcome(bool sub_ok, bool entries_unchanged)
  _ensures(return == (!sub_ok ? 0 : entries_unchanged ? 1 : 2))
{
  if (!sub_ok) return 0U;
  return entries_unchanged ? 1U : 2U;
}

/* Per-mask-path action in `apply_projection_mask`: 0=field absent, 1=unsplit/skip, 2=insert into out_map. */
static inline uint32_t femu_tail_projection_write_action(bool has_val, size_t seg_cnt)
  _ensures(return == (!has_val ? 0 : seg_cnt == 0 ? 1 : 2))
{
  if (!has_val) return 0U;
  return seg_cnt == 0U ? 1U : 2U;
}

/* Splits nanoseconds (< 1e9) into microsecond-aligned nanos and sub-microsecond remainder (0..999). */
static inline uint32_t femu_tail_timestamp_micros_split(uint32_t nanos, _out uint32_t *aligned)
  _requires(nanos < 1000000000U)
  _ensures(return < 1000U)
  _ensures(*aligned <= nanos && *aligned + return == nanos && *aligned % 1000U == 0U)
  _ensures(return == nanos % 1000U)
{
  uint32_t rem = nanos % 1000U;
  *aligned = nanos - rem;
  return rem;
}

/* Container allocation plan in `fs_stored_value`: 0=scalar/empty, 1=alloc array, 2=alloc map, 3=overflow. */
static inline uint32_t femu_tail_stored_container_alloc(uint32_t mode, size_t count, size_t max_items, size_t max_entries)
  _ensures(return == ((mode != 2 && mode != 3) ? 0 :
                      count == 0 ? 0 :
                      mode == 2 ? (count > max_items ? 3 : 1) :
                      (count > max_items || count > max_entries) ? 3 : 2))
{
  if (mode != 2U && mode != 3U) return 0U;
  if (count == 0U) return 0U;
  if (mode == 2U) return count > max_items ? 3U : 1U;
  return (count > max_items || count > max_entries) ? 3U : 2U;
}

/* Outcome of `fs_cut_to_micros`: 0=rewrite failed, 1=already aligned, 2=rewritten ok. */
static inline uint32_t femu_tail_cut_micros_action(bool has_below_micros, bool rewrite_ok)
  _ensures(return == (!has_below_micros ? 1 : rewrite_ok ? 2 : 0))
{
  if (!has_below_micros) return 1U;
  return rewrite_ok ? 2U : 0U;
}

/* Selects payload length passed to `femu_svc_scalar_size` in `fs_value_size`. */
static inline uint64_t femu_tail_scalar_charge_length(uint32_t val_kind, uint64_t slice_len, uint64_t vec_count)
  _ensures(return == ((val_kind == 5 || val_kind == 6) ? slice_len : val_kind == 10 ? vec_count : 0))
{
  if (val_kind == 5U || val_kind == 6U) return slice_len;
  if (val_kind == 10U) return vec_count;
  return 0U;
}

/* Saturating document size `name_size + 32 + fields_size` and limit comparison for `fs_fields_refused`. */
static inline bool femu_tail_doc_size_exceeded(uint64_t name_size, uint64_t fields_size, uint64_t max_bytes,
                                               uint64_t u64_max, _out uint64_t *out_total)
  _requires(u64_max >= 32ULL)
  _ensures((_specint)name_size + 32 + (_specint)fields_size <= (_specint)u64_max ==>
           (_specint)(*out_total) == (_specint)name_size + 32 + (_specint)fields_size)
  _ensures((_specint)name_size + 32 + (_specint)fields_size > (_specint)u64_max ==> *out_total == u64_max)
  _ensures(return == (*out_total > max_bytes))
{
  uint64_t base;
  if (name_size > u64_max - 32ULL) {
    base = u64_max;
  } else {
    base = name_size + 32ULL;
  }
  uint64_t total;
  if (fields_size > u64_max - base) {
    total = u64_max;
  } else {
    total = base + fields_size;
  }
  *out_total = total;
  return total > max_bytes;
}

/* Proves suffix bounds `start <= name_len` and returns `name_len - start` for `femu_fs_document_name_size`. */
static inline size_t femu_tail_doc_name_charge_bounds(size_t start, size_t name_len)
  _requires(start <= name_len)
  _ensures(return == name_len - start && return <= name_len)
{
  return name_len - start;
}

/* Normalizes key comparison order to -1 / 0 / 1 for `cmp_map_entry_key`. */
static inline int32_t femu_tail_cmp_key_sign(int32_t cmp)
  _ensures(return == (cmp < 0 ? -1 : cmp > 0 ? 1 : 0))
{
  if (cmp < 0) return -1;
  if (cmp > 0) return 1;
  return 0;
}

#endif
