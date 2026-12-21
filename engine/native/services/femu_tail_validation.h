#ifndef FEMU_TAIL_VALIDATION_H
#define FEMU_TAIL_VALIDATION_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Maps vector write validation issue to message kind: 0=ok, 1=zero len, 2=too many dims, 3=NaN. */
static inline uint32_t femu_tail_write_vector_issue_kind(uint32_t issue)
  _ensures(return == (issue == 0 ? 0 : issue == 1 ? 1 : issue == 2 ? 2 : 3))
{
  if (issue == 0U) return 0U;
  if (issue == 1U) return 1U;
  if (issue == 2U) return 2U;
  return 3U;
}

/* `fs_map_key_refusal` dispatch: 0=none, 1=__name__, 2=__type__, 3=ctl fmt, 4=reserved fmt, 5=oom. */
static inline uint32_t femu_tail_map_key_refusal_action(uint32_t reason, bool found_ctl, bool fail_alloc)
  _ensures(return == (reason == 1 ? 1 :
                      reason == 2 ? 2 :
                      reason == 3 ? (found_ctl ? 3 : 0) :
                      reason == 4 ? (fail_alloc ? 5 : 4) : 0))
{
  if (reason == 1U) return 1U;
  if (reason == 2U) return 2U;
  if (reason == 3U) return found_ctl ? 3U : 0U;
  if (reason == 4U) return fail_alloc ? 5U : 4U;
  return 0U;
}

/* Advances segment scan loop in `fs_doc_name_refusal` with termination proof. */
static inline bool femu_tail_doc_name_seg_advance(size_t slash_pos, size_t name_len, size_t index, size_t limit,
                                                  _out size_t *next_start, _out size_t *next_index)
  _requires(slash_pos <= name_len && index <= limit)
  _ensures(return == (slash_pos < name_len && index < limit))
  _ensures(*next_start == (return ? slash_pos + 1 : name_len))
  _ensures(*next_index == (return ? index + 1 : index))
  _ensures(*next_start <= name_len && *next_index <= limit)
{
  if (slash_pos == name_len || index >= limit) {
    *next_start = name_len;
    *next_index = index;
    return false;
  }
  *next_start = slash_pos + 1U;
  *next_index = index + 1U;
  return true;
}

/* Checks the 1500-byte collection segment limit before general ID validation in `fs_doc_name_refusal`. */
static inline bool femu_tail_doc_name_coll_too_long(bool is_collection, size_t seg_len, size_t max_id_bytes)
  _ensures(return == (is_collection && seg_len > max_id_bytes))
{
  return is_collection && seg_len > max_id_bytes;
}

/* Bounds-checked ancestor chain push in `fs_prop_format`. */
static inline bool femu_tail_prop_chain_push(size_t depth, size_t max_depth, _out size_t *next_depth)
  _requires(depth <= max_depth)
  _ensures(return == (depth < max_depth))
  _ensures(*next_depth == (return ? depth + 1 : depth))
  _ensures(*next_depth <= max_depth)
{
  if (depth < max_depth) {
    *next_depth = depth + 1U;
    return true;
  }
  *next_depth = depth;
  return false;
}

/* Dot separator decision in `fs_prop_format`: 0=first segment (no dot), 1=emit dot, 2=buffer full. */
static inline uint32_t femu_tail_prop_sep_action(size_t i, size_t depth, size_t n, size_t cap)
  _ensures(return == (i == depth ? 0 : n >= cap ? 2 : 1))
{
  if (i == depth) return 0U;
  if (n >= cap) return 2U;
  return 1U;
}

/* Advances byte offset in `fs_prop_format` and reports whether the segment was truncated. */
static inline bool femu_tail_prop_copy_advance(size_t n, size_t cap, size_t take, size_t name_len, _out size_t *next_n)
  _requires(n <= cap)
  _ensures(*next_n == (take <= cap - n ? n + take : cap))
  _ensures(*next_n <= cap)
  _ensures(return == (take > cap - n || take < name_len))
{
  if (take > cap - n) {
    *next_n = cap;
    return true;
  }
  *next_n = n + take;
  return take < name_len;
}

/* Entry depth check & string/bytes length extraction for `fs_value_refusal`. */
static inline bool femu_tail_value_refusal_precheck(bool has_val, uint32_t depth, uint32_t max_depth,
                                                    uint32_t val_kind, size_t slice_len, _out size_t *out_bytes)
  _requires(max_depth < 1000000U)
  _ensures(return == (has_val && depth <= max_depth + 2U))
  _ensures(*out_bytes == (return && (val_kind == 5 || val_kind == 6) ? slice_len : 0))
{
  if (!has_val || depth > max_depth + 2U) {
    *out_bytes = 0U;
    return false;
  }
  *out_bytes = (val_kind == 5U || val_kind == 6U) ? slice_len : 0U;
  return true;
}

/* Timestamp range refusal check in `fs_value_refusal`. */
static inline bool femu_tail_value_refusal_ts_range(uint32_t val_kind, int64_t seconds, int64_t min_secs, int64_t max_secs)
  _ensures(return == (val_kind == 4 && (seconds < min_secs || seconds > max_secs)))
{
  return val_kind == 4U && (seconds < min_secs || seconds > max_secs);
}

/* Post-payload dispatch in `fs_value_refusal`: 0=done, 1=reference, 2=array, 3=map. */
static inline uint32_t femu_tail_value_refusal_kind_step(uint32_t val_kind)
  _ensures(return == (val_kind == 7 ? 1 : val_kind == 9 ? 2 : val_kind == 11 ? 3 : 0))
{
  if (val_kind == 7U) return 1U;
  if (val_kind == 9U) return 2U;
  if (val_kind == 11U) return 3U;
  return 0U;
}

/* Saturating child property path byte count `parent_bytes + 1 + key_len` against `limit`. */
static inline size_t femu_tail_prop_child_bytes(size_t parent_bytes, size_t key_len, size_t limit)
  _requires(limit >= 1)
  _ensures((_specint)parent_bytes + 1 + (_specint)key_len <= (_specint)limit ==>
           (_specint)return == (_specint)parent_bytes + 1 + (_specint)key_len)
  _ensures((_specint)parent_bytes + 1 + (_specint)key_len > (_specint)limit ==> return == limit)
{
  if (parent_bytes >= limit) return limit;
  size_t base = parent_bytes + 1U;
  if (key_len > limit - base) return limit;
  return base + key_len;
}

/* Entry check for `fs_fields_refused`: 0=skip (not map), 1=emulator scan, 2=strict scan. */
static inline uint32_t femu_tail_fields_refused_phase(bool has_fields, uint32_t fields_kind, uint32_t map_kind, bool production)
  _ensures(return == ((!has_fields || fields_kind != map_kind) ? 0 : production ? 2 : 1))
{
  if (!has_fields || fields_kind != map_kind) return 0U;
  return production ? 2U : 1U;
}

/* Gate for `fs_index_charge` and `fs_delete_charge`: run strict accounting only when strict and path parses ok. */
static inline bool femu_tail_charge_gate(uint32_t profile_kind, uint32_t strict_kind, uint32_t path_err, uint32_t ok_code)
  _ensures(return == (profile_kind == strict_kind && path_err == ok_code))
{
  return profile_kind == strict_kind && path_err == ok_code;
}

/* Outcome of `fs_index_charge` / `fs_delete_charge`: 0=ok, 1=invalid arg (call fs_fail), 2=other error. */
static inline uint32_t femu_tail_charge_outcome(uint32_t status, uint32_t ok_code, uint32_t invalid_arg_code)
  _requires(ok_code != invalid_arg_code)
  _ensures(return == (status == ok_code ? 0 : status == invalid_arg_code ? 1 : 2))
{
  if (status == ok_code) return 0U;
  if (status == invalid_arg_code) return 1U;
  return 2U;
}

/* Route mapper for `fs_rest_write_precond_refusal`: 0=passthrough, 1=precond msg, 2=not found msg, 3=update time fmt. */
static inline uint32_t femu_tail_precond_refusal_route(uint32_t kind)
  _ensures(return == ((kind == 1 || kind == 2) ? 1 : kind == 3 ? 2 : kind == 4 ? 3 : 0))
{
  if (kind == 1U || kind == 2U) return 1U;
  if (kind == 3U) return 2U;
  if (kind == 4U) return 3U;
  return 0U;
}

/* Error detail recording mode for `fs_fail`: 0=non-strict passthrough, 1=strict without detail, 2=strict record detail. */
static inline uint32_t femu_tail_error_detail_mode(uint32_t profile_kind, uint32_t strict_kind, bool has_detail)
  _ensures(return == (profile_kind != strict_kind ? 0 : has_detail ? 2 : 1))
{
  if (profile_kind != strict_kind) return 0U;
  return has_detail ? 2U : 1U;
}

#endif
