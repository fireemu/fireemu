#ifndef FEMU_TAIL_SBUF_QPARAM_H
#define FEMU_TAIL_SBUF_QPARAM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* `femu_sbuf_init` allocation plan: 0=empty (no malloc), 1=malloc `init_cap`, 2=overflow/oom. */
static inline uint32_t femu_tail_sbuf_init_cap(size_t init_cap, size_t max_cap)
  _ensures(return == (init_cap == 0 ? 0 : init_cap > max_cap ? 2 : 1))
{
  if (init_cap == 0U) return 0U;
  if (init_cap > max_cap) return 2U;
  return 1U;
}

/* Allocation byte count for `femu_svc_arena_dup`: 1 for empty slice, `len` otherwise, 0 on overflow. */
static inline size_t femu_tail_sbuf_arena_dup_bytes(size_t len, size_t limit)
  _ensures(return == (len > limit ? 0 : len == 0 ? (limit >= 1 ? 1 : 0) : len))
{
  if (len > limit) return 0U;
  if (len == 0U) return limit >= 1U ? 1U : 0U;
  return len;
}

/* Query param value slice length when `eq < pair_len` and `value_start <= pair_len`. */
static inline bool femu_tail_qparam_value_slice(size_t eq, size_t value_start, size_t pair_len, _out size_t *out_len)
  _requires(eq <= pair_len && value_start <= pair_len)
  _ensures(return == (eq < pair_len))
  _ensures(*out_len == (eq < pair_len ? pair_len - value_start : 0))
{
  if (eq < pair_len) {
    *out_len = pair_len - value_start;
    return true;
  }
  *out_len = 0U;
  return false;
}

/* Bounds-checked loop advance for `femu_svc_parse_qparams_into`. */
static inline bool femu_tail_qparam_loop_action(size_t count, size_t capacity, bool took_pair, _out size_t *next_count)
  _requires(count <= capacity)
  _ensures(return == (count < capacity && took_pair))
  _ensures(*next_count == (return ? count + 1 : count))
  _ensures(*next_count <= capacity)
{
  if (count < capacity && took_pair) {
    *next_count = count + 1U;
    return true;
  }
  *next_count = count;
  return false;
}

/* Search step for `femu_svc_get_qparam`: 0=done/not found, 1=matched, 2=advance. */
static inline uint32_t femu_tail_qparam_lookup_step(size_t index, size_t count, bool matched)
  _ensures(return == (index >= count ? 0 : matched ? 1 : 2))
{
  if (index >= count) return 0U;
  return matched ? 1U : 2U;
}

/* Exact protobuf base-128 varint encoded length (1..10 bytes) for any `uint64_t`. */
static inline size_t femu_tail_varint_wire_len(uint64_t v)
  _ensures(1 <= return && return <= 10)
  _ensures(return == (v < 128ULL ? 1 :
                      v < 16384ULL ? 2 :
                      v < 2097152ULL ? 3 :
                      v < 268435456ULL ? 4 :
                      v < 34359738368ULL ? 5 :
                      v < 4398046511104ULL ? 6 :
                      v < 562949953421312ULL ? 7 :
                      v < 72057594037927936ULL ? 8 :
                      v < 9223372036854775808ULL ? 9 : 10))
{
  if (v < 128ULL) return 1U;
  if (v < 16384ULL) return 2U;
  if (v < 2097152ULL) return 3U;
  if (v < 268435456ULL) return 4U;
  if (v < 34359738368ULL) return 5U;
  if (v < 4398046511104ULL) return 6U;
  if (v < 562949953421312ULL) return 7U;
  if (v < 72057594037927936ULL) return 8U;
  if (v < 9223372036854775808ULL) return 9U;
  return 10U;
}

/* Total wire bytes for a length-delimited protobuf tag + length varint header (2..20). */
static inline size_t femu_tail_tag_len_header_bytes(uint64_t tag, uint64_t payload_len)
  _ensures(2 <= return && return <= 20)
  _ensures(return == (tag < 128ULL ? 1 :
                      tag < 16384ULL ? 2 :
                      tag < 2097152ULL ? 3 :
                      tag < 268435456ULL ? 4 :
                      tag < 34359738368ULL ? 5 :
                      tag < 4398046511104ULL ? 6 :
                      tag < 562949953421312ULL ? 7 :
                      tag < 72057594037927936ULL ? 8 :
                      tag < 9223372036854775808ULL ? 9 : 10) +
                     (payload_len < 128ULL ? 1 :
                      payload_len < 16384ULL ? 2 :
                      payload_len < 2097152ULL ? 3 :
                      payload_len < 268435456ULL ? 4 :
                      payload_len < 34359738368ULL ? 5 :
                      payload_len < 4398046511104ULL ? 6 :
                      payload_len < 562949953421312ULL ? 7 :
                      payload_len < 72057594037927936ULL ? 8 :
                      payload_len < 9223372036854775808ULL ? 9 : 10))
{
  return femu_tail_varint_wire_len(tag) + femu_tail_varint_wire_len(payload_len);
}

/* `fs_fmt` arena allocation byte count from `vsnprintf` return value (0 on negative or overflow). */
static inline size_t femu_tail_fmt_alloc_bytes(int32_t vsnprintf_ret, size_t limit)
  _ensures(return == ((vsnprintf_ret < 0 || (size_t)vsnprintf_ret >= limit) ? 0 : (size_t)vsnprintf_ret + 1))
{
  if (vsnprintf_ret < 0) return 0U;
  size_t n = (size_t)vsnprintf_ret;
  if (n >= limit) return 0U;
  return n + 1U;
}

/* `write_value_json` dispatch by `femu_val_kind_t` (0..11 -> 1..12, else 0). */
static inline uint32_t femu_tail_write_json_kind_dispatch(uint32_t val_kind)
  _ensures(return == (val_kind <= 11 ? val_kind + 1 : 0))
{
  if (val_kind <= 11U) return val_kind + 1U;
  return 0U;
}

/* Vector element loop step in `write_value_json`: 0=done, 1=first element, 2=comma + element. */
static inline uint32_t femu_tail_write_json_vector_sep(size_t index, size_t count)
  _ensures(return == (index >= count ? 0 : index == 0 ? 1 : 2))
{
  if (index >= count) return 0U;
  return index == 0U ? 1U : 2U;
}

/* `femu_sbuf_put_json_str` outcome: 0=json encode failed (set oom), 1=sbuf_put failed, 2=ok. */
static inline uint32_t femu_tail_sbuf_put_json_result(uint32_t json_err, uint32_t ok_code, bool put_ok)
  _ensures(return == (json_err != ok_code ? 0 : put_ok ? 2 : 1))
{
  if (json_err != ok_code) return 0U;
  return put_ok ? 2U : 1U;
}

/* Validates encoded byte width (1 or 3) and loop progress in `femu_svc_percent_encode`. */
static inline bool femu_tail_percent_encode_step(size_t index, size_t len, size_t width)
  _ensures(return == (index < len && (width == 1 || width == 3)))
{
  return index < len && (width == 1U || width == 3U);
}

#endif
