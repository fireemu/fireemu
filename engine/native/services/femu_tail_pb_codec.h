#ifndef FEMU_TAIL_PB_CODEC_H
#define FEMU_TAIL_PB_CODEC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* `fs_output_tree` node dispatch: 0=leaf JSON, 1=leaf wire, 2=array JSON, 3=array wire, 4=map JSON, 5=map wire. */
static inline uint32_t femu_tail_tree_node_dispatch(uint32_t val_kind, bool wire)
  _ensures(return == (val_kind == 11 ? (wire ? 5 : 4) :
                      val_kind == 9 ? (wire ? 3 : 2) :
                      (wire ? 1 : 0)))
{
  if (val_kind == 11U) return wire ? 5U : 4U;
  if (val_kind == 9U) return wire ? 3U : 2U;
  return wire ? 1U : 0U;
}

/* Reverse-order map key index `count - next` in `fs_output_tree`. */
static inline size_t femu_tail_tree_map_key_index(size_t count, size_t next)
  _requires(0 < next && next <= count)
  _ensures(return == count - next && return < count)
{
  return count - next;
}

/* Non-underflowing span length `end - start` for `fs_reverse_header` in `fs_output_tree`. */
static inline size_t femu_tail_tree_span_len(size_t start, size_t end)
  _requires(start <= end)
  _ensures(return == end - start && start + return == end)
{
  return end - start;
}

/* Container close action in `fs_output_tree`: 0=wire reverse header, 1=JSON empty, 2=JSON array, 3=JSON map. */
static inline uint32_t femu_tail_tree_close_action(bool wire, bool is_map, size_t count)
  _ensures(return == (wire ? 0 : count == 0 ? 1 : is_map ? 3 : 2))
{
  if (wire) return 0U;
  if (count == 0U) return 1U;
  return is_map ? 3U : 2U;
}

/* Child prefix action in `fs_output_tree`: 0=wire, 1=array first, 2=array comma, 3=map first, 4=map comma. */
static inline uint32_t femu_tail_tree_child_prefix(bool wire, bool is_map, size_t index)
  _ensures(return == (wire ? 0 : is_map ? (index == 0 ? 3 : 4) : (index == 0 ? 1 : 2)))
{
  if (wire) return 0U;
  if (is_map) return index == 0U ? 3U : 4U;
  return index == 0U ? 1U : 2U;
}

/* Selects active timestamp varint lengths from `timestamp_mask` bits in `encode_pb_timestamp_msg`. */
static inline uint32_t femu_tail_pb_ts_active_lens(uint32_t mask, size_t sec_len, size_t nanos_len,
                                                   _out size_t *out_sec, _out size_t *out_nanos)
  _requires(sec_len <= 10 && nanos_len <= 10)
  _ensures(*out_sec == ((mask & 1U) != 0U ? sec_len : 0))
  _ensures(*out_nanos == ((mask & 2U) != 0U ? nanos_len : 0))
  _ensures(*out_sec <= 10 && *out_nanos <= 10)
  _ensures(return == (mask & 3U))
{
  *out_sec = (mask & 1U) != 0U ? sec_len : 0U;
  *out_nanos = (mask & 2U) != 0U ? nanos_len : 0U;
  return mask & 3U;
}

/* Container branch classification in `encode_raw_pb_value`: 1=message merge, 2=array, 3=map, 0=other. */
static inline uint32_t femu_tail_pb_raw_container_kind(uint32_t raw_mode, uint32_t msg_mode,
                                                       uint32_t arr_mode, uint32_t map_mode)
  _requires(msg_mode != arr_mode && msg_mode != map_mode && arr_mode != map_mode)
  _ensures(return == (raw_mode == msg_mode ? 1 : raw_mode == arr_mode ? 2 : raw_mode == map_mode ? 3 : 0))
{
  if (raw_mode == msg_mode) return 1U;
  if (raw_mode == arr_mode) return 2U;
  if (raw_mode == map_mode) return 3U;
  return 0U;
}

/* Wire encoding dispatch in `encode_pb_value_mode`: 0=invalid, 1..10 grouped by encoding strategy. */
static inline uint32_t femu_tail_pb_value_encode_kind(uint32_t val_kind)
  _ensures(return == (val_kind == 0 ? 1 :
                      val_kind == 1 ? 2 :
                      val_kind == 2 ? 3 :
                      val_kind == 3 ? 4 :
                      val_kind == 4 ? 5 :
                      (val_kind == 5 || val_kind == 6 || val_kind == 7) ? 6 :
                      val_kind == 8 ? 7 :
                      val_kind == 9 ? 8 :
                      val_kind == 10 ? 9 :
                      val_kind == 11 ? 10 : 0))
{
  if (val_kind == 0U) return 1U;
  if (val_kind == 1U) return 2U;
  if (val_kind == 2U) return 3U;
  if (val_kind == 3U) return 4U;
  if (val_kind == 4U) return 5U;
  if (val_kind == 5U || val_kind == 6U || val_kind == 7U) return 6U;
  if (val_kind == 8U) return 7U;
  if (val_kind == 9U) return 8U;
  if (val_kind == 10U) return 9U;
  if (val_kind == 11U) return 10U;
  return 0U;
}

/* Overflow-safe byte count `count * elem_size` for vector sentinel encoding (0 if overflow or empty). */
static inline size_t femu_tail_pb_vector_items_bytes(size_t count, size_t elem_size, size_t limit)
  _requires(elem_size > 0)
  _ensures(return == ((count == 0 || count > limit / elem_size) ? 0 : count * elem_size))
  _ensures(return <= limit)
{
  if (count == 0U || count > limit / elem_size) return 0U;
  return count * elem_size;
}

/* Validates protobuf buffer length fits `uint32_t` in `decode_pb_doc_entries`. */
static inline bool femu_tail_pb_doc_limit_u32(size_t pb_len, _out uint32_t *out_lim)
  _ensures(return == (pb_len <= 4294967295ULL))
  _ensures(*out_lim == (return ? (uint32_t)pb_len : 0U))
{
  if (pb_len > 4294967295ULL) {
    *out_lim = 0U;
    return false;
  }
  *out_lim = (uint32_t)pb_len;
  return true;
}

/* Validates length-delimited protobuf span `pf <= pl <= lim` and returns `pl - pf`. */
static inline bool femu_tail_pb_delim_span(uint32_t pf, uint32_t pl, uint32_t lim, _out size_t *out_len)
  _ensures(return == (pf <= pl && pl <= lim))
  _ensures(*out_len == (return ? (size_t)(pl - pf) : 0))
{
  if (pf <= pl && pl <= lim) {
    *out_len = (size_t)(pl - pf);
    return true;
  }
  *out_len = 0U;
  return false;
}

/* Classifies `fs_decode_pb_value` status in `decode_pb_doc_entries`: 0=ok, 1=invalid, 2=oom. */
static inline uint32_t femu_tail_pb_entry_decode_status(uint32_t codec_err, uint32_t ok_code, uint32_t oom_code)
  _requires(ok_code != oom_code)
  _ensures(return == (codec_err == ok_code ? 0 : codec_err == oom_code ? 2 : 1))
{
  if (codec_err == ok_code) return 0U;
  if (codec_err == oom_code) return 2U;
  return 1U;
}

/* Error detail action in `fs_decode_pb_value`: 0=none, 1=oom from map refusal, 2=vector, 3=missing type, 4=depth. */
static inline uint32_t femu_tail_pb_decode_detail_action(uint32_t problem_reason, bool has_detail, uint32_t codec_detail)
  _ensures(return == ((problem_reason != 0 && !has_detail) ? 1 :
                      codec_detail == 1 ? 2 :
                      codec_detail == 2 ? 3 :
                      codec_detail == 3 ? 4 : 0))
{
  if (problem_reason != 0U && !has_detail) return 1U;
  if (codec_detail == 1U) return 2U;
  if (codec_detail == 2U) return 3U;
  if (codec_detail == 3U) return 4U;
  return 0U;
}

/* Writes the 4-byte `"FPB2"` magic header for `save_stored_doc`. */
static inline void femu_tail_pb_stored_magic(_array uint8_t *hdr)
  _requires(hdr._length >= 4)
  _ensures(hdr[0] == 70 && hdr[1] == 80 && hdr[2] == 66 && hdr[3] == 50)
{
  hdr[0] = 70U;
  hdr[1] = 80U;
  hdr[2] = 66U;
  hdr[3] = 50U;
}

/* Bitmask of timestamps to emit in `femu_fs_doc_to_pb`: bit 0=createTime, bit 1=updateTime. */
static inline uint32_t femu_tail_pb_doc_ts_emit(uint32_t create_mask, uint32_t update_mask)
  _ensures(return == ((create_mask != 0 ? 1 : 0) + (update_mask != 0 ? 2 : 0)))
{
  uint32_t c = create_mask != 0U ? 1U : 0U;
  uint32_t u = update_mask != 0U ? 2U : 0U;
  return c + u;
}

/* Outcome of `femu_fs_roundtrip_pb_value`: 0=decode failed, 1=encode failed (free buf), 2=finish arena. */
static inline uint32_t femu_tail_pb_roundtrip_step(bool decoded_ok, bool encoded_ok)
  _ensures(return == (!decoded_ok ? 0 : encoded_ok ? 2 : 1))
{
  if (!decoded_ok) return 0U;
  return encoded_ok ? 2U : 1U;
}

#endif
