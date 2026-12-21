#ifndef FEMU_TAIL_JSON_VALUE_H
#define FEMU_TAIL_JSON_VALUE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

#define FEMU_TAIL_TAG_NULL(k, n) \
  ((n) == 9 && (k)[0] == 110 && (k)[1] == 117 && (k)[2] == 108 && (k)[3] == 108 && \
   (k)[4] == 86 && (k)[5] == 97 && (k)[6] == 108 && (k)[7] == 117 && (k)[8] == 101)
#define FEMU_TAIL_TAG_BOOL(k, n) \
  ((n) == 12 && (k)[0] == 98 && (k)[1] == 111 && (k)[2] == 111 && (k)[3] == 108 && \
   (k)[4] == 101 && (k)[5] == 97 && (k)[6] == 110 && (k)[7] == 86 && \
   (k)[8] == 97 && (k)[9] == 108 && (k)[10] == 117 && (k)[11] == 101)
#define FEMU_TAIL_TAG_INT(k, n) \
  ((n) == 12 && (k)[0] == 105 && (k)[1] == 110 && (k)[2] == 116 && (k)[3] == 101 && \
   (k)[4] == 103 && (k)[5] == 101 && (k)[6] == 114 && (k)[7] == 86 && \
   (k)[8] == 97 && (k)[9] == 108 && (k)[10] == 117 && (k)[11] == 101)
#define FEMU_TAIL_TAG_DOUBLE(k, n) \
  ((n) == 11 && (k)[0] == 100 && (k)[1] == 111 && (k)[2] == 117 && (k)[3] == 98 && \
   (k)[4] == 108 && (k)[5] == 101 && (k)[6] == 86 && (k)[7] == 97 && \
   (k)[8] == 108 && (k)[9] == 117 && (k)[10] == 101)
#define FEMU_TAIL_TAG_TIMESTAMP(k, n) \
  ((n) == 14 && (k)[0] == 116 && (k)[1] == 105 && (k)[2] == 109 && (k)[3] == 101 && \
   (k)[4] == 115 && (k)[5] == 116 && (k)[6] == 97 && (k)[7] == 109 && \
   (k)[8] == 112 && (k)[9] == 86 && (k)[10] == 97 && (k)[11] == 108 && (k)[12] == 117 && (k)[13] == 101)
#define FEMU_TAIL_TAG_STRING(k, n) \
  ((n) == 11 && (k)[0] == 115 && (k)[1] == 116 && (k)[2] == 114 && (k)[3] == 105 && \
   (k)[4] == 110 && (k)[5] == 103 && (k)[6] == 86 && (k)[7] == 97 && \
   (k)[8] == 108 && (k)[9] == 117 && (k)[10] == 101)
#define FEMU_TAIL_TAG_BYTES(k, n) \
  ((n) == 10 && (k)[0] == 98 && (k)[1] == 121 && (k)[2] == 116 && (k)[3] == 101 && \
   (k)[4] == 115 && (k)[5] == 86 && (k)[6] == 97 && (k)[7] == 108 && (k)[8] == 117 && (k)[9] == 101)
#define FEMU_TAIL_TAG_REF(k, n) \
  ((n) == 14 && (k)[0] == 114 && (k)[1] == 101 && (k)[2] == 102 && (k)[3] == 101 && \
   (k)[4] == 114 && (k)[5] == 101 && (k)[6] == 110 && (k)[7] == 99 && \
   (k)[8] == 101 && (k)[9] == 86 && (k)[10] == 97 && (k)[11] == 108 && (k)[12] == 117 && (k)[13] == 101)
#define FEMU_TAIL_TAG_GEOPOINT(k, n) \
  ((n) == 13 && (k)[0] == 103 && (k)[1] == 101 && (k)[2] == 111 && (k)[3] == 80 && \
   (k)[4] == 111 && (k)[5] == 105 && (k)[6] == 110 && (k)[7] == 116 && \
   (k)[8] == 86 && (k)[9] == 97 && (k)[10] == 108 && (k)[11] == 117 && (k)[12] == 101)
#define FEMU_TAIL_TAG_ARRAY(k, n) \
  ((n) == 10 && (k)[0] == 97 && (k)[1] == 114 && (k)[2] == 114 && (k)[3] == 97 && \
   (k)[4] == 121 && (k)[5] == 86 && (k)[6] == 97 && (k)[7] == 108 && (k)[8] == 117 && (k)[9] == 101)
#define FEMU_TAIL_TAG_MAP(k, n) \
  ((n) == 8 && (k)[0] == 109 && (k)[1] == 97 && (k)[2] == 112 && (k)[3] == 86 && \
   (k)[4] == 97 && (k)[5] == 108 && (k)[6] == 117 && (k)[7] == 101)

/* Classify canonical ProtoJSON `*Value` member names: 1..11 in proto Value order, 0 if unknown. */
static inline uint32_t femu_tail_value_tag_kind(_array const uint8_t *tag, size_t len)
  _requires(len <= tag._length)
  _ensures(return == (FEMU_TAIL_TAG_NULL(tag, len) ? 1 :
                      FEMU_TAIL_TAG_BOOL(tag, len) ? 2 :
                      FEMU_TAIL_TAG_INT(tag, len) ? 3 :
                      FEMU_TAIL_TAG_DOUBLE(tag, len) ? 4 :
                      FEMU_TAIL_TAG_TIMESTAMP(tag, len) ? 5 :
                      FEMU_TAIL_TAG_STRING(tag, len) ? 6 :
                      FEMU_TAIL_TAG_BYTES(tag, len) ? 7 :
                      FEMU_TAIL_TAG_REF(tag, len) ? 8 :
                      FEMU_TAIL_TAG_GEOPOINT(tag, len) ? 9 :
                      FEMU_TAIL_TAG_ARRAY(tag, len) ? 10 :
                      FEMU_TAIL_TAG_MAP(tag, len) ? 11 : 0))
{
  if (len == 8U) {
    if (tag[0] == 109U && tag[1] == 97U && tag[2] == 112U && tag[3] == 86U &&
        tag[4] == 97U && tag[5] == 108U && tag[6] == 117U && tag[7] == 101U) return 11U;
    return 0U;
  }
  if (len == 9U) {
    if (tag[0] == 110U && tag[1] == 117U && tag[2] == 108U && tag[3] == 108U &&
        tag[4] == 86U && tag[5] == 97U && tag[6] == 108U && tag[7] == 117U && tag[8] == 101U) return 1U;
    return 0U;
  }
  if (len == 10U) {
    if (tag[0] == 98U && tag[1] == 121U && tag[2] == 116U && tag[3] == 101U && tag[4] == 115U &&
        tag[5] == 86U && tag[6] == 97U && tag[7] == 108U && tag[8] == 117U && tag[9] == 101U) return 7U;
    if (tag[0] == 97U && tag[1] == 114U && tag[2] == 114U && tag[3] == 97U && tag[4] == 121U &&
        tag[5] == 86U && tag[6] == 97U && tag[7] == 108U && tag[8] == 117U && tag[9] == 101U) return 10U;
    return 0U;
  }
  if (len == 11U) {
    if (tag[0] == 100U && tag[1] == 111U && tag[2] == 117U && tag[3] == 98U && tag[4] == 108U &&
        tag[5] == 101U && tag[6] == 86U && tag[7] == 97U && tag[8] == 108U && tag[9] == 117U && tag[10] == 101U) return 4U;
    if (tag[0] == 115U && tag[1] == 116U && tag[2] == 114U && tag[3] == 105U && tag[4] == 110U &&
        tag[5] == 103U && tag[6] == 86U && tag[7] == 97U && tag[8] == 108U && tag[9] == 117U && tag[10] == 101U) return 6U;
    return 0U;
  }
  if (len == 12U) {
    if (tag[0] == 98U && tag[1] == 111U && tag[2] == 111U && tag[3] == 108U && tag[4] == 101U && tag[5] == 97U &&
        tag[6] == 110U && tag[7] == 86U && tag[8] == 97U && tag[9] == 108U && tag[10] == 117U && tag[11] == 101U) return 2U;
    if (tag[0] == 105U && tag[1] == 110U && tag[2] == 116U && tag[3] == 101U && tag[4] == 103U && tag[5] == 101U &&
        tag[6] == 114U && tag[7] == 86U && tag[8] == 97U && tag[9] == 108U && tag[10] == 117U && tag[11] == 101U) return 3U;
    return 0U;
  }
  if (len == 13U) {
    if (tag[0] == 103U && tag[1] == 101U && tag[2] == 111U && tag[3] == 80U && tag[4] == 111U && tag[5] == 105U &&
        tag[6] == 110U && tag[7] == 116U && tag[8] == 86U && tag[9] == 97U && tag[10] == 108U && tag[11] == 117U &&
        tag[12] == 101U) return 9U;
    return 0U;
  }
  if (len == 14U) {
    if (tag[0] == 116U && tag[1] == 105U && tag[2] == 109U && tag[3] == 101U && tag[4] == 115U && tag[5] == 116U &&
        tag[6] == 97U && tag[7] == 109U && tag[8] == 112U && tag[9] == 86U && tag[10] == 97U && tag[11] == 108U &&
        tag[12] == 117U && tag[13] == 101U) return 5U;
    if (tag[0] == 114U && tag[1] == 101U && tag[2] == 102U && tag[3] == 101U && tag[4] == 114U && tag[5] == 101U &&
        tag[6] == 110U && tag[7] == 99U && tag[8] == 101U && tag[9] == 86U && tag[10] == 97U && tag[11] == 108U &&
        tag[12] == 117U && tag[13] == 101U) return 8U;
    return 0U;
  }
  return 0U;
}

/* Effective Value member count step: 0=skip absent/saturated member, 1=first active member, 2=additional active member. */
static inline uint32_t femu_tail_effective_key_step(bool present, size_t count, size_t limit, _out size_t *next_count)
  _requires(count <= limit)
  _ensures(return == ((!present || count >= limit) ? 0 : (count == 0 ? 1 : 2)))
  _ensures(*next_count == ((present && count < limit) ? count + 1 : count))
  _ensures(*next_count <= limit)
{
  if (!present || count >= limit) {
    *next_count = count;
    return 0U;
  }
  *next_count = count + 1U;
  return count == 0U ? 1U : 2U;
}

/* Vector sentinel `fields` shape: must be a 2-key JSON object with `__type__` string equal to `__vector__`. */
static inline uint32_t femu_tail_vector_sentinel_shape(bool is_obj, size_t field_count, bool has_type_str, bool type_is_vec)
  _ensures(return == (is_obj && field_count == 2 && has_type_str && type_is_vec ? 1 : 0))
{
  if (!is_obj || field_count != 2U || !has_type_str || !type_is_vec) return 0U;
  return 1U;
}

/* `integerValue` validation outcome: 0=ok, 1=not int64 (float/uint), 2=wrong type, 3=pathed refusal, 4=unpathed refusal. */
static inline uint32_t femu_tail_json_int_problem(uint32_t input_kind, bool parsed_ok, bool has_path)
  _ensures(return == (input_kind == 1 ? 0 :
                      input_kind != 2 ? (input_kind == 3 ? 1 : 2) :
                      parsed_ok ? 0 :
                      has_path ? 3 : 4))
{
  if (input_kind == 1U) return 0U;
  if (input_kind != 2U) return input_kind == 3U ? 1U : 2U;
  if (parsed_ok) return 0U;
  return has_path ? 3U : 4U;
}

/* `referenceValue` validation & deferral: 0=ok/no defer update, 1=must be string, 2=evaluate deferred ref error. */
static inline uint32_t femu_tail_json_ref_defer_action(uint32_t payload_kind, bool has_deferred, uint32_t deferred_kind)
  _ensures(return == (payload_kind != 4 ? 1 : (has_deferred && deferred_kind == 0 ? 2 : 0)))
{
  if (payload_kind != 4U) return 1U;
  if (has_deferred && deferred_kind == 0U) return 2U;
  return 0U;
}

/* `timestampValue` leap-second check: 1=accepted leap second, 0=fall through to standard timestamp check. */
static inline uint32_t femu_tail_json_ts_leap_action(uint32_t payload_kind, bool value_instant_ok, bool rfc3339_ok)
  _ensures(return == (payload_kind == 4 && value_instant_ok && !rfc3339_ok ? 1 : 0))
{
  if (payload_kind == 4U && value_instant_ok && !rfc3339_ok) return 1U;
  return 0U;
}

/* `doubleValue` JSON validation: 0=wrong type, 1=direct number ok, 2=string requiring f64 parse. */
static inline uint32_t femu_tail_json_double_problem_action(uint32_t payload_kind)
  _ensures(return == ((payload_kind == 2 || payload_kind == 3) ? 1 : (payload_kind == 4 ? 2 : 0)))
{
  if (payload_kind == 2U || payload_kind == 3U) return 1U;
  if (payload_kind == 4U) return 2U;
  return 0U;
}

/* Container envelope dispatch for `mapValue`(11)/`arrayValue`(10):
 * 0=unknown tag, 1=payload not object, 2=extra keys, 3=array container ok, 4=map container ok. */
static inline uint32_t femu_tail_json_container_dispatch(uint32_t tag_kind, uint32_t payload_kind, bool keys_ok)
  _ensures(return == ((tag_kind != 10 && tag_kind != 11) ? 0 :
                      payload_kind != 6 ? 1 :
                      !keys_ok ? 2 :
                      tag_kind == 11 ? 4 : 3))
{
  if (tag_kind != 10U && tag_kind != 11U) return 0U;
  if (payload_kind != 6U) return 1U;
  if (!keys_ok) return 2U;
  return tag_kind == 11U ? 4U : 3U;
}

/* Unwrapped vector `arrayValue` envelope: 0=not vector, 1=not object, 2=extra keys, 3=valid vector. */
static inline uint32_t femu_tail_json_vector_unwrap(bool has_vec, uint32_t vec_kind, bool keys_ok)
  _ensures(return == (!has_vec ? 0 : vec_kind != 6 ? 1 : !keys_ok ? 2 : 3))
{
  if (!has_vec) return 0U;
  if (vec_kind != 6U) return 1U;
  if (!keys_ok) return 2U;
  return 3U;
}

/* Child nesting depth for JSON value traversal: vectors do not increase depth. */
static inline uint32_t femu_tail_json_child_depth(uint32_t depth, bool is_vector, uint32_t max_depth, _out uint32_t *next_depth)
  _requires(depth <= max_depth && max_depth < 1000000)
  _ensures(*next_depth == (is_vector ? depth : depth + 1))
  _ensures(return == (!is_vector && depth == max_depth ? 1 : 0))
{
  if (is_vector) {
    *next_depth = depth;
    return 0U;
  }
  *next_depth = depth + 1U;
  return depth == max_depth ? 1U : 0U;
}

/* `fs_typed_bytes_problem` dispatch: 0=ignore, 1=check bytesValue string, 2=recurse map, 3=recurse array. */
static inline uint32_t femu_tail_typed_bytes_dispatch(size_t effective_keys, uint32_t tag_kind, uint32_t payload_kind)
  _ensures(return == (effective_keys != 1 ? 0 :
                      (tag_kind == 7 && payload_kind == 4) ? 1 :
                      tag_kind == 11 ? 2 :
                      tag_kind == 10 ? 3 : 0))
{
  if (effective_keys != 1U) return 0U;
  if (tag_kind == 7U && payload_kind == 4U) return 1U;
  if (tag_kind == 11U) return 2U;
  if (tag_kind == 10U) return 3U;
  return 0U;
}

/* Checks whether `fs_typed_bytes_problem` container items match expected JSON kind (map->object, array->array). */
static inline uint32_t femu_tail_typed_bytes_items_ok(bool is_map, bool has_items, uint32_t items_kind)
  _ensures(return == (has_items && items_kind == (is_map ? 6 : 5) ? 1 : 0))
{
  if (!has_items) return 0U;
  return items_kind == (is_map ? 6U : 5U) ? 1U : 0U;
}

/* Arena allocation size for Google field path string in `fs_typed_bytes_problem` (0 on unnamed or overflow). */
static inline size_t femu_tail_typed_bytes_alloc_size(bool named, size_t field_len, size_t limit)
  _ensures(return == ((!named || field_len >= limit) ? 0 : field_len + 1))
{
  if (!named || field_len >= limit) return 0U;
  return field_len + 1U;
}

/* `json_to_value_depth` arrayValue precheck: 0=ok, 1=too deep, 2=not object, 3=extra keys. */
static inline uint32_t femu_tail_json_decode_array_check(uint32_t depth, uint32_t max_depth, uint32_t payload_kind, bool keys_ok)
  _ensures(return == (depth >= max_depth ? 1 : payload_kind != 6 ? 2 : !keys_ok ? 3 : 0))
{
  if (depth >= max_depth) return 1U;
  if (payload_kind != 6U) return 2U;
  if (!keys_ok) return 3U;
  return 0U;
}

/* Vector dimension element kind during JSON decode: 1=double, 2=int64, 0=invalid. */
static inline uint32_t femu_tail_json_decode_vector_elem(uint32_t val_kind)
  _ensures(return == (val_kind == 3 ? 1 : val_kind == 2 ? 2 : 0))
{
  if (val_kind == 3U) return 1U;
  if (val_kind == 2U) return 2U;
  return 0U;
}

/* Vector dimension allocation plan: 0=empty (no alloc), 1=alloc `count` doubles, 2=overflow/oom. */
static inline uint32_t femu_tail_json_decode_vector_alloc(size_t count, size_t max_elems)
  _ensures(return == (count == 0 ? 0 : count > max_elems ? 2 : 1))
{
  if (count == 0U) return 0U;
  if (count > max_elems) return 2U;
  return 1U;
}

/* `integerValue` decode dispatch: 0=invalid, 1=direct int64, 2=parse string. */
static inline uint32_t femu_tail_json_decode_int_mode(uint32_t input_kind)
  _ensures(return == (input_kind == 1 ? 1 : input_kind == 2 ? 2 : 0))
{
  if (input_kind == 1U) return 1U;
  if (input_kind == 2U) return 2U;
  return 0U;
}

/* `doubleValue` decode dispatch: 0=invalid, 1=int64->double, 2=double, 3=parse string. */
static inline uint32_t femu_tail_json_decode_double_mode(uint32_t num_kind)
  _ensures(return == (num_kind == 1 ? 1 : num_kind == 2 ? 2 : num_kind == 3 ? 3 : 0))
{
  if (num_kind == 1U) return 1U;
  if (num_kind == 2U) return 2U;
  if (num_kind == 3U) return 3U;
  return 0U;
}

/* `fs_pipeline_literal` outcome and updated OOM flag. */
static inline bool femu_tail_pipeline_literal_result(bool decoded_ok, bool cut_ok, bool io_oom, _out bool *out_oom)
  _ensures(*out_oom == (io_oom || (decoded_ok && !cut_ok)))
  _ensures(return == (decoded_ok && !(*out_oom)))
{
  bool oom = io_oom || (decoded_ok && !cut_ok);
  *out_oom = oom;
  return decoded_ok && !oom;
}

/* `plain_json_to_fs_value_ex` dispatch by `femu_json_kind_t` (0..7 -> 1..8, else 0). */
static inline uint32_t femu_tail_plain_json_dispatch(uint32_t json_kind)
  _ensures(return == (json_kind <= 7 ? json_kind + 1 : 0))
{
  if (json_kind <= 7U) return json_kind + 1U;
  return 0U;
}

#endif
