#ifndef FEMU_FS_GRPC_POLICY_H
#define FEMU_FS_GRPC_POLICY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* Leave fixed-width payloads and groups to the shared skip routine. */
#define FEMU_FS_GRPC_VARINT 1U
#define FEMU_FS_GRPC_BYTES 2U

static inline uint32_t femu_fs_grpc_payload_kind(uint8_t wire)
  _ensures(return == (wire == 0 ? 1 : wire == 2 ? 2 : 0))
{
  if (wire == 0U) return FEMU_FS_GRPC_VARINT;
  if (wire == 2U) return FEMU_FS_GRPC_BYTES;
  return 0U;
}

/* A recursion refusal is INVALID_ARGUMENT unless rendering the diagnostic itself failed. */
static inline uint32_t femu_fs_grpc_decode_status(bool depth, bool message)
  _ensures(return == (message && depth ? 3 : 13))
{
  if (!message) return 13U;
  return depth ? 3U : 13U;
}

/* The first invalid byte of a project ID. A hyphen is diagnosed separately when it is at an edge. */
#define FEMU_FS_GRPC_ID_CHAR(c) (((c) >= 97 && (c) <= 122) || ((c) >= 48 && (c) <= 57) || (c) == 45)
static inline size_t femu_fs_grpc_bad_id_byte(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return <= len)
  _ensures(return < len ==> !FEMU_FS_GRPC_ID_CHAR(s[return]))
  _ensures(_forall(size_t j, j < return ==> FEMU_FS_GRPC_ID_CHAR(s[j])))
{
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length)
    _invariant(_forall(size_t j, j < i ==> FEMU_FS_GRPC_ID_CHAR(s[j])))
    _decreases(len - i)
  {
    uint8_t c = s[i];
    if (!FEMU_FS_GRPC_ID_CHAR(c)) return i;
    ++i;
  }
  return len;
}

/* UpdateDocument merges embedded messages. Other methods replace the resource with each occurrence. */
#define FEMU_FS_GRPC_SET_RESOURCE 1U
#define FEMU_FS_GRPC_MERGE_RESOURCE 2U
static inline uint32_t femu_fs_grpc_resource_action(uint32_t field, uint8_t wire, bool nested)
  _ensures(return == (field == 1 && wire == 2 ? (nested ? 2 : 1) : 0))
{
  if (field != 1U || wire != 2U) return 0U;
  return nested ? FEMU_FS_GRPC_MERGE_RESOURCE : FEMU_FS_GRPC_SET_RESOURCE;
}

#define FEMU_FS_GRPC_COSINE_DETAILS 1U
#define FEMU_FS_GRPC_EDITION 2U
#define FEMU_FS_GRPC_EDITION_DETAILS 3U
#define FEMU_FS_GRPC_BAD_PIPE 4U
#define FEMU_FS_GRPC_UNSUPPORTED_STAGE 5U

/* The edition errors have a distinct header set even when the RPC status would otherwise select a pipeline error. */
static inline uint32_t femu_fs_grpc_headers(bool cosine, bool standard, bool strict, bool pipeline, uint32_t status)
  _ensures(return == (cosine ? 1 : standard ? 2 : strict ? 3 : pipeline && status == 3 ? 4 : pipeline && status == 12 ? 5 : 0))
{
  if (cosine) return FEMU_FS_GRPC_COSINE_DETAILS;
  if (standard) return FEMU_FS_GRPC_EDITION;
  if (strict) return FEMU_FS_GRPC_EDITION_DETAILS;
  if (!pipeline) return 0U;
  if (status == 3U) return FEMU_FS_GRPC_BAD_PIPE;
  if (status == 12U) return FEMU_FS_GRPC_UNSUPPORTED_STAGE;
  return 0U;
}

static inline bool femu_fs_grpc_needs_check(bool operation, bool decided)
  _ensures(return == (operation && !decided))
{
  return operation && !decided;
}

/* A selector error wins over a bad map or another structured-query error. */
#define FEMU_FS_GRPC_MULTI_SELECTOR 1U
#define FEMU_FS_GRPC_MAP_ERROR 2U
#define FEMU_FS_GRPC_DECODE_ERROR 3U
static inline uint32_t femu_fs_grpc_partition_detail(bool multiple, bool map, bool decode)
  _ensures(return == (multiple ? 1 : map ? 2 : decode ? 3 : 0))
{
  if (multiple) return FEMU_FS_GRPC_MULTI_SELECTOR;
  if (map) return FEMU_FS_GRPC_MAP_ERROR;
  if (decode) return FEMU_FS_GRPC_DECODE_ERROR;
  return 0U;
}

#define FEMU_FS_GRPC_PLAN_ONLY 1U
#define FEMU_FS_GRPC_READ_HEADER 2U

/* A transaction frame, if needed, always precedes this choice of query response. */
static inline uint32_t femu_fs_grpc_query_header(bool plan_only, size_t documents, size_t skipped)
  _ensures(return == (plan_only ? 1 : documents == 0 || skipped != 0 ? 2 : 0))
{
  if (plan_only) return FEMU_FS_GRPC_PLAN_ONLY;
  if (documents == 0U || skipped != 0U) return FEMU_FS_GRPC_READ_HEADER;
  return 0U;
}

/* Position zero denotes the read-time header. Analysis metrics appear exactly at the last result. */
static inline bool femu_fs_grpc_query_metrics(bool analyze, size_t position, size_t documents)
  _ensures(return == (analyze && position == documents))
{
  return analyze && position == documents;
}

/* Only an ordinary read of the latest version can skip the clock for a zero-capped count. */
static inline bool femu_fs_grpc_latest_read(bool explain, bool transaction, bool new_transaction, bool read_time)
  _ensures(return == (!explain && !transaction && !new_transaction && !read_time))
{
  return !(explain || transaction || new_transaction || read_time);
}

static inline bool femu_fs_grpc_unframe(uint32_t status, bool has_frame, size_t length)
  _ensures(return == (status == 0 && has_frame && length >= 5))
{
  return status == 0U && has_frame && length >= 5U;
}

/* A failed read rolls back a slot minted for this request, never a caller's existing transaction. */
static inline bool femu_fs_grpc_clear_read(bool minted, bool has_slot)
  _ensures(return == (minted && has_slot))
{
  return minted && has_slot;
}

/* A zero hint asks the growable buffer to start empty if its optional padding does not fit. */
static inline size_t femu_fs_grpc_hint(size_t payload, size_t padding, size_t limit)
  _ensures(return <= limit)
  _ensures((_specint)payload + (_specint)padding > (_specint)limit ==> return == 0)
  _ensures((_specint)payload + (_specint)padding <= (_specint)limit ==> (_specint)return == (_specint)payload + (_specint)padding)
{
  if (payload > limit || padding > limit - payload) return 0U;
  return payload + padding;
}

/* A document name or Listen identity consists of three byte strings and a fixed framing cost. */
static inline size_t femu_fs_grpc_name_size(size_t first, size_t second, size_t third, size_t fixed, size_t limit)
  _ensures(return <= limit)
  _ensures((_specint)first + (_specint)second + (_specint)third + (_specint)fixed > (_specint)limit ==> return == 0)
  _ensures((_specint)first + (_specint)second + (_specint)third + (_specint)fixed <= (_specint)limit ==>
           (_specint)return == (_specint)first + (_specint)second + (_specint)third + (_specint)fixed)
{
  if (fixed > limit || first > limit - fixed) return 0U;
  size_t prefix = fixed + first;
  if (second > limit - prefix) return 0U;
  size_t head = prefix + second;
  if (third > limit - head) return 0U;
  return head + third;
}

/* Callers use a positive element width and request storage only for a nonempty array. */
static inline size_t femu_fs_grpc_array_bytes(size_t count, size_t width, size_t limit)
  _requires(width > 0)
  _ensures(return <= limit)
  _ensures((_specint)count * (_specint)width > (_specint)limit ==> return == 0)
  _ensures((_specint)count * (_specint)width <= (_specint)limit ==> (_specint)return == (_specint)count * (_specint)width)
{
  if (count > limit / width) return 0U;
  return count * width;
}

#endif
