#ifndef FEMU_FS_TRANSCODER_REPLY_H
#define FEMU_FS_TRANSCODER_REPLY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_fs_query_input.h"

#define FEMU_FS_TC_PASS 0U
#define FEMU_FS_TC_OOM 1U
#define FEMU_FS_TC_STREAM_OOM 2U
#define FEMU_FS_TC_REPLY 3U
#define FEMU_FS_TC_STREAM_REPLY 4U

/* Failure to allocate the checker and failure to finish a violation both take precedence over an empty list. */
static inline uint32_t femu_fs_tc_response(bool allocated, bool oom, size_t count, bool streaming)
  _ensures(return == (!allocated || oom ? (streaming ? 2 : 1) : count == 0 ? 0 : streaming ? 4 : 3))
{
  if (!allocated || oom) return streaming ? FEMU_FS_TC_STREAM_OOM : FEMU_FS_TC_OOM;
  if (count == 0U) return FEMU_FS_TC_PASS;
  return streaming ? FEMU_FS_TC_STREAM_REPLY : FEMU_FS_TC_REPLY;
}

#define FEMU_FS_TC_HAS_UNARY 1U
#define FEMU_FS_TC_SEARCH_UNARY 2U

/* Unary filters are recognized by either key even when null. Only arrays of nested filters are traversed. */
static inline uint32_t femu_fs_tc_unary(bool json, bool proto, uint32_t filters)
  _ensures(return == (json || proto ? 1 : filters == 5 ? 2 : 0))
{
  if (json || proto) return FEMU_FS_TC_HAS_UNARY;
  return filters == FEMU_FS_Q_ARRAY ? FEMU_FS_TC_SEARCH_UNARY : FEMU_FS_TC_PASS;
}

static inline bool femu_fs_tc_recheck(bool production, uint32_t query, bool unary)
  _ensures(return == (production && (unary || (query != 8 && query != 0 && query != 6))))
{
  if (!production) return false;
  return unary || !femu_fs_query_optional(query, FEMU_FS_Q_OBJECT, true);
}

#define FEMU_FS_TC_INVALID 2U
#define FEMU_FS_TC_SCHEMA 3U
#define FEMU_FS_TC_TEXT 4U
#define FEMU_FS_TC_DETAIL 5U

/* A refused query value gets a generic status. Unknown field operators first consult the schema for a more specific response. */
static inline uint32_t femu_fs_tc_query_refusal(bool present, bool oom, bool invalid, bool unknown)
  _ensures(return == (!present ? 0 : oom ? 1 : invalid ? 2 : unknown ? 3 : 4))
{
  if (!present) return FEMU_FS_TC_PASS;
  if (oom) return FEMU_FS_TC_OOM;
  if (invalid) return FEMU_FS_TC_INVALID;
  return unknown ? FEMU_FS_TC_SCHEMA : FEMU_FS_TC_TEXT;
}

/* PartitionQuery has already used the strict transcoder. Only the emulator retries it for an unknown operator. */
static inline uint32_t femu_fs_tc_partition_refusal(bool strict, bool present, bool unknown, bool oom, bool json)
  _ensures(return == (!present ? 0 : !strict && unknown ? 3 : oom ? 1 : json ? 5 : 4))
{
  if (!present) return FEMU_FS_TC_PASS;
  if (!strict && unknown) return FEMU_FS_TC_SCHEMA;
  if (oom) return FEMU_FS_TC_OOM;
  return json ? FEMU_FS_TC_DETAIL : FEMU_FS_TC_TEXT;
}

#define FEMU_FS_TC_ROOT_PATH 0U
#define FEMU_FS_TC_DOCUMENT 1U
#define FEMU_FS_TC_COLLECTION 2U
#define FEMU_FS_TC_BAD_PATH 3U

/* The first six route segments precede the relative path. Validate IDs only for a nonempty sequence of collection/document pairs. */
static inline uint32_t femu_fs_tc_parent(size_t end, size_t capacity)
  _ensures(return == (end > capacity ? 3 : end <= 6 ? 0 : (end - 6) % 2 == 0 ? 1 : 2))
{
  if (end > capacity) return FEMU_FS_TC_BAD_PATH;
  if (end <= 6U) return FEMU_FS_TC_ROOT_PATH;
  return (end - 6U) % 2U == 0U ? FEMU_FS_TC_DOCUMENT : FEMU_FS_TC_COLLECTION;
}

/* A full resource starts at segment one. A relative document name starts at segment six. */
static inline uint32_t femu_fs_tc_segment(size_t index, size_t end, size_t capacity, bool relative)
  _ensures(return == (end > capacity || index >= end || index < (relative ? 6 : 1) ? 0 : index == (relative ? 6 : 1) ? 1 : 2))
  _ensures(return != 0 ==> index < end && index < capacity)
{
  size_t first = relative ? 6U : 1U;
  if (end > capacity || index < first || index >= end) return 0U;
  return index == first ? 1U : 2U;
}

/* A strict object query normalizes counts before parsing and gets the additional typed cursor check. */
static inline bool femu_fs_tc_normalize(bool strict, uint32_t query)
  _ensures(return == (strict && query == 6))
{
  return strict && query == FEMU_FS_Q_OBJECT;
}

/* The values correspond to the service's OK, OOM and INVALID_ARGUMENT status codes. */
static inline uint32_t femu_fs_tc_cursor_error(bool problem, bool oom)
  _ensures(return == (oom ? 1 : problem ? 2 : 0))
{
  if (oom) return 1U;
  return problem ? 2U : 0U;
}

/* Malformed requests take precedence over permission denial on a foreign project. */
static inline uint32_t femu_fs_tc_foreign(uint32_t nearest, uint32_t selector, uint32_t query)
  _ensures(return == (nearest != 0 ? nearest : selector != 0 ? selector : query != 0 ? query : 7))
  _ensures(return != 0)
{
  if (nearest != 0U) return nearest;
  if (selector != 0U) return selector;
  return query != 0U ? query : 7U;
}

#endif
