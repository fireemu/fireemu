#ifndef FEMU_FS_ROUTES_H
#define FEMU_FS_ROUTES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

#define FEMU_FS_METHOD_COMMIT 1
#define FEMU_FS_METHOD_BATCH_WRITE 2
#define FEMU_FS_METHOD_BATCH_GET 3
#define FEMU_FS_METHOD_BEGIN 4
#define FEMU_FS_METHOD_ROLLBACK 5
#define FEMU_FS_METHOD_QUERY 6
#define FEMU_FS_METHOD_AGGREGATE 7
#define FEMU_FS_METHOD_LIST_IDS 8
#define FEMU_FS_METHOD_PARTITION 9
#define FEMU_FS_METHOD_PIPELINE 10

/* Three names are eight bytes long. The second byte distinguishes them. The caller checks the full spelling before dispatch. */
static inline uint32_t femu_fs_method_candidate(size_t n, uint8_t second)
  _ensures(return <= 10)
  _ensures(return == (n == 6 ? 1 : n == 10 ? 2 : n == 8 && second == 97 ? 3 : n == 16 ? 4 :
                      n == 8 && second == 111 ? 5 : n == 8 && second == 117 ? 6 : n == 19 ? 7 :
                      n == 17 ? 8 : n == 14 ? 9 : n == 15 ? 10 : 0))
{
  if (n == 8U) {
    if (second == 'a') return FEMU_FS_METHOD_BATCH_GET;
    if (second == 'o') return FEMU_FS_METHOD_ROLLBACK;
    if (second == 'u') return FEMU_FS_METHOD_QUERY;
    return 0U;
  }
  if (n == 6U) return FEMU_FS_METHOD_COMMIT;
  if (n == 10U) return FEMU_FS_METHOD_BATCH_WRITE;
  if (n == 16U) return FEMU_FS_METHOD_BEGIN;
  if (n == 19U) return FEMU_FS_METHOD_AGGREGATE;
  if (n == 17U) return FEMU_FS_METHOD_LIST_IDS;
  if (n == 14U) return FEMU_FS_METHOD_PARTITION;
  if (n == 15U) return FEMU_FS_METHOD_PIPELINE;
  return 0U;
}

/* Streaming methods wrap an error in a one-element JSON array. */
static inline bool fs_is_streaming_custom_method(uint32_t id)
  _ensures(return == (id == 3 || id == 6 || id == 7))
{
  return id == FEMU_FS_METHOD_BATCH_GET || id == FEMU_FS_METHOD_QUERY || id == FEMU_FS_METHOD_AGGREGATE;
}

/* Strict routing keeps a query suffix on a root collection in the raw segment. */
static inline bool femu_fs_custom_suffix(uint32_t id, bool strict, size_t separators, bool nonempty)
  _ensures(return == !(strict && separators == 7 && nonempty && (id == 6 || id == 7 || id == 9)))
{
  if (!strict || separators != 7U || !nonempty) return true;
  return id != FEMU_FS_METHOD_QUERY && id != FEMU_FS_METHOD_AGGREGATE && id != FEMU_FS_METHOD_PARTITION;
}

/* A pipeline of the database root that only the configured Standard edition refuses. */
static inline bool femu_fs_pipeline_edition_refused(size_t segments, bool enterprise, bool post)
  _ensures(return == (segments == 6 && post && !enterprise))
{
  return segments == 6U && post && !enterprise;
}

/* Run the pipeline before database admission (1), answer a route miss (2), or keep the normal admission order (0). */
static inline uint32_t femu_fs_pipeline_route(size_t segments, bool strict, bool enterprise, bool post)
  _ensures(return == (segments != 6 ? 2 : enterprise && post ? 1 : !enterprise && !strict ? 2 : 0))
{
  if (enterprise && segments == 6U && post) return 1U;
  if (segments != 6U || (!enterprise && !strict)) return 2U;
  return 0U;
}

/* A plain odd-length route names a collection (1). A create on a syntactically valid database defers its admission (2). */
static inline uint32_t femu_fs_collection_route(uint32_t id, size_t segments, bool post, bool valid_db)
  _ensures(return == (id == 0 && segments % 2 == 1 ? (post && valid_db ? 2 : 1) : 0))
{
  if (id != 0U || segments % 2U == 0U) return 0U;
  return post && valid_db ? 2U : 1U;
}

/* Eligible reads finish validating their inputs before reporting a missing database. Only a root BatchGet is such a read. */
static inline bool femu_fs_defer_missing(uint32_t id, size_t segments, bool get)
  _ensures(return == ((id == 0 && segments > 6 && get) || (id == 3 && segments == 6) || id == 6 || id == 7))
{
  if (id == 0U) return get && segments > 6U;
  return fs_is_streaming_custom_method(id) && (segments == 6U || id != FEMU_FS_METHOD_BATCH_GET);
}

/* Collection listing and partitioning accept a database root or document parent. */
static inline bool femu_fs_route_parent(size_t segments)
  _ensures(return == (segments == 6 || (segments >= 8 && (segments - 6) % 2 == 0)))
{
  return segments >= 6U && segments % 2U == 0U;
}

/* Completion of a NUL-containing route is disabled (0), waiting for the interrupted segment (1), or appending decoded segments (2). Overflow disables it permanently. */
static inline uint32_t femu_fs_route_completion(uint32_t mode, bool at_stop, bool nul, size_t count, size_t capacity)
  _ensures(return == (mode == 2 || (mode == 1 && at_stop && nul) ? (count < capacity ? 2 : 0) : mode))
  _ensures(mode <= 2 ==> return <= 2)
  _ensures(return == 2 ==> count < capacity)
{
  if (mode == 1U && at_stop && nul) mode = 2U;
  if (mode == 2U && count >= capacity) return 0U;
  return mode;
}

/* An unknown service error and allocation failure both map to INTERNAL. All three transaction failures map to ABORTED. */
static inline uint32_t femu_fs_grpc_status(uint32_t error)
  _ensures(return == (error == 0 ? 0 : error == 2 ? 3 : error == 3 ? 5 : error == 4 ? 6 :
                      error == 5 ? 9 : error == 6 || error == 11 || error == 12 ? 10 : error == 7 ? 7 :
                      error == 8 ? 16 : error == 9 ? 8 : error == 10 ? 12 : 13))
{
  if (error == 0U) return 0U;
  if (error == 2U) return 3U;
  if (error == 3U) return 5U;
  if (error == 4U) return 6U;
  if (error == 5U) return 9U;
  if (error == 6U || error == 11U || error == 12U) return 10U;
  if (error == 7U) return 7U;
  if (error == 8U) return 16U;
  if (error == 9U) return 8U;
  if (error == 10U) return 12U;
  return 13U;
}

/* A length outside the gRPC range sets OOM (2). A representable frame too large for an individual Listen block is refused without setting OOM (1). */
static inline uint32_t femu_fs_frame_action(uint64_t bytes, bool listen, uint64_t capacity)
  _ensures(return == (bytes > 4294967295 ? 2 : listen && (_specint)bytes + 5 > (_specint)capacity ? 1 : 0))
  _ensures(return == 0 ==> bytes <= 4294967295)
{
  if (bytes > UINT32_MAX) return 2U;
  if (listen && bytes + 5ULL > capacity) return 1U;
  return 0U;
}

/* A map decoding issue takes precedence over a general protobuf issue. Either may override the default diagnostic. */
static inline uint32_t femu_fs_query_detail(bool map, bool decode)
  _ensures(return == (map ? 1 : decode ? 2 : 0))
{
  if (map) return 1U;
  return decode ? 2U : 0U;
}
#endif
