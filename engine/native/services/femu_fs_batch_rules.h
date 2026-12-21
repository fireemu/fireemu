#ifndef FEMU_FS_BATCH_RULES_H
#define FEMU_FS_BATCH_RULES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

#define FEMU_FS_BATCH_REST_MASK 1U
#define FEMU_FS_BATCH_GRPC_TRANSFORMS 2U

/* Scope is checked before inspecting the mask. Only gRPC needs to check the transform paths again. */
static inline uint32_t femu_fs_batch_target(bool same_project, bool same_database, bool rest)
  _ensures(return == (!same_project || !same_database ? 0 : rest ? 1 : 2))
{
  if (!same_project || !same_database) return 0U;
  return rest ? FEMU_FS_BATCH_REST_MASK : FEMU_FS_BATCH_GRPC_TRANSFORMS;
}

#define FEMU_FS_BATCH_JSON_OK 0U
#define FEMU_FS_BATCH_PROTO_OK 1U
#define FEMU_FS_BATCH_JSON_ERROR 2U
#define FEMU_FS_BATCH_PROTO_ERROR 3U
#define FEMU_FS_BATCH_JSON_EXISTS 4U

/* A failed REST write in the emulator can replace the generic status text with the existence-precondition diagnostic. */
static inline uint32_t femu_fs_batch_response(bool success, bool proto, bool emulator, bool existence)
  _ensures(return == (success ? (proto ? 1 : 0) : proto ? 3 : emulator && existence ? 4 : 2))
{
  if (success) return proto ? FEMU_FS_BATCH_PROTO_OK : FEMU_FS_BATCH_JSON_OK;
  if (proto) return FEMU_FS_BATCH_PROTO_ERROR;
  if (emulator && existence) return FEMU_FS_BATCH_JSON_EXISTS;
  return FEMU_FS_BATCH_JSON_ERROR;
}

#define FEMU_FS_BATCH_TIMESTAMP 1U
#define FEMU_FS_BATCH_ARRAY 2U

/* A malformed timestamp string and an array with a single member get more specific diagnostics than the general value decoder. */
static inline uint32_t femu_fs_batch_payload(bool timestamp, bool string_value, bool array, bool object, size_t members)
  _ensures(return == (timestamp && string_value ? 1 : array && object && members == 1 ? 2 : 0))
{
  if (timestamp && string_value) return FEMU_FS_BATCH_TIMESTAMP;
  if (array && object && members == 1U) return FEMU_FS_BATCH_ARRAY;
  return 0U;
}

#define FEMU_FS_BATCH_SCAN_DIRECT 1U
#define FEMU_FS_BATCH_SCAN_SORTED 2U

/* Only a multi-member fields object requires restoring the source order before finding its first diagnostic. */
static inline uint32_t femu_fs_batch_scan(bool object, size_t members)
  _ensures(return == (!object || members == 0 ? 0 : members == 1 ? 1 : 2))
{
  if (!object || members == 0U) return 0U;
  return members > 1U ? FEMU_FS_BATCH_SCAN_SORTED : FEMU_FS_BATCH_SCAN_DIRECT;
}

#define FEMU_FS_BATCH_CHECK_MASK 0U
#define FEMU_FS_BATCH_OUT_OF_MEMORY 1U
#define FEMU_FS_BATCH_REPORT 2U
#define FEMU_FS_BATCH_CHECK_ROOT 3U
#define FEMU_FS_BATCH_REJECT 4U

/* Stored-root validation follows successful decoding of an update and precedes mask checks. */
static inline uint32_t femu_fs_batch_decode_step(bool allocation_failed, bool problem, bool update)
  _ensures(return == (allocation_failed ? 1 : problem ? 2 : update ? 3 : 0))
{
  if (allocation_failed) return FEMU_FS_BATCH_OUT_OF_MEMORY;
  if (problem) return FEMU_FS_BATCH_REPORT;
  return update ? FEMU_FS_BATCH_CHECK_ROOT : FEMU_FS_BATCH_CHECK_MASK;
}

#define FEMU_FS_BATCH_COPY_DETAIL 1U
#define FEMU_FS_BATCH_INSPECT_VALUES 2U
#define FEMU_FS_BATCH_INSPECT_WRITES 3U

/* Keep successful and exhausted conversions allocation-free. Copy an existing diagnostic only when its arena will be reset. */
static inline uint32_t femu_fs_batch_diagnostic(bool converted, bool oom, bool failed, bool problem, bool temporary, bool batch)
  _ensures(return == (converted || oom || failed ? 0 : problem ? (temporary ? 1 : 0) : batch ? 2 : 3))
{
  if (converted || oom || failed) return 0U;
  if (problem) return temporary ? FEMU_FS_BATCH_COPY_DETAIL : 0U;
  return batch ? FEMU_FS_BATCH_INSPECT_VALUES : FEMU_FS_BATCH_INSPECT_WRITES;
}

/* A map diagnostic can be retained only if this conversion set it and no earlier refusal took precedence. */
static inline bool femu_fs_batch_copy_map(bool temporary, bool problem, bool oom, bool present, bool changed)
  _ensures(return == (temporary && !problem && !oom && present && changed))
{
  if (!temporary || problem || oom) return false;
  return present && changed;
}

/* An allocation failure in either arena takes precedence over a row-level refusal. */
static inline uint32_t femu_fs_batch_conversion(bool converted, bool oom, bool scratch_failed, bool failed, bool problem)
  _ensures(return == (oom || scratch_failed || failed ? 1 : converted ? 0 : problem ? 2 : 4))
{
  if (oom || scratch_failed || failed) return FEMU_FS_BATCH_OUT_OF_MEMORY;
  if (converted) return 0U;
  if (problem) return FEMU_FS_BATCH_REPORT;
  return FEMU_FS_BATCH_REJECT;
}

/* Keep the first missing operation for the decode pass, and still convert later rows to discover higher-priority JSON errors. */
static inline size_t femu_fs_batch_decode_count(size_t count, size_t index, bool missing)
  _ensures(return <= count)
  _ensures((missing && index < count) ==> (_specint)return == (_specint)index + 1)
  _ensures((!missing || index >= count) ==> return == count)
{
  if (!missing || index >= count) return count;
  return index + 1U;
}

/* At the arena limit, allocation-free conversions must still run in the original arena. */
static inline size_t femu_fs_batch_scratch_limit(size_t maximum, size_t used)
  _ensures(return == (used < maximum ? maximum - used : 0))
  _ensures(used <= maximum ==> (_specint)used + (_specint)return == (_specint)maximum)
{
  if (used >= maximum) return 0U;
  return maximum - used;
}

/* Select the lexicographically first unrecognized field, independently of input order. */
static inline bool femu_fs_request_first_unknown(bool known, bool seen, int compared)
  _ensures(return == (!known && (!seen || compared < 0)))
{
  if (known) return false;
  return !seen || compared < 0;
}

/* The diagnostic for a transaction in a batch is different from that for any other unknown field. */
static inline uint32_t femu_fs_batch_unknown_kind(bool present, bool transaction)
  _ensures(return == (!present ? 0 : transaction ? 2 : 1))
{
  if (!present) return 0U;
  return transaction ? 2U : 1U;
}

/* Reserve room for both result arrays and the surrounding JSON object. */
static inline uint64_t femu_fs_batch_response_capacity(uint64_t results, uint64_t statuses, uint64_t limit)
  _ensures(((_specint)results + (_specint)statuses + 48 <= limit) ==> (_specint)return == (_specint)results + (_specint)statuses + 48)
  _ensures(((_specint)results + (_specint)statuses + 48 > limit) ==> return == 0)
  _ensures(return <= limit)
{
  if (limit < 48U || results > limit - 48U || statuses > limit - 48U - results) return 0U;
  return results + statuses + 48U;
}

#endif
