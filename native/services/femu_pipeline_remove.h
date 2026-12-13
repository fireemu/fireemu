#ifndef FEMU_PIPELINE_REMOVE_H
#define FEMU_PIPELINE_REMOVE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* A null options field and a map with zero entries both decode to an empty map. */
static inline bool femu_pipeline_empty_map(bool is_null, bool is_map, size_t entries)
  _ensures(return == (is_null || (is_map && entries == 0)))
{
  return is_null || (is_map && entries == 0U);
}

/* The reference normalizes in sorted key order, skipping nulls. The snake_case alias sorts last. */
static inline uint32_t femu_pipeline_option_spelling(bool json, bool proto)
  _ensures((return == 2) == proto)
  _ensures((return == 1) == (json && !proto))
  _ensures((return == 0) == (!json && !proto))
{
  if (proto) return 2U;
  return json ? 1U : 0U;
}

/* A read timestamp is not a transaction selector for auto-commit. */
static inline uint32_t femu_pipeline_option_error(bool database_matches, bool transaction, bool commit)
  _ensures(!database_matches ==> return == 1)
  _ensures(database_matches && transaction ==> return == 2)
  _ensures(database_matches && !transaction && commit ==> return == 3)
  _ensures(database_matches && !transaction && !commit ==> return == 0)
{
  if (!database_matches) return 1U;
  if (transaction) return 2U;
  return commit ? 3U : 0U;
}

/* Decide whether to announce, commit or release a transaction after evaluating the answer. */
static inline uint32_t femu_pipeline_transaction_action(bool owned, bool commit, bool ready)
  _ensures((return == 0) == (!owned && (!ready || !commit)))
  _ensures((return == 1) == (owned && ready && !commit))
  _ensures((return == 2) == (ready && commit))
  _ensures((return == 3) == (owned && !ready))
{
  if (!ready) return owned ? 3U : 0U;
  if (commit) return 2U;
  return owned ? 1U : 0U;
}

/* Until the first successful pull, a producer owns an unannounced transaction. */
static inline uint32_t femu_pipeline_stream_action(bool owned, bool emitted, bool dropping)
  _ensures((return == 0) == (!owned || emitted))
  _ensures((return == 1) == (owned && !emitted && !dropping))
  _ensures((return == 2) == (owned && !emitted && dropping))
{
  if (!owned || emitted) return 0U;
  return dropping ? 2U : 1U;
}

/* A recorded wire error carries BadRequest details only in the strict profile. */
static inline uint32_t femu_pipeline_envelope_status(bool strict, bool recorded)
  _ensures((return == 501) == (strict && !recorded))
  _ensures((return == 400) == (!strict || recorded))
{
  return strict && !recorded ? 501U : 400U;
}

/* An omitted repeated stages field and an empty array describe the same pipeline. */
static inline uint32_t femu_pipeline_source_status(size_t count, bool strict)
  _ensures((return == 0) == (count > 0))
  _ensures(count == 0 && strict ==> return == 501)
  _ensures(count == 0 && !strict ==> return == 400)
{
  if (count != 0U) return 0U;
  return strict ? 501U : 400U;
}

/* split_field_path stops at 32 segments. Reject that ambiguous result before mutating a row. */
static inline uint32_t femu_pipeline_remove_target(size_t depth, bool name)
  _ensures((depth == 0 || depth >= 32) ==> return == 0)
  _ensures((depth == 1 && name) ==> return == 2)
  _ensures((depth > 0 && depth < 32 && (depth != 1 || !name)) ==> return == 1)
{
  if (depth == 0U || depth >= 32U) return 0U;
  return depth == 1U && name ? 2U : 1U;
}

/* Stage zero is the collection. A zero sort position defers all removals to output. */
static inline bool femu_pipeline_remove_due(size_t stage, size_t sort, bool before)
  _ensures(before ==> (return == (stage < sort)))
  _ensures(!before ==> (return == (stage > sort)))
{
  return before ? stage < sort : stage > sort;
}

#endif
