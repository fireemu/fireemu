#ifndef FEMU_FS_JSON_SYNTAX_H
#define FEMU_FS_JSON_SYNTAX_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_arena.h"
#include "femu_fs_rest_json_syntax.h"
#include "femu_json_esf.h"
#include "femu_slice.h"
#include "pal.h"

/* Whether a raw REST path ends with the exact suffix `suffix` (`suffix_len` bytes). */
static inline bool femu_fs_json_syntax_ends_with(_array const uint8_t *path, size_t path_len,
                                                 _array const uint8_t *suffix, size_t suffix_len)
  _requires(path._length == path_len && suffix._length == suffix_len)
  _ensures(return == (suffix_len <= path_len &&
                      _forall(size_t k, k < suffix_len ==> path[path_len - suffix_len + k] == suffix[k])))
{
  if (path_len < suffix_len) return false;
  size_t off = path_len - suffix_len;
  for (size_t i = 0U; i < suffix_len; i++)
    _invariant(i <= suffix_len && suffix_len <= path_len && off == path_len - suffix_len)
    _invariant(path._length == path_len && suffix._length == suffix_len)
    _invariant(_forall(size_t k, k < i ==> path[off + k] == suffix[k]))
    _decreases(suffix_len - i)
  {
    if (path[off + i] != suffix[i]) return false;
  }
  return true;
}

static inline bool femu_fs_json_syntax_is_pipeline_path(femu_slice_t path) {
  static const uint8_t kSuffix[] = ":executePipeline";
  return femu_fs_json_syntax_ends_with(path.ptr, path.len, kSuffix, sizeof(kSuffix) - 1U);
}

/* Streaming methods whose syntax errors are wrapped in a one-element JSON array
 * (`rest/transcode.rs::is_streaming_method`: `:runQuery`, `:runAggregationQuery`, `:executePipeline`).
 * Note: `:batchGet` is intentionally NOT in this set at the `request_body` stage. */
static inline bool femu_fs_json_syntax_is_streaming_path(femu_slice_t path) {
  static const uint8_t kRunQuery[] = ":runQuery";
  static const uint8_t kRunAgg[] = ":runAggregationQuery";
  static const uint8_t kPipeline[] = ":executePipeline";
  return femu_fs_json_syntax_ends_with(path.ptr, path.len, kRunQuery, sizeof(kRunQuery) - 1U) ||
         femu_fs_json_syntax_ends_with(path.ptr, path.len, kRunAgg, sizeof(kRunAgg) - 1U) ||
         femu_fs_json_syntax_ends_with(path.ptr, path.len, kPipeline, sizeof(kPipeline) - 1U);
}

typedef enum {
  FEMU_FS_JSON_SYNTAX_OK = 0,
  FEMU_FS_JSON_SYNTAX_ERR_SYNTAX,
  FEMU_FS_JSON_SYNTAX_ERR_OOM
} femu_fs_json_syntax_status_t;

/* Port of `serve.rs::request_body` and `serve.rs::pipeline_body`:
 * - Empty body returns `{}`.
 * - `:executePipeline` applies strict recorded-shape gating (400 / 501) or official emulator grammar.
 * - Other routes parse with `json_syntax::parse` and, when `!strict`, fall back to RFC 8259 JSON
 *   (depth up to 128) matching `serde_json::from_slice`.
 * - Refusals are formatted in Google RPC `{"error":{"code":...,"message":...,"status":...}}` order
 *   and wrapped in `[...]` iff `femu_fs_json_syntax_is_streaming_path(path_raw)`. */
femu_fs_json_syntax_status_t femu_fs_json_syntax_parse_rest_body(femu_slice_t path_raw,
                                                                 femu_slice_t body,
                                                                 bool strict,
                                                                 femu_arena_t *arena,
                                                                 femu_json_val_t *out_val,
                                                                 uint16_t *out_http_status,
                                                                 const char **out_reason,
                                                                 const char **out_ct,
                                                                 femu_slice_t *out_body);

#endif
