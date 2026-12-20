#ifndef FEMU_FS_JSON_DECISIONS_H
#define FEMU_FS_JSON_DECISIONS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

#define FEMU_FS_JS_ACCEPT 0U
#define FEMU_FS_JS_CHECK_RECORDED 1U
#define FEMU_FS_JS_CHECK_RFC 2U
#define FEMU_FS_JS_PIPELINE_ERROR 3U
#define FEMU_FS_JS_TRY_FALLBACK 4U
#define FEMU_FS_JS_REST_ERROR 5U

/* The ESF diagnostic is rendered before this choice. Strict pipelines recheck successful parses against RFC 8259. */
static inline uint32_t femu_fs_js_rest_plan(bool pipeline, bool strict, bool syntax_error)
  _ensures(return == (pipeline ? (strict ? (syntax_error ? 1 : 2) : (syntax_error ? 3 : 0)) :
                      (!syntax_error ? 0 : strict ? 5 : 4)))
{
  if (pipeline && strict) return syntax_error ? FEMU_FS_JS_CHECK_RECORDED : FEMU_FS_JS_CHECK_RFC;
  if (!syntax_error) return FEMU_FS_JS_ACCEPT;
  if (pipeline) return FEMU_FS_JS_PIPELINE_ERROR;
  return strict ? FEMU_FS_JS_REST_ERROR : FEMU_FS_JS_TRY_FALLBACK;
}

/* Containers start at depth one. Keep the deepest child including its parent. */
static inline uint32_t femu_fs_js_enclosing_depth(uint32_t best, uint32_t child)
  _ensures((_specint)return == (child == 4294967295 ? 4294967295 : child < best ? (_specint)best : (_specint)child + 1))
{
  if (child < best) return best;
  return child == UINT32_MAX ? child : child + 1U;
}

/* The serde_json limit rejects the 128th nested container. */
static inline bool femu_fs_js_rfc_accept(bool parsed, uint32_t depth)
  _ensures(return == (parsed && depth <= 127))
{
  return parsed && depth < 128U;
}

#endif
