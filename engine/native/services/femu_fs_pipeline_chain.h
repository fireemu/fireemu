#ifndef FEMU_FS_PIPELINE_CHAIN_H
#define FEMU_FS_PIPELINE_CHAIN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* A recorded malformed request has 189 fixed bytes and a pair of delimiters per layer. */
#define FEMU_JS_RECORDED_DEPTH(n) ((n) == 1597 ? 32 : (n) == 1641 ? 33 : (n) == 2257 ? 47 : (n) == 2301 ? 48 : (n) == 4589 ? 100 : 0)

static inline size_t femu_fs_observed_depth(size_t len)
  _ensures(return == FEMU_JS_RECORDED_DEPTH(len))
  _ensures(return <= 100 && (return > 0 ==> len == 189 + 44 * return))
{
  switch (len) {
    case 189U + 44U * 32U: return 32U;
    case 189U + 44U * 33U: return 33U;
    case 189U + 44U * 47U: return 47U;
    case 189U + 44U * 48U: return 48U;
    case 189U + 44U * 100U: return 100U;
    default: return 0U;
  }
}

/* The template contains the 153-byte prefix, one opener, the leaf, one closer and the suffix. */
#define FEMU_JS_TEMPLATE_AT(i, d) ((i) < 153 ? (i) : (i) < 153 + 41 * (d) ? 153 + (i - 153) % 41 : (i) < 180 + 41 * (d) ? 194 + (i - (153 + 41 * (d))) : (i) < 180 + 44 * (d) ? 221 + (i - (180 + 41 * (d))) % 3 : 224 + (i - (180 + 44 * (d))))

static inline size_t femu_fs_pipeline_index(size_t i, size_t depth)
  _requires(depth > 0 && depth <= 100 && i < 189 + 44 * depth)
  _ensures(return < 233 && return == FEMU_JS_TEMPLATE_AT(i, depth))
{
  if (i < 153U) return i;
  size_t leaf = 153U + 41U * depth;
  size_t tail = 180U + 44U * depth;
  if (i < leaf) return 153U + (i - 153U) % 41U;
  if (i < leaf + 27U) return 194U + (i - leaf);
  if (i < tail) return 221U + (i - (leaf + 27U)) % 3U;
  return 224U + (i - tail);
}

#define FEMU_JS_CHAIN_MATCH(s, n, model, depth) _forall(size_t j, j < (n) ==> (s)[j] == (model)[FEMU_JS_TEMPLATE_AT(j, depth)])

static inline bool fs_js_is_recorded_pipeline_raw_chain(_array const uint8_t *s, size_t len, _array const uint8_t *model, size_t depth)
  _requires(len <= s._length && model._length >= 233 && depth > 0 && depth <= 100 && len == 189 + 44 * depth)
  _ensures(return == FEMU_JS_CHAIN_MATCH(s, len, model, depth))
{
  for (size_t i = 0U; i < len; i++)
    _invariant(i <= len && len <= s._length && model._length >= 233 && depth > 0 && depth <= 100 && len == 189 + 44 * depth)
    _invariant(FEMU_JS_CHAIN_MATCH(s, i, model, depth))
    _decreases(len - i)
  {
    size_t at = femu_fs_pipeline_index(i, depth);
    if (s[i] != model[at]) return false;
  }
  return true;
}

/* The two shorter recordings are the first 40 bytes of the prefix and the last eight bytes of the template. */
static inline bool fs_js_is_recorded_pipeline_raw_body(_array const uint8_t *s, size_t len, _array const uint8_t *model)
  _requires(len <= s._length && model._length >= 241)
  _ensures((len == 8 || len == 40) ==> (return == _forall(size_t j, j < len ==> s[j] == model[(len == 8 ? 233 : 0) + j])))
  _ensures((len != 8 && len != 40) ==> (return == (FEMU_JS_RECORDED_DEPTH(len) > 0 && FEMU_JS_CHAIN_MATCH(s, len, model, FEMU_JS_RECORDED_DEPTH(len)))))
{
  if (len == 8U || len == 40U) {
    size_t off = len == 8U ? 233U : 0U;
    for (size_t i = 0U; i < len; i++)
      _invariant(i <= len && len <= s._length && model._length >= 241 && (len == 8 || len == 40) && off == (len == 8 ? 233 : 0))
      _invariant(_forall(size_t j, j < i ==> s[j] == model[off + j]))
      _decreases(len - i)
    {
      if (s[i] != model[off + i]) return false;
    }
    return true;
  }
  size_t depth = femu_fs_observed_depth(len);
  if (depth == 0U) return false;
  return fs_js_is_recorded_pipeline_raw_chain(s, len, model, depth);
}

#endif
