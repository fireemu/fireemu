#ifndef FEMU_STORAGE_PARITY_H
#define FEMU_STORAGE_PARITY_H
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "pal.h"

static inline bool femu_storage_json_bad_chunk(bool strict, bool finalizing, size_t bytes)
  _ensures(return == (strict && !finalizing && bytes < 262144))
{
  return strict && !finalizing && bytes < 262144U;
}

static inline size_t femu_storage_chunk_prefix(bool strict, bool finalizing, size_t bytes)
  _ensures(return == (strict && !finalizing ? bytes - bytes % 262144 : bytes))
  _ensures(return <= bytes)
{
  return strict && !finalizing ? bytes - bytes % 262144U : bytes;
}

static inline bool femu_storage_v0_bad_chunk(bool strict, bool finalizing, size_t bytes)
  _ensures(return == (strict && !finalizing && (bytes < 262144 || bytes % 262144 != 0)))
{
  return strict && !finalizing && (bytes < 262144U || bytes % 262144U != 0U);
}

static inline bool femu_storage_rewrite_limit(uint64_t bytes)
  _ensures(return == (bytes > 0 && bytes <= 9223372036854775807 && bytes % 1048576 == 0))
{
  return bytes != 0U && bytes <= 9223372036854775807ULL && bytes % 1048576U == 0U;
}

static inline bool femu_storage_select_generation(bool strict, uint64_t generation)
  _ensures(return == (!strict || generation != 0))
{
  return !strict || generation != 0U;
}

static inline bool femu_storage_skip_key(bool versions, bool token, int order)
  _ensures(return == (!versions && token && order <= 0))
{
  return !versions && token && order <= 0;
}

static inline bool femu_storage_bad_folders(bool enabled, bool slash)
  _ensures(return == (enabled && !slash))
{
  return enabled && !slash;
}

/* With LF framing the CR immediately before the delimiter LF belongs to the payload. */
static inline size_t femu_storage_framed_end(bool lf, size_t trimmed, size_t end)
  _requires(trimmed < end)
  _ensures(return == (lf ? end - 1 : trimmed))
  _ensures(return >= trimmed && return < end)
{
  return lf ? end - 1U : trimmed;
}

static inline bool femu_storage_tag_matches(bool required, size_t prefix, size_t skip, bool wildcard, bool equal)
  _ensures(return == (wildcard || (equal && (!required || (prefix != 3 && skip != 3)))))
{
  return wildcard || (equal && (!required || (prefix != 3U && skip != 3U)));
}

static inline bool femu_storage_bad_rewrite(bool token, bool supplied, bool parsed, bool valid)
  _ensures(return == (token || (supplied && (!parsed || !valid))))
{
  return token || (supplied && (!parsed || !valid));
}

static inline size_t femu_storage_listing_cursor(bool versions, size_t shown)
  _requires(versions || shown > 0)
  _ensures(return == (versions ? shown : shown - 1))
{
  return versions ? shown : shown - 1U;
}
#endif
