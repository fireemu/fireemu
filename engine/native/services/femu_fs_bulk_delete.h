#ifndef FEMU_FS_BULK_DELETE_H
#define FEMU_FS_BULK_DELETE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* Rust `managed.rs:711`: at least one of `collectionIds` or `namespaceIds` must be non-empty. */
static inline bool femu_fs_bulk_delete_filter_valid(size_t col_count, size_t ns_count)
  _ensures(return == (col_count > 0U || ns_count > 0U))
{
  return col_count > 0U || ns_count > 0U;
}

/* Finds the byte range `[out_start, out_end)` of the parent collection ID in a relative document
 * path `c1/d1/.../cN/dN` (no leading slash). Returns false if the path does not have at least one
 * `/` separating collection and document ID. */
static inline bool femu_fs_bulk_delete_last_collection(_array const uint8_t *rel, size_t rel_len,
                                                       _out size_t *out_start, _out size_t *out_end)
  _requires(rel._length == rel_len)
  _ensures(!return || (*out_start <= *out_end && *out_end <= rel_len))
{
  *out_start = 0U;
  *out_end = 0U;
  if (rel_len == 0U) return false;
  size_t last_slash = rel_len;
  size_t i = rel_len;
  while (i > 0U)
    _invariant(rel._length == rel_len && i <= rel_len && (last_slash == rel_len || last_slash < rel_len))
  {
    i = i - 1U;
    if (rel[i] == (uint8_t)'/') {
      last_slash = i;
      break;
    }
  }
  if (last_slash == rel_len || last_slash == 0U) return false;
  size_t prev_slash = last_slash;
  size_t j = last_slash;
  while (j > 0U)
    _invariant(rel._length == rel_len && j <= last_slash && last_slash < rel_len && prev_slash <= last_slash)
  {
    j = j - 1U;
    if (rel[j] == (uint8_t)'/') {
      prev_slash = j;
      break;
    }
  }
  size_t col_start = (prev_slash < last_slash) ? (prev_slash + 1U) : 0U;
  *out_start = col_start;
  *out_end = last_slash;
  return col_start < last_slash;
}

#endif
