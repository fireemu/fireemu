#ifndef FEMU_STORAGE_LIST_CURSOR_H
#define FEMU_STORAGE_LIST_CURSOR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

static inline uint64_t femu_storage_page_limit(bool parsed, uint64_t value)
  _ensures(return <= 1000)
  _ensures(parsed && value <= 1000 ==> return == value)
  _ensures(!parsed || value > 1000 ==> return == 1000)
{
  return parsed && value < 1000U ? value : 1000U;
}

/* An empty page can resume at a visible object. A missing or folded name restarts at the first object. */
static inline size_t femu_storage_empty_cursor(size_t first, size_t candidate, bool exact, bool prefix)
  _ensures(return == (exact && !prefix ? candidate : first))
{
  return exact && !prefix ? candidate : first;
}

#ifndef C2PULSE
#include "femu_slice.h"
#include "femu_storage_pal.h"

/* Rust collects decoded query pairs into a map. The last occurrence wins, including an empty value. */
static inline size_t femu_storage_list_last(const femu_slice_t *names, size_t count, femu_slice_t key) {
  for (size_t i = count; i > 0U; i--) {
    if (femu_slice_eq(names[i - 1U], key)) return i - 1U;
  }
  return count;
}

/* Entries are sorted and already filtered by the requested prefix and Firebase visibility rules. */
static inline size_t femu_storage_empty_start(const femu_slice_t *entries, const bool *prefixes, size_t count,
                                              femu_slice_t token) {
  if (count == 0U) return 0U;
  size_t first = femu_storage_first_unfolded_index(prefixes, count, 0U);
  if (token.len == 0U) return first;
  for (size_t i = first; i < count; i++) {
    int order = femu_slice_cmp(entries[i], token);
    if (order >= 0) return femu_storage_empty_cursor(first, i, order == 0, prefixes[i]);
  }
  return first;
}
#endif

#endif
