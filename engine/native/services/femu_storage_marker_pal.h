#ifndef FEMU_STORAGE_MARKER_PAL_H
#define FEMU_STORAGE_MARKER_PAL_H

#include "pal.h"
#include <stdbool.h>
#include <stddef.h>

/* The caller has parsed a versions cursor. Read a UTF-8 scalar only at a position strictly inside its name. */
static inline bool femu_storage_marker_resume(bool trailing, bool prefix_cursor, size_t name, size_t prefix)
  _ensures(return == (trailing && !prefix_cursor && prefix < name))
{
  return trailing && !prefix_cursor && prefix < name;
}

/* Every fold includes a nonempty delimiter after the requested prefix. An item cursor may have been issued under a different prefix. */
static inline size_t femu_storage_marker_span(size_t previous, size_t current, size_t prefix)
  _ensures(return == (previous == current && current > prefix ? current - prefix : 0U))
  _ensures(return > 0U ==> prefix < current && prefix < previous && return <= previous - prefix && return <= current - prefix)
{
  if (previous != current || current <= prefix) return 0U;
  return current - prefix;
}

/* The first trailing marker shares a slot with its prefix. Subsequent generations occupy one item slot each. */
static inline bool femu_storage_marker_slot(bool folded, bool trailing, bool exact, bool seen,
                                             _out bool *emit_prefix, _out bool *emit_marker)
  _ensures(*emit_prefix == (folded && !seen))
  _ensures(*emit_marker == (folded && trailing && exact))
  _ensures(return == (!folded || !seen || (trailing && exact)))
{
  *emit_prefix = folded && !seen;
  *emit_marker = folded && trailing && exact;
  return !folded || !seen || (trailing && exact);
}

#endif
