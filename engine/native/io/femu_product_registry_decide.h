#ifndef FEMU_PRODUCT_REGISTRY_DECIDE_H
#define FEMU_PRODUCT_REGISTRY_DECIDE_H
/* Decisions of the product registry (femu_product_registry.c) over scalars and bytes, proved with C-with-PAL
 * (scripts/verify-pal.sh). The registry keeps its tables and diagnostics; these choose the row and the outcome. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_cli_only.h"

/* The row of product `id` in a table of `count` products followed by one empty row: the id itself when it names a
 * product, otherwise the empty row. */
static inline uint32_t femu_product_row(uint32_t id, uint32_t count)
  _ensures(return == (id < count ? id : count))
{
  if (id < count) return id;
  return count;
}

/* An index that is always inside a table of `count` products (count > 0): the id when it names a product, else 0. */
static inline uint32_t femu_product_slot_or_zero(uint32_t id, uint32_t count)
  _ensures(return == (id < count ? id : 0))
{
  if (id < count) return id;
  return 0U;
}

/* Whether a known product starts: the one `--only` named when it was given, otherwise the one a source configured. */
static inline bool femu_product_starts_choice(bool known, bool given, bool named, bool configured)
  _ensures(return == (known && (given ? named : configured)))
{
  if (!known) return false;
  if (given) return named;
  return configured;
}

/* The port after a source names a product: its own port when it gave one, otherwise the current one. */
static inline uint16_t femu_product_pick_port(bool has_port, uint16_t port, uint16_t current)
  _ensures(return == (has_port ? port : current))
{
  if (has_port) return port;
  return current;
}

/* Whether the bytes a, b, c start one Unicode white space character (femu_only_space_width > 0). */
#define FEMU_TRIM_SPACE(a, b, c)                                                                                  \
  (((a) >= 9 && (a) <= 13) || (a) == 32 || ((a) == 194 && ((b) == 133 || (b) == 160)) ||                     \
   ((a) == 225 && (b) == 154 && (c) == 128) ||                                                                \
   ((a) == 226 && (b) == 128 && (((c) >= 128 && (c) <= 138) || (c) == 168 || (c) == 169 || (c) == 175)) ||   \
   ((a) == 226 && (b) == 129 && (c) == 159) || ((a) == 227 && (b) == 128 && (c) == 128))
/* Whether a white space character starts at `i` of `t` (`len` bytes; missing lookahead bytes read as 0). */
#define FEMU_TRIM_SPACE_AT(t, i, len)                                                                             \
  FEMU_TRIM_SPACE((t)[(i)], ((i) + 1 < (len) ? (t)[(i) + 1] : 0), ((i) + 2 < (len) ? (t)[(i) + 2] : 0))

/* The span of `text` without the Unicode white space (Rust `str::trim`) at both ends: `first` is where the first
 * non-space character starts and `last` is one past the last non-space byte; both are `len` when there is none. */
static inline void femu_cli_trim_span(_array const uint8_t *text, size_t len, _out size_t *first, _out size_t *last)
  _requires(text._length == len)
  _ensures(*first <= *last && *last <= len)
  _ensures(*first == len ==> *last == len)
  _ensures(*first < len ==> (*first < *last && !FEMU_TRIM_SPACE_AT(text, *first, len) &&
                             !FEMU_TRIM_SPACE_AT(text, *last - 1, len)))
  _ensures((len > 0 && !FEMU_TRIM_SPACE_AT(text, 0, len)) ==> *first == 0)
{
  size_t f = len, l = len;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && f <= len && l <= len)
    _invariant((f == len && l == len) || (f < l && l <= i))
    _invariant(f < len ==> (!FEMU_TRIM_SPACE_AT(text, f, len) && !FEMU_TRIM_SPACE_AT(text, l - 1, len)))
    _invariant((len > 0 && !FEMU_TRIM_SPACE_AT(text, 0, len) && i > 0) ==> f == 0)
    _invariant(text._length == len)
    _decreases(len - i)
  {
    size_t remaining = len - i;
    uint8_t b = 0U;
    uint8_t c = 0U;
    if (remaining > 1U) b = text[i + 1U];
    if (remaining > 2U) c = text[i + 2U];
    uint32_t space = femu_only_space_width(text[i], b, c);
    if (space > 0U) {
      i += (size_t)space;
    } else {
      if (f == len) f = i;
      i += 1U;
      l = i;
    }
  }
  *first = f;
  *last = l;
}

#endif
