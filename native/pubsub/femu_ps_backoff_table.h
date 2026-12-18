#ifndef FEMU_PS_BACKOFF_TABLE_H
#define FEMU_PS_BACKOFF_TABLE_H
/* The push backoffs (`PushBackoff`) by subscription name, sorted so that the pusher's scan finds each subscription's
 * backoff by binary search: a walk per subscription made a scan of n failing push subscriptions take n^2 steps. The
 * byte order is proved with C-with-PAL (scripts/verify-pal.sh); the search's probe and narrowing are the proved
 * femu_ps_bisect_mid and femu_ps_bisect_step. The table itself (malloc, memmove) is glue. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "pal.h"
#include "femu_slice.h"
#include "femu_ps_numbers.h"
#include "femu_ps_registry_rules.h"

/* `order a b i an bn`: how `a[0..an)` sorts against `b[0..bn)` given that they agree before `i`: -1, 0 or 1, bytes
 * first and then lengths (a prefix sorts first). */
_include_pulse(PsBytesOrder,
  module S = FStar.Seq
  let rec order (a b: S.seq FStar.UInt8.t) (i an bn: nat) : Tot int (decreases (if i < an then an - i else 0)) =
    if i >= an || i >= bn || i >= S.length a || i >= S.length b then (if an < bn then -1 else (if an > bn then 1 else 0))
    else if FStar.UInt8.v (S.index a i) < FStar.UInt8.v (S.index b i) then -1
    else if FStar.UInt8.v (S.index a i) > FStar.UInt8.v (S.index b i) then 1
    else order a b (i + 1) an bn
)

/* How `a[0..an)` sorts against `b[0..bn)` (see PsBytesOrder): -1, 0 or 1. */
static inline int32_t femu_ps_bytes_order(_array const uint8_t *a, size_t an, _array const uint8_t *b, size_t bn)
  _requires(an <= a._length && bn <= b._length)
  _ensures((_Bool)_inline_pulse(Int32.v $(return) == PsBytesOrder.order (reveal val_a) (reveal val_b) 0 (SizeT.v $(an)) (SizeT.v $(bn))))
{
  size_t n = an < bn ? an : bn;
  for (size_t i = 0U; i < n; i++)
    _invariant(i <= n && n == (an < bn ? an : bn) && an <= a._length && bn <= b._length)
    _invariant((_Bool)_inline_pulse(PsBytesOrder.order (reveal val_a) (reveal val_b) 0 (SizeT.v $(an)) (SizeT.v $(bn)) ==
                                    PsBytesOrder.order (reveal val_a) (reveal val_b) (SizeT.v $(i)) (SizeT.v $(an)) (SizeT.v $(bn))))
  {
    if (a[i] < b[i]) return -1;
    if (a[i] > b[i]) return 1;
  }
  if (an < bn) return -1;
  if (an > bn) return 1;
  return 0;
}

/* The push backoff of one subscription generation. */
typedef struct {
  uint8_t *name;
  size_t name_len;
  uint64_t generation; /* `femu_ps_sub_ref_t.generation`: a re-created subscription has another */
  uint32_t failures;
  int64_t resume_at; /* logical nanoseconds */
} femu_ps_backoff_t;

typedef struct {
  femu_ps_backoff_t *items; /* sorted by name, names distinct */
  size_t count, cap;
} femu_ps_backoff_table_t;

/* True and the index when `name` has a backoff, else false and where one would go. */
static inline bool femu_ps_backoff_find(const femu_ps_backoff_table_t *t, femu_slice_t name, size_t *at) {
  size_t lo = 0U;
  size_t hi = t->count;
  while (lo < hi) {
    size_t mid = femu_ps_bisect_mid(lo, hi);
    const femu_ps_backoff_t *b = &t->items[mid];
    int32_t order = femu_ps_bytes_order(b->name, b->name_len, name.ptr, name.len);
    if (femu_ps_bisect_step(lo, hi, order, &lo, &hi)) {
      *at = mid;
      return true;
    }
  }
  *at = lo;
  return false;
}

/* A fresh backoff for `name` (with no backoff yet) at `at` from femu_ps_backoff_find; NULL when memory runs out. */
static inline femu_ps_backoff_t *femu_ps_backoff_insert(femu_ps_backoff_table_t *t, size_t at, femu_slice_t name,
                                                        uint64_t generation) {
  if (t->count == t->cap) {
    /* The capacity runs 8, 16, 32, ...; 0 refuses a doubling past the largest array. */
    size_t cap = (size_t)femu_ps_doubled_cap(t->cap, 8U, (uint64_t)(SIZE_MAX / sizeof(femu_ps_backoff_t)));
    if (cap == 0U) return NULL;
    femu_ps_backoff_t *grown = (femu_ps_backoff_t *)realloc(t->items, cap * sizeof(femu_ps_backoff_t));
    if (grown == NULL) return NULL;
    t->items = grown;
    t->cap = cap;
  }
  uint8_t *copy = (uint8_t *)malloc(name.len > 0U ? name.len : 1U);
  if (copy == NULL) return NULL;
  if (name.len > 0U) memcpy(copy, name.ptr, name.len);
  memmove(&t->items[at + 1U], &t->items[at], (t->count - at) * sizeof(femu_ps_backoff_t));
  t->count++;
  femu_ps_backoff_t *b = &t->items[at];
  memset(b, 0, sizeof(*b));
  b->name = copy;
  b->name_len = name.len;
  b->generation = generation;
  return b;
}

static inline void femu_ps_backoff_remove(femu_ps_backoff_table_t *t, size_t at) {
  free(t->items[at].name);
  memmove(&t->items[at], &t->items[at + 1U], (t->count - at - 1U) * sizeof(femu_ps_backoff_t));
  t->count--;
}

static inline void femu_ps_backoff_table_free(femu_ps_backoff_table_t *t) {
  for (size_t i = 0U; i < t->count; i++) free(t->items[i].name);
  free(t->items);
  t->items = NULL;
  t->count = t->cap = 0U;
}

#endif
