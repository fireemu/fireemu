#ifndef FEMU_RTDB_RULES_SIZING_SCAN_H
#define FEMU_RTDB_RULES_SIZING_SCAN_H

#include <stddef.h>
#include "pal.h"

/* The pool and dump only grow. Stop at the first suitable capacity, or reject before doubling past the limit. */
_include_pulse(RtdbRulesBuffer,
  let rec capacity (base need limit:nat) : Tot nat (decreases (if base < need then need - base else 0)) =
    if base = 0 || base > limit then 0
    else if base >= need then base
    else capacity (base + base) need limit
  let step (base need limit:nat)
    : Lemma (requires base > 0 /\ base <= limit /\ base < need)
            (ensures capacity base need limit == capacity (base + base) need limit) = ()
);

#define RTDB_RULES_CAPACITY_AT(n) ((_specint)_inline_pulse(RtdbRulesBuffer.capacity (SizeT.v $(n)) (SizeT.v $(need)) (SizeT.v $(limit))))

static inline size_t femu_rtdb_rules_buffer_cap(size_t current, size_t initial, size_t need, size_t limit)
  _requires(initial > 0)
  _ensures((_specint)return == (current == 0 ? RTDB_RULES_CAPACITY_AT(initial) : RTDB_RULES_CAPACITY_AT(current)))
  _ensures(return == 0 || (need <= return && return <= limit && current <= return))
{
  size_t cap = current == 0U ? initial : current;
  if (cap > limit) return 0U;
  while (cap < need)
    _invariant(current <= cap && cap > 0 && cap <= limit)
    _invariant(RTDB_RULES_CAPACITY_AT(cap) == (current == 0 ? RTDB_RULES_CAPACITY_AT(initial) : RTDB_RULES_CAPACITY_AT(current)))
    _decreases((_specint)limit - (_specint)cap)
  {
    _ghost_stmt(RtdbRulesBuffer.step (SizeT.v $(cap)) (SizeT.v $(need)) (SizeT.v $(limit)));
    if (cap > limit - cap) return 0U;
    cap = cap + cap;
  }
  return cap;
}

#endif
