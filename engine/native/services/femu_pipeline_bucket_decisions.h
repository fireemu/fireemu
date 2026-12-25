#ifndef FEMU_PIPELINE_BUCKET_DECISIONS_H
#define FEMU_PIPELINE_BUCKET_DECISIONS_H

#include <stddef.h>
#include <stdint.h>
#include "pal.h"

_include_pulse(PipelineBuckets,
  let rec grow (slots needed: int) : Tot int (decreases (if slots >= needed then 0 else needed - slots)) =
    if slots <= 0 || slots >= needed then slots else grow (slots * 2) needed
  let rec power (n: int) : Tot bool (decreases (if n <= 0 then 0 else n)) =
    if n <= 1 then n = 1 else n % 2 = 0 && power (n / 2)
  let rec bound (slots needed: int)
    : Lemma (requires slots > 0)
            (ensures grow slots needed >= slots /\ grow slots needed >= needed)
            (decreases (if slots >= needed then 0 else needed - slots)) =
    if slots < needed then bound (slots * 2) needed else ()
  let step (slots needed: int)
    : Lemma (requires slots >= 8 /\ slots < needed /\ power slots)
            (ensures power (slots + slots) /\ grow slots needed == grow (slots + slots) needed /\ grow slots needed >= slots + slots) =
    bound (slots * 2) needed
  let initial (needed: int)
    : Lemma (ensures power 8 /\ grow 8 needed >= 8 /\ grow 8 needed >= needed) =
    assert_norm (power 8);
    bound 8 needed
)

#define FEMU_BUCKET_GROW(k) ((_specint)_inline_pulse((PipelineBuckets.grow (SizeT.v $(k)) (2 * SizeT.v $(count)))))
#define FEMU_BUCKET_TARGET ((_specint)_inline_pulse((PipelineBuckets.grow 8 (2 * SizeT.v $(count)))))
#define FEMU_BUCKET_POWER(k) ((_specint)_inline_pulse((if PipelineBuckets.power (SizeT.v $(k)) then 1 else 0)))

/* A linear-probing table needs a power of two and a load factor of at most one half. Zero signals allocation overflow. */
static inline size_t femu_bucket_capacity(size_t count, size_t maximum)
  _ensures((_specint)return == (FEMU_BUCKET_TARGET > (_specint)maximum ? 0 : FEMU_BUCKET_TARGET))
  _ensures(return != 0 ==> return >= 8 && return <= maximum && (_specint)return >= (_specint)count * 2)
  _ensures(return != 0 ==> FEMU_BUCKET_POWER(return) == 1)
{
  _ghost_stmt(PipelineBuckets.initial (2 * SizeT.v $(count)));
  if (maximum < 8U || count > maximum || count > maximum - count) return 0U;
  size_t slots = 8U;
  while (slots < count + count)
    _invariant(slots >= 8 && slots <= maximum && count <= maximum && count <= maximum - count)
    _invariant(FEMU_BUCKET_GROW(slots) == FEMU_BUCKET_TARGET && FEMU_BUCKET_POWER(slots) == 1)
    _decreases(maximum - slots)
  {
    _ghost_stmt(PipelineBuckets.step (SizeT.v $(slots)) (2 * SizeT.v $(count)));
    if (slots > maximum - slots) return 0U;
    slots += slots;
  }
  return slots;
}

#undef FEMU_BUCKET_GROW
#undef FEMU_BUCKET_TARGET
#undef FEMU_BUCKET_POWER

static inline size_t femu_bucket_next(size_t slot, size_t capacity)
  _requires(slot < capacity)
  _ensures(return < capacity && return == (slot + 1 == capacity ? 0 : slot + 1))
{
  return slot + 1U == capacity ? 0U : slot + 1U;
}

#endif
