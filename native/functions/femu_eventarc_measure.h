#ifndef FEMU_EVENTARC_MEASURE_H
#define FEMU_EVENTARC_MEASURE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* Lengths retained for one trigger: project, trigger, trigger JSON, display key, match key, channel and optional function name. */
_include_pulse(EaRegistry,
  let rec cost (parts: Seq.seq SizeT.t) (n: nat) : Tot nat (decreases n) =
    if n = 0 || n > Seq.length parts then 0
    else cost parts (n - 1) + SizeT.v (Seq.index parts (n - 1))

  let rec grows (parts: Seq.seq SizeT.t) (i n: nat)
    : Lemma (requires i <= n /\ n <= Seq.length parts)
            (ensures cost parts i <= cost parts n) (decreases n - i) =
    if i = n then () else grows parts i (n - 1)
)

#define FEMU_EA_RETAINED(k) ((_specint)_inline_pulse(EaRegistry.cost (reveal val_parts) (SizeT.v $(k))))

/* Charge the exact sum of retained lengths against the per-registry limit without wrapping. The admission check separately accounts for existing entries. */
static inline bool femu_ea_registry_charge(_array const size_t *parts, size_t n, size_t limit, _out size_t *bytes)
  _requires(n <= parts._length)
  _ensures(return == (FEMU_EA_RETAINED(n) <= limit))
  _ensures(return ==> *bytes == FEMU_EA_RETAINED(n) && *bytes <= limit)
  _ensures(!return ==> *bytes == 0)
{
  *bytes = 0U;
  size_t i = 0U, charge = 0U;
  while (i < n)
    _invariant(i <= n && n <= parts._length)
    _invariant(charge <= limit && charge == FEMU_EA_RETAINED(i) && *bytes == 0)
    _decreases(n - i)
  {
    size_t len = parts[i];
    if (len > limit - charge) {
      _ghost_stmt(EaRegistry.grows (reveal val_parts) (SizeT.v $(i) + 1) (SizeT.v $(n)));
      return false;
    }
    charge += len;
    i++;
  }
  *bytes = charge;
  return true;
}

#endif
