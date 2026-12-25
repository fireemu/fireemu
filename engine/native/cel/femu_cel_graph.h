#ifndef FEMU_CEL_GRAPH_H
#define FEMU_CEL_GRAPH_H

#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

#define CEL_MEMBER(v, stop) (_exists(uint32_t j, base <= j && j < (stop) && pending[j] == (v)))
#define CEL_CLOSED(stop) (_forall(uint32_t j, base <= j && j < (stop) ==> (color[pending[j]] == 2 && memo[pending[j]] == best)))
#define CEL_UNCHANGED(stop) (_forall(uint32_t v, v < color._length && !CEL_MEMBER(v, stop) ==> (color[v] == _old(color[v]) && memo[v] == _old(memo[v]))))
#define CEL_LEAST(x, stop) ((x) <= previous && ((x) == previous || CEL_MEMBER(x, stop)) && _forall(uint32_t j, base <= j && j < (stop) ==> (x) <= pending[j]))

/* Finalize one strongly connected component. A singleton is cyclic only with a self-edge.
 * The diagnostic belongs to the earliest declaration among all cyclic components seen so far. */
static inline uint32_t femu_cel_close_component(_array const uint32_t *pending, uint32_t base, uint32_t top,
                                                bool self, uint32_t best, _array uint8_t *color,
                                                _array uint32_t *memo, uint32_t previous)
  _requires(base < top && top <= pending._length && color._length == memo._length)
  _requires(_forall(uint32_t j, base <= j && j < top ==> pending[j] < color._length))
  _ensures(color._length == _old(color._length) && memo._length == color._length)
  _ensures(CEL_CLOSED(top) && CEL_UNCHANGED(top))
  _ensures((self || top - base > 1) ==> CEL_LEAST(return, top))
  _ensures(!self && top - base == 1 ==> return == previous)
{
  uint32_t least = previous;
  uint32_t i = base;
  while (i < top)
    _invariant(base <= i && i <= top && top <= pending._length)
    _invariant(color._length == _old(color._length) && memo._length == color._length)
    _invariant(_forall(uint32_t j, base <= j && j < top ==> pending[j] < color._length))
    _invariant(CEL_CLOSED(i) && CEL_UNCHANGED(i) && CEL_LEAST(least, i))
    _decreases(top - i)
  {
    uint32_t v = pending[i];
    color[v] = 2U;
    memo[v] = best;
    if (v < least) least = v;
    i++;
  }
  return self || top - base > 1U ? least : previous;
}

#undef CEL_MEMBER
#undef CEL_CLOSED
#undef CEL_UNCHANGED
#undef CEL_LEAST
#endif
