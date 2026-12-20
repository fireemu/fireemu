#ifndef FEMU_RTBDATA_WALK_H
#define FEMU_RTBDATA_WALK_H

#include <stddef.h>
#include "pal.h"

typedef enum {
  RTB_WALK_DONE,
  RTB_WALK_UP,
  RTB_WALK_DOWN,
  RTB_WALK_LIMIT
} rtbdata_walk_t;

/* Traverse a JSON container. A terminal node has zero children. A limit step skips the subtree and unrolls one frame. */
static inline rtbdata_walk_t rtbdata_walk_next(size_t count, size_t limit, size_t *depth, size_t *next, _out size_t *index)
  _requires(*depth <= limit && limit > 0)
  _ensures(return == (_old(*next) >= count ? (_old(*depth) == 0 ? RTB_WALK_DONE : RTB_WALK_UP) :
                      (_old(*depth) == limit ? RTB_WALK_LIMIT : RTB_WALK_DOWN)))
  _ensures(*depth <= limit && *index == _old(*next))
  _ensures(return == RTB_WALK_DOWN ==> (*index < count && *depth == _old(*depth) + 1 && *next == *index + 1))
  _ensures(return != RTB_WALK_DOWN ==> *next == _old(*next))
  _ensures((return == RTB_WALK_UP || return == RTB_WALK_LIMIT) ==> *depth + 1 == _old(*depth))
  _ensures(return == RTB_WALK_DONE ==> *depth == 0)
{
  size_t d = *depth, at = *next;
  *index = at;
  if (at >= count) {
    if (d == 0U) return RTB_WALK_DONE;
    *depth = d - 1U;
    return RTB_WALK_UP;
  }
  if (d == limit) {
    *depth = d - 1U;
    return RTB_WALK_LIMIT;
  }
  *next = at + 1U;
  *depth = d + 1U;
  return RTB_WALK_DOWN;
}

#endif
