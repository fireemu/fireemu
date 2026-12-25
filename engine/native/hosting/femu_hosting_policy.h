#ifndef FEMU_HOSTING_POLICY_H
#define FEMU_HOSTING_POLICY_H
#include <stdbool.h>
#include "pal.h"

/* An earlier allocation failure can remain recorded after the arena is rewound. */
static inline bool femu_hosting_copy_failed(bool failed, bool copied, bool valid)
  _ensures(return == (valid && !copied && failed))
{
  return failed && !copied && valid;
}

/* 0 exact, 1 directory index, 2 extension inferred. */
static inline int femu_hosting_redirect(bool clean, int slash, bool trailing, int kind)
  _requires(kind >= 0 && kind <= 2)
  _requires(slash >= -1 && slash <= 1)
  _ensures(return >= -1 && return <= 2)
  _ensures(return == (kind == 0 ? (clean ? 2 : 0) : trailing ? (slash == 0 ? -1 : 0) :
                      (slash == 1 || (kind == 1 && slash < 0 && !clean)) ? 1 : 0))
{
  if (kind == 0) return clean ? 2 : 0;
  if (trailing) return slash == 0 ? -1 : 0;
  return slash == 1 || (kind == 1 && slash < 0 && !clean) ? 1 : 0;
}
#endif
