#ifndef FEMU_FN_NODE_START_H
#define FEMU_FN_NODE_START_H
/* Starting a worker on a Node that was not run before, and what follows when it sends no hello
 * (femu_functions_discovery.c, femu_functions_runtime.c). */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Whether a program is started as Node without asking it for its version first: a file named `node...` that is not a
 * script. Version managers put scripts, and links to programs of other names, in its place. Those run only once checked. */
static inline bool femu_fn_rt_node_direct(_array const uint8_t *name, size_t len, bool script)
  _requires(len <= name._length)
  _ensures(return == (!script && len >= 4 && name[0] == 110 && name[1] == 111 && name[2] == 100 && name[3] == 101))
{
  if (script || len < 4U) return false;
  return name[0] == 110U && name[1] == 111U && name[2] == 100U && name[3] == 101U;
}

/* What the checks say of a Node that was started without them and has sent no hello: 0 it is usable, so the failure is
 * the code's to explain, 1 another one is, 2 none is. */
static inline uint32_t femu_fn_rt_node_verdict(bool found, bool same)
  _ensures(return == (!found ? 2 : same ? 0 : 1))
{
  if (!found) return 2U;
  return same ? 0U : 1U;
}

#endif
