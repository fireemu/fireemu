#ifndef FEMU_RTDB_PUT_SCAN_H
#define FEMU_RTDB_PUT_SCAN_H

/* One character written into a text buffer, as a kernel: the kernels that lay out a text call it, so each of their
 * writes is one step for the prover. */

#include <stddef.h>

#include "pal.h"

/* Writes `c` at `out[at]`; every other character stays. */
static inline void femu_rtdb_put_char(_array char *out, size_t at, char c)
  _requires(at < out._length)
  _ensures(out._length == _old(out._length) && out[at] == c)
  _ensures(_forall(_specint k, (k >= 0 && k < out._length && k != (_specint)at) ==> out[k] == _old(out[k])))
{
  out[at] = c;
}

#endif
