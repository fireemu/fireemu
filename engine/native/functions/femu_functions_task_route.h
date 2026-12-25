#ifndef FEMU_FUNCTIONS_TASK_ROUTE_H
#define FEMU_FUNCTIONS_TASK_ROUTE_H

#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* A manual run takes the entire nonempty name before the literal suffix ":run". */
static inline size_t femu_fn_task_run_name_size(_array const uint8_t *tail, size_t len)
  _requires(len <= tail._length)
  _ensures(return <= len)
  _ensures(return > 0 ==> (len > 4 && return == len - 4 && tail[len - 4] == 58 &&
                          tail[len - 3] == 114 && tail[len - 2] == 117 && tail[len - 1] == 110))
  _ensures((len > 4 && tail[len - 4] == 58 && tail[len - 3] == 114 &&
            tail[len - 2] == 117 && tail[len - 1] == 110) ==> return > 0)
{
  if (len <= 4U) return 0U;
  size_t name = len - 4U;
  _assert(name > 0);
  uint8_t colon = tail[name];
  size_t r_index = len - 3U;
  uint8_t r = tail[r_index];
  size_t u_index = len - 2U;
  uint8_t u = tail[u_index];
  size_t n_index = len - 1U;
  uint8_t n = tail[n_index];
  if (colon != ':' || r != 'r' || u != 'u' || n != 'n') return 0U;
  return name;
}

#endif
