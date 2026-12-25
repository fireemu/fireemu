#ifndef FEMU_RTDB_RULES_ATTEMPT_SCAN_H
#define FEMU_RTDB_RULES_ATTEMPT_SCAN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* Both failure injectors count each allocation attempt, including a refused one. A target of zero disables injection. */
static inline bool alloc_allowed(size_t *count, size_t fail_at)
  _ensures(*count == (_old(*count) == SIZE_MAX ? 0 : _old(*count) + 1))
  _ensures(return == (fail_at == 0 || *count != fail_at))
{
  *count = *count == SIZE_MAX ? 0U : *count + 1U;
  return fail_at == 0U || *count != fail_at;
}

#endif
