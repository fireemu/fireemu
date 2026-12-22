#ifndef FEMU_CLI_OPS_RULES_H
#define FEMU_CLI_OPS_RULES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Include space for the separator and terminator even at the root, as snprintf does. */
static inline size_t femu_cli_join_capacity(size_t base, size_t name, size_t limit)
  _requires(limit >= 2)
  _ensures((_specint)return == ((_specint)base + (_specint)name + 2 > (_specint)limit ? 0 : (_specint)base + (_specint)name + 2))
{
  if (base > limit - 2U || name > limit - 2U - base) return 0U;
  return base + name + 2U;
}

/* Retry interrupted writes, fail on zero progress, otherwise advance. */
enum { FEMU_CLI_PROGRESS, FEMU_CLI_RETRY, FEMU_CLI_WRITE_ERROR };
static inline uint32_t femu_cli_write_action(int64_t count, bool interrupted)
  _ensures(return == (count > 0 ? 0 : count < 0 && interrupted ? 1 : 2))
{
  if (count > 0) return FEMU_CLI_PROGRESS;
  return count < 0 && interrupted ? FEMU_CLI_RETRY : FEMU_CLI_WRITE_ERROR;
}

#endif
