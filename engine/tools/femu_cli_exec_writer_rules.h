#ifndef FEMU_CLI_EXEC_WRITER_RULES_H
#define FEMU_CLI_EXEC_WRITER_RULES_H

#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

enum { FEMU_EXEC_WRITER_VALUE, FEMU_EXEC_WRITER_OPEN, FEMU_EXEC_WRITER_CLOSE };

/* A negative width omits the newline. Closing a nonempty container indents at its parent's depth. */
static inline int32_t femu_exec_writer_step(int32_t depth, bool empty, uint32_t event,
                                            _out int32_t *next_depth, _out bool *next_empty, _out bool *comma)
  _requires(event <= 2 && depth >= 0 && depth <= 1073741823)
  _requires((event != 2 || depth > 0) && (event != 1 || depth < 1073741823))
  _ensures(*next_depth == (event == 2 ? depth - 1 : event == 1 ? depth + 1 : depth))
  _ensures(*next_depth >= 0 && *next_depth <= 1073741823 && *next_empty == (event == 1))
  _ensures(*comma == (event != 2 && !empty))
  _ensures(return == (event == 2 ? (empty ? -1 : 2 * (depth - 1)) : (depth == 0 ? -1 : 2 * depth)))
{
  bool closing = event == FEMU_EXEC_WRITER_CLOSE;
  bool opening = event == FEMU_EXEC_WRITER_OPEN;
  *next_empty = opening;
  *comma = !closing && !empty;
  if (closing) {
    *next_depth = depth - 1;
    if (empty) return -1;
    return 2 * (depth - 1);
  }
  *next_depth = opening ? depth + 1 : depth;
  if (!depth) return -1;
  return 2 * depth;
}

#endif
