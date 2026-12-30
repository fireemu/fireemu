#ifndef FEMU_PIPELINE_LOGIC_DECISIONS_H
#define FEMU_PIPELINE_LOGIC_DECISIONS_H

#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

/* Return this failure, defer the first failure, or preserve a failure already deferred. */
static inline uint32_t femu_logic_error(bool oom, bool denied, bool strict, bool exclusive, bool pending)
  _ensures(return == (oom || denied || !strict || exclusive ? 1 : pending ? 3 : 2))
{
  if (oom || denied || !strict || exclusive) return 1U;
  return pending ? 3U : 2U;
}

/* Record unknown, record the first type mismatch, flip XOR parity, or mark a decisive operand. */
static inline uint32_t femu_logic_operand(bool absent, bool boolean_value, bool truth, bool decided, bool wrong, bool conjunction, bool exclusive)
  _ensures(return == (absent ? 1 : !boolean_value ? (!decided && !wrong ? 2 : 0) : exclusive ? (truth ? 3 : 0) : truth != conjunction ? 4 : 0))
{
  if (absent) return 1U;
  if (!boolean_value) return !decided && !wrong ? 2U : 0U;
  if (exclusive) return truth ? 3U : 0U;
  return truth != conjunction ? 4U : 0U;
}

/* A nested failure has priority over any type mismatch. A deciding operand takes priority over a missing one. */
static inline uint32_t femu_logic_finish(bool failure, bool decided, bool wrong, bool unknown)
  _ensures(return == (failure ? (decided ? 2 : 1) : wrong ? 3 : decided ? 4 : unknown ? 5 : 0))
{
  if (failure) return decided ? 2U : 1U;
  if (wrong) return 3U;
  if (decided) return 4U;
  return unknown ? 5U : 0U;
}

static inline bool femu_logic_result(bool decided, bool disjunction, bool exclusive, bool parity, bool conjunction, bool nor)
  _ensures(return == (decided ? disjunction : exclusive ? parity : conjunction || nor))
{
  if (decided) return disjunction;
  if (exclusive) return parity;
  return conjunction || nor;
}

#endif
