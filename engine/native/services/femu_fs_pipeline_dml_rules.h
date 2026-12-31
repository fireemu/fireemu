#ifndef FEMU_FS_PIPELINE_DML_RULES_H
#define FEMU_FS_PIPELINE_DML_RULES_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Signature errors precede placement errors, even for a nonterminal update. */
static inline uint32_t femu_dml_problem(bool update, size_t args, bool map, bool terminal)
  _ensures(return == ((update ? args != 1 || !map : args != 0) ? 1 : terminal ? 0 : 2))
{
  if (update ? args != 1U || !map : args != 0U) return 1U;
  return terminal ? 0U : 2U;
}

static inline bool femu_dml_named(size_t length)
  _ensures(return == (length > 0))
{
  return length != 0U;
}

static inline bool femu_array_unwrap(size_t width)
  _ensures(return == (width == 1))
{
  return width == 1U;
}

static inline bool femu_dml_masked(bool update, size_t width)
  _ensures(return == (update && width > 0))
{
  return update && width != 0U;
}

static inline bool femu_dml_reject(bool existing, bool transaction, bool multiple)
  _ensures(return == (existing && !transaction && multiple))
{
  return existing && !transaction && multiple;
}
/* Index into the static ExecutePipeline diagnostics. Zero keeps the dynamic message. */
static inline uint32_t femu_dml_diagnostic(bool read_after_write, bool nonlinear)
  _ensures(return == (read_after_write ? 1 : nonlinear ? 2 : 0))
{
  if (read_after_write) return 1U;
  return nonlinear ? 2U : 0U;
}
#endif
