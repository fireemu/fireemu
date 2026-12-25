#ifndef FEMU_FSI_DISPLAY_H
#define FEMU_FSI_DISPLAY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* gcloud needs every vector field, but skips the implicit name in any other mode. Zero means omitted. */
static inline uint32_t femu_fsi_command_mode(bool name, uint32_t mode)
  _ensures(return == (name && mode != 4 ? 0 : mode == 1 ? 1 : mode == 2 ? 2 : mode == 3 ? 3 : 4))
{
  if (name && mode != 4U) return 0U;
  return mode >= 1U && mode <= 3U ? mode : 4U;
}

/* Zero selects the composite link. Single-field exemptions can omit the name or end with the implied direction. */
static inline uint32_t femu_fsi_console_mode(size_t count, bool first_name, uint32_t first, bool second_name, uint32_t second)
  _ensures((return != 0) == (!first_name && (count == 1 || (count == 2 && second_name && second == (first == 2 ? 2 : 1)))))
  _ensures(return != 0 ==> return == (first == 2 ? 2 : first == 3 ? 3 : 1))
{
  if (first_name || count == 0U || count > 2U) return 0U;
  uint32_t implied = first == 2U ? 2U : 1U;
  if (count == 2U && (!second_name || second != implied)) return 0U;
  return first == 3U ? 3U : implied;
}

/* Defer the vector until the end. An array entry leaves the last ordered direction unchanged. */
static inline uint32_t femu_fsi_property_step(uint32_t mode, bool descending, _out bool *next)
  _ensures(*next == (mode == 1 ? false : mode == 2 ? true : descending))
  _ensures(return == (mode == 4 ? 0 : mode == 1 ? 1 : mode == 2 ? 2 : 3))
{
  *next = mode == 2U || (mode != 1U && descending);
  if (mode == 4U) return 0U;
  return mode == 1U || mode == 2U ? mode : 3U;
}

/* Only a nonvector summary can inherit a descending order for its implicit document name. */
static inline uint32_t femu_fsi_property_tail(bool named, bool vector, bool descending)
  _ensures(return == (named ? 0 : !vector && descending ? 2 : 1))
{
  if (named) return 0U;
  return !vector && descending ? 2U : 1U;
}

/* Compare the exact arities after inserting any implicit names and return the common iteration bound. */
static inline bool femu_fsi_summary_count(size_t a, bool add_a, size_t b, bool add_b, size_t limit, _out size_t *common)
  _ensures(return == ((_specint)a + (add_a ? 1 : 0) == (_specint)b + (add_b ? 1 : 0) && (_specint)a + (add_a ? 1 : 0) <= (_specint)limit))
  _ensures((_specint)*common == (return ? (_specint)a + (add_a ? 1 : 0) : 0))
  _ensures(*common <= limit)
{
  *common = 0U;
  if (a > limit || b > limit || (a == limit && add_a) || (b == limit && add_b)) return false;
  size_t na = add_a ? a + 1U : a;
  size_t nb = add_b ? b + 1U : b;
  if (na != nb) return false;
  *common = na;
  return true;
}

#endif
