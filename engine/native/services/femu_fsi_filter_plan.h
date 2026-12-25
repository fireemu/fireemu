#ifndef FEMU_FSI_FILTER_PLAN_H
#define FEMU_FSI_FILTER_PLAN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

#define FEMU_FSI_REJECT 0U
#define FEMU_FSI_FIELD 1U
#define FEMU_FSI_UNARY 2U
#define FEMU_FSI_AND 3U
#define FEMU_FSI_OR 4U

/* An empty conjunction is true. An empty disjunction and any filter below depth 64 are refused. */
static inline uint32_t femu_fsi_filter_stage(uint32_t kind, uint32_t depth, size_t children)
  _ensures(return == (depth > 64 ? 0 : kind == 0 ? 1 : kind == 1 ? 2 : kind == 2 ? 3 : kind == 3 && children > 0 ? 4 : 0))
{
  if (depth > 64U) return FEMU_FSI_REJECT;
  if (kind == 0U) return FEMU_FSI_FIELD;
  if (kind == 1U) return FEMU_FSI_UNARY;
  if (kind == 2U) return FEMU_FSI_AND;
  if (kind == 3U && children != 0U) return FEMU_FSI_OR;
  return FEMU_FSI_REJECT;
}

/* IN, ARRAY_CONTAINS_ANY and NOT_IN require a nonempty array after the value has been encoded. */
static inline bool femu_fsi_has_operand(int op, bool array, size_t count)
  _ensures(return == ((op != 7 && op != 8 && op != 9) || (array && count > 0)))
{
  if (op < 7 || op > 9) return true;
  return array && count != 0U;
}

#define FEMU_FSI_SKIP 0U
#define FEMU_FSI_KEEP 1U
#define FEMU_FSI_SPLICE 2U

/* The sizing pass reserves one slot for a skipped empty child, exactly as before flattening. */
static inline uint32_t femu_fsi_flatten(uint32_t kind, bool conjunction, size_t children)
  _ensures(return == ((kind == 2 && conjunction) || (kind == 3 && !conjunction) ? 2 : (kind == 2 || kind == 3) && children == 0 ? 0 : 1))
{
  if (kind == (conjunction ? 2U : 3U)) return FEMU_FSI_SPLICE;
  if ((kind == 2U || kind == 3U) && children == 0U) return FEMU_FSI_SKIP;
  return FEMU_FSI_KEEP;
}

#define FEMU_FSI_ATOM 1U
#define FEMU_FSI_EXPAND_IN 2U
#define FEMU_FSI_EXPAND_ARRAY 3U
#define FEMU_FSI_UNION 4U
#define FEMU_FSI_PRODUCT 5U

/* IN expands to equality atoms, ARRAY_CONTAINS_ANY keeps the operator and wraps each operand in a singleton. */
static inline uint32_t femu_fsi_dnf_stage(uint32_t kind, int op)
  _ensures(return == (kind == 0 && op == 7 ? 2 : kind == 0 && op == 8 ? 3 : kind <= 1 ? 1 : kind == 3 ? 4 : 5))
{
  if (kind == 0U && op == 7) return FEMU_FSI_EXPAND_IN;
  if (kind == 0U && op == 8) return FEMU_FSI_EXPAND_ARRAY;
  if (kind <= 1U) return FEMU_FSI_ATOM;
  return kind == 3U ? FEMU_FSI_UNION : FEMU_FSI_PRODUCT;
}

#endif
