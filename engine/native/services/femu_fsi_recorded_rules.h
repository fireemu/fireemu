#ifndef FEMU_FSI_RECORDED_RULES_H
#define FEMU_FSI_RECORDED_RULES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* A descending name can expose a group-scope definition in an otherwise collection-only query. */
static inline bool femu_fsi_group_refusal(bool group, bool descending, uint32_t refusal, size_t count, uint32_t first, bool last_name,
                                          uint32_t last, bool index_group)
  _ensures(return == (!group && descending && (refusal == 2 || refusal == 3) && count == 2 && first == 1 && last_name && last == 2 && index_group))
{
  if (group || !descending || !index_group || count != 2U) return false;
  if (refusal != 2U && refusal != 3U) return false;
  return first == 1U && last_name && last == 2U;
}

static inline bool femu_fsi_recorded_pair(bool recorded, size_t equalities, bool contains, size_t fields, uint32_t mode, bool descending)
  _ensures(return == (recorded && equalities == 1 && !contains && fields > 0 && mode != (descending ? 2 : 1)))
{
  if (!recorded || equalities != 1U || contains || fields == 0U) return false;
  return mode != (descending ? 2U : 1U);
}

/* An IN filter is treated as a single ordinary equality only for one ordinary operand on a non-name field. */
static inline bool femu_fsi_singleton_decision(bool array, size_t count, bool ordinary, bool name)
  _ensures(return == (array && count == 1 && ordinary && !name))
{
  return array && count == 1U && ordinary && !name;
}

#define FEMU_FSI_PLAIN_OPERAND 1U
#define FEMU_FSI_SINGLE_OPERAND 2U

static inline uint32_t femu_fsi_array_operand(int op, bool count, size_t equalities)
  _ensures(return == (op == 6 ? 1 : op == 8 && !count && equalities == 2 ? 2 : 0))
{
  if (op == 6) return FEMU_FSI_PLAIN_OPERAND;
  if (op == 8 && !count && equalities == 2U) return FEMU_FSI_SINGLE_OPERAND;
  return 0U;
}

static inline bool femu_fsi_equality_match(uint32_t kind, int op, bool path, bool ordinary)
  _ensures(return == (kind == 0 && op == 0 && path && ordinary))
{
  return kind == 0U && op == 0 && path && ordinary;
}

/* The final two fields in this observation are an array member and the document name. */
static inline bool femu_fsi_link_header(size_t fields, bool name, uint32_t penultimate)
  _ensures(return == (fields >= 2 && name && penultimate == 3))
{
  return fields >= 2U && name && penultimate == 3U;
}

#define FEMU_FSI_LINK_PAIR 1U
#define FEMU_FSI_LINK_ARRAY 2U

static inline uint32_t femu_fsi_link_stage(size_t count, bool final_name)
  _ensures(return == (count == 0 || !final_name ? 0 : count == 2 ? 1 : 2))
{
  if (count == 0U || !final_name) return 0U;
  return count == 2U ? FEMU_FSI_LINK_PAIR : FEMU_FSI_LINK_ARRAY;
}

#endif
