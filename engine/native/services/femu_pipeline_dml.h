#ifndef FEMU_PIPELINE_DML_H
#define FEMU_PIPELINE_DML_H
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "pal.h"

/* Only a terminal output with a preceding input can write. */
static inline bool femu_dml_terminal(size_t index, size_t count, unsigned depth)
  _requires(index < count)
  _ensures(return == (depth == 0 && index > 0 && index == count - 1))
{
  return !depth && index != 0U && index + 1U == count;
}

/* 0 invalid, 1 original name, 2 generated id, 3 original id, 4 expression. */
static inline uint32_t femu_dml_target(bool insert, bool collection, bool expression, bool named)
  _ensures(return == (!collection ? (named && !expression ? 1 : 0) : expression ? 4 : insert ? 2 : named ? 3 : 0))
{
  if (!collection) return named && !expression ? 1U : 0U;
  if (expression) return 4U;
  if (insert) return 2U;
  return named ? 3U : 0U;
}

/* Strict diagnostics precede the shared shape and transaction checks. */
static inline uint32_t femu_dml_signature(bool strict, bool insert, size_t nargs, bool map, bool transformations)
  _ensures(return == (!strict ? 0 : transformations ? 1 : (insert ? nargs != 0 : nargs != 1) ? 2 : (!insert && !map) ? 3 : 0))
{
  if (!strict) return 0U;
  if (transformations) return 1U;
  if (nargs != (insert ? 0U : 1U)) return 2U;
  return !insert && !map ? 3U : 0U;
}

/* No currently supported source is literals(...). A read time is never a transaction. */
static inline bool femu_dml_needs_transaction(bool strict, bool selector, bool timed)
  _ensures(return == (strict && (!selector || timed)))
{
  return strict && !(selector && !timed);
}

static inline bool femu_dml_shape(size_t nargs, bool map, bool transformations, bool collection, bool expression, size_t options)
  _ensures(return == (nargs <= 1 && (!nargs || (map && !transformations)) && (!expression || collection) &&
                      options == (collection ? 1 : 0) + (expression ? 1 : 0) + (transformations ? 1 : 0)))
{
  size_t expected = collection ? 1U : 0U;
  if (expression) expected++;
  if (transformations) expected++;
  return nargs <= 1U && (!nargs || (map && !transformations)) && (!expression || collection) && options == expected;
}

/* The batch checks exists=false on the working tree, which includes all earlier rows.
 * Without this condition a later update replaces the whole earlier document. */
static inline bool femu_dml_create_only(bool insert, bool upsert)
  _requires(insert != upsert)
  _ensures(return == insert)
  _ensures(return == !upsert)
{
  return !upsert && insert;
}

static inline bool femu_dml_fits(size_t pending, size_t writes, size_t capacity)
  _ensures(return == ((_specint)pending + (_specint)writes <= (_specint)capacity))
{
  return pending <= capacity && writes <= capacity - pending;
}

static inline bool femu_dml_id_type(bool missing, bool string)
  _ensures(return == (!missing && string))
{
  return string && !missing;
}
#endif
