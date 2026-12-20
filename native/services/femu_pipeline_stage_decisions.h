#ifndef FEMU_PIPELINE_STAGE_DECISIONS_H
#define FEMU_PIPELINE_STAGE_DECISIONS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

static inline bool femu_stage_limit(bool limit, bool array, size_t count, bool integer)
  _ensures(return == (limit && array && count == 1 && !integer))
{
  return limit && array && count == 1U && !integer;
}

static inline bool femu_stage_inputs(bool name, bool string, bool args, bool array)
  _ensures(return == (name && string && (!args || array)))
{
  return name && string && (!args || array);
}

/* The recording requires an explicit argument list and no nonempty options. */
static inline bool femu_stage_recording(size_t stages, bool plain, bool spelled)
  _ensures(return == (stages == 2 && plain && spelled))
{
  return stages == 2U && plain && spelled;
}

/* Variadic remove_fields and the second replace_with argument are the only exceptions to the registered count. */
static inline bool femu_stage_wrong_count(bool signature, bool registered, size_t count, size_t expected, bool remove, bool replace)
  _ensures(return == ((signature || !registered) && count != expected && !(remove && count > 0) && !(replace && count == 2)))
{
  if (!signature && registered) return false;
  if (count == expected || (remove && count)) return false;
  return !replace || count != 2U;
}

/* An empty unary call, or a sample with one integer and either zero or two mode strings. */
static inline bool femu_stage_wrong_sample(size_t count, size_t expected, bool sample, bool integer, bool modes)
  _ensures(return == (sample && count > 0 && integer ? count == 1 || (count == 3 && modes) : count == 0 && expected == 1))
{
  if (sample && count && integer) return count == 1U || (count == 3U && modes);
  return !count && expected == 1U;
}

static inline bool femu_stage_sample_shape(bool integer, bool mode_text, bool mode_integer, bool known_mode, bool other_size)
  _ensures(return == (integer ? mode_text || mode_integer : known_mode && other_size))
{
  if (integer) return mode_text || mode_integer;
  return known_mode && other_size;
}

static inline bool femu_stage_validate_arguments(bool signature, bool registered, bool unnest)
  _ensures(return == (signature ? !unnest : !registered || unnest))
{
  return signature ? !unnest : !registered || unnest;
}

/* Return the invalid argument position plus one, or zero for a valid nearest-neighbor argument. */
static inline uint32_t femu_stage_nearest(size_t i, bool field, bool function, bool map, bool array, bool measure)
  _ensures(return == (i == 0 && !field && !function ? 1 : i == 1 && !map && !array ? 2 : i == 2 && !measure ? 3 : 0))
{
  if (!i && !field && !function) return 1U;
  if (i == 1U && !map && !array) return 2U;
  if (i == 2U && !measure) return 3U;
  return 0U;
}

static inline bool femu_stage_mode(bool replace, size_t i, bool full, bool nest, bool parent, bool overwrite, bool keep)
  _ensures(return == (replace && i > 0 && !full && !nest && !parent && !overwrite && !keep))
{
  return replace && i && !(full || nest || parent || overwrite || keep);
}

/* The first argument cannot be a pipeline where an array, map or boolean expression is required. */
static inline uint32_t femu_stage_pipeline_arg(size_t i, bool pipeline, bool unnest, bool replace, bool where)
  _ensures(return == (i != 0 || !pipeline ? 0 : unnest ? 1 : replace ? 2 : where ? 3 : 0))
{
  if (i || !pipeline) return 0U;
  if (unnest) return 1U;
  return replace ? 2U : where ? 3U : 0U;
}

static inline bool femu_stage_recorded_type(bool remove, size_t count, bool integer, bool string, bool function, bool shape)
  _ensures(return == (shape && (remove ? count == 1 && (integer || string || function) : integer)))
{
  if (!shape) return false;
  return remove ? count == 1U && (integer || string || function) : integer;
}

/* Nearest limits must be positive. Search offsets, limits and retrieval depths can be zero. */
static inline bool femu_stage_quantity(bool positive, bool numeric, int64_t amount)
  _ensures(return == (numeric && (positive ? amount > 0 : amount >= 0)))
{
  if (!numeric) return false;
  return positive ? amount > 0 : amount >= 0;
}

/* Search options expect an expression, count, ordering, aliases or text. */
static inline uint32_t femu_stage_search_key(bool query, bool count, bool sort, bool aliases, bool text)
  _ensures(return == (query ? 1 : count ? 2 : sort ? 3 : aliases ? 4 : text ? 5 : 0))
{
  if (query) return 1U;
  if (count) return 2U;
  if (sort) return 3U;
  return aliases ? 4U : text ? 5U : 0U;
}

static inline bool femu_stage_commit(bool boolean, bool value, bool string, bool true_text)
  _ensures(return == (boolean ? value : string && true_text))
{
  return boolean ? value : string && true_text;
}

/* Before beginning a transaction, report an invalid timestamp before an invalid retry token. */
static inline uint32_t femu_stage_tx_error(bool timed, bool parsed, bool retry, bool string)
  _ensures(return == (timed && !parsed ? 1 : retry && !string ? 2 : 0))
{
  if (timed && !parsed) return 1U;
  return retry && !string ? 2U : 0U;
}

/* Each allocation has a separate length: one sort item per row and one key per ordering within that row. */
static inline bool femu_stage_sort_fit(size_t rows, size_t width, size_t capacity, size_t item, size_t key)
  _requires(item > 0 && key > 0)
  _ensures(return == (rows <= capacity / item && width <= capacity / key))
{
  return rows <= capacity / item && width <= capacity / key;
}

#endif
