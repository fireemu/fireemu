#ifndef FEMU_PIPELINE_SHAPE_DECISIONS_H
#define FEMU_PIPELINE_SHAPE_DECISIONS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* A shape consumes exactly one tagged value. Its recording must still have a tag. */
static inline bool femu_shape_singleton(bool token, bool object, size_t count)
  _ensures(return == (token && object && count == 1))
{
  return token && object && count == 1U;
}

/* REST preserves member order. A protobuf map with multiple entries cannot supply that order. */
static inline bool femu_shape_map_fits(size_t count, bool grpc, size_t capacity)
  _ensures(return == (count <= capacity && (!grpc || count <= 1)))
{
  return count <= capacity && (!grpc || count <= 1U);
}

/* In an exact search shape only a string value may match the wildcard, and only if nonempty. */
static inline bool femu_shape_text(bool any_word, bool wildcard, bool literal, bool same, size_t bytes)
  _ensures(return == (any_word && wildcard ? bytes > 0 : literal && same))
{
  if (any_word && wildcard) return bytes != 0U;
  return literal && same;
}

/* A call consists of a name plus precisely the optional members that were present. */
static inline bool femu_shape_call_fields(bool object, size_t count, bool args, bool options)
  _ensures(return == (object && count == 1 + (args ? 1 : 0) + (options ? 1 : 0)))
{
  return object && count == 1U + (args ? 1U : 0U) + (options ? 1U : 0U);
}

/* Both recorded calls and exact search values allow only empty options and array arguments. */
static inline bool femu_shape_args(bool options, bool object, size_t fields, bool args, bool array)
  _ensures(return == ((!options || (object && fields == 0)) && (!args || array)))
{
  if (options && (!object || fields)) return false;
  return !args || array;
}

static inline bool femu_shape_search_args(bool collection, bool args, size_t count, bool empty_source_options,
                                         bool search_options, bool unused, bool array, size_t unused_count)
  _ensures(return == (collection && args && count == 1 && empty_source_options && search_options &&
                      (!unused || (array && unused_count == 0))))
{
  if (!collection || !args || count != 1U || !empty_source_options || !search_options) return false;
  return !unused || (array && unused_count == 0U);
}

static inline bool femu_shape_envelope(bool stages, size_t pipeline_fields, bool options_valid, bool options_empty,
                                      size_t root_fields, bool database)
  _ensures(return == (stages && pipeline_fields == 1 && options_valid && options_empty && root_fields == (database ? 2 : 1)))
{
  return stages && pipeline_fields == 1U && options_valid && options_empty && root_fields == (database ? 2U : 1U);
}

/* With no requested text the only candidates are the two kinds of unknown function diagnostics. */
static inline bool femu_shape_candidate(bool requested, bool same, bool missing, bool search_only)
  _ensures(return == (requested ? same : missing || search_only))
{
  if (requested) return same;
  return missing || search_only;
}

#endif
