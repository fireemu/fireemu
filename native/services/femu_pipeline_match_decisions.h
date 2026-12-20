#ifndef FEMU_PIPELINE_MATCH_DECISIONS_H
#define FEMU_PIPELINE_MATCH_DECISIONS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Exact-production refusal and index lookup errors take precedence over an empty result. */
static inline uint32_t femu_match_ready(bool production, bool fields, bool positive, size_t rows)
  _ensures(return == (production ? 1 : !fields ? 2 : !positive || !rows ? 3 : 0))
{
  if (production) return 1U;
  if (!fields) return 2U;
  return !positive || !rows ? 3U : 0U;
}

/* Plain queries require every term. A nonempty phrase must match precisely when it is not excluded. */
static inline bool femu_match_fail(bool plain, size_t count, bool matched, bool excluded)
  _ensures(return == (plain ? count == 0 : count > 0 && matched == excluded))
{
  if (plain) return !count;
  return count != 0U && matched == excluded;
}

static inline bool femu_match_span(size_t start, size_t count, size_t terms)
  _requires(start <= count)
  _ensures(return == ((_specint)start + (_specint)terms <= (_specint)count))
  _ensures(return ==> _forall(size_t i, i < terms ==> start + i < count))
{
  return terms <= count - start;
}

/* Count an occurrence and, when possible, the adjacent pair ending at this position. */
static inline uint32_t femu_match_record(bool excluded, bool same, size_t previous, size_t position, bool adjacent)
  _ensures(return == (excluded || !same ? 0 : previous && position && adjacent ? 2 : 1))
  _ensures(return == 2 ==> position > 0 && previous > 0)
{
  if (excluded || !same) return 0U;
  return previous && position && adjacent ? 2U : 1U;
}

#endif
