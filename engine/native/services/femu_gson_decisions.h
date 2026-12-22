#ifndef FEMU_GSON_DECISIONS_H
#define FEMU_GSON_DECISIONS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

#define FEMU_GSON_MAX_INPUT 2048U
/* A separator can insert a null. A control character can expand to six bytes. */
#define FEMU_GSON_GROWTH 6U

/* Zero means that the input exceeds the reader's limit. The extra space covers the empty document. */
static inline size_t femu_gson_output_capacity(size_t len)
  _ensures(return == (len <= 2048 ? 6 * len + 8 : 0))
  _ensures(return <= 12296)
{
  if (len > FEMU_GSON_MAX_INPUT) return 0U;
  return FEMU_GSON_GROWTH * len + 8U;
}

/* The document frame, the dollar sign, a dot or a bracketed decimal index per open container, all the decoded names and a terminator. */
static inline size_t femu_gson_path_capacity(size_t depth, size_t names)
  _ensures(return == (depth >= 1 && depth <= 2049 && names <= 2048 ? 2 + 24 * depth + names : 0))
  _ensures(return <= 51226)
{
  if (depth == 0U || depth > FEMU_GSON_MAX_INPUT + 1U || names > FEMU_GSON_MAX_INPUT) return 0U;
  return 2U + 24U * depth + names;
}

static inline bool femu_gson_can_append(size_t cap, size_t used, size_t count)
  _ensures(return == ((_specint)used + (_specint)count <= (_specint)cap))
{
  return used <= cap && count <= cap - used;
}

/* One-based positions in the Java reader. The skipped guard contributes a newline in the input only. */
static inline size_t femu_gson_position(size_t lines, bool guard, size_t units, size_t consumed, _out size_t *line)
  _requires(lines <= 2048 && units <= 4096 && consumed <= 1)
  _ensures(*line == lines + (guard ? 0 : 1) && *line <= 2049)
  _ensures(return == units + 1 + consumed && return >= 1 && return <= 4098)
{
  *line = guard ? lines : lines + 1U;
  return units + 1U + consumed;
}

#define GSON_OPEN_ARRAY 1U
#define GSON_OPEN_OBJECT 2U
#define GSON_IMPLICIT_NULL 3U
#define GSON_UNEXPECTED 4U
#define GSON_QUOTED 5U
#define GSON_WORD 6U

/* A missing value has a spelling only in arrays. Its delimiter belongs to the next step. */
static inline uint32_t gson_scalar(uint8_t c, bool array)
  _ensures((return == 1) == (c == 91))
  _ensures((return == 2) == (c == 123))
  _ensures((return == 3) == (array && (c == 93 || c == 59 || c == 44)))
  _ensures((return == 4) == (!array && (c == 93 || c == 59 || c == 44)))
  _ensures((return == 5) == (c == 34 || c == 39))
  _ensures(return >= 1 && return <= 6)
{
  if (c == '[') return GSON_OPEN_ARRAY;
  if (c == '{') return GSON_OPEN_OBJECT;
  if (c == ']' || c == ';' || c == ',') return array ? GSON_IMPLICIT_NULL : GSON_UNEXPECTED;
  return c == '"' || c == '\'' ? GSON_QUOTED : GSON_WORD;
}

#define GSON_CLOSE 1U
#define GSON_FIRST 2U
#define GSON_SEPARATOR 3U
#define GSON_MISSING_SEPARATOR 4U

/* A matching end closes even a fresh frame. Only subsequent elements require separators. */
static inline uint32_t femu_gson_step_action(uint8_t c, bool array, bool started)
  _ensures((return == 1) == (c == (array ? 93 : 125)))
  _ensures((return == 2) == (!started && c != (array ? 93 : 125)))
  _ensures((return == 3) == (started && (c == 44 || c == 59)))
  _ensures(return >= 1 && return <= 4)
{
  if (c == (array ? ']' : '}')) return GSON_CLOSE;
  if (!started) return GSON_FIRST;
  if (c == ',' || c == ';') return GSON_SEPARATOR;
  return GSON_MISSING_SEPARATOR;
}

static inline bool femu_gson_raw_control(uint8_t c, bool quoted)
  _ensures(return == (c < 32 && (!quoted || (c != 9 && c != 10 && c != 13))))
{
  if (quoted && (c == '\t' || c == '\n' || c == '\r')) return false;
  return c < 32U;
}

#define GSON_BAD_PAIR 0x110000U
#define FEMU_GSON_LOW(unit) ((unit) >= 56320 && (unit) <= 57343)
#define FEMU_GSON_HIGH(unit) ((unit) >= 55296 && (unit) <= 56319)

/* Zero leaves the decoded bytes as they are. A lone half is refused, and a new high half is always remembered. */
static inline uint32_t femu_gson_surrogate(uint32_t high, uint32_t unit, _out uint32_t *next)
  _requires(high == 0 || FEMU_GSON_HIGH(high))
  _requires(unit <= 65535)
  _ensures(*next == (FEMU_GSON_HIGH(unit) ? unit : 0))
  _ensures((return == 0) == (high == 0 && !FEMU_GSON_LOW(unit)))
  _ensures((return == 1114112) == ((high != 0) != FEMU_GSON_LOW(unit)))
  _ensures(high != 0 && FEMU_GSON_LOW(unit) ==> return == 65536 + (high - 55296) * 1024 + (unit - 56320))
  _ensures(return == 0 || (return >= 65536 && return <= 1114112))
{
  *next = unit >= 0xD800U && unit <= 0xDBFFU ? unit : 0U;
  if (unit < 0xDC00U || unit > 0xDFFFU) return high == 0U ? 0U : GSON_BAD_PAIR;
  if (high == 0U) return GSON_BAD_PAIR;
  return 0x10000U + (high - 0xD800U) * 1024U + (unit - 0xDC00U);
}

#define GSON_RETURN_VALUE 0U
#define GSON_RETURN_ERROR 1U
#define GSON_RETURN_REFUSED 2U
#define GSON_RETURN_OOM 3U

/* A failed output allocation takes priority over a refusal, which in turn masks a syntax error. */
static inline uint32_t femu_gson_disposition(bool failed, bool oom, bool refused)
  _ensures(return == (failed && oom ? 3 : refused ? 2 : failed ? 1 : 0))
{
  if (failed && oom) return GSON_RETURN_OOM;
  if (refused) return GSON_RETURN_REFUSED;
  return failed ? GSON_RETURN_ERROR : GSON_RETURN_VALUE;
}

#endif
