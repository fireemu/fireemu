#ifndef FEMU_PIPELINE_EVALUATE_DECISIONS_H
#define FEMU_PIPELINE_EVALUATE_DECISIONS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* In a singleton expression the member may use either spelling. A JSON null denotes absence. */
static inline bool femu_eval_member(bool null_value, bool json, bool proto)
  _ensures(return == (!null_value && (json || proto)))
{
  return !null_value && (json || proto);
}

/* Preflight must propagate allocation failure even if there is no diagnostic. A suppressed type error clears both outputs. */
static inline uint32_t femu_eval_constant(bool oom, bool detail, bool invalid, bool suppressed)
  _ensures(return == (oom ? 1 : !detail ? 2 : invalid && suppressed ? 3 : 0))
{
  if (oom) return 1U;
  if (!detail) return 2U;
  return invalid && suppressed ? 3U : 0U;
}

static inline uint32_t femu_eval_map_key(bool absent, bool string, bool strict, bool integer, bool boolean_value)
  _ensures(return == (absent ? 1 : string ? 0 : strict && !integer && !boolean_value ? 2 : 3))
{
  if (absent) return 1U;
  if (string) return 0U;
  return strict && !integer && !boolean_value ? 2U : 3U;
}

/* The four separators before the document path do not count toward the requested number of collection/document pairs. */
static inline bool femu_eval_reference(uint64_t slashes, uint64_t length)
  _ensures(return == (slashes >= 6 && slashes % 2 == 0 && (slashes - 4) / 2 == length))
{
  if (slashes < 6U || slashes % 2U) return false;
  return (slashes - 4U) / 2U == length;
}

static inline bool femu_eval_callback(bool array, bool filter, size_t count)
  _ensures(return == (array && (count == 3 || (!filter && count == 4))))
{
  return array && (count == 3U || (!filter && count == 4U));
}

static inline uint32_t femu_eval_take(int64_t count, bool first, bool last)
  _ensures(return == (count >= 0 ? 0 : first ? 1 : last ? 2 : 3))
{
  if (count >= 0) return 0U;
  if (first) return 1U;
  return last ? 2U : 3U;
}

#endif
