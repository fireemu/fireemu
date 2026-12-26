#ifndef FEMU_RTDB_REST_READ_H
#define FEMU_RTDB_REST_READ_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* NumericDate is in seconds. Compare even dates outside the millisecond clock's range. */
static inline bool rest_stream_expired(int64_t now_ms, int64_t exp)
  _ensures(return == ((_specint)now_ms >= (_specint)exp * 1000))
{
  if (exp > 9223372036854775LL) return false;
  if (exp < -9223372036854775LL) return true;
  return now_ms >= exp * 1000LL;
}

/* The key, value and member tables keep a spare element, also for empty selections. */
static inline size_t rest_selection_slots(size_t count, size_t extra, size_t maximum)
  _ensures(return <= maximum)
  _ensures((_specint)return == ((_specint)count + extra < maximum ? (_specint)count + extra + 1 : 0))
{
  if (count >= maximum || extra >= maximum - count) return 0U;
  return count + extra + 1U;
}

/* A dense result can hold an entry only at an index below its previously computed length. */
static inline bool rest_selected_index(bool parsed, uint64_t index, uint64_t length)
  _ensures(return == (parsed && index < length))
{
  return parsed && index < length;
}

/* The priority key joins a page before filtering and sorting. Without a page it precedes the ordinary children. */
static inline int rest_shallow_priority(bool export_format, bool priority, bool paged)
  _ensures(return == (!export_format || !priority ? 0 : (paged ? 1 : 2)))
{
  if (!export_format || !priority) return 0;
  return paged ? 1 : 2;
}

/* In-place compaction writes only into an already visited slot. */
static inline size_t rest_shallow_keep(size_t kept, size_t at, size_t count, int comparison)
  _requires(kept <= at && at < count)
  _ensures(kept <= return && return <= at + 1 && return <= count)
  _ensures(return == (comparison > 0 ? kept + 1 : kept))
{
  (void)at;
  (void)count;
  return comparison > 0 ? kept + 1U : kept;
}

static inline size_t rest_shallow_count(size_t count, bool limited, size_t limit)
  _ensures(return == (limited && limit < count ? limit : count))
  _ensures(return <= count && (!limited || return <= limit))
{
  return limited && limit < count ? limit : count;
}

/* A priority read takes precedence over shallow output and filtering. */
static inline int rest_read_mode(bool priority, bool shallow)
  _ensures(return == (priority ? 1 : (shallow ? 2 : 0)))
{
  if (priority) return 1;
  return shallow ? 2 : 0;
}

/* -1 aborts, 0 uses array detection, 1 emits an empty object, 2 keeps the selected members in Scala order. */
static inline int rest_selected_shape(bool materialized, bool ranged, size_t count)
  _ensures(return == (!materialized ? -1 : (!ranged ? 0 : (count == 0 ? 1 : 2))))
{
  if (!materialized) return -1;
  if (!ranged) return 0;
  return count == 0U ? 1 : 2;
}

/* Only a filtered set of children needs a query result. A priority stream always observes null, even without a tree. */
static inline int rest_stream_view(bool priority, bool tree, bool filtered, bool children)
  _ensures(return == (priority ? 0 : (!tree ? -1 : (filtered && children ? 2 : 1))))
{
  if (priority) return 0;
  if (!tree) return -1;
  return filtered && children ? 2 : 1;
}

/* Only a successful response for an observable path may install an owner, anonymous or user listener. */
static inline bool rest_prepare_stream(bool fits, bool observer, bool priority, uint32_t access, _out bool *anonymous)
  _ensures(*anonymous == (access == 0))
  _ensures(return == (fits && observer && !priority && (access == 0 || access == 1 || access == 3)))
{
  *anonymous = access == 0U;
  return fits && observer && !priority && (access == 0U || access == 1U || access == 3U);
}

/* A matching conditional read emits no body. It echoes the tag only when the client explicitly requested it. */
static inline int rest_read_tag(bool found, bool conditional, bool equal, bool wanted)
  _ensures(return == (!found ? -1 : (conditional && equal ? (wanted ? 2 : 1) : 0)))
{
  if (!found) return -1;
  if (!conditional || !equal) return 0;
  return wanted ? 2 : 1;
}

#endif
