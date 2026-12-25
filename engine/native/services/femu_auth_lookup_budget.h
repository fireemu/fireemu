#ifndef FEMU_AUTH_LOOKUP_BUDGET_H
#define FEMU_AUTH_LOOKUP_BUDGET_H

#include "femu_auth_account_bytes.h"
#include "femu_auth_seen_set.h"

#define FEMU_AUTH_SEEN_COUNT(l, r, extra) ((_specint)(l) + (_specint)(r) + (_specint)(extra))

/* Both a fresh table and a resize leave more than half the slots available. Reject an unrepresentable table before calling the arena. */
static inline size_t femu_auth_lookup_allocation(size_t left, size_t right, size_t extra, size_t limit, _out size_t *bytes)
  _requires(extra > 0)
  _ensures((_specint)return == (FEMU_AUTH_SEEN_COUNT(left, right, extra) <= 1073741824 &&
                                (2 * FEMU_AUTH_SEEN_COUNT(left, right, extra) + 1) * 8 <= (_specint)limit ?
                                2 * FEMU_AUTH_SEEN_COUNT(left, right, extra) + 1 : 0))
  _ensures((_specint)*bytes == (_specint)return * 8 && *bytes <= limit)
{
  *bytes = 0U;
  size_t want = femu_auth_record_size(extra, left, right, limit);
  if (want == 0U) return 0U;
  size_t slots = femu_auth_seen_slots(want);
  if (slots > limit / 8U) return 0U;
  *bytes = slots * 8U;
  return slots;
}

#endif
