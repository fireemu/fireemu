#ifndef FEMU_AUTH_QUOTA_RULES_H
#define FEMU_AUTH_QUOTA_RULES_H

#include "femu_auth_signup_quota.h"

/* Compact in place. Reserved buckets survive a window transition until they have been committed or released. */
static inline bool femu_auth_quota_compact(bool same_project, uint64_t reserved, bool older, size_t keep, size_t i, size_t used,
                                           _out size_t *next)
  _requires(keep <= i && i < used)
  _ensures(*next == (same_project && reserved == 0 && older ? keep : keep + 1))
  _ensures(*next <= i + 1 && *next <= used)
  _ensures(return == (*next != keep && keep < i))
{
#ifndef C2PULSE
  (void)used;
#endif
  *next = keep;
  if (same_project && reserved == 0U && older) return false;
  *next = keep + 1U;
  return keep != i;
}

/* Release one reservation and specify exactly which following entries must slide down over an empty bucket. */
static inline void femu_auth_quota_return(uint64_t *reserved, uint64_t committed, uint64_t observed, size_t index,
                                          size_t *count, _out size_t *tail)
  _requires(index < *count)
  _ensures(*reserved == (_old(*reserved) == 0 ? 0 : _old(*reserved) - 1))
  _ensures(*count == (*reserved == 0 && committed == 0 && observed == 0 ? _old(*count) - 1 : _old(*count)))
  _ensures(*tail == (*count == _old(*count) ? 0 : *count - index))
  _ensures(*tail > 0 ==> (index + 1 < _old(*count) && index + 1 + *tail == _old(*count)))
{
  *tail = 0U;
  if (*reserved > 0U) (*reserved)--;
  if (*reserved == 0U && committed == 0U && observed == 0U) {
    (*count)--;
    *tail = *count - index;
  }
}

#define FEMU_AUTH_QUOTA_INC(n) ((n) == 18446744073709551615 ? (n) : (_specint)(n) + 1)

/* A missing reservation cannot be charged. Both accounting counters saturate independently. */
static inline bool femu_auth_quota_consume(uint64_t *reserved, uint64_t *committed, uint64_t *observed, bool would_exceed)
  _ensures(return == (_old(*reserved) != 0))
  _ensures(*reserved == (return ? _old(*reserved) - 1 : _old(*reserved)))
  _ensures((_specint)*committed == (return ? FEMU_AUTH_QUOTA_INC(_old(*committed)) : _old(*committed)))
  _ensures((_specint)*observed == (return && would_exceed ? FEMU_AUTH_QUOTA_INC(_old(*observed)) : _old(*observed)))
{
  if (*reserved == 0U) return false;
  (*reserved)--;
  *committed = femu_auth_quota_sat_inc(*committed);
  if (would_exceed) *observed = femu_auth_quota_sat_inc(*observed);
  return true;
}

/* The quota counter saturates. The token sequence wraps, and zero is rejected at commit for a tracked reservation. */
static inline uint64_t femu_auth_quota_claim(uint64_t *reserved, uint64_t *sequence)
  _ensures((_specint)*reserved == FEMU_AUTH_QUOTA_INC(_old(*reserved)))
  _ensures(return == *sequence && (_specint)return == ((_specint)_old(*sequence) + 1) % 18446744073709551616)
{
  *reserved = femu_auth_quota_sat_inc(*reserved);
  *sequence = *sequence == UINT64_MAX ? 0U : *sequence + 1U;
  return *sequence;
}

#undef FEMU_AUTH_QUOTA_INC

/* A tracked reservation binds all four configuration values and the current hour. Off mode has no bucket or token. */
static inline bool femu_auth_quota_current(bool tracked, uint64_t token, uint64_t generation, uint64_t live_generation,
                                          uint8_t mode, uint8_t live_mode, bool same_hour, uint64_t limit, uint64_t live_limit)
  _ensures(return == (generation == live_generation && mode == live_mode &&
                      (tracked ? token != 0 && same_hour && limit == live_limit : token == 0 && live_mode == 0)))
{
  if (generation != live_generation || mode != live_mode) return false;
  if (tracked) return token != 0U && same_hour && limit == live_limit;
  return token == 0U && live_mode == 0U;
}

/* Count all buckets for the project and retain the last exact match for the current peer and hour. */
static inline void femu_auth_quota_scan(size_t index, size_t used, bool same_project, bool same_hour, bool same_peer,
                                       size_t *projects, size_t *found)
  _requires(index < used && *projects <= index && *found <= used)
  _ensures(*projects == _old(*projects) + (same_project ? 1 : 0) && *projects <= index + 1)
  _ensures(*found == (same_project && same_hour && same_peer ? index : _old(*found)) && *found <= used)
{
#ifndef C2PULSE
  (void)used;
#endif
  if (same_project) {
    (*projects)++;
    if (same_hour && same_peer) *found = index;
  }
}

/* The caller supplies SIZE_MAX / sizeof(bucket). A zero result forbids the allocation. */
static inline size_t femu_auth_quota_capacity(size_t current, size_t maximum)
  _ensures(return <= maximum && (return != 0 ==> return > current))
  _ensures((_specint)return == (current == 0 ? (maximum < 16 ? 0 : 16) :
                               ((_specint)current * 2 > maximum ? 0 : (_specint)current * 2)))
{
  if (current == 0U) return maximum < 16U ? 0U : 16U;
  if (current > maximum / 2U) return 0U;
  return current * 2U;
}

static inline uint64_t femu_auth_quota_usage(uint64_t committed, uint64_t reserved)
  _ensures((_specint)return == ((_specint)committed + reserved > 18446744073709551615 ?
                                18446744073709551615 : (_specint)committed + reserved))
{
  if (committed > UINT64_MAX - reserved) return UINT64_MAX;
  return committed + reserved;
}

/* Empty peer names and control bytes never form a valid quota key. */
static inline bool femu_auth_quota_peer_valid(_array const uint8_t *peer, size_t length)
  _requires(peer._length == length)
  _ensures(return == (length > 0 && _forall(size_t j, j < length ==> (peer[j] >= 32 && peer[j] != 127))))
{
  size_t i = 0U;
  while (i < length)
    _invariant(i <= length && peer._length == length)
    _invariant(_forall(size_t j, j < i ==> (peer[j] >= 32 && peer[j] != 127)))
    _decreases(length - i)
  {
    if (!femu_auth_quota_peer_byte_ok(peer[i])) return false;
    i++;
  }
  return length != 0U;
}

/* Both bucket and reservation use the same fixed, terminated project name. */
static inline size_t femu_auth_quota_project(_array const uint8_t *project, size_t length, _array uint8_t *name)
  _requires(project._length == length && name._length == 128)
  _ensures(name._length == 128 && return == (length < 127 ? length : 127) && name[return] == 0)
  _ensures(_forall(size_t j, j < return ==> name[j] == project[j]))
{
  size_t width = length < 127U ? length : 127U;
  size_t i = 0U;
  while (i < width)
    _invariant(i <= width && width <= length && width < 128 && project._length == length && name._length == 128)
    _invariant(_forall(size_t j, j < i ==> name[j] == project[j]))
    _decreases(width - i)
  {
    name[i] = project[i];
    i++;
  }
  name[width] = 0U;
  return width;
}

#endif
