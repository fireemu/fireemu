#ifndef FEMU_AUTH_OIDC_CACHE_H
#define FEMU_AUTH_OIDC_CACHE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

#define OIDC_USED_CAPACITY 10000U
#define OIDC_PENDING_PER_NAMESPACE 256U
#define OIDC_PENDING_ENTRY_BYTES 65536U
#define OIDC_PENDING_NAMESPACE_BYTES 1048576U
#define OIDC_PENDING_TTL_SECONDS 300
#define OIDC_PENDING_TOTAL 16384U

#define FEMU_OIDC_RESERVE_DUPLICATE 0U
#define FEMU_OIDC_RESERVE_EXPIRED 1U
#define FEMU_OIDC_RESERVE_OVERFLOW 2U
#define FEMU_OIDC_RESERVE_ADD 3U
#define FEMU_OIDC_RESERVE_EVICT 4U
/* Check reuse before expiration. Expired requests need no slot or ticket. A ticket is never reused, including at the integer limit. */
static inline uint32_t femu_oidc_reservation(bool duplicate, int64_t expires, int64_t now, uint64_t previous, size_t count,
                                             _out uint64_t *ticket)
  _requires(count <= 10000)
  _ensures(return == (duplicate ? 0 : (expires <= now ? 1 : (previous == 18446744073709551615 ? 2 : (count < 10000 ? 3 : 4)))))
  _ensures(*ticket == (return < 3 ? 0 : (_specint)previous + 1))
  _ensures(return >= 3 ==> (*ticket > previous && *ticket != 0))
{
  *ticket = 0U;
  if (duplicate) return FEMU_OIDC_RESERVE_DUPLICATE;
  if (expires <= now) return FEMU_OIDC_RESERVE_EXPIRED;
  if (previous == 18446744073709551615ULL) return FEMU_OIDC_RESERVE_OVERFLOW;
  *ticket = previous + 1U;
  if (count == OIDC_USED_CAPACITY) return FEMU_OIDC_RESERVE_EVICT;
  return FEMU_OIDC_RESERVE_ADD;
}

/* Evict the first minimum. A later entry expiring at the same instant cannot displace it. */
static inline size_t femu_oidc_eviction_index(size_t best, int64_t earliest, size_t index, int64_t candidate)
  _requires(best < index)
  _ensures(return == (candidate < earliest ? index : best))
  _ensures(return <= index && (candidate == earliest ==> return < index))
{
  if (candidate < earliest) return index;
  return best;
}

/* The two stores double up to their own limits. Refuse a growth that cannot be represented in bytes. */
static inline size_t femu_oidc_grow(size_t cap, size_t first, size_t max, size_t alloc_limit)
  _requires(first > 0 && first <= max)
  _ensures(return == 0 || (cap < return && return <= max && return <= alloc_limit))
  _ensures(cap >= max ==> return == 0)
  _ensures(cap == 0 ==> return == (first > alloc_limit ? 0 : first))
  _ensures((cap != 0 && cap < max && cap > max - cap) ==> return == (max > alloc_limit ? 0 : max))
  _ensures((cap != 0 && cap < max && cap <= max - cap) ==> return == (2 * (_specint)cap > alloc_limit ? 0 : 2 * (_specint)cap))
{
  if (cap >= max) return 0U;
  size_t next = first;
  if (cap != 0U) next = cap > max - cap ? max : cap + cap;
  if (next > alloc_limit) return 0U;
  return next;
}

#define FEMU_OIDC_SWEEP_TIME 0U
#define FEMU_OIDC_SWEEP_NAMESPACE 1U
#define FEMU_OIDC_SWEEP_DAEMON 2U
#define FEMU_OIDC_SWEEP_SESSIONS 3U
/* A reset removes only its scope. A registry sweep always keeps daemon entries and rejects stale serials and other registries. */
static inline bool femu_oidc_keep(uint32_t mode, int64_t expires, int64_t now, bool same_namespace, bool daemon,
                                    bool same_registry, bool listed)
  _ensures(return == (mode == 0 ? expires > now : (mode == 1 ? !same_namespace : (mode == 2 ? !daemon :
                      (mode == 3 && (daemon || (same_registry && listed)))))))
{
  if (mode == FEMU_OIDC_SWEEP_TIME) return expires > now;
  if (mode == FEMU_OIDC_SWEEP_NAMESPACE) return !same_namespace;
  if (mode == FEMU_OIDC_SWEEP_DAEMON) return !daemon;
  if (mode == FEMU_OIDC_SWEEP_SESSIONS) return daemon || (same_registry && listed);
  return false;
}

/* During stable compaction, an item retained at the read position can be written at the current output position without overwriting unread input. */
static inline size_t femu_oidc_compact(size_t written, size_t read, size_t count, bool keep, _out size_t *destination)
  _requires(written <= read && read < count)
  _ensures(return == (keep ? written + 1 : written))
  _ensures(*destination == (keep && written < read ? written : count))
  _ensures(*destination < count ==> (*destination < read && *destination + 1 == return))
  _ensures(return <= read + 1 && return <= count && (keep ==> (return > 0 && return - 1 <= read)))
{
  *destination = keep && written < read ? written : count;
  if (keep) return written + 1U;
  return written;
}

/* Each saved continuation has a nonempty request. The complete expiration must fit in signed seconds. */
static inline bool femu_oidc_pending_expiry(uint64_t request, uint64_t authority, int64_t now, _out int64_t *expires)
  _ensures(return == (request != 0 && (_specint)request + authority <= 65536 && (_specint)now + 300 <= 9223372036854775807))
  _ensures(return ==> ((_specint)*expires == (_specint)now + 300 && *expires > now))
  _ensures(!return ==> *expires == 0)
{
  *expires = 0;
  if (request == 0U || authority > OIDC_PENDING_ENTRY_BYTES) return false;
  if (request > OIDC_PENDING_ENTRY_BYTES - authority || now > 9223372036854775507LL) return false;
  *expires = now + OIDC_PENDING_TTL_SECONDS;
  return true;
}

/* Count stored bytes in a namespace. Exceeding its budget is terminal even if the next request were empty. */
static inline bool femu_oidc_charge(uint64_t used, uint64_t entry, _out uint64_t *charged)
  _ensures(return == ((_specint)used + entry <= 1048576))
  _ensures((_specint)*charged == (return ? (_specint)used + entry : 0))
{
  *charged = 0U;
  if (used > OIDC_PENDING_NAMESPACE_BYTES || entry > OIDC_PENDING_NAMESPACE_BYTES - used) return false;
  *charged = used + entry;
  return true;
}

/* The admission allowance of 512 bytes is deliberately larger than the fixed charge for an existing entry. */
static inline bool femu_oidc_pending_room(size_t in_namespace, uint64_t used, uint64_t request, uint64_t authority, size_t total)
  _ensures(return == (in_namespace < 256 && total < 16384 && (_specint)used + request + authority + 512 <= 1048576))
{
  if (in_namespace >= OIDC_PENDING_PER_NAMESPACE || total >= OIDC_PENDING_TOTAL) return false;
  if (used > OIDC_PENDING_NAMESPACE_BYTES - 512U) return false;
  uint64_t left = OIDC_PENDING_NAMESPACE_BYTES - 512U - used;
  if (request > left) return false;
  return authority <= left - request;
}

/* Tokens are valid from the instant of issue up to but excluding expiry, only in their namespace and under the issuing authority. */
static inline bool femu_oidc_pending_admitted(bool same_namespace, uint8_t authority, uint8_t requested,
                                               int64_t issued, int64_t expires, int64_t now)
  _ensures(return == (same_namespace && authority == requested && issued <= now && now < expires))
{
  if (!same_namespace || authority != requested) return false;
  return issued <= now && now < expires;
}

/* A daemon operation needs no registry. A named operation must find the current serial before allocating a continuation. */
static inline bool femu_oidc_scope_known(bool daemon, bool registry, bool serial)
  _ensures(return == (daemon || (registry && serial)))
{
  if (daemon) return true;
  return registry && serial;
}

/* The serials are sorted by the service registry snapshot. Narrow the interval until it is empty or an equal serial is found. */
static inline bool femu_oidc_serial_listed(_array const uint64_t *entries, size_t count, uint64_t serial)
  _requires(count <= entries._length)
  _requires(_forall(size_t i, _forall(size_t j, (i < j && j < count) ==> entries[i] <= entries[j])))
  _ensures(return == _exists(size_t k, k < count && entries[k] == serial))
{
  size_t lo = 0U;
  size_t hi = count;
  while (lo < hi)
    _invariant(lo <= hi && hi <= count && count <= entries._length)
    _invariant(_forall(size_t k, k < lo ==> entries[k] < serial))
    _invariant(_forall(size_t k, (hi <= k && k < count) ==> entries[k] > serial))
    _decreases(hi - lo)
  {
    size_t mid = lo + (hi - lo) / 2U;
    _assert(lo <= mid && mid < hi);
    if (entries[mid] == serial) {
      _assert(_exists(size_t k, k < count && entries[k] == serial));
      return true;
    }
    if (entries[mid] < serial) {
      _assert(_forall(size_t k, k <= mid ==> entries[k] < serial));
      lo = mid + 1U;
    } else {
      _assert(_forall(size_t k, (mid <= k && k < count) ==> entries[k] > serial));
      hi = mid;
    }
  }
  return false;
}

#endif
