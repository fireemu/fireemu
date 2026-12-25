#ifndef FEMU_PS_DELIVERY_RULES_H
#define FEMU_PS_DELIVERY_RULES_H
/* The decisions of a subscription's delivery log, proved with C-with-PAL (scripts/verify-pal.sh): probe steps of the
 * ack-id index and the key sets, capacities, which entries a pull selects, forwards or skips, when the shared lease
 * deadline holds, and the retention checks of enqueue and seek. femu_ps_delivery.c walks the entries (structs holding
 * pointers) and calls these for every choice. Entry states: 0 available, 1 outstanding, 2 acknowledged, 3 forward
 * pending. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* --- Open addressing over a power-of-two table --- */

/* The home slot of a hash in a table whose capacity is a power of two, `mask + 1`: its low bits, never past the mask.
 * (A mask rather than `hash % cap`: the division made pull and acknowledge 5% slower.) */
static inline uint64_t femu_ps_home_slot(uint64_t hash, uint64_t mask)
  _ensures(return == (hash & mask))
  _ensures(return <= mask)
{
  _ghost_stmt(FStar.UInt.logand_le #64 (UInt64.v $(hash)) (UInt64.v $(mask)));
  return hash & mask;
}

/* The slot after `slot`, wrapping at `cap` (a power of two: `(slot + 1) & (cap - 1)`). */
static inline uint64_t femu_ps_next_slot(uint64_t slot, uint64_t cap)
  _requires(slot < cap)
  _ensures(return == (slot + 1 == cap ? 0 : slot + 1))
{
  return slot + 1U == cap ? 0U : slot + 1U;
}

/* While closing the hole left by a removal, the entry at `next` whose home is `home` stays where it is when its home
 * lies cyclically after the hole and at or before `next`. */
static inline bool femu_ps_probe_stays(uint64_t hole, uint64_t next, uint64_t home)
  _ensures(return == (hole <= next ? (home > hole && home <= next) : (home > hole || home <= next)))
{
  if (hole <= next) return home > hole && home <= next;
  return home > hole || home <= next;
}

/* A key set's capacity for `keys` keys: the smallest power of two of at least 8 above twice the keys. */
#define FEMU_PS_POW2_8_TO_256K(c) ((c) == 8 || (c) == 16 || (c) == 32 || (c) == 64 || (c) == 128 || (c) == 256 || \
  (c) == 512 || (c) == 1024 || (c) == 2048 || (c) == 4096 || (c) == 8192 || (c) == 16384 || (c) == 32768 || \
  (c) == 65536 || (c) == 131072 || (c) == 262144)
static inline uint64_t femu_ps_key_set_capacity(uint64_t keys)
  _requires(keys <= 100000)
  _ensures(FEMU_PS_POW2_8_TO_256K(return) && return > 2 * keys && (return == 8 || return <= 4 * keys))
{
  uint64_t cap = 8U;
  while (cap < keys * 2U + 1U)
    _invariant(keys <= 100000 && FEMU_PS_POW2_8_TO_256K(cap) && (cap == 8 || cap <= 4 * keys))
  {
    cap = cap * 2U;
  }
  return cap;
}

/* An ack id fits the index key when it is no longer than the ids the broker issues (20 bytes). */
static inline bool femu_ps_ack_id_fits(uint64_t len)
  _ensures(return == (len <= 20))
{
  return len <= 20U;
}

/* The length of an ack id the caller wrote, at most 20 bytes. */
static inline uint64_t femu_ps_ack_len_clamp(uint64_t len)
  _ensures(return == (len <= 20 ? len : 20))
{
  return len <= 20U ? len : 20U;
}

/* The leases the index is sized for: at most the 100000 entries a subscription retains. */
static inline uint32_t femu_ps_lease_bound(uint64_t leases)
  _ensures(return == (leases <= 100000 ? leases : 100000))
{
  return leases <= 100000U ? (uint32_t)leases : 100000U;
}

/* The index can hold a lease: some lease is outstanding and the table exists. */
static inline bool femu_ps_index_searchable(uint64_t outstanding, uint32_t cap)
  _ensures(return == (outstanding != 0 && cap != 0))
{
  return outstanding != 0U && cap != 0U;
}

/* --- Entry storage --- */

/* Room for `extra` more entries: they fit in the spare capacity. */
static inline bool femu_ps_entries_fit(uint64_t count, uint64_t cap, uint64_t extra)
  _requires(count <= cap)
  _ensures(return == (extra <= cap - count))
{
  return extra <= cap - count;
}

/* `count + extra` entries can be counted in bytes: at most `max_entries`. */
static inline bool femu_ps_entries_countable(uint64_t count, uint64_t extra, uint64_t max_entries)
  _ensures(return == ((_specint)count + extra <= max_entries))
{
  return count <= max_entries && extra <= max_entries - count;
}

/* One doubling step of the entry capacity: twice, or straight to `wanted` once twice would pass `half_limit * 2`. */
static inline uint64_t femu_ps_entries_step(uint64_t cap, uint64_t wanted, uint64_t half_limit)
  _requires(half_limit <= 9223372036854775807ULL)
  _ensures(return == (cap > half_limit ? wanted : 2 * cap))
{
  return cap > half_limit ? wanted : cap * 2U;
}

/* --- Enqueue and seek --- */

#define FEMU_PS_ROOM_FITS 0U
#define FEMU_PS_ROOM_RECLAIM 1U
#define FEMU_PS_ROOM_REFUSE 2U

/* Room for more messages: they fit as is; or once the acknowledged entries are reclaimed; or not at all. */
static inline uint32_t femu_ps_room(bool fits_all, bool fits_live)
  _ensures(return == (fits_all ? 0 : (fits_live ? 1 : 2)))
{
  if (fits_all) return FEMU_PS_ROOM_FITS;
  return fits_live ? FEMU_PS_ROOM_RECLAIM : FEMU_PS_ROOM_REFUSE;
}

#define FEMU_PS_ENQUEUE_OK 0U
#define FEMU_PS_ENQUEUE_COUNT 1U
#define FEMU_PS_ENQUEUE_BYTES 2U

/* Enqueue after any reclaim: at most 100000 entries, then the retention bounds. */
static inline uint32_t femu_ps_enqueue_check(uint64_t count, bool fits)
  _ensures(return == (count >= 100000 ? 1 : (fits ? 0 : 2)))
{
  if (count >= 100000U) return FEMU_PS_ENQUEUE_COUNT;
  return fits ? FEMU_PS_ENQUEUE_OK : FEMU_PS_ENQUEUE_BYTES;
}

/* Enqueue reclaims acknowledged entries first when the message does not fit and there are some. */
static inline bool femu_ps_enqueue_reclaims(bool fits, bool has_acked)
  _ensures(return == (!fits && has_acked))
{
  return !fits && has_acked;
}

/* A seek inserts the restored messages before the first entry that is not in the snapshot and was published at or
 * after it. */
static inline bool femu_ps_seek_after(bool retained, int64_t publish, int64_t created)
  _ensures(return == (!retained && publish >= created))
{
  return !retained && publish >= created;
}

/* After a seek, an entry is delivered again when the snapshot held it unacknowledged or it came after the snapshot. */
static inline bool femu_ps_seek_replays(bool unacked, bool retained, int64_t publish, int64_t created)
  _ensures(return == (unacked || (!retained && publish >= created)))
{
  return unacked || (!retained && publish >= created);
}

/* Seek to a time acknowledges what was published before it. */
static inline bool femu_ps_before_time(int64_t publish, int64_t time)
  _ensures(return == (publish < time))
{
  return publish < time;
}

/* --- Entry predicates --- */

/* An entry keeps a stamp: available or outstanding. */
static inline bool femu_ps_entry_stamped(uint8_t state)
  _ensures(return == (state == 0 || state == 1))
{
  return state == 0U || state == 1U;
}

/* An entry has delivery work: outstanding, or available and due. */
static inline bool femu_ps_entry_pending(uint8_t state, bool due)
  _ensures(return == (state == 1 || (state == 0 && due)))
{
  return state == 1U || (state == 0U && due);
}

/* A stamped entry whose clock is not the lease clock is converted. */
static inline bool femu_ps_entry_converts(uint8_t state, uint8_t clock, uint8_t lease_clock)
  _ensures(return == ((state == 0 || state == 1) && clock != lease_clock))
{
  return (state == 0U || state == 1U) && clock != lease_clock;
}

/* An available entry whose retention lapsed is dropped, unless a snapshot seek restored it. */
static inline bool femu_ps_retention_drops(bool exempt, uint8_t state, bool lapsed)
  _ensures(return == (!exempt && state == 0 && lapsed))
{
  return !exempt && state == 0U && lapsed;
}

/* An entry not yet acknowledged. */
static inline bool femu_ps_entry_unacked(uint8_t state)
  _ensures(return == (state != 2))
{
  return state != 2U;
}

/* An entry leased to a subscriber. */
static inline bool femu_ps_entry_outstanding(uint8_t state)
  _ensures(return == (state == 1))
{
  return state == 1U;
}

/* An unacknowledged entry carrying the same ordering key. */
static inline bool femu_ps_same_key_unacked(uint8_t state, bool same)
  _ensures(return == (state != 2 && same))
{
  return state != 2U && same;
}

/* A forward-pending entry for the message in question. */
static inline bool femu_ps_forward_of(uint8_t state, bool same)
  _ensures(return == (state == 3 && same))
{
  return state == 3U && same;
}

/* The ordering key of an entry decides delivery order: the subscription is ordered and the key is not empty. */
static inline bool femu_ps_keyed(bool ordered, uint64_t key_len)
  _ensures(return == (ordered && key_len != 0))
{
  return ordered && key_len != 0U;
}

/* The next delivery attempt, saturating at 2^32 - 1. */
static inline uint32_t femu_ps_attempt_next(uint32_t attempt)
  _ensures(attempt < 4294967295U ==> return == attempt + 1)
  _ensures(attempt == 4294967295U ==> return == attempt)
{
  return attempt < 4294967295U ? attempt + 1U : attempt;
}

/* --- Leases sharing a deadline --- */

/* Every unacknowledged entry is an outstanding lease and they share one deadline. */
static inline bool femu_ps_all_leased(uint64_t outstanding, uint64_t count, uint64_t first_unacked, bool has_uniform)
  _requires(first_unacked <= count)
  _ensures(return == (outstanding != 0 && outstanding == count - first_unacked && has_uniform))
{
  return outstanding != 0U && outstanding == count - first_unacked && has_uniform;
}

/* Some lease may have lapsed: there is one, and no shared deadline still ahead. */
static inline bool femu_ps_leases_may_lapse(uint64_t outstanding, bool has_uniform, bool uniform_due)
  _ensures(return == (outstanding != 0 && (!has_uniform || uniform_due)))
{
  return outstanding != 0U && (!has_uniform || uniform_due);
}

#define FEMU_PS_UNIFORM_KEEP 0U
#define FEMU_PS_UNIFORM_SET 1U
#define FEMU_PS_UNIFORM_CLEAR 2U

/* After leases get a deadline: nothing changes without one; it becomes the shared one when they are the only leases;
 * otherwise sharing ends unless it is the same as the shared deadline. */
static inline uint32_t femu_ps_uniform_next(bool changed, bool alone, bool has_uniform, bool same)
  _ensures(return == (!changed ? 0 : (alone ? 1 : ((!has_uniform || !same) ? 2 : 0))))
{
  if (!changed) return FEMU_PS_UNIFORM_KEEP;
  if (alone) return FEMU_PS_UNIFORM_SET;
  return !has_uniform || !same ? FEMU_PS_UNIFORM_CLEAR : FEMU_PS_UNIFORM_KEEP;
}

/* --- Pull --- */

/* Forwarding transfers whose authority was revoked go back to delivery. */
static inline bool femu_ps_pull_revokes(bool authorized, bool may_have_pending)
  _ensures(return == (!authorized && may_have_pending))
{
  return !authorized && may_have_pending;
}

/* A pull returns nothing when it asks for nothing or nothing is unacknowledged. */
static inline bool femu_ps_pull_empty(uint64_t max, uint64_t live)
  _ensures(return == (max == 0 || live == 0))
{
  return max == 0U || live == 0U;
}

/* Dead lettering applies to a pull: the subscription has a policy and forwarding is authorized. */
static inline bool femu_ps_pull_has_limit(bool has_policy, bool authorized)
  _ensures(return == (has_policy && authorized))
{
  return has_policy && authorized;
}

/* An unkeyed entry a strict pull would deliver: no key, deliverable, and attempts left. */
static inline bool femu_ps_unkeyed_ready(uint64_t key_len, bool deliverable, bool exhausted)
  _ensures(return == (key_len == 0 && deliverable && !exhausted))
{
  return key_len == 0U && deliverable && !exhausted;
}

/* What a pull does with an entry: bit 1 marks its key blocked, bit 2 marks its key emitted, bit 4 forwards it to the
 * dead-letter topic, bit 8 delivers it; 0 skips it. Acknowledged entries, keyed ones in an unkeyed-only pull and those
 * of a blocked key are skipped; an undeliverable keyed entry blocks its key; an exhausted entry is forwarded (keyed: it
 * blocks its key and is skipped when the key already emitted); otherwise it is delivered and, keyed, emits its key and
 * blocks it for push or redelivery. */
#define FEMU_PS_PULL_BLOCK 1U
#define FEMU_PS_PULL_EMIT 2U
#define FEMU_PS_PULL_FORWARD 4U
#define FEMU_PS_PULL_SELECT 8U
static inline uint32_t femu_ps_pull_action(bool acked, bool unkeyed_only, uint64_t key_len, bool keyed, bool blocked,
                                           bool deliverable, bool exhausted, bool emitted, bool push, uint32_t attempt)
  _ensures(return == ((acked || (unkeyed_only && key_len != 0) || (keyed && blocked)) ? 0 :
                      (!deliverable ? (keyed ? 1 : 0) :
                       (exhausted ? (keyed ? (emitted ? 1 : 5) : 4) :
                        (keyed ? ((push || attempt > 0) ? 11 : 10) : 8)))))
{
  if (acked || (unkeyed_only && key_len != 0U) || (keyed && blocked)) return 0U;
  if (!deliverable) return keyed ? FEMU_PS_PULL_BLOCK : 0U;
  if (exhausted) {
    if (!keyed) return FEMU_PS_PULL_FORWARD;
    return emitted ? FEMU_PS_PULL_BLOCK : FEMU_PS_PULL_BLOCK + FEMU_PS_PULL_FORWARD;
  }
  if (!keyed) return FEMU_PS_PULL_SELECT;
  return push || attempt > 0U ? FEMU_PS_PULL_SELECT + FEMU_PS_PULL_EMIT + FEMU_PS_PULL_BLOCK
                              : FEMU_PS_PULL_SELECT + FEMU_PS_PULL_EMIT;
}

/* A modified ack deadline of 0 seconds ends the lease. */
static inline bool femu_ps_deadline_ends_lease(uint32_t seconds)
  _ensures(return == (seconds == 0))
{
  return seconds == 0U;
}

#endif
