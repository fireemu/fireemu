#ifndef FEMU_SVC_HISTORY_H
#define FEMU_SVC_HISTORY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* A commit copies one root-to-leaf path and adds one slot, and each changed document copies its leaf. An older version
 * keeps the originals alive, so these charges bound a history of creations that retires no document bytes. */
#define FEMU_SVC_HISTORY_COMMIT_BYTES 1536U
#define FEMU_SVC_HISTORY_NODE_BYTES 512U
/* The bound on retired bytes when no budget is configured. It is the default of firestore.history.maxBytes. */
#define FEMU_SVC_HISTORY_DEFAULT_BYTES 1073741824ULL

static inline bool femu_svc_tx_live(uint32_t state)
  _ensures(return == (state == 1 || state == 2))
{
  return state == 1U || state == 2U;
}

/* Only the owner of an outstanding wait may cancel it. Zero denotes an unoccupied record. */
static inline bool femu_svc_wait_owned(uint64_t wait_owner, uint64_t owner)
  _ensures(return == (owner != 0 && wait_owner == owner))
{
  return owner != 0U && wait_owner == owner;
}

static inline bool femu_svc_tx_evict(uint32_t state, bool pinned, uint64_t owner, uint64_t database, int32_t order)
  _ensures(return == ((state == 1 || state == 2) && pinned && owner == database && order < 0))
{
  return femu_svc_tx_live(state) && pinned && owner == database && order < 0;
}

/* Zero denotes an allocation that cannot hold both names and the fixed prefix. */
static inline uint64_t femu_svc_timeline_bytes(uint64_t header, uint64_t project, uint64_t database, uint64_t limit)
  _requires(header > 0)
  _ensures((_specint)return == ((_specint)header + project + database <= limit ? (_specint)header + project + database : 0))
{
  if (header > limit || project > limit - header || database > limit - header - project) return 0U;
  return header + project + database;
}

/* Count is the invalid index. Age zero is the newest entry. */
static inline size_t femu_svc_history_index(size_t count, size_t age)
  _ensures(return <= count && (return == count) == (age >= count))
  _ensures(age < count ==> (_specint)return + age + 1 == count)
{
  return age < count ? count - 1U - age : count;
}

static inline size_t femu_svc_history_drop(size_t count, size_t keep)
  _ensures(return == (keep < count ? count - keep : 0))
  _ensures(keep < count ==> (_specint)return + keep == count)
{
  return keep < count ? count - keep : 0U;
}

static inline size_t femu_svc_history_slot(size_t head, size_t offset, size_t cap)
  _requires(head < cap && offset < cap)
  _ensures(return < cap)
  _ensures((_specint)return == ((_specint)head + offset < cap ? (_specint)head + offset : (_specint)head + offset - cap))
{
  return offset < cap - head ? head + offset : offset - (cap - head);
}

/* A snapshot is obsolete once its successor covers the inclusive lower bound. */
static inline bool femu_svc_history_expired(size_t count, int32_t successor_order)
  _ensures(return == (count > 1 && successor_order <= 0))
{
  return count > 1U && successor_order <= 0;
}

/* Each inspected snapshot can contribute at most one distinct version. */
static inline bool femu_svc_history_scan(uint64_t count, uint64_t limit)
  _ensures(return == (limit != 0 && count >= limit))
  _ensures(!return && limit != 0 ==> count < limit)
{
  return limit != 0U && count >= limit;
}

/* Zero indicates that no larger allocation is representable. */
static inline uint64_t femu_svc_history_capacity(uint64_t cap, uint64_t max)
  _ensures(return <= max && (return == 0 || cap < return))
  _ensures((_specint)return == (cap >= max ? 0 : cap == 0 ?
           (max < 16 ? (_specint)max : 16) : (_specint)cap * 2 > max ? (_specint)max : (_specint)cap * 2))
{
  if (cap >= max) return 0U;
  if (cap == 0U) return max < 16U ? max : 16U;
  if (cap > max / 2U) return max;
  return cap * 2U;
}

/* Overflow saturates the byte counter and stops traversal even with an unlimited budget. */
static inline bool femu_svc_charge_live(uint64_t total, uint64_t key, uint64_t value, uint64_t limit, _out uint64_t *next)
  _ensures(return == ((_specint)total + key + value <= limit))
  _ensures((_specint)*next == ((_specint)total + key + value > 18446744073709551615 ?
                                18446744073709551615 : (_specint)total + key + value))
{
  *next = 18446744073709551615ULL;
  if (key > 18446744073709551615ULL - total || value > 18446744073709551615ULL - total - key) return false;
  *next = total + key + value;
  return *next <= limit;
}

static inline size_t femu_svc_namespace_prefix(int32_t written)
  _ensures((_specint)return == (0 < written && written < 512 ? (_specint)written : 0))
{
  if (written <= 0 || written >= 512) return 0U;
  return (size_t)written;
}

static inline bool femu_svc_live_fits(uint64_t budget, uint64_t live)
  _ensures(return == (budget == 0 || live <= budget))
{
  return budget == 0U || live <= budget;
}

/* 0 skips a duplicate version, 1 stops at the retention floor and 2 admits the next version. */
static inline uint32_t femu_svc_version_action(bool present, bool exists, bool equal, uint64_t count, uint64_t versions)
  _ensures(return == ((exists == present && (!exists || equal)) ? 0 : count == versions ? 1 : 2))
{
  if (exists == present && (!exists || equal)) return 0U;
  return count == versions ? 1U : 2U;
}

static inline size_t femu_svc_version_floor(size_t keep, size_t floor, bool present, uint64_t count, uint64_t limit)
  _ensures(return == (present && count == limit && floor < keep ? floor : keep))
{
  return present && count == limit && floor < keep ? floor : keep;
}

static inline uint64_t femu_svc_remaining_bytes(uint64_t budget, uint64_t live)
  _ensures((_specint)return == (budget > live ? (_specint)budget - live : 0))
{
  return budget > live ? budget - live : 0U;
}

static inline size_t femu_svc_clone_slots(bool retain, bool allocated, size_t count)
  _ensures(return == (retain && allocated && count != 0 ? (count < 16 ? 16 : count) : 0))
{
  if (!retain || !allocated || count == 0U) return 0U;
  return count < 16U ? 16U : count;
}

/* A named snapshot includes only committed roots. A full clone retains history as well. */
static inline uint32_t femu_svc_history_copy(bool in_scope, bool retain, bool committed)
  _ensures(return == (!in_scope ? 0 : retain ? 2 : committed ? 1 : 0))
{
  if (!in_scope || (!retain && !committed)) return 0U;
  return retain ? 2U : 1U;
}

static inline size_t femu_svc_view_start(size_t count)
  _ensures(return == (count > 16 ? count - 16 : 0))
  _ensures(return <= count && count - return <= 16)
{
  return count > 16U ? count - 16U : 0U;
}

/* 0 discards the timeline, 1 preserves only its commit time, 2 reseeds the allocated history. */
static inline uint32_t femu_svc_reset_mode(bool keep, bool committed, bool history)
  _ensures(return == (!keep || !committed ? 0 : history ? 2 : 1))
{
  if (!keep || !committed) return 0U;
  return history ? 2U : 1U;
}

static inline uint32_t femu_svc_align_micros(uint32_t nanos)
  _ensures((_specint)return == (_specint)nanos / 1000 * 1000)
  _ensures(return <= nanos && nanos - return < 1000)
{
  return nanos - nanos % 1000U;
}

static inline bool femu_svc_bump_clock(bool has_commit, int32_t order)
  _ensures(return == (has_commit && order <= 0))
{
  return has_commit && order <= 0;
}

#endif
