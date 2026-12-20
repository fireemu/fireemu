#ifndef FEMU_FN_RUNTIME_TASK_POLICY_H
#define FEMU_FN_RUNTIME_TASK_POLICY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* Because 2^64 is congruent to one modulo UINT64_MAX, the signed high word can be added directly. */
static inline uint64_t femu_fn_rt_task_residue(int64_t hi, uint64_t lo)
  _ensures(return < 18446744073709551615)
  _ensures((_specint)return == ((_specint)hi * 18446744073709551616 + (_specint)lo) % 18446744073709551615)
{
  if (hi >= 0) {
    uint64_t add = (uint64_t)hi;
    uint64_t room = UINT64_MAX - add;
    return lo >= room ? lo - room : lo + add;
  }
  uint64_t sub = (uint64_t)(-(hi + 1)) + 1U;
  return lo >= sub ? lo - sub : UINT64_MAX - (sub - lo);
}

/* Divide the elapsed nanoseconds in base 2^32. A high word at least 10^6 means the quotient has a 65th bit. */
static inline uint64_t femu_fn_rt_elapsed_ms(uint64_t hi, uint64_t lo)
  _ensures(hi >= 1000000 ==> return == 18446744073709551615)
  _ensures(hi < 1000000 ==> (_specint)return == ((_specint)hi * 18446744073709551616 + (_specint)lo) / 1000000)
{
  if (hi >= 1000000U) return UINT64_MAX;
  uint64_t upper = hi * 4294967296U + lo / 4294967296U;
  uint64_t lower = (upper % 1000000U) * 4294967296U + lo % 4294967296U;
  return (upper / 1000000U) * 4294967296U + lower / 1000000U;
}

/* 0 leaves the task unscheduled, 1 formats the current time, 2 uses the supplied instant, 3 and 4 try to rebase it against the wall or logical clock. Strict input is already parsed. */
static inline uint32_t femu_fn_rt_schedule_input(bool strict, bool tasks, bool date, bool caller_only, bool supplied,
                                                _out bool *parse)
  _ensures(*parse == (!strict && tasks && supplied))
  _ensures(return == ((!strict && !tasks) ? 0 : (!supplied ? 1 : (caller_only ? 2 : (tasks ? 3 : (date ? 4 : 2))))))
  _ensures((return != 0) == (strict || tasks))
{
  *parse = !strict && tasks && supplied;
  if (!strict && !tasks) return 0U;
  if (!supplied) return 1U;
  if (caller_only) return 2U;
  if (tasks) return 3U;
  return date ? 4U : 2U;
}

/* The strict body estimate includes three bytes per complete base64 quartet. Keep an over-limit sentinel while adding headers. */
static inline uint64_t femu_fn_rt_payload_charge(uint64_t prior, uint64_t key, uint64_t value)
  _ensures((_specint)prior + (_specint)key + (_specint)value <= 1048576 ==>
           (_specint)return == (_specint)prior + (_specint)key + (_specint)value)
  _ensures((_specint)prior + (_specint)key + (_specint)value > 1048576 ==> return == 1048577)
{
  if (prior > 1048576U || key > 1048576U - prior || value > 1048576U - prior - key) return 1048577U;
  return prior + key + value;
}

/* The outbox owns the metadata. Only the retained identity bytes need to be charged after insertion. */
static inline bool femu_fn_rt_task_storage(bool failed, bool stored_id, uint64_t metadata, uint64_t extended, uint64_t key,
                                           _out uint64_t *extra, _out uint64_t *total)
  _ensures(return == (!failed && (extended == 0 || stored_id) &&
                      (_specint)metadata + (_specint)extended + (_specint)key <= 18446744073709551615))
  _ensures(return ==> ((_specint)*extra == (_specint)extended + (_specint)key &&
                        (_specint)*total == (_specint)metadata + (_specint)*extra))
  _ensures(!return ==> (*extra == 0 && *total == 0))
{
  *extra = 0U;
  *total = 0U;
  if (failed || (extended != 0U && !stored_id)) return false;
  if (extended > UINT64_MAX - key || metadata > UINT64_MAX - key - extended) return false;
  *extra = extended + key;
  *total = metadata + *extra;
  return true;
}

/* Match the queue and region first. An emulator key takes priority over extended and inline strict IDs. */
static inline uint32_t femu_fn_rt_task_identity(bool same_queue, bool same_region, bool emulator, bool extended)
  _ensures(return == ((!same_queue || !same_region) ? 0 : (emulator ? 1 : (extended ? 2 : 3))))
{
  if (!same_queue || !same_region) return 0U;
  if (emulator) return 1U;
  return extended ? 2U : 3U;
}

/* The retained-name budget counts the queue and task name, excluding the emulator key separator. */
static inline bool femu_fn_rt_retired_charge(bool emulator, uint64_t key, uint64_t queue, uint64_t limit, _out uint64_t *bytes)
  _ensures(return == (emulator ? (key > 0 && (_specint)key - 1 <= (_specint)limit) :
                                ((_specint)key + (_specint)queue <= (_specint)limit)))
  _ensures(return ==> (*bytes <= limit && (_specint)*bytes == (emulator ? (_specint)key - 1 : (_specint)key + (_specint)queue)))
  _ensures(!return ==> *bytes == 0)
{
  *bytes = 0U;
  if (emulator) {
    if (key == 0U || key - 1U > limit) return false;
    *bytes = key - 1U;
    return true;
  }
  if (key > limit || queue > limit - key) return false;
  *bytes = key + queue;
  return true;
}

/* Decide whether to insert (0), keep (1), update the timestamp without moving the FIFO entry (2), or fail closed on malformed data (3). */
static inline uint32_t femu_fn_rt_retired_action(uint32_t mode, bool found, size_t previous, size_t expected)
  _ensures(return == (!found || mode == 1 ? 0 : (mode == 2 ? (previous == expected ? 2 : 3) : 1)))
{
  if (!found || mode == 1U) return 0U;
  if (mode != 2U) return 1U;
  return previous == expected ? 2U : 3U;
}

/* Popping the oldest name releases only its own charge and cannot remove a newer index entry for the same key. */
static inline bool femu_fn_rt_retired_pop(uint32_t count, uint64_t used, uint64_t bytes, bool indexed, uint64_t sequence,
                                          uint64_t current, _out bool *erase, _out uint64_t *remaining)
  _ensures(return == (count != 0 && bytes <= used))
  _ensures(*erase == (return && indexed && sequence == current))
  _ensures(*remaining == (return ? used - bytes : used))
{
  *erase = false;
  *remaining = used;
  if (count == 0U || bytes > used) return false;
  *erase = indexed && sequence == current;
  *remaining = used - bytes;
  return true;
}

/* One subscription contributes to exactly one counter, even when the row limit has already been reached. */
static inline size_t femu_fn_rt_push_total(uint32_t state, int64_t at, size_t count, size_t total,
                                           size_t *active, size_t *ready, size_t *deferred, int64_t *earliest)
  _requires(count <= total && (_specint)*active + (_specint)*ready + (_specint)*deferred == (_specint)count)
  _ensures(return == (count < total ? count + 1 : count) && return <= total)
  _ensures((_specint)*active + (_specint)*ready + (_specint)*deferred == (_specint)return)
  _ensures(*active == (count < total && state == 0 ? _old(*active) + 1 : _old(*active)))
  _ensures(*ready == (count < total && state == 1 ? _old(*ready) + 1 : _old(*ready)))
  _ensures(*deferred == (count < total && state >= 2 ? _old(*deferred) + 1 : _old(*deferred)))
  _ensures(*earliest == (count < total && state >= 2 && (_old(*deferred) == 0 || at < _old(*earliest)) ? at : _old(*earliest)))
{
  if (count == total) return count;
  if (state == 0U) {
    *active += 1U;
  } else if (state == 1U) {
    *ready += 1U;
  } else {
    if (*deferred == 0U || at < *earliest) *earliest = at;
    *deferred += 1U;
  }
  return count + 1U;
}

/* When a blocker is found before expiry, stop immediately. Timed-out requests still need every row for the error body. */
static inline bool femu_fn_rt_push_continue(bool blocked, bool expired, bool *idle)
  _ensures(return == (!blocked || expired))
  _ensures(*idle == (_old(*idle) && !blocked))
{
  if (!blocked) return true;
  *idle = false;
  return expired;
}

/* Only process broker diagnostics when an answer may be sent. Copy the project scope only for a suspended wait that owns one. */
static inline uint32_t femu_fn_rt_wait_action(bool idle, bool expired, size_t projects)
  _ensures(return == (idle || expired ? 0 : (projects == 0 ? 1 : 2)))
{
  if (idle || expired) return 0U;
  return projects == 0U ? 1U : 2U;
}

/* 0 has no status, 1 carries a missing-runtime note, 2 a complete status object, and 3 the fields of a timeout status. */
static inline uint32_t femu_fn_rt_wait_view(bool idle, bool compact, bool named, bool present, _out bool *tasks)
  _ensures(*tasks == (!named && present))
  _ensures(return == (idle ? (!*tasks ? 1 : (compact ? 0 : 2)) : (*tasks ? 3 : 0)))
{
  *tasks = !named && present;
  if (!idle) return *tasks ? 3U : 0U;
  if (!*tasks) return 1U;
  return compact ? 0U : 2U;
}

/* A future retry and an explicit schedule count as deferred work. Rate-limited tasks are still runnable in the narrow scope. */
static inline bool femu_fn_rt_task_deferred(uint32_t reason, bool pending, bool all, _out bool *excluded)
  _ensures(return == (reason == 3 || (reason == 2 && pending)))
  _ensures(*excluded == (!all && return))
{
  bool future = reason == 3U || (reason == 2U && pending);
  *excluded = !all && future;
  return future;
}

#endif
