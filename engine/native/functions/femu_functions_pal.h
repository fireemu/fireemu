#ifndef FEMU_FUNCTIONS_PAL_H
#define FEMU_FUNCTIONS_PAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

static inline bool femu_python_clock_supported(bool virtual_date, bool virtual_timers, bool version_one, bool date, bool timers)
  _ensures((virtual_date || virtual_timers) ==> return == (version_one && date && (!virtual_timers || timers)))
  _ensures((!virtual_date && !virtual_timers) ==> return)
{
  return (!virtual_date && !virtual_timers) || (version_one && date && (!virtual_timers || timers));
}

static inline bool femu_fn_choose_python(bool declared, bool python, bool package, bool requirements)
  _ensures(declared ==> return == python)
  _ensures(!declared ==> return == (!package && requirements))
{
  return declared ? python : !package && requirements;
}

/* --- C-with-PAL Verified Cloud Functions & Event Outbox Kernels (Milestone 7) --- */

/* Shared queue limits. Only worker Firestore writes can use the reserve. */
#ifndef FEMU_FN_MAX_ACTIVE_RECORDS
#define FEMU_FN_MAX_ACTIVE_RECORDS 65536U
#endif
#ifndef FEMU_FN_MAX_ACTIVE_BYTES
#define FEMU_FN_MAX_ACTIVE_BYTES 268435456ULL
#endif

#define FEMU_FN_MAX_CONFIGURED_RECORDS 262144U
#define FEMU_FN_RESERVE_RECORDS 4096U
#define FEMU_FN_RESERVE_BYTES 16777216ULL
#define FEMU_FN_HARD_RECORDS (FEMU_FN_MAX_CONFIGURED_RECORDS + FEMU_FN_RESERVE_RECORDS)

static inline uint64_t femu_fn_remote_metadata(uint32_t name, uint32_t type, uint32_t project)
  _ensures(return == (uint64_t)name + (uint64_t)type + (uint64_t)project + 9)
{
  return (uint64_t)name + (uint64_t)type + (uint64_t)project + 9ULL;
}

/* A second-generation envelope adds the data member to the supplied context. */
static inline size_t femu_fn_remote_fields(bool object, size_t members)
  _ensures(return <= 7)
  _ensures(object && members <= 6 ==> return == members + 1)
  _ensures(!object || members > 6 ==> return == 0)
{
  if (!object || members > 6U) return 0U;
  return members + 1U;
}

static inline bool femu_fn_remote_ready(bool first, bool second, bool v1, bool v2)
  _ensures(return == ((!first || v1) && (!second || v2)))
{
  return (!first || v1) && (!second || v2);
}

static inline bool femu_fn_timer_budget(int64_t budget)
  _ensures(return == (budget >= 1 && budget <= 10000))
{
  return budget > 0 && budget < 10001;
}

static inline bool femu_fn_timer_success(bool oom, bool empty, bool failed)
  _ensures(return == (!oom && !empty && !failed))
{
  return !(oom || empty || failed);
}

static inline bool femu_fn_unserved_refused(bool report, bool unsupported)
  _ensures(return == (!report && !unsupported))
{
  return !(report || unsupported);
}

static inline uint64_t femu_fn_task_retry_gap(bool production, uint32_t gap, uint64_t declared)
  _ensures(return >= declared)
  _ensures(!production || gap < 12 ==> return == declared)
  _ensures(production && gap >= 12 && gap < 15 ==> return == (declared < 4000 ? 4000 : declared))
  _ensures(production && gap >= 15 && gap < 17 ==> return == (declared < 8000 ? 8000 : declared))
  _ensures(production && gap >= 17 ==> return == (declared < 10000 ? 10000 : declared))
{
  if (!production || gap < 12U) return declared;
  uint64_t floor_ms = gap < 15U ? 4000U : gap < 17U ? 8000U : 10000U;
  return declared < floor_ms ? floor_ms : declared;
}

static inline uint32_t femu_fn_task_attempts(bool production, bool specified, uint32_t parsed)
  _ensures(specified ==> return == parsed)
  _ensures(!specified && production ==> return == 100)
  _ensures(!specified && !production ==> return == 3)
{
  if (specified) return parsed;
  return production ? 100U : 3U;
}

static inline uint32_t femu_fn_outbox_event_count(uint32_t active_count, uint32_t tasks_in_flight)
  _requires(active_count <= FEMU_FN_HARD_RECORDS && tasks_in_flight <= active_count)
  _ensures(return <= FEMU_FN_HARD_RECORDS && return + tasks_in_flight == active_count)
{
  return active_count - tasks_in_flight;
}

static inline bool femu_fn_outbox_can_admit(uint32_t active_records,
                                            uint32_t add_records,
                                            uint64_t active_bytes,
                                            uint64_t add_bytes, uint32_t configured, bool worker)
  _ensures(return == ((_specint)active_records + add_records <=
                      ((configured == 0 || configured > 262144) ? FEMU_FN_MAX_ACTIVE_RECORDS : configured) +
                      (worker ? 4096 : 0) &&
                      (_specint)active_bytes + add_bytes <= FEMU_FN_MAX_ACTIVE_BYTES + (worker ? 16777216 : 0)))
{
  uint32_t records = configured == 0U || configured > FEMU_FN_MAX_CONFIGURED_RECORDS ? FEMU_FN_MAX_ACTIVE_RECORDS : configured;
  uint64_t bytes = FEMU_FN_MAX_ACTIVE_BYTES;
  if (worker) {
    records += FEMU_FN_RESERVE_RECORDS;
    bytes += FEMU_FN_RESERVE_BYTES;
  }
  return active_records <= records && add_records <= records - active_records &&
         active_bytes <= bytes && add_bytes <= bytes - active_bytes;
}

/* A retried task may be pending again, but it already owns its dispatch slot. */
static inline bool femu_fn_task_can_release(bool task, bool pending, uint32_t attempt, bool released,
                                             uint32_t queue, uint32_t selected)
  _ensures(return == (task && pending && attempt == 0U && !released && queue == selected))
{
  return task && pending && attempt == 0U && !released && queue == selected;
}

static inline bool femu_fn_task_waits_for_schedule(uint32_t attempt, bool released, bool future)
  _ensures(return == (attempt == 0U && !released && future))
{
  return attempt == 0U && !released && future;
}

/* The Hub switch suppresses source events. Task submissions and schedule runs are independent. */
static inline bool femu_fn_trigger_enabled(bool background, bool task, bool schedule)
  _ensures(return == (background || task || schedule))
{
  return background || task || schedule;
}

static inline bool femu_fn_filter_future_tasks(bool scope_all, uint32_t candidates)
  _ensures(return == (!scope_all && candidates != 0U))
{
  return !scope_all && candidates != 0U;
}

static inline bool femu_fn_task_retry_deferred(bool task, uint64_t now_ms, uint64_t due_ms)
  _ensures(return == (task && now_ms < due_ms))
{
  return task && now_ms < due_ms;
}

/* The ordinary outbox gets first use of a free worker. Retrying tasks already own their queue slots. */
static inline bool femu_fn_dispatch_turn(bool ordinary, bool task, uint32_t attempt, uint32_t queue, uint32_t preferred)
  _ensures(return == ((ordinary && !task) || (!ordinary && task && (attempt != 0U || queue == preferred))))
{
  if (!task) return ordinary;
  return !ordinary && (attempt != 0U || queue == preferred);
}

/* 2. Firestore Trigger Document Pattern Arity (`fireemu_core_functions::pattern::PathPattern::is_document_pattern`):
 *    Addresses documents (not a collection) iff `seg_count >= 1` and either the pattern ends with a
 *    multi-segment wildcard (`**` or `{name=**}`) or `seg_count` is even (`seg_count % 2 == 0`). */
static inline bool femu_fn_is_doc_pattern_arity(uint32_t seg_count, bool ends_with_multi)
  _ensures(return == (seg_count >= 1U && (ends_with_multi || (seg_count % 2U) == 0U)))
{
  if (seg_count == 0U) {
    return false;
  }
  if (ends_with_multi) {
    return true;
  }
  return (seg_count % 2U) == 0U;
}

/* 3. Dotenv User Environment Key Shape (`fireemu_core_functions::env::validate_key`, `env.rs:82-96`):
 *    Must be non-empty, start with `[A-Z_]`, and contain only `[A-Z0-9_]`. */
static inline bool femu_fn_dotenv_user_key_shaped(_array const uint8_t *key, uint32_t len)
  _requires(key._length == len)
  _ensures(len == 0U ==> return == false)
  _ensures((len > 0U && return) ==>
             ((key[0U] == 95U || (key[0U] >= 65U && key[0U] <= 90U))))
  _ensures((len > 0U && !(key[0U] == 95U || (key[0U] >= 65U && key[0U] <= 90U))) ==>
             return == false)
{
  if (len == 0U) {
    return false;
  }
  uint8_t c0 = key[0U];
  if (!(c0 == 95U || (c0 >= 65U && c0 <= 90U))) {
    return false;
  }
  bool ok = true;
  uint32_t i = 1U;
  while (i < len)
    _invariant(i >= 1U && i <= len && key._length == len)
  {
    uint8_t c = key[i];
    bool valid_ch = (c == 95U) || (c >= 65U && c <= 90U) || (c >= 48U && c <= 57U);
    if (!valid_ch) {
      ok = false;
    }
    i = i + 1U;
  }
  return ok;
}

/* Width of a leading UTF-8 White_Space scalar. Missing lookahead bytes are zero. */
static inline uint8_t femu_fn_dotenv_space_width(uint8_t a, uint8_t b, uint8_t c)
  _ensures(return <= 3U)
  _ensures((return >= 2U) ==> b >= 128U)
  _ensures((return == 3U) ==> c >= 128U)
{
  if (a == 32U || (a >= 9U && a <= 13U)) return 1U;
  if (a == 194U && (b == 133U || b == 160U)) return 2U;
  if (a == 225U && b == 154U && c == 128U) return 3U;
  if (a == 226U && b == 128U &&
      ((c >= 128U && c <= 138U) || c == 168U || c == 169U || c == 175U)) return 3U;
  if (a == 226U && b == 129U && c == 159U) return 3U;
  if (a == 227U && b == 128U && c == 128U) return 3U;
  return 0U;
}

/* 4. Identity Platform Blocking Auth Custom/Session Claims Payload Limit (`claimsMaxPayloadSize = 1000`): */
static inline bool femu_fn_blocking_claims_size_ok(uint64_t json_len)
  _ensures(return == (json_len <= 1000ULL))
{
  return json_len <= 1000ULL;
}

/* 5. Bounded Ring-Buffer Slot Index (`history` 1000, `dead_letters` 500, `logs` 1000): */
static inline uint32_t femu_fn_ring_slot_index(uint32_t head, uint32_t offset, uint32_t cap)
  _requires(cap >= 1U && cap <= 1048576U && head < cap && offset < cap)
  _ensures(return < cap)
  _ensures(return == (head + offset >= cap ? (head + offset) - cap : head + offset))
{
  uint32_t sum = head + offset;
  if (sum >= cap) {
    return sum - cap;
  }
  return sum;
}

#endif
