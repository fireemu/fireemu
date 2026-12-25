#ifndef FEMU_FN_CORE_STATS_H
#define FEMU_FN_CORE_STATS_H

#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

/* The low 64 bits of a 128-bit total plus `n`; `*out_high` is its high 64 bits. */
static inline uint64_t femu_fn_wide_add(uint64_t high, uint64_t low, uint64_t n, _out uint64_t *out_high)
  _requires(high < 18446744073709551615ULL)
  _ensures((_specint)*out_high * 18446744073709551616 + return == (_specint)high * 18446744073709551616 + low + n)
{
  uint64_t room = 18446744073709551615ULL - low;
  if (n <= room) {
    *out_high = high;
    return low + n;
  }
  *out_high = high + 1U;
  return n - room - 1U;
}

/* The low 64 bits of a 128-bit total minus `n`, which it holds; `*out_high` is its high 64 bits. */
static inline uint64_t femu_fn_wide_sub(uint64_t high, uint64_t low, uint64_t n, _out uint64_t *out_high)
  _requires(high > 0 || low >= n)
  _ensures((_specint)*out_high * 18446744073709551616 + return == (_specint)high * 18446744073709551616 + low - n)
{
  if (low >= n) {
    *out_high = high;
    return low - n;
  }
  *out_high = high - 1U;
  return 18446744073709551615ULL - (n - low) + 1U;
}

/* Evicting a bucket changes the ring and its exact total together. */
static inline void fn_task_stat_remove_oldest(uint32_t *head, uint32_t *count, uint32_t capacity,
                                               uint64_t *high, uint64_t *low, uint64_t removed)
  _requires(*head < capacity && *count > 0 && *count <= capacity)
  _requires(*high > 0 || *low >= removed)
  _ensures(*head < capacity && *head == (_old(*head) + 1 == capacity ? 0 : _old(*head) + 1))
  _ensures(*count < capacity && *count == _old(*count) - 1)
  _ensures((_specint)*high * 18446744073709551616 + *low + removed ==
           (_specint)_old(*high) * 18446744073709551616 + _old(*low))
{
  *low = femu_fn_wide_sub(*high, *low, removed, high);
  *head = *head + 1U == capacity ? 0U : *head + 1U;
  *count -= 1U;
}

/* Consecutive records at one instant contribute to the same bucket. Its count saturates, so a saturated bucket contributes nothing further to the total. */
static inline void femu_fn_stat_increment(uint64_t *bucket, uint64_t *high, uint64_t *low)
  _requires(*high < 18446744073709551615ULL)
  _ensures(*bucket == (_old(*bucket) == 18446744073709551615ULL ? _old(*bucket) : _old(*bucket) + 1))
  _ensures((_specint)*high * 18446744073709551616 + *low ==
           (_specint)_old(*high) * 18446744073709551616 + _old(*low) + (_old(*bucket) == 18446744073709551615ULL ? 0 : 1))
{
  if (*bucket == 18446744073709551615ULL) return;
  *bucket += 1U;
  *low = femu_fn_wide_add(*high, *low, 1U, high);
}

typedef struct {
  uint32_t pending;
  uint32_t retry_waiting;
  uint32_t tasks_in_flight;
} femu_fn_activity_t;

/* Active tasks count across attempts. Among events, a lease counts as pending and a retry is tracked separately. */
static inline femu_fn_activity_t femu_fn_tally_activity(femu_fn_activity_t totals, bool task, uint32_t state)
  _requires((_specint)totals.pending + totals.retry_waiting + totals.tasks_in_flight < 4294967295)
  _ensures(return.tasks_in_flight == totals.tasks_in_flight + (task ? 1 : 0))
  _ensures(return.pending == totals.pending + (!task && (state == 0 || state == 1) ? 1 : 0))
  _ensures(return.retry_waiting == totals.retry_waiting + (!task && state == 3 ? 1 : 0))
  _ensures((_specint)return.pending + return.retry_waiting + return.tasks_in_flight <=
           (_specint)totals.pending + totals.retry_waiting + totals.tasks_in_flight + 1)
{
  uint32_t pending = !task && state <= 1U ? 1U : 0U;
  uint32_t retry = !task && state == 3U ? 1U : 0U;
  uint32_t tasks = task ? 1U : 0U;
  return (femu_fn_activity_t){totals.pending + pending, totals.retry_waiting + retry, totals.tasks_in_flight + tasks};
}

#endif
