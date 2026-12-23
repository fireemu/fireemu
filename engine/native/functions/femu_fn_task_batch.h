#ifndef FEMU_FN_TASK_BATCH_H
#define FEMU_FN_TASK_BATCH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

#define FEMU_FN_QUEUE_BYTE(c) \
  (((c) >= 48 && (c) <= 57) || ((c) >= 65 && (c) <= 90) || ((c) >= 97 && (c) <= 122) || (c) == 45)
#define FEMU_FN_HEX_BYTE(c) (((c) >= 48 && (c) <= 57) || ((c) >= 65 && (c) <= 70) || ((c) >= 97 && (c) <= 102))
#define FEMU_FN_UUID_DASH(k) ((k) == 8 || (k) == 13 || (k) == 18 || (k) == 23)

/* `batch`, then `Create` or `Delete`. */
#define FEMU_FN_BATCH_CREATE(s) \
  ((s)[0] == 98 && (s)[1] == 97 && (s)[2] == 116 && (s)[3] == 99 && (s)[4] == 104 && (s)[5] == 67 && (s)[6] == 114 && \
   (s)[7] == 101 && (s)[8] == 97 && (s)[9] == 116 && (s)[10] == 101)
#define FEMU_FN_BATCH_DELETE(s) \
  ((s)[0] == 98 && (s)[1] == 97 && (s)[2] == 116 && (s)[3] == 99 && (s)[4] == 104 && (s)[5] == 68 && (s)[6] == 101 && \
   (s)[7] == 108 && (s)[8] == 101 && (s)[9] == 116 && (s)[10] == 101)

/* The custom method `s[0..len)` of a Tasks path as femu_fn_rt_tasks_path numbers it: 0 none, 2 `batchCreate`, 3
 * `batchDelete`, 1 any other. Where batches are not served, those two are any other method. */
static inline uint32_t femu_fn_task_method(_array const uint8_t *s, size_t len, bool batches)
  _requires(len <= s._length)
  _ensures(return == (len == 0 ? 0 : ((!batches || len != 11) ? 1 :
                      (FEMU_FN_BATCH_CREATE(s) ? 2 : (FEMU_FN_BATCH_DELETE(s) ? 3 : 1)))))
{
  if (len == 0U) return 0U;
  if (!batches || len != 11U) return 1U;
  if (FEMU_FN_BATCH_CREATE(s)) return 2U;
  return FEMU_FN_BATCH_DELETE(s) ? 3U : 1U;
}

/* Whether `s[0..len)` can name a Cloud Tasks queue: letters, digits and hyphens only. A function name also permits
 * underscores, so not every task queue function can be deployed. */
static inline bool femu_fn_task_queue_id(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == (len > 0 && _forall(size_t k, k < len ==> FEMU_FN_QUEUE_BYTE(s[k]))))
{
  if (len == 0U) return false;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length)
    _invariant(_forall(size_t k, k < i ==> FEMU_FN_QUEUE_BYTE(s[k])))
    _decreases(len - i)
  {
    uint8_t c = s[i];
    if (!FEMU_FN_QUEUE_BYTE(c)) return false;
    i++;
  }
  return true;
}

/* Whether `s[0..len)` is spelled like a UUID, the format of a batch request's `requestId`. */
static inline bool femu_fn_task_request_id(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == (len == 36 && _forall(size_t k, k < len ==>
                                           (FEMU_FN_UUID_DASH(k) ? s[k] == 45 : FEMU_FN_HEX_BYTE(s[k])))))
{
  if (len != 36U) return false;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len == 36 && len <= s._length)
    _invariant(_forall(size_t k, k < i ==> (FEMU_FN_UUID_DASH(k) ? s[k] == 45 : FEMU_FN_HEX_BYTE(s[k]))))
    _decreases(len - i)
  {
    uint8_t c = s[i];
    bool dash = FEMU_FN_UUID_DASH(i);
    if (dash && c != 45U) return false;
    if (!dash && !FEMU_FN_HEX_BYTE(c)) return false;
    i++;
  }
  return true;
}

/* The segment of `projects` in `projects/<p>/locations/<l>/operations/<id>`, counted from 1, or 0 when a path of
 * `segments` cannot be one. The API version may come first. An operation has no custom method, and only a profile with
 * batches has operations. */
static inline uint32_t femu_fn_task_operation_path(uint64_t segments, bool versioned, bool custom, bool batches)
  _ensures(return == ((!batches || custom) ? 0 : ((versioned && segments == 7) ? 2 : ((!versioned && segments == 6) ? 1 : 0))))
{
  if (!batches || custom) return 0U;
  if (versioned) return segments == 7U ? 2U : 0U;
  return segments == 6U ? 1U : 0U;
}

/* A batch holds between one and `limit` entries. */
static inline bool femu_fn_task_batch_size(uint64_t count, uint64_t limit)
  _ensures(return == (count > 0 && count <= limit))
{
  return count > 0U && count <= limit;
}

/* How a finished batch ended: 0 every entry succeeded, 1 some failed, 2 none succeeded. */
static inline uint32_t femu_fn_task_batch_outcome(uint64_t total, uint64_t failed)
  _requires(total > 0 && failed <= total)
  _ensures(return == (failed == 0 ? 0 : (failed < total ? 1 : 2)))
{
  if (failed == 0U) return 0U;
  return failed < total ? 1U : 2U;
}

/* The attempts of a task with its own `retryConfig.maxAttempts`. Zero is an unset proto3 integer and keeps the queue's
 * number, -1 has no bound. */
static inline bool femu_fn_task_retry_attempts(int64_t given, uint32_t queue, _out uint32_t *attempts)
  _ensures(return == (given >= -1 && given <= 2147483647))
  _ensures((_specint)*attempts == ((!return || given == 0) ? (_specint)queue : (given == -1 ? 4294967295 : (_specint)given)))
{
  *attempts = queue;
  if (given < -1 || given > 2147483647) return false;
  if (given == -1) *attempts = 4294967295U;
  if (given > 0) *attempts = (uint32_t)given;
  return true;
}

/* The same for `retryConfig.maxDoublings`, which cannot be negative. */
static inline bool femu_fn_task_retry_doublings(int64_t given, uint32_t queue, _out uint32_t *doublings)
  _ensures(return == (given >= 0 && given <= 2147483647))
  _ensures((_specint)*doublings == ((!return || given == 0) ? (_specint)queue : (_specint)given))
{
  *doublings = queue;
  if (given < 0 || given > 2147483647) return false;
  if (given > 0) *doublings = (uint32_t)given;
  return true;
}

/* A duration of a task's `retryConfig` in milliseconds. Cloud Tasks cuts it to the second, so the caller passes whole
 * seconds. A negative one is refused, an absent one keeps the queue's. */
static inline bool femu_fn_task_retry_ms(bool present, int64_t seconds, uint64_t queue, _out uint64_t *millis)
  _ensures(return == (!present || (seconds >= 0 && seconds <= 315576000000)))
  _ensures((_specint)*millis == ((present && return) ? (_specint)seconds * 1000 : (_specint)queue))
{
  *millis = queue;
  if (!present) return true;
  if (seconds < 0 || seconds > 315576000000) return false;
  *millis = (uint64_t)seconds * 1000U;
  return true;
}

/* Join a task's backoff bounds to the queue's. A task that sets both must order them. When it sets one, the queue's
 * other bound gives way to it. */
static inline bool femu_fn_task_retry_backoff(bool has_min, bool has_max, uint64_t *min, uint64_t *max)
  _ensures(return == !(has_min && has_max && _old(*min) > _old(*max)))
  _ensures(*min == ((!has_min && has_max && _old(*min) > _old(*max)) ? _old(*max) : _old(*min)))
  _ensures(*max == ((has_min && !has_max && _old(*min) > _old(*max)) ? _old(*min) : _old(*max)))
{
  if (*min <= *max) return true;
  if (has_min && has_max) return false;
  if (has_min) *max = *min;
  if (has_max) *min = *max;
  return true;
}

#endif
