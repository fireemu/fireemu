#ifndef FEMU_FN_RUNTIME_WORKER_POLICY_H
#define FEMU_FN_RUNTIME_WORKER_POLICY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* Compact the unsent suffix, then lay out a decimal prefix and its payload. A truncated prefix cannot be copied from the stack buffer. */
static inline bool femu_fn_rt_frame_layout(uint64_t used, uint64_t sent, int32_t prefix, uint64_t capacity, uint64_t payload,
                                            uint64_t limit, _out uint64_t *keep, _out uint64_t *start, _out uint64_t *end)
  _ensures(return == (sent <= used && prefix > 0 && (_specint)prefix < (_specint)capacity &&
                      (_specint)used - (_specint)sent + (_specint)prefix + (_specint)payload <= (_specint)limit))
  _ensures(!return ==> (*keep == 0 && *start == 0 && *end == 0))
  _ensures(return ==> (*keep == used - sent && (_specint)*start == (_specint)*keep + (_specint)prefix &&
                       (_specint)*end == (_specint)*start + (_specint)payload && *end <= limit))
{
  *keep = 0U;
  *start = 0U;
  *end = 0U;
  if (sent > used || prefix <= 0 || (uint64_t)prefix >= capacity) return false;
  uint64_t remaining = used - sent;
  if (remaining > limit || (uint64_t)prefix > limit - remaining || payload > limit - remaining - (uint64_t)prefix) return false;
  *keep = remaining;
  *start = remaining + (uint64_t)prefix;
  *end = *start + payload;
  return true;
}

/* Only a positive write bounded by the outstanding suffix advances the cursor. */
static inline bool femu_fn_rt_advance_write(size_t used, size_t written, size_t *sent)
  _ensures(return == (written != 0 && (_specint)_old(*sent) + (_specint)written <= (_specint)used))
  _ensures(return ==> (_old(*sent) < *sent && *sent <= used && *sent == _old(*sent) + written))
  _ensures(!return ==> *sent == _old(*sent))
{
  if (written == 0U || *sent > used || written > used - *sent) return false;
  *sent += written;
  return true;
}

/* The extracted prefix parser either needs another digit, announces a body, or rejects the frame. Distinguish empty frames from malformed prefixes. */
static inline uint32_t femu_fn_rt_prefix_action(uint8_t result, uint32_t length, uint64_t capacity)
  _ensures(return == (result == 0 ? 0 : (result != 1 ? 4 : (length == 0 ? 3 : ((_specint)length > (_specint)capacity ? 2 : 1)))))
{
  if (result == 0U) return 0U;
  if (result != 1U) return 4U;
  if (length == 0U) return 3U;
  return (uint64_t)length > capacity ? 2U : 1U;
}

/* A read can end in the middle of a body or contain the start of the following frame. Keep both cursors within their own buffers. */
static inline size_t femu_fn_rt_frame_fragment(size_t length, size_t expected, size_t *pos, size_t *used)
  _requires(*pos < length && *used < expected)
  _ensures(return == (length - _old(*pos) < expected - _old(*used) ? length - _old(*pos) : expected - _old(*used)))
  _ensures(return > 0 && *pos == _old(*pos) + return && *used == _old(*used) + return)
  _ensures(*pos <= length && *used <= expected && (*pos == length || *used == expected))
{
  size_t available = length - *pos;
  size_t need = expected - *used;
  size_t take = available < need ? available : need;
  *pos += take;
  *used += take;
  return take;
}

/* The search returns the first matching group or count. Insert once, or remove by moving the last live group into the vacated entry. */
static inline size_t femu_fn_rt_group_members(_array int32_t *ids, size_t count, size_t capacity, size_t where,
                                              int32_t group, bool alive)
  _requires(where <= count && count <= capacity && capacity <= ids._length)
  _requires(where < count ==> ids[where] == group)
  _requires(_forall(size_t j, j < where ==> ids[j] != group))
  _ensures(ids._length == _old(ids._length) && return <= capacity)
  _ensures(return == (alive && where == count && count < capacity ? count + 1 : (!alive && where < count ? count - 1 : count)))
  _ensures(alive && where < capacity ==> (where < return && ids[where] == group))
  _ensures(!alive && where < count ==> ids[where] == _old(ids[count - 1]))
  _ensures(_forall(size_t j, (j < capacity && j != where) ==> ids[j] == _old(ids[j])))
{
  if (alive) {
    if (where == count && count < capacity) {
      ids[count] = group;
      return count + 1U;
    }
  } else if (where < count) {
    ids[where] = ids[count - 1U];
    return count - 1U;
  }
  return count;
}

/* A planning frame always checks ignored triggers. A Python reload preserves the captured task definitions and their schedule state. */
static inline bool femu_fn_rt_hello_plan(bool planning, bool python, bool heard, bool planned, _out bool *inspect,
                                          _out bool *capture, _out bool *accept)
  _ensures(return == (python && heard))
  _ensures(*inspect == (planning || !planned))
  _ensures(*capture == (!planning && !return))
  _ensures(*accept == (!planning && python))
{
  bool reload = python && heard;
  *inspect = planning || !planned;
  *capture = !planning && !reload;
  *accept = !planning && python;
  return reload;
}

/* Ignore incomplete reports and reports from a shared worker. Only isolated Python workers maintain per-function ports. */
static inline uint32_t femu_fn_rt_worker_report(bool ready, bool isolated, bool named, bool state, bool python)
  _ensures(return == (ready && isolated && named && state ? (python ? 2 : 1) : 0))
{
  if (!ready || !isolated || !named || !state) return 0U;
  return python ? 2U : 1U;
}

/* A missing or nonpositive generation preserves the current one, including a previously received high unsigned generation. */
static inline uint64_t femu_fn_rt_reported_generation(bool supplied, int64_t reported, uint64_t current)
  _ensures((_specint)return == (supplied && reported > 0 ? (_specint)reported : (_specint)current))
{
  return supplied && reported > 0 ? (uint64_t)reported : current;
}

/* Reporting allocation failure takes precedence over unserved triggers, which take precedence over warnings. */
static inline uint32_t femu_fn_rt_ignored_outcome(bool errors_oom, bool warnings_oom, size_t fatal, size_t warnings)
  _ensures(return == (errors_oom || warnings_oom ? 3 : (fatal != 0 ? 2 : (warnings != 0 ? 1 : 0))))
{
  if (errors_oom || warnings_oom) return 3U;
  if (fatal != 0U) return 2U;
  return warnings != 0U ? 1U : 0U;
}

/* Python acknowledges each publication, even if two publications carry the same virtual clock revision. */
static inline uint64_t femu_fn_rt_clock_sequence(bool python, uint64_t revision, uint64_t *sequence)
  _ensures((_specint)*sequence == ((_specint)_old(*sequence) + (python ? 1 : 0)) % 18446744073709551616)
  _ensures(return == (python ? *sequence : revision))
{
  if (!python) return revision;
  *sequence += 1U;
  return *sequence;
}

/* Acknowledgement settles a live listener only on success. A failed listener already gone needs no second recovery. */
static inline bool femu_fn_rt_clock_settled(bool acknowledged, bool ok, bool live, _out bool *recover)
  _ensures(return == (acknowledged && ok && live))
  _ensures(*recover == (live && !return))
{
  bool settled = acknowledged && ok && live;
  *recover = live && !settled;
  return settled;
}

/* Ignore pending work on worker loss. Interrupted tasks account for elapsed queue time separately from ordinary event attempts. */
static inline uint32_t femu_fn_rt_interrupted(uint32_t state, bool task)
  _ensures(return == (state == 1 || state == 2 ? (task ? 2 : 1) : 0))
{
  if (state != 1U && state != 2U) return 0U;
  return task ? 2U : 1U;
}

/* Completion may remove the record and move a different invocation into its slot. Inspect that replacement before advancing. */
static inline uint32_t femu_fn_rt_completion_cursor(uint32_t index, uint32_t count, uint64_t prior, uint64_t current)
  _ensures(return == (index < count && prior == current ? index + 1 : index))
  _ensures(index <= count ==> return <= count)
{
  return index < count && prior == current ? index + 1U : index;
}

/* Return the first log row that is both newly published and still retained by the bounded log. */
static inline uint64_t femu_fn_rt_log_start(uint64_t before, uint64_t after, uint64_t count)
  _ensures(return <= count)
  _ensures((_specint)count - (_specint)return ==
           (((_specint)after - (_specint)before) % 18446744073709551616 < (_specint)count ?
            ((_specint)after - (_specint)before) % 18446744073709551616 : (_specint)count))
{
  uint64_t added = after - before;
  return added < count ? count - added : 0U;
}

#endif
