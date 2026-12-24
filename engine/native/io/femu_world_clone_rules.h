#ifndef FEMU_WORLD_CLONE_RULES_H
#define FEMU_WORLD_CLONE_RULES_H

/* The decisions of test worlds (femu_world_clone.h): admission, the life cycle, handles, the reactor's timeout and turn
 * order. Every function is proved against its contract by scripts/verify-pal.sh; femu_world_clone.c only carries them
 * out. verification/tla/WorldCloneLifecycle.tla checks that these rules together keep a world's memory alive while
 * anything can still reach it. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* The worlds one daemon holds at once by default and the hard upper bound configurable via daemon.maxWorlds /
 * FIREEMU_MAX_WORLDS. A world being drained still counts: its memory and descriptors do. */
#define FEMU_WORLDS_DEFAULT_MAX 32U
#define FEMU_WORLDS_HARD_MAX 1024U
#define FEMU_WORLDS_MAX FEMU_WORLDS_DEFAULT_MAX
#define FEMU_WORLD_NAME_MAX 128U

/* Normalises a configured world cap: 0 uses the default (32), values above the hard cap clamp to 1024. */
static inline size_t femu_worlds_effective_max(uint32_t configured)
  _ensures(return >= 1 && return <= FEMU_WORLDS_HARD_MAX)
  _ensures(configured == 0 ==> return == FEMU_WORLDS_DEFAULT_MAX)
  _ensures((configured >= 1 && configured <= FEMU_WORLDS_HARD_MAX) ==> return == configured)
  _ensures(configured > FEMU_WORLDS_HARD_MAX ==> return == FEMU_WORLDS_HARD_MAX)
{
  if (configured == 0U) return FEMU_WORLDS_DEFAULT_MAX;
  if (configured > FEMU_WORLDS_HARD_MAX) return FEMU_WORLDS_HARD_MAX;
  return (size_t)configured;
}

/* A row's state. A dead row holds no server and may be taken again under a new generation. */
#define FEMU_WORLD_DEAD 0U
#define FEMU_WORLD_BUILDING 1U
#define FEMU_WORLD_LIVE 2U
#define FEMU_WORLD_DRAINING 3U

/* --- Admission --- */

#define FEMU_WORLD_ADMIT_OK 0U
#define FEMU_WORLD_ADMIT_NESTED 1U      /* The daemon asked is itself a world */
#define FEMU_WORLD_ADMIT_FUNCTIONS 2U   /* Functions run, and the request does not leave them out */
#define FEMU_WORLD_ADMIT_FULL 3U        /* Every row is taken */
#define FEMU_WORLD_ADMIT_DESCRIPTORS 4U /* The process would come too close to its descriptor limit */
#define FEMU_WORLD_ADMIT_NO_FUNCTIONS 5U /* The request asks for Functions of its own, and none run here */

/* What a creation asks for the Functions of its source. */
#define FEMU_WORLD_FUNCTIONS_UNSAID 0U  /* Nothing: refused while Functions run, as a worker costs a cold start */
#define FEMU_WORLD_FUNCTIONS_NONE 1U    /* The data without them */
#define FEMU_WORLD_FUNCTIONS_ISOLATE 2U /* A worker of its own, bound to the world's ports and clock */
#define FEMU_WORLD_FUNCTIONS_UNKNOWN 3U

/* The mode a request names; `none` and `isolate` say which of the two words it holds. */
static inline uint32_t femu_world_functions_mode(bool none, bool isolate)
  _ensures(return == (none ? 1 : (isolate ? 2 : 3)))
{
  if (none) return FEMU_WORLD_FUNCTIONS_NONE;
  return isolate ? FEMU_WORLD_FUNCTIONS_ISOLATE : FEMU_WORLD_FUNCTIONS_UNKNOWN;
}

/* Whether an admitted world runs Functions: only when both it asks for its own and its source runs some. */
static inline bool femu_world_runs_functions(bool functions_active, uint32_t mode)
  _ensures(return == (functions_active && mode == 2))
{
  return functions_active && mode == FEMU_WORLD_FUNCTIONS_ISOLATE;
}

/* Whether another world may be made, or the first reason against it. `open + needed` never wraps: the sum is taken in
 * the integers. */
static inline uint32_t femu_world_admit(bool nested, bool functions_active, uint32_t mode, size_t held, size_t max,
                                        uint64_t open, uint64_t needed, uint64_t limit)
  _ensures(return == (nested ? 1 : ((functions_active && mode != 1 && mode != 2) ? 2 :
                      ((!functions_active && mode == 2) ? 5 : (held >= max ? 3 :
                      ((_specint)open + (_specint)needed > (_specint)limit ? 4 : 0))))))
{
  if (nested) return FEMU_WORLD_ADMIT_NESTED;
  if (functions_active) {
    if (mode != FEMU_WORLD_FUNCTIONS_NONE && mode != FEMU_WORLD_FUNCTIONS_ISOLATE) return FEMU_WORLD_ADMIT_FUNCTIONS;
  } else if (mode == FEMU_WORLD_FUNCTIONS_ISOLATE) {
    return FEMU_WORLD_ADMIT_NO_FUNCTIONS;
  }
  if (held >= max) return FEMU_WORLD_ADMIT_FULL;
  if (needed > limit) return FEMU_WORLD_ADMIT_DESCRIPTORS;
  if (open > limit - needed) return FEMU_WORLD_ADMIT_DESCRIPTORS;
  return FEMU_WORLD_ADMIT_OK;
}

/* The HTTP status of a refusal: a conflict with what the daemon is, or a resource that frees up. */
static inline uint32_t femu_world_admit_status(uint32_t admit)
  _ensures(return == (admit == 0 ? 201 : ((admit == 1 || admit == 2 || admit == 5) ? 409 : 429)))
{
  if (admit == FEMU_WORLD_ADMIT_OK) return 201U;
  if (admit == FEMU_WORLD_ADMIT_NESTED || admit == FEMU_WORLD_ADMIT_FUNCTIONS) return 409U;
  return admit == FEMU_WORLD_ADMIT_NO_FUNCTIONS ? 409U : 429U;
}

/* What a world's own Functions add: the Functions port, the worker's Firestore port, and the six ends of the pipes to
 * the worker, which are all open while it is started. */
#define FEMU_WORLD_FUNCTIONS_DESCRIPTORS 8U

/* The descriptors a world must find free: its event loop, its listeners, `reserve` connections and its Functions. */
static inline uint64_t femu_world_descriptors(uint32_t listeners, uint32_t reserve, bool functions)
  _ensures((_specint)return == 1 + (_specint)listeners + (_specint)reserve + (functions ? 8 : 0))
{
  return 1ULL + (uint64_t)listeners + (uint64_t)reserve + (functions ? 8ULL : 0ULL);
}

/* --- The life cycle: Building -> Live -> Draining -> Dead, and Building -> Dead when a step of the copy failed --- */

/* The state after the copy: Live only when every product with Security Rules holds them, every listener is bound and the
 * worker of the Functions it was asked for has reported in, otherwise Dead. A row that was not being built keeps its
 * state. */
static inline uint32_t femu_world_publish(uint32_t state, bool rules_ready, bool listeners_bound, bool functions_wanted,
                                          bool functions_ready)
  _ensures(return == (state == 1 ? ((rules_ready && listeners_bound && (!functions_wanted || functions_ready)) ? 2 : 0) : state))
{
  if (state != FEMU_WORLD_BUILDING) return state;
  if (!rules_ready || !listeners_bound) return FEMU_WORLD_DEAD;
  return functions_wanted && !functions_ready ? FEMU_WORLD_DEAD : FEMU_WORLD_LIVE;
}

/* Whether a server that waits inside one of its own turns lets the root's reactor run meanwhile: a world does, while the
 * root waits for that very turn. */
static inline bool femu_world_may_yield(bool is_world, bool turn_running)
  _ensures(return == (is_world && turn_running))
{
  return is_world && turn_running;
}

/* The state after a deletion or a fatal error of the world. */
static inline uint32_t femu_world_drain(uint32_t state)
  _ensures(return == (state == 2 ? 3 : state))
{
  return state == FEMU_WORLD_LIVE ? FEMU_WORLD_DRAINING : state;
}

/* Whether a row's server may be freed now: only a draining one, only between the outermost reactor turns, and never
 * while one of the world's own turns is on the stack. */
static inline bool femu_world_may_free(uint32_t state, bool nested_pump, uint32_t root_depth, bool on_stack)
  _ensures(return == (state == 3 && !nested_pump && root_depth == 0 && !on_stack))
{
  return state == FEMU_WORLD_DRAINING && !nested_pump && root_depth == 0U && !on_stack;
}

/* Whether the reactor gives the world a turn. */
static inline bool femu_world_may_run(uint32_t state, bool on_stack)
  _ensures(return == (state == 2 && !on_stack))
{
  return state == FEMU_WORLD_LIVE && !on_stack;
}

/* The generation after `last`, or 0 when they are used up: one is never drawn twice. */
static inline uint64_t femu_world_next_generation(uint64_t last)
  _ensures(return == (last == 18446744073709551615ULL ? 0 : last + 1))
  _ensures(return != 0 ==> return > last)
{
  return last == UINT64_MAX ? 0U : last + 1U;
}

/* Whether a handle still names the world in a row: a row taken again has another generation, and generation 0 names
 * nothing. */
static inline bool femu_world_handle_live(uint32_t state, uint64_t row_generation, uint64_t handle_generation)
  _ensures(return == (state == 2 && handle_generation != 0 && row_generation == handle_generation))
{
  return state == FEMU_WORLD_LIVE && handle_generation != 0U && row_generation == handle_generation;
}

/* Whether a handle names a world that existed and is gone or going, so that deleting it again changes nothing. */
static inline bool femu_world_handle_spent(bool live, uint64_t handle_generation, uint64_t last_generation)
  _ensures(return == (!live && handle_generation != 0 && handle_generation <= last_generation))
{
  return !live && handle_generation != 0U && handle_generation <= last_generation;
}

/* --- Rows --- */

/* The first dead row, or `count` when every row is taken. */
static inline size_t femu_world_free_row(_array const uint32_t *states, size_t count)
  _requires(states._length == count)
  _ensures(states._length == count && return <= count)
  _ensures(return < count ==> states[return] == 0)
  _ensures(_forall(size_t k, k < return ==> states[k] != 0))
{
  size_t i = 0U;
  while (i < count)
    _invariant(states._length == count && i <= count)
    _invariant(_forall(size_t k, k < i ==> states[k] != 0))
    _decreases(count - i)
  {
    if (states[i] == FEMU_WORLD_DEAD) return i;
    i++;
  }
  return count;
}

/* The row served `offset` places after `start`, wrapping at `count`: over all offsets every row comes exactly once. */
static inline size_t femu_world_turn_row(size_t start, size_t offset, size_t count)
  _requires(start < count && offset < count)
  _ensures(return < count)
  _ensures((_specint)return == ((_specint)start + offset < (_specint)count ? (_specint)start + offset : (_specint)start + offset - count))
{
  return offset < count - start ? start + offset : offset - (count - start);
}

/* --- The shared reactor's wait --- */

/* The shorter of two waits in milliseconds. A negative one has no bound of its own. */
static inline int32_t femu_world_timeout(int32_t a, int32_t b)
  _ensures(return == (a < 0 ? b : (b < 0 ? a : (a < b ? a : b))))
{
  if (a < 0) return b;
  if (b < 0) return a;
  return a < b ? a : b;
}

/* The wait while a live world's own event loop has no descriptor the root's loop could watch (the poll backend): at
 * most `cap`, so the world is looked at that often. */
static inline int32_t femu_world_unwatched_timeout(int32_t timeout, bool unwatched, int32_t cap)
  _requires(cap >= 0)
  _ensures(return == (!unwatched ? timeout : ((timeout < 0 || timeout > cap) ? cap : timeout)))
{
  if (!unwatched) return timeout;
  return timeout < 0 || timeout > cap ? cap : timeout;
}

/* --- What a copy must hold --- */

#define FEMU_WORLD_PART_NONE 0U    /* Neither server has it */
#define FEMU_WORLD_PART_SHARED 1U  /* Both have it */
#define FEMU_WORLD_PART_MISSING 2U /* Only one of them has it: the copy must be refused */

/* A part of the parent, such as a ruleset or a port, against the same part of the copy. A world that lost a ruleset
 * would serve what the parent refuses, so a difference is never passed over. */
static inline uint32_t femu_world_part(bool parent_has, bool copy_has)
  _ensures(return == (parent_has != copy_has ? 2 : (parent_has ? 1 : 0)))
{
  if (parent_has != copy_has) return FEMU_WORLD_PART_MISSING;
  return parent_has ? FEMU_WORLD_PART_SHARED : FEMU_WORLD_PART_NONE;
}

/* --- Routes --- */

#define FEMU_WORLD_ROUTE_NONE 0U   /* Not a path of this API */
#define FEMU_WORLD_ROUTE_LIST 1U
#define FEMU_WORLD_ROUTE_CREATE 2U
#define FEMU_WORLD_ROUTE_SHOW 3U
#define FEMU_WORLD_ROUTE_DELETE 4U
#define FEMU_WORLD_ROUTE_METHOD 5U /* The path exists, the method does not */
#define FEMU_WORLD_ROUTE_MISSING 6U

/* What a request asks for. `collection`: `/v1/worlds`; `item`: `/v1/worlds/{id}`. A world serves no worlds of its own:
 * only a creation is told so (admission answers it), anything else finds nothing. */
static inline uint32_t femu_world_route(bool collection, bool item, bool nested, bool get, bool post, bool del)
  _ensures(return == ((!collection && !item) ? 0 : ((collection && post) ? 2 : (nested ? 6 :
                      (collection ? (get ? 1 : 5) : (get ? 3 : (del ? 4 : 5)))))))
{
  if (!collection && !item) return FEMU_WORLD_ROUTE_NONE;
  if (collection && post) return FEMU_WORLD_ROUTE_CREATE;
  if (nested) return FEMU_WORLD_ROUTE_MISSING;
  if (collection) return get ? FEMU_WORLD_ROUTE_LIST : FEMU_WORLD_ROUTE_METHOD;
  if (get) return FEMU_WORLD_ROUTE_SHOW;
  return del ? FEMU_WORLD_ROUTE_DELETE : FEMU_WORLD_ROUTE_METHOD;
}

/* A label a caller may give a world: 1 to 128 bytes and no control character, as it is listed and may be logged. */
static inline bool femu_world_name_ok(_array const uint8_t *name, size_t len)
  _requires(name._length == len)
  _ensures(name._length == len)
  _ensures(return == (len >= 1 && len <= 128 && _forall(size_t k, k < len ==> (name[k] >= 32 && name[k] != 127))))
{
  if (len == 0U || len > FEMU_WORLD_NAME_MAX) return false;
  size_t i = 0U;
  while (i < len)
    _invariant(name._length == len && i <= len)
    _invariant(_forall(size_t k, k < i ==> (name[k] >= 32 && name[k] != 127)))
    _decreases(len - i)
  {
    if (name[i] < 32U || name[i] == 127U) return false;
    i++;
  }
  return true;
}

/* The part of an action link that names the server: from the end of `scheme` to the first `/` (or, in a link wrapped
 * for a mobile app, the first `%`), as `[at, end)`. `false`: the link does not go on that way. */
static inline bool femu_world_link_host(_array const uint8_t *link, size_t len, size_t at, uint8_t stop, _out size_t *end)
  _requires(link._length == len && at <= len)
  _ensures(link._length == len)
  _ensures(return ==> (at < *end && *end < len && link[*end] == stop &&
                       _forall(size_t k, (at <= k && k < *end) ==> link[k] != stop)))
  _ensures(!return ==> (*end == at &&
                        (_forall(size_t k, (at <= k && k < len) ==> link[k] != stop) || (at < len && link[at] == stop))))
{
  *end = at;
  size_t i = at;
  while (i < len)
    _invariant(link._length == len && at <= i && i <= len && *end == at)
    _invariant(_forall(size_t k, (at <= k && k < i) ==> link[k] != stop))
    _decreases(len - i)
  {
    if (link[i] == stop) {
      if (i == at) return false;
      *end = i;
      return true;
    }
    i++;
  }
  return false;
}

#endif
