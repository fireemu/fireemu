#include "femu_shard.h"
#include "femu_event_hub.h"
#include "femu_ref.h"
#include "femu_ps_service.h"
#ifndef _WIN32
#include <poll.h>
#endif
#include "femu_thread.h"
#include "femu_wake.h"
#include "femu_world_clone.h"

typedef struct {
  femu_shard_msg_t msg;
  bool on_stack, draining_ready;
} shard_slot_t;

struct femu_shard {
  pthread_t thread;
  size_t active_worlds; /* Root only */
  femu_event_hub_t hub;
  femu_wake_t wake;
  femu_wake_t *root_wake;
  femu_spsc_t to_shard, to_root;
  const _Atomic bool *root_stop;
  _Atomic bool shutdown_requested, broken;
  _Atomic uint64_t closing;
  /* Below this point only the shard thread accesses the fields. */
  shard_slot_t *worlds;
  bool shutdown;
  size_t capacity, next;
  uint64_t current;
  uint32_t reentry_depth;
};

struct femu_shard_pool {
  size_t limit, started, exited, capacity;
  femu_event_loop_t completions;
  femu_wake_t wake;
  int watched;
  const _Atomic bool *root_stop;
  femu_shard_t shards[];
};

/* At most one attach and one close per held row, plus a final shutdown.
 * A fatal racing a close may produce two replies; neither can be dropped. */
static void shard_send(femu_spsc_t *q, femu_wake_t *wake, femu_shard_msg_t msg) {
  if (!femu_spsc_push(q, msg)) abort();
  femu_wake_notify(wake);
}

static void shard_finish(femu_shard_t *s, femu_shard_msg_t *slot, femu_shard_kind_t kind) {
  femu_server_t *world = slot->world;
  world->stop_requested = true;
  femu_server_close_endpoints(world);
  femu_server_destroy(world);
  free(world);
  slot->world = NULL;
  slot->kind = kind;
  shard_send(&s->to_root, s->root_wake, *slot);
}

static void shard_stop_all(femu_shard_t *s, femu_shard_kind_t kind) {
  for (size_t i = 0; i < s->capacity; i++)
    if (s->worlds[i].msg.world) shard_finish(s, &s->worlds[i].msg, kind);
}

static bool shard_commands(femu_shard_t *s) {
  if (s->shutdown) return false;
  femu_shard_msg_t msg;
  while (femu_spsc_pop(&s->to_shard, &msg)) {
    if (msg.kind == SHARD_CMD_SHUTDOWN) {
      /* Defer destroying all worlds until returning to the outermost shard loop. */
      s->shutdown = true;
      return false;
    }
    femu_shard_msg_t *slot = &s->worlds[msg.row].msg;
    if (msg.kind == SHARD_CMD_ATTACH) {
      *slot = msg;
      if (s->broken || !femu_event_loop_attach_hub(&msg.world->loop, &s->hub, msg.row)) {
        shard_finish(s, slot, SHARD_EVT_ATTACH_FAILED);
      } else {
        msg.world = NULL;
        msg.kind = SHARD_EVT_ATTACHED;
        shard_send(&s->to_root, s->root_wake, msg);
      }
    } else if (slot->world && femu_world_handle_live(FEMU_WORLD_LIVE, slot->generation, msg.generation)) {
      if (s->worlds[msg.row].on_stack) {
        slot->kind = SHARD_CMD_CLOSE;
        slot->world->stop_requested = true;
      } else {
        shard_finish(s, slot, SHARD_EVT_STOPPED);
      }
    } else {
      /* Fatal already destroyed it. The root still needs the close acknowledgement. */
      msg.kind = SHARD_EVT_STOPPED;
      shard_send(&s->to_root, s->root_wake, msg);
    }
  }
  return true;
}

void femu_shard_yield(femu_server_t *world) {
  femu_shard_t *s = world->world_shard;
  if (!world->stop_requested && femu_shard_poll(s, 0) < 0) world->stop_requested = true;
  if (atomic_load_explicit(s->root_stop, memory_order_acquire) ||
      atomic_load_explicit(&s->shutdown_requested, memory_order_acquire) ||
      atomic_load_explicit(&s->closing, memory_order_acquire) == s->current)
    world->stop_requested = true;
}

static bool shard_pending(void *ctx) {
  femu_shard_t *s = ctx;
  return femu_spsc_pending(&s->to_shard) || atomic_load_explicit(&s->shutdown_requested, memory_order_acquire);
}

/* Compute deadlines after the previous I/O batch. A request can introduce a
 * new timer or drain deadline even when the loop was idle before the batch. */
static int shard_turn(femu_shard_t *s, bool begin, bool siblings) {
  int wait_ms = -1;
  size_t start = s->next;
  for (size_t k = 0; k < s->capacity && !s->shutdown && !s->broken; k++) {
    size_t i = femu_world_turn_row(start, k, s->capacity);
    shard_slot_t *entry = &s->worlds[i];
    femu_shard_msg_t *slot = &entry->msg;
    femu_server_t *world = slot->world;
    if (!world) continue;
    if (entry->on_stack) {
      /* The current caller drains its own queue on return. Service suspended ancestors here. */
      if (!world->stop_requested && slot->generation != s->current && !entry->draining_ready &&
          s->hub.members[i].ready_head != FEMU_EV_NONE) {
        if (begin) {
          wait_ms = 0;
        } else {
          uint64_t previous = s->current;
          s->current = slot->generation;
          entry->draining_ready = true;
          femu_server_drain_ready(world);
          entry->draining_ready = false;
          s->current = previous;
        }
      }
      continue;
    }
    if (!siblings) continue;
    entry->on_stack = true;
    uint64_t previous = s->current;
    s->current = slot->generation;
    int own = 100; /* Same tick bound as femu_server_run for TTL and worker maintenance. */
    bool running = begin ? femu_server_turn_begin(world, &own) : femu_server_turn_end(world, 0);
    s->current = previous;
    entry->on_stack = false;
    if (slot->kind == SHARD_CMD_CLOSE || !running) {
      shard_finish(s, slot, slot->kind == SHARD_CMD_CLOSE ? SHARD_EVT_STOPPED : SHARD_EVT_FATAL);
      continue;
    }
    if (!begin) continue;
    wait_ms = femu_world_timeout(wait_ms, own);
    if (s->hub.members[i].ready_head != FEMU_EV_NONE) wait_ms = 0;
  }
  if (!begin && s->capacity > 1) s->next = femu_world_turn_row(s->next, 1, s->capacity);
  return wait_ms;
}

/* Drive the same physical event loop during reentrant waits; the caller's events are consumed by its pump. */
int femu_shard_poll(femu_shard_t *s, int timeout) {
  femu_io_event_t events[FEMU_EVENT_LOOP_MAX_EVENTS];
  femu_auth_tenant_context_t tenant;
  femu_ps_service_t *forward = NULL;
  uint64_t current = s->current;
  uint32_t depth = s->reentry_depth;
  s->reentry_depth = femu_shard_next_depth(depth);
  bool siblings = s->reentry_depth > depth;
  if (current) {
    femu_auth_tenant_suspend(&tenant);
    forward = femu_ps_forward_swap(NULL);
  }
  int n = 0;
  if (shard_commands(s) && !s->broken) {
    timeout = femu_world_timeout(timeout, shard_turn(s, true, siblings));
    if (!s->shutdown && !s->broken) {
      n = femu_wake_wait(&s->wake, &s->hub.backend, events, FEMU_EVENT_LOOP_MAX_EVENTS, timeout, shard_pending, s);
      if (n < 0) s->broken = true;
      if (n > 0) femu_event_hub_dispatch(&s->hub, events, (size_t)n);
      if (n >= 0 && shard_commands(s)) (void)shard_turn(s, false, siblings);
    }
  }
  if (current) {
    (void)femu_ps_forward_swap(forward);
    femu_auth_tenant_resume(&tenant);
  }
  s->reentry_depth = depth;
  return s->broken ? -1 : n;
}

static void *shard_run(void *ctx) {
  femu_shard_t *s = ctx;
  while (!s->shutdown) {
    if (femu_shard_poll(s, -1) < 0) {
      shard_stop_all(s, SHARD_EVT_FATAL);
      /* Do not re-wait on a broken backend; respond only to racing CLOSE and shutdown commands. */
      while (shard_commands(s)) (void)poll(NULL, 0, 10);
    }
  }
  shard_stop_all(s, SHARD_EVT_STOPPED);
  shard_send(&s->to_root, s->root_wake, (femu_shard_msg_t){.kind = SHARD_EVT_EXITED});
  return NULL;
}

static void shard_release(femu_shard_t *s) {
  if (s->wake.loop) femu_wake_destroy(&s->wake);
  femu_event_hub_destroy(&s->hub);
  free(s->worlds);
  free(s->to_shard.slots);
  free(s->to_root.slots);
  *s = (femu_shard_t){0};
}

static bool shard_prepare(femu_shard_pool_t *pool, femu_shard_t *s) {
  s->capacity = pool->capacity;
  s->root_stop = pool->root_stop;
  s->root_wake = &pool->wake;
  atomic_init(&s->shutdown_requested, false);
  atomic_init(&s->closing, 0);
  atomic_init(&s->broken, false);
  s->worlds = calloc(s->capacity, sizeof(*s->worlds));
  return s->worlds && femu_spsc_init(&s->to_shard, s->capacity) && femu_spsc_init(&s->to_root, s->capacity) &&
         femu_event_hub_init(&s->hub, (uint32_t)s->capacity) && femu_wake_init(&s->wake, &s->hub.backend);
}

static bool shard_start(femu_shard_pool_t *pool, femu_shard_t *s) {
  if (!pool->started) femu_mt_shared_acquire();
  if (!shard_prepare(pool, s) || !femu_thread_spawn(&s->thread, shard_run, s)) {
    if (!pool->started) femu_mt_shared_release();
    shard_release(s);
    return false;
  }
  pool->started++;
  return true;
}

/* Synchronous DELETE must never consume unrelated root socket events. */
static bool shard_watch_completions(femu_shard_pool_t *p, femu_event_loop_t *root_loop) {
  if (!femu_event_loop_init_direct(&p->completions) || !femu_wake_init(&p->wake, &p->completions)) return false;
  p->watched = p->completions.backend_fd < 0 ? p->wake.reader : p->completions.backend_fd;
  if (femu_event_loop_add(root_loop, p->watched, FEMU_EV_READ, FEMU_WORLD_LOOP_TAG)) return true;
  femu_wake_destroy(&p->wake);
  return false;
}

femu_shard_pool_t *femu_shards_create(femu_server_t *root, size_t limit, size_t capacity) {
  femu_shard_pool_t *p = calloc(1, sizeof(*p) + limit * sizeof(*p->shards));
  if (!p) return NULL;
  p->limit = limit;
  p->capacity = capacity;
  p->root_stop = &root->stop_requested;
  if (shard_watch_completions(p, &root->loop)) return p;
  femu_event_loop_destroy(&p->completions);
  free(p);
  return NULL;
}

size_t femu_shards_started(const femu_shard_pool_t *pool) { return pool ? pool->started : 0; }

femu_shard_t *femu_shards_attach(femu_shard_pool_t *pool, uint32_t row, uint64_t generation, femu_server_t *world) {
  femu_shard_t *best = NULL;
  for (size_t i = 0; i < pool->started; i++) {
    femu_shard_t *s = &pool->shards[i];
    if (s->broken) continue;
    if (!best || femu_shard_prefer(s->active_worlds, best->active_worlds)) best = s;
    if (!best->active_worlds) break;
  }
  if ((!best || best->active_worlds) && pool->started < pool->limit) {
    best = &pool->shards[pool->started];
    if (!shard_start(pool, best)) return NULL;
  }
  if (!best) return NULL;
  best->active_worlds++;
  world->world_shard = best;
  shard_send(&best->to_shard, &best->wake, (femu_shard_msg_t){SHARD_CMD_ATTACH, row, generation, world});
  return best;
}

void femu_shard_close(femu_shard_t *s, uint32_t row, uint64_t generation) {
  atomic_store_explicit(&s->closing, generation, memory_order_release);
  shard_send(&s->to_shard, &s->wake, (femu_shard_msg_t){SHARD_CMD_CLOSE, row, generation, NULL});
}

static bool root_pending(void *ctx) {
  femu_shard_pool_t *p = ctx;
  for (size_t i = 0; i < p->started; i++)
    if (femu_spsc_pending(&p->shards[i].to_root)) return true;
  return false;
}

int femu_shards_wait(femu_shard_pool_t *pool, femu_event_loop_t *loop, femu_io_event_t *events, size_t cap, int timeout) {
  return femu_wake_wait(&pool->wake, loop, events, cap, timeout, root_pending, pool);
}

void femu_shards_wait_completion(femu_shard_pool_t *pool, int timeout) {
  femu_io_event_t event;
  (void)femu_shards_wait(pool, &pool->completions, &event, 1, timeout);
}

bool femu_shards_pop(femu_shard_pool_t *pool, femu_shard_msg_t *msg) {
  for (size_t i = 0; i < pool->started; i++) {
    femu_shard_t *s = &pool->shards[i];
    if (!femu_spsc_pop(&s->to_root, msg)) continue;
    if (msg->kind == SHARD_EVT_EXITED) pool->exited++;
    return true;
  }
  return false;
}

void femu_shard_retire(femu_shard_t *s) { s->active_worlds--; }

void femu_shards_shutdown(femu_shard_pool_t *pool) {
  for (size_t i = 0; i < pool->started; i++) {
    femu_shard_t *s = &pool->shards[i];
    atomic_store_explicit(&s->shutdown_requested, true, memory_order_release);
    shard_send(&s->to_shard, &s->wake, (femu_shard_msg_t){.kind = SHARD_CMD_SHUTDOWN});
  }
}

bool femu_shards_finished(const femu_shard_pool_t *pool) { return pool->exited == pool->started; }

void femu_shards_join(femu_shard_pool_t *pool, femu_server_t *root) {
  for (size_t i = 0; i < pool->started; i++) {
    femu_shard_t *s = &pool->shards[i];
    if (pthread_join(s->thread, NULL) != 0) abort();
    root->missed_wakeups += atomic_load_explicit(&s->wake.missed_wakeups, memory_order_relaxed);
    shard_release(s);
  }
  if (pool->started) femu_mt_shared_release();
  root->missed_wakeups += atomic_load_explicit(&pool->wake.missed_wakeups, memory_order_relaxed);
  femu_event_loop_del(&root->loop, pool->watched);
  femu_wake_destroy(&pool->wake);
  femu_event_loop_destroy(&pool->completions);
  free(pool);
}
