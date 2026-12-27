#ifndef FEMU_SPSC_H
#define FEMU_SPSC_H

#include <stdatomic.h>
#include <stdlib.h>
#include "femu_spsc_rules.h"

struct femu_server;
typedef enum {
  SHARD_CMD_ATTACH, SHARD_CMD_CLOSE, SHARD_CMD_SHUTDOWN,
  SHARD_EVT_ATTACHED, SHARD_EVT_ATTACH_FAILED,
  SHARD_EVT_STOPPED, SHARD_EVT_FATAL, SHARD_EVT_EXITED
} femu_shard_kind_t;

typedef struct {
  femu_shard_kind_t kind;
  uint32_t row;
  uint64_t generation;
  struct femu_server *world; /* Only ATTACH transfers a pointer. */
} femu_shard_msg_t;

typedef struct {
  size_t cap;
  femu_shard_msg_t *slots;
  _Atomic size_t head;
  unsigned char padding[128];
  _Atomic size_t tail;
} femu_spsc_t;

static inline bool femu_spsc_init(femu_spsc_t *q, size_t max_worlds) {
  q->cap = femu_spsc_capacity(max_worlds);
  atomic_init(&q->head, 0);
  atomic_init(&q->tail, 0);
  q->slots = calloc(q->cap, sizeof(*q->slots));
  return q->slots != NULL;
}

/* Unsigned cursors wrap modulo SIZE_MAX+1, a multiple of every ring capacity.
 * Publish initialized slots via tail and return ownership via head. */
static inline bool femu_spsc_push(femu_spsc_t *q, femu_shard_msg_t msg) {
  size_t tail = atomic_load_explicit(&q->tail, memory_order_acquire);
  if (femu_spsc_is_full(atomic_load_explicit(&q->head, memory_order_acquire), tail, q->cap)) return false;
  q->slots[tail & femu_spsc_mask(q->cap)] = msg;
  atomic_store_explicit(&q->tail, tail + 1U, memory_order_release);
  return true;
}

static inline bool femu_spsc_pending(const femu_spsc_t *q) {
  return !femu_spsc_is_empty(atomic_load_explicit(&q->head, memory_order_acquire),
                             atomic_load_explicit(&q->tail, memory_order_acquire));
}

static inline bool femu_spsc_pop(femu_spsc_t *q, femu_shard_msg_t *msg) {
  size_t head = atomic_load_explicit(&q->head, memory_order_acquire);
  if (femu_spsc_is_empty(head, atomic_load_explicit(&q->tail, memory_order_acquire))) return false;
  *msg = q->slots[head & femu_spsc_mask(q->cap)];
  atomic_store_explicit(&q->head, head + 1U, memory_order_release);
  return true;
}
#endif
