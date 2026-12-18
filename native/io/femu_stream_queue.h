#ifndef FEMU_STREAM_QUEUE_H
#define FEMU_STREAM_QUEUE_H

#include "femu_stream_initial.h"
#include "femu_stream_keepalive.h"

#include <stdbool.h>
#include <stdint.h>

/* The socket queue owns the copied bytes; this keeps the rest of an admitted stream body alive. */
typedef struct {
  uint8_t *bytes;
  size_t len;
  size_t capacity;
  size_t offset;
} femu_stream_owned_body_t;

/* Each owned frame holds the ticks since the preceding owned frame. trailing_ticks follows the last frame. */
typedef struct femu_stream_frame {
  struct femu_stream_frame *next;
  femu_stream_owned_body_t body;
  uint32_t ticks_before;
} femu_stream_frame_t;

typedef struct {
  femu_stream_frame_t *head;
  femu_stream_frame_t *tail;
  uint64_t mark_ms;
  uint32_t pending;
  uint32_t trailing_ticks;
  bool exhausted;
} femu_stream_queue_t;

/* Count the keepalive ticks due since the mark, admit as many as `limit` leaves room for, and mark the queue exhausted
 * when some had no room. An exhausted queue does not change. */
static inline void femu_stream_queue_tick(femu_stream_queue_t *queue, uint64_t now, uint32_t period, uint32_t limit)
  _requires(period > 0 && queue->pending <= limit)
  _ensures(queue->head == _old(queue->head) && queue->tail == _old(queue->tail))
  _ensures((_old(queue->exhausted) || now < _old(queue->mark_ms) || (now - _old(queue->mark_ms)) / period == 0) ==>
           (queue->exhausted == _old(queue->exhausted) && queue->mark_ms == _old(queue->mark_ms)
            && queue->pending == _old(queue->pending) && queue->trailing_ticks == _old(queue->trailing_ticks)))
  _ensures((!_old(queue->exhausted) && now >= _old(queue->mark_ms) && (now - _old(queue->mark_ms)) / period > 0) ==>
           ((_specint)queue->pending - (_specint)_old(queue->pending)
              == ((now - _old(queue->mark_ms)) / period <= limit - _old(queue->pending)
                  ? (_specint)((now - _old(queue->mark_ms)) / period) : (_specint)limit - (_specint)_old(queue->pending))
            && queue->exhausted == ((now - _old(queue->mark_ms)) / period > limit - _old(queue->pending))
            && _old(queue->mark_ms) <= queue->mark_ms && queue->mark_ms <= now && now - queue->mark_ms < period
            && (_specint)queue->trailing_ticks == ((_specint)_old(queue->trailing_ticks) + (_specint)queue->pending
                                                   - (_specint)_old(queue->pending)) % 4294967296))
  _ensures(queue->pending <= limit)
{
  if (queue->exhausted) return;
  uint64_t due = femu_stream_keepalive_due(queue->mark_ms, now, period);
  if (due == 0U) return;
  uint32_t accepted = femu_stream_keepalive_admit(queue->pending, limit, due);
  queue->mark_ms = femu_stream_keepalive_mark(queue->mark_ms, now, period);
  queue->trailing_ticks += accepted;
  queue->pending += accepted;
  queue->exhausted = due > accepted;
}

#ifndef C2PULSE
#include <stdlib.h>

static inline bool femu_stream_queue_push(femu_stream_queue_t *queue, uint32_t limit, size_t *retained, size_t budget,
                                           uint8_t **owner, size_t len, size_t capacity) {
  if (queue->exhausted || owner == NULL || *owner == NULL || len == 0U || len > capacity ||
      femu_stream_keepalive_admit(queue->pending, limit, 1U) == 0U ||
      !femu_stream_initial_fits(*retained, capacity, budget)) return false;
  femu_stream_frame_t *frame = (femu_stream_frame_t *)malloc(sizeof(*frame));
  if (frame == NULL) return false;
  *frame = (femu_stream_frame_t){.body = {.bytes = *owner, .len = len, .capacity = capacity},
                                  .ticks_before = queue->trailing_ticks};
  *owner = NULL;
  *retained += capacity;
  queue->trailing_ticks = 0U;
  if (queue->tail == NULL) queue->head = frame;
  else queue->tail->next = frame;
  queue->tail = frame;
  queue->pending++;
  return true;
}

/* The head exists. Its retained charge moves with the returned body. A sending caller consumes preceding ticks first. */
static inline femu_stream_owned_body_t femu_stream_queue_pop(femu_stream_queue_t *queue) {
  femu_stream_frame_t *frame = queue->head;
  femu_stream_owned_body_t body = frame->body;
  queue->head = frame->next;
  if (queue->head == NULL) queue->tail = NULL;
  queue->pending--;
  free(frame);
  return body;
}

static inline void femu_stream_owned_body_release(femu_stream_owned_body_t *body, size_t *retained) {
  if (body->bytes == NULL) return;
  *retained -= body->capacity;
  free(body->bytes);
  *body = (femu_stream_owned_body_t){0};
}

static inline void femu_stream_queue_discard(femu_stream_queue_t *queue, size_t *retained) {
  while (queue->head != NULL) {
    femu_stream_owned_body_t body = femu_stream_queue_pop(queue);
    femu_stream_owned_body_release(&body, retained);
  }
  *queue = (femu_stream_queue_t){0};
}


#endif
#endif
