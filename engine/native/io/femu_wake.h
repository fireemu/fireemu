#ifndef FEMU_WAKE_H
#define FEMU_WAKE_H

#include <stdatomic.h>
#include "femu_event_loop.h"

typedef struct {
  _Atomic bool armed;
  _Atomic uint64_t missed_wakeups;
  femu_event_loop_t *loop;
  int reader, writer;
} femu_wake_t;

bool femu_wake_init(femu_wake_t *w, femu_event_loop_t *loop);
void femu_wake_destroy(femu_wake_t *w);
void femu_wake_signal(femu_wake_t *w);
void femu_wake_notify(femu_wake_t *w);
int femu_wake_wait(femu_wake_t *w, femu_event_loop_t *loop, femu_io_event_t *events, size_t cap,
                   int timeout_ms, bool (*pending)(void *), void *ctx);
#endif
