#ifndef FEMU_FUNCTIONS_ACTIVITY_H
#define FEMU_FUNCTIONS_ACTIVITY_H

#include "femu_functions.h"

typedef struct {
  uint32_t pending;
  uint32_t retry_waiting;
  uint32_t tasks_in_flight;
} femu_fn_activity_t;

/* Task records remain active across attempts and leave the active array on retirement. */
static inline femu_fn_activity_t femu_fn_active_records(const femu_fn_outbox_t *box) {
  femu_fn_activity_t activity = {0};
  for (uint32_t i = 0U; i < box->active_count; i++) {
    const femu_fn_event_record_t *event = &box->active[i];
    if (event->task_dispatch) {
      activity.tasks_in_flight++;
    } else {
      activity.pending += event->state == FEMU_FN_EV_PENDING || event->state == FEMU_FN_EV_LEASED;
      activity.retry_waiting += event->state == FEMU_FN_EV_RETRY_WAITING;
    }
  }
  return activity;
}

#endif
