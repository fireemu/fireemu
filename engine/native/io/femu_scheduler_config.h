#ifndef FEMU_SCHEDULER_CONFIG_H
#define FEMU_SCHEDULER_CONFIG_H

#include <stdint.h>

typedef enum {
  FEMU_SCHED_OVERLAP_DEFAULT = 0,
  FEMU_SCHED_OVERLAP_ALLOW,
  FEMU_SCHED_OVERLAP_SKIP,
  FEMU_SCHED_OVERLAP_QUEUE,
  FEMU_SCHED_OVERLAP_REJECT,
  FEMU_SCHED_OVERLAP_SKIP_IN_FLIGHT
} femu_scheduler_overlap_t;

typedef enum {
  FEMU_SCHED_CATCH_UP_ALL = 0,
  FEMU_SCHED_CATCH_UP_LATEST,
  FEMU_SCHED_CATCH_UP_NONE
} femu_scheduler_catch_up_t;

typedef struct {
  femu_scheduler_overlap_t overlap;
  femu_scheduler_catch_up_t catch_up;
  uint32_t max_catch_up_runs;
  char default_time_zone[64];
} femu_scheduler_config_t;

#endif
