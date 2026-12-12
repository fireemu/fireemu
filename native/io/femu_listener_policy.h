#ifndef FEMU_LISTENER_POLICY_H
#define FEMU_LISTENER_POLICY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

#ifndef C2PULSE
#ifndef FEMU_CONTROL_PICK_LIMIT
#define FEMU_CONTROL_PICK_LIMIT 256U
#endif

typedef int (*femu_listen_fn)(uint16_t, uint16_t *);
typedef void (*femu_close_fn)(int *);

static inline int femu_choose_control_listener(bool disabled, uint16_t requested, uint16_t *ports, size_t count,
                                               uint16_t *bound, femu_listen_fn pick, femu_close_fn release) {
  (void)ports;
  (void)count;
  (void)release;
  return pick(disabled ? 0U : requested, bound);
}
#endif
#endif
