#ifndef FEMU_WC_TARGET_CAPACITY_H
#define FEMU_WC_TARGET_CAPACITY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

#define FEMU_MAX_LISTEN_TARGETS 1000U

/* Zero means that the shared gRPC and WebChannel stream cannot grow any further. */
static inline uint32_t femu_wc_next_target_capacity(uint32_t capacity)
  _ensures(capacity >= 1000 ==> return == 0)
  _ensures(capacity < 1000 ==> (return > capacity && return <= 1000))
  _ensures(capacity < 500 ==> return == 2 * capacity + 1)
  _ensures((capacity >= 500 && capacity < 1000) ==> return == 1000)
{
  if (capacity >= FEMU_MAX_LISTEN_TARGETS) return 0U;
  if (capacity >= FEMU_MAX_LISTEN_TARGETS / 2U) return FEMU_MAX_LISTEN_TARGETS;
  return 2U * capacity + 1U;
}

/* The caller supplies SIZE_MAX divided by the next positive capacity. */
static inline bool femu_wc_target_width_fits(size_t width, size_t max_width)
  _ensures(return == (width > 0 && width <= max_width))
{
  if (width == 0U) return false;
  return width <= max_width;
}

#ifndef C2PULSE
#include <stdlib.h>
#include <string.h>

/* Growing a slot array may move it. On failure the caller still owns its unchanged allocation. */
static inline void *femu_wc_grow_targets(void *table, uint32_t *capacity, size_t width) {
  uint32_t previous = *capacity;
  uint32_t next = femu_wc_next_target_capacity(previous);
  if (next == 0U || !femu_wc_target_width_fits(width, SIZE_MAX / next)) return NULL;
  uint8_t *grown = (uint8_t *)realloc(table, width * next);
  if (grown == NULL) return NULL;
  memset(grown + width * previous, 0, width * (next - previous));
  *capacity = next;
  return grown;
}

#endif
#endif
