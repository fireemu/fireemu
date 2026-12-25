#ifndef FEMU_RTDB_OPTIONS_H
#define FEMU_RTDB_OPTIONS_H

/* Options of the Realtime Database (the reference's `RestOptions`, adapter-database/src/rest.rs:163-196). Later
 * units add their fields here; each field says whether the strict and emulator profiles differ. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_rtdb_limits.h"

typedef struct {
  /* Write limits: production in both profiles (`WRITE_LIMITS`, rest.rs:161). */
  femu_rtdb_limits_t limits;
  /* The strict profile answers as production was recorded where it differs from the official emulator
   * (`production_shapes`, rest.rs:183). Nothing in keys, paths, numbers, push ids or server values depends on it. */
  bool production_shapes;
} femu_rtdb_options_t;

/* The options of the strict (`strict == true`) or the emulator profile. */
static inline void femu_rtdb_options_init(femu_rtdb_options_t *options, bool strict)
  _ensures(options->limits.max_depth == 32 && options->limits.max_path_bytes == 768 &&
           options->limits.max_string_bytes == 10485760 && options->production_shapes == strict)
{
  options->limits = femu_rtdb_limits_production();
  options->production_shapes = strict;
}

#endif
