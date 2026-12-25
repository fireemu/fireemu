#ifndef FEMU_PS_OPTIONS_H
#define FEMU_PS_OPTIONS_H

/* The profile-dependent switches of the Pub/Sub core (the reference's `PagingPolicy::Strict` / `Emulator`, lib.rs).
 * Later units add their fields here; each defaults to the emulator behaviour so a zeroed struct is the emulator. */

#include <stdbool.h>

#include "pal.h"

typedef struct {
  /* Strict refuses topic and subscription labels outside the production pattern before a mutation
   * (`configuration::validate_labels`, called only under `PagingPolicy::Strict`: publisher.rs:67, rest.rs:697,
   * state.rs:1206, subscription.rs:191). The emulator keeps any labels. */
  bool enforce_labels;
} femu_ps_options_t;

static inline void femu_ps_options_init(femu_ps_options_t *opts, bool strict)
  _ensures(opts->enforce_labels == strict)
{
  opts->enforce_labels = strict;
}

#endif
