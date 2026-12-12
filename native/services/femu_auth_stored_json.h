#ifndef FEMU_AUTH_STORED_JSON_H
#define FEMU_AUTH_STORED_JSON_H

#include "femu_json.h"

/* An independently parsed attributes object gains one ancestor inside a private account record. */
static inline uint32_t femu_auth_stored_depth(uint32_t input_limit)
  _requires(input_limit < 4294967295)
  _ensures(return == input_limit + 1)
{
  return input_limit + 1U;
}

#ifndef C2PULSE
_Static_assert(FEMU_JSON_DEFAULT_MAX_DEPTH < FEMU_JSON_HARD_MAX_DEPTH, "Account records need one enclosing level");

static inline femu_json_err_t femu_auth_parse_stored_user(femu_slice_t value, femu_arena_t *arena, femu_json_val_t *out) {
  femu_json_parse_opts_t options = {femu_auth_stored_depth(FEMU_JSON_DEFAULT_MAX_DEPTH), false};
  return femu_json_parse_ex(value, arena, options, out, NULL);
}
#endif

#endif
