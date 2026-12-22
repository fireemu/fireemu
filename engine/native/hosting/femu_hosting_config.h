#ifndef FEMU_HOSTING_CONFIG_H
#define FEMU_HOSTING_CONFIG_H
#include "femu_json.h"

/* A selected document owns the JSON slices until the command finishes. */
typedef struct femu_hosting_config {
  bool given, named, strict_keys;
  femu_arena_t arena;
  const femu_json_val_t *sites;
  femu_json_val_t ignore_roots;
  femu_json_val_t *resolved;
  bool invalid, target_error;
} femu_hosting_config_t;

void femu_hosting_display(femu_slice_t value, char *out, size_t cap);
const char *femu_hosting_validate(const femu_json_val_t *hosting, char *err, size_t cap, bool *oom);
/* `reason` is already escaped and may have several lines. */
void femu_hosting_print_note(const char *path, const char *reason);
#endif
