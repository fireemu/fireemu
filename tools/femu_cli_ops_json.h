#ifndef FEMU_CLI_OPS_JSON_H
#define FEMU_CLI_OPS_JSON_H

#include "femu_json.h"

/* The JSON getter rejects missing parents and non-objects. Keep the returned value in the caller's arena. */
static inline const femu_json_val_t *field(const femu_json_val_t *obj, const char *key) {
  return femu_json_object_get(obj, femu_slice_from_cstr(key));
}

#endif
