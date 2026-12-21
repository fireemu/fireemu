#ifndef FEMU_FN_AWAIT_SCOPE_H
#define FEMU_FN_AWAIT_SCOPE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* A named wait selects one project. The default excludes all registered projects. */
static inline bool femu_fn_await_owns(bool named, bool listed)
  _ensures(named ==> return == listed)
  _ensures(!named ==> return == !listed)
{
  return named == listed;
}

static inline bool femu_fn_await_project_fits(size_t used, size_t capacity, size_t length, size_t width)
  _ensures(return == (used < capacity && length <= width))
{
  return used < capacity && length <= width;
}

#ifndef C2PULSE
#include <string.h>
#include "femu_session_registry.h"

/* Registry rows move on insertion or deletion. Never keep a borrowed row across a poll. */
typedef struct femu_await_project {
  size_t len;
  uint8_t bytes[FEMU_SESSION_ID_MAX];
} femu_await_project_t;

static inline bool femu_fn_await_append(femu_await_project_t *rows, size_t capacity, size_t *count, femu_slice_t name) {
  if (!femu_fn_await_project_fits(*count, capacity, name.len, FEMU_SESSION_ID_MAX)) return false;
  femu_await_project_t *row = &rows[(*count)++];
  row->len = name.len;
  if (name.len != 0U) memcpy(row->bytes, name.ptr, name.len);
  return true;
}

static inline bool femu_fn_await_has_project(const femu_await_project_t *rows, size_t count, bool named, femu_slice_t project) {
  for (size_t i = 0U; i < count; i++) {
    if (femu_slice_eq(femu_slice_from_bytes(rows[i].bytes, rows[i].len), project)) return femu_fn_await_owns(named, true);
  }
  return femu_fn_await_owns(named, false);
}
#endif
#endif
