#ifndef FEMU_LOG_JSON_H
#define FEMU_LOG_JSON_H

#include "pal.h"
#include "femu_json.h"

_Static_assert(FEMU_JSON_STRING == 4 && FEMU_JSON_OBJECT == 6, "JSON tags used by the log constructors.");

/* Both constructors copy only the address and length. Null pointers are valid here, including the result of a failed allocation. */
static inline femu_json_val_t femu_log_object(_plain const femu_json_member_t *m, size_t n)
  _ensures(return.kind == 6)
  _ensures(return.u.object_val.count == n)
  _ensures(return.u.object_val.members == m)
{
  return (femu_json_val_t){.kind = FEMU_JSON_OBJECT, .u.object_val = {m, n}};
}

static inline femu_json_val_t femu_log_string(_plain femu_slice_t s)
  _ensures(return.kind == 4)
  _ensures(return.u.str_val.len == s.len)
  _ensures(return.u.str_val.ptr == s.ptr)
{
  return (femu_json_val_t){.kind = FEMU_JSON_STRING, .u.str_val = s};
}

#endif
