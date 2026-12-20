#ifndef FEMU_FS_QUERY_NULL_H
#define FEMU_FS_QUERY_NULL_H

#include "femu_json.h"

/* Query fields may be absent or explicitly null. Only the kind is read, independent of the payload. */
static inline bool fs_jnull(_nullable const femu_json_val_t *v)
  _ensures(v == NULL ==> return)
  _ensures(v != NULL ==> return == ((_specint)_inline_pulse(UInt32.v (reveal val_v).fld_kind) == 0))
{
  return v == NULL || v->kind == FEMU_JSON_NULL;
}

#endif
