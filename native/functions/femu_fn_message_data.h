#ifndef FEMU_FN_MESSAGE_DATA_H
#define FEMU_FN_MESSAGE_DATA_H
#include <stdbool.h>
#include "pal.h"

static inline bool femu_fn_use_json(bool missing, bool is_null, bool has_json)
  _ensures(return == ((missing || is_null) && has_json))
{
  return has_json && (missing || is_null);
}
#endif
