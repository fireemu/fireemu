#ifndef FEMU_FN_MESSAGE_DATA_H
#define FEMU_FN_MESSAGE_DATA_H
#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

static inline bool femu_fn_use_json(bool missing, bool is_null, bool has_json)
  _ensures(return == ((missing || is_null) && has_json))
{
  return has_json && (missing || is_null);
}

static inline bool femu_fn_data_length(uint64_t length, uint64_t padding)
  _ensures(return == (length % 4 == 0 && padding <= 2))
{
  return padding <= 2ULL && length % 4ULL == 0ULL;
}

static inline bool femu_fn_order_key(bool string, uint64_t length)
  _ensures(return == (string && length <= 1024))
{
  return string && length <= 1024ULL;
}
#endif
