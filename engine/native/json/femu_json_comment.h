#ifndef FEMU_JSON_COMMENT_H
#define FEMU_JSON_COMMENT_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

static inline bool femu_json_comment_at(_array const uint8_t *text, size_t len, size_t pos)
  _requires(text._length == len)
  _ensures(pos >= len || len - pos < 2 ==> !return)
  _ensures(pos < len && len - pos >= 2 ==> return == (text[pos] == 47 && (text[pos + 1] == 47 || text[pos + 1] == 42)))
{
  if (pos >= len || len - pos < 2U) return false;
  return text[pos] == 47U && (text[pos + 1U] == 47U || text[pos + 1U] == 42U);
}
#endif
