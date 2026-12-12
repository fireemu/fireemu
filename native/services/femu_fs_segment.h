#ifndef FEMU_FS_SEGMENT_H
#define FEMU_FS_SEGMENT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

static inline bool femu_fs_segment_escape(uint8_t byte)
  _ensures(return == (byte == 92 || byte == 96))
{
  return byte == 92U || byte == 96U;
}

#ifndef C2PULSE
static inline bool femu_fs_segment_simple(const uint8_t *seg, size_t len) {
  if (len == 0U) return false;
  for (size_t i = 0U; i < len; i++) {
    uint8_t c = seg[i];
    bool alpha = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
    bool digit = c >= '0' && c <= '9';
    if (!(alpha || (digit && i > 0U))) return false;
  }
  return true;
}

/* A quoted segment needs at most two bytes per input byte plus two delimiters. */
static inline size_t femu_fs_quote_segment(uint8_t *out, const uint8_t *seg, size_t len) {
  size_t used = 0U;
  out[used++] = '`';
  for (size_t i = 0U; i < len; i++) {
    if (femu_fs_segment_escape(seg[i])) out[used++] = '\\';
    out[used++] = seg[i];
  }
  out[used++] = '`';
  return used;
}
#endif
#endif
