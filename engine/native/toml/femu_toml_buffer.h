#ifndef FEMU_TOML_BUFFER_H
#define FEMU_TOML_BUFFER_H
#include "femu_toml.h"
#include "femu_toml_value.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* A growable output buffer (heap; copied into the arena when done). */
typedef struct {
  char *buf;
  size_t len;
  size_t cap;
  bool oom;
} toml_buf_t;

static void tb_put(toml_buf_t *b, const void *src, size_t n) {
  if (b->oom || n == 0U) return;
  uint64_t cap = femu_toml_buf_capacity(b->cap, b->len, n, (uint64_t)SIZE_MAX);
  if (cap == 0U) {
    b->oom = true;
    return;
  }
  if (cap != b->cap) {
    char *nb = (char *)realloc(b->buf, (size_t)cap);
    if (nb == NULL) {
      b->oom = true;
      return;
    }
    b->buf = nb;
    b->cap = (size_t)cap;
  }
  memcpy(b->buf + b->len, src, n);
  b->len += n;
  b->buf[b->len] = '\0';
}

static void tb_puts(toml_buf_t *b, const char *s) {
  tb_put(b, s, strlen(s));
}

/* `bytes` as a JSON string (they are valid UTF-8: the document was checked). */
static inline void tb_put_json_string(toml_buf_t *b, femu_slice_t bytes) {
  tb_puts(b, "\"");
  for (size_t i = 0U; i < bytes.len; i++) {
    uint8_t ch = bytes.ptr[i];
    uint32_t kind = femu_toml_json_escape(ch);
    if (kind == 1U) {
      char esc[2] = {'\\', (char)ch};
      tb_put(b, esc, 2U);
    } else if (kind == 2U) {
      char esc[6] = {'\\', 'u', '0', '0', (char)femu_toml_hex_lower(ch / 16U), (char)femu_toml_hex_lower(ch % 16U)};
      tb_put(b, esc, 6U);
    } else {
      tb_put(b, &ch, 1U);
    }
  }
  tb_puts(b, "\"");
}

static inline bool is_bare_key_char(int ch)
  _ensures(return == ((ch >= 65 && ch <= 90) || (ch >= 97 && ch <= 122) || (ch >= 48 && ch <= 57) || ch == 95 || ch == 45))
{
  return (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '_' || ch == '-';
}

#endif
