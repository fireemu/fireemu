#ifndef FEMU_TOML_BUFFER_H
#define FEMU_TOML_BUFFER_H
#include "femu_toml.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
  size_t at, end;
  const char *integer_suffix;
  char message[FEMU_TOML_MESSAGE_CAP];
} toml_conversion_error_t;

/* A growable output buffer (heap; copied into the arena when done). */
typedef struct {
  char *buf;
  size_t len;
  size_t cap;
  bool oom;
  toml_conversion_error_t *conversion_error;
} toml_buf_t;

static void tb_put(toml_buf_t *b, const void *src, size_t n) {
  if (b->oom || n == 0U) return;
  if (b->len + n + 1U > b->cap) {
    size_t cap = b->cap == 0U ? 256U : b->cap;
    while (cap < b->len + n + 1U) cap *= 2U;
    char *nb = (char *)realloc(b->buf, cap);
    if (nb == NULL) {
      b->oom = true;
      return;
    }
    b->buf = nb;
    b->cap = cap;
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
    if (ch == '"' || ch == '\\') {
      char esc[2] = {'\\', (char)ch};
      tb_put(b, esc, 2U);
    } else if (ch < 0x20U || ch == 0x7FU) {
      char esc[8];
      (void)snprintf(esc, sizeof(esc), "\\u%04x", (unsigned)ch);
      tb_puts(b, esc);
    } else {
      tb_put(b, &ch, 1U);
    }
  }
  tb_puts(b, "\"");
}

static bool is_bare_key_char(int ch) {
  return (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '_' || ch == '-';
}

#endif
