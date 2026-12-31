#include "femu_ps_error.h"

#include <stdlib.h>
#include <string.h>

#include "femu_ps_label.h"
#include "femu_ps_core_rules.h"

uint32_t femu_ps_utf8_scalar_at(_array const uint8_t *text, size_t len, size_t at, _out size_t *step) {
  size_t n = femu_utf8_step(text, len, at);
  *step = n;
  uint32_t b0 = (uint32_t)text[at];
  if (n == 2U) return (b0 % 32U) * 64U + (uint32_t)text[at + 1U] % 64U;
  if (n == 3U) return (b0 % 16U) * 4096U + ((uint32_t)text[at + 1U] % 64U) * 64U + (uint32_t)text[at + 2U] % 64U;
  if (n == 4U) {
    return (b0 % 8U) * 262144U + ((uint32_t)text[at + 1U] % 64U) * 4096U + ((uint32_t)text[at + 2U] % 64U) * 64U +
           (uint32_t)text[at + 3U] % 64U;
  }
  return b0;
}

const char *femu_ps_code_name(femu_ps_code_t code) {
  switch (femu_ps_code_slot((uint32_t)code)) {
    case 0U: return "OK";
    case 1U: return "INVALID_ARGUMENT";
    case 2U: return "NOT_FOUND";
    case 3U: return "ALREADY_EXISTS";
    case 4U: return "FAILED_PRECONDITION";
    case 5U: return "RESOURCE_EXHAUSTED";
    case 6U: return "UNIMPLEMENTED";
    default: return "UNKNOWN";
  }
}

void femu_ps_error_init(femu_ps_error_t *err) {
  err->schema_reason = NULL;
  err->revision_info = NULL;
  err->tag_position = 0;
  err->position = 0;
  err->code = FEMU_PS_OK;
  err->message = NULL;
  err->message_len = 0U;
  err->out_of_memory = false;
}

void femu_ps_error_reset(femu_ps_error_t *err) {
  free(err->message);
  free(err->revision_info);
  femu_ps_error_init(err);
}

const char *femu_ps_error_message(const femu_ps_error_t *err) {
  if (err->message != NULL) return err->message;
  return "";
}

void femu_ps_buf_init(femu_ps_buf_t *b) {
  b->ptr = NULL;
  b->len = 0U;
  b->cap = 0U;
  b->failed = false;
}

void femu_ps_buf_free(femu_ps_buf_t *b) {
  free(b->ptr);
  femu_ps_buf_init(b);
}

/* Makes room for `extra` more bytes plus the terminator. */
static bool buf_reserve(femu_ps_buf_t *b, size_t extra) {
  if (b->failed) return false;
  uint64_t cap = femu_ps_buf_target((uint64_t)b->len, (uint64_t)b->cap, (uint64_t)extra);
  if (cap == 0U) {
    b->failed = true;
    return false;
  }
  if (cap == (uint64_t)b->cap) return true;
  char *grown = realloc(b->ptr, (size_t)cap);
  if (grown == NULL) {
    b->failed = true;
    return false;
  }
  b->ptr = grown;
  b->cap = (size_t)cap;
  return true;
}

void femu_ps_buf_bytes(femu_ps_buf_t *b, const void *bytes, size_t len) {
  if (!buf_reserve(b, len)) return;
  if (len > 0U) memcpy(b->ptr + b->len, bytes, len);
  b->len += len;
  b->ptr[b->len] = '\0';
}

void femu_ps_buf_str(femu_ps_buf_t *b, const char *s) {
  femu_ps_buf_bytes(b, s, strlen(s));
}

void femu_ps_buf_slice(femu_ps_buf_t *b, femu_slice_t s) {
  femu_ps_buf_bytes(b, s.ptr, s.len);
}

void femu_ps_buf_u64(femu_ps_buf_t *b, uint64_t v) {
  char digits[20];
  size_t n = 0U;
  do {
    digits[sizeof(digits) - 1U - n] = (char)('0' + (int)(v % 10U));
    v /= 10U;
    n++;
  } while (v != 0U);
  femu_ps_buf_bytes(b, digits + sizeof(digits) - n, n);
}

void femu_ps_buf_scalar(femu_ps_buf_t *b, uint32_t c) {
  uint8_t out[4] = {0U, 0U, 0U, 0U};
  uint32_t n = femu_ps_utf8_put(out, c);
  femu_ps_buf_bytes(b, out, n);
}


bool femu_ps_debug_escapes_scalar(uint32_t scalar) {
  return femu_ps_ranges_contain(femu_ps_debug_escape_first, femu_ps_debug_escape_last, femu_ps_debug_escape_count,
                                scalar);
}

void femu_ps_buf_debug_str(femu_ps_buf_t *b, const uint8_t *text, size_t len) {
  femu_ps_buf_bytes(b, "\"", 1U);
  size_t at = 0U;
  while (at < len) {
    size_t step = 0U;
    uint32_t c = femu_ps_utf8_scalar_at(text, len, at, &step);
    if (step == 0U) {
      /* Not reachable for a `&str`; never copy a stray byte into a message. */
      femu_ps_buf_str(b, "\\u{fffd}");
      at++;
      continue;
    }
    uint8_t letter = femu_ps_debug_escape(c);
    if (letter != 0U) {
      char esc[2] = {'\\', (char)letter};
      femu_ps_buf_bytes(b, esc, 2U);
    } else if (femu_ps_debug_escapes_scalar(c)) {
      char hex[8];
      uint32_t n = femu_ps_hex_width(c);
      uint32_t v = c;
      for (uint32_t k = 0U; k < n; k++) {
        hex[n - 1U - k] = (char)femu_ps_hex_char(v % 16U);
        v /= 16U;
      }
      femu_ps_buf_str(b, "\\u{");
      femu_ps_buf_bytes(b, hex, n);
      femu_ps_buf_bytes(b, "}", 1U);
    } else {
      femu_ps_buf_bytes(b, text + at, step);
    }
    at += step;
  }
  femu_ps_buf_bytes(b, "\"", 1U);
}

bool femu_ps_fail_buf(femu_ps_error_t *err, femu_ps_code_t code, femu_ps_buf_t *b) {
  if (err == NULL) {
    femu_ps_buf_free(b);
    return false;
  }
  femu_ps_error_reset(err);
  err->code = code;
  if (b->failed || b->ptr == NULL) {
    err->message = NULL;
    err->message_len = 0U;
    err->out_of_memory = b->failed;
    femu_ps_buf_free(b);
    return false;
  }
  err->message = b->ptr;
  err->message_len = b->len;
  err->out_of_memory = false;
  femu_ps_buf_init(b);
  return false;
}

bool femu_ps_fail_oom(femu_ps_error_t *err) {
  femu_ps_fail(err, FEMU_PS_RESOURCE_EXHAUSTED, "out of memory");
  if (err != NULL) err->out_of_memory = true;
  return false;
}

bool femu_ps_fail(femu_ps_error_t *err, femu_ps_code_t code, const char *message) {
  femu_ps_buf_t b;
  femu_ps_buf_init(&b);
  femu_ps_buf_str(&b, message);
  return femu_ps_fail_buf(err, code, &b);
}
