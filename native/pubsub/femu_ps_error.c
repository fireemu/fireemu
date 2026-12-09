#include "femu_ps_error.h"

#include <stdlib.h>
#include <string.h>

#include "femu_ps_label.h"

const char *femu_ps_code_name(femu_ps_code_t code) {
  switch (code) {
    case FEMU_PS_OK: return "OK";
    case FEMU_PS_INVALID_ARGUMENT: return "INVALID_ARGUMENT";
    case FEMU_PS_NOT_FOUND: return "NOT_FOUND";
    case FEMU_PS_ALREADY_EXISTS: return "ALREADY_EXISTS";
    case FEMU_PS_FAILED_PRECONDITION: return "FAILED_PRECONDITION";
    case FEMU_PS_RESOURCE_EXHAUSTED: return "RESOURCE_EXHAUSTED";
    case FEMU_PS_UNIMPLEMENTED: return "UNIMPLEMENTED";
  }
  return "UNKNOWN";
}

void femu_ps_error_init(femu_ps_error_t *err) {
  err->code = FEMU_PS_OK;
  err->message = NULL;
  err->message_len = 0U;
  err->out_of_memory = false;
}

void femu_ps_error_reset(femu_ps_error_t *err) {
  free(err->message);
  femu_ps_error_init(err);
}

const char *femu_ps_error_message(const femu_ps_error_t *err) {
  return err->message != NULL ? err->message : "";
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
  if (extra > SIZE_MAX - 1U - b->len) {
    b->failed = true;
    return false;
  }
  size_t need = b->len + extra + 1U;
  if (need <= b->cap) return true;
  size_t cap = b->cap < 64U ? 64U : b->cap;
  while (cap < need) {
    cap = cap > SIZE_MAX / 2U ? need : cap * 2U;
  }
  char *grown = realloc(b->ptr, cap);
  if (grown == NULL) {
    b->failed = true;
    return false;
  }
  b->ptr = grown;
  b->cap = cap;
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
  uint8_t out[4];
  size_t n;
  if (c < 0x80U) {
    out[0] = (uint8_t)c;
    n = 1U;
  } else if (c < 0x800U) {
    out[0] = (uint8_t)(0xC0U | (c >> 6));
    out[1] = (uint8_t)(0x80U | (c & 0x3FU));
    n = 2U;
  } else if (c < 0x10000U) {
    out[0] = (uint8_t)(0xE0U | (c >> 12));
    out[1] = (uint8_t)(0x80U | ((c >> 6) & 0x3FU));
    out[2] = (uint8_t)(0x80U | (c & 0x3FU));
    n = 3U;
  } else {
    out[0] = (uint8_t)(0xF0U | (c >> 18));
    out[1] = (uint8_t)(0x80U | ((c >> 12) & 0x3FU));
    out[2] = (uint8_t)(0x80U | ((c >> 6) & 0x3FU));
    out[3] = (uint8_t)(0x80U | (c & 0x3FU));
    n = 4U;
  }
  femu_ps_buf_bytes(b, out, n);
}

uint32_t femu_ps_utf8_scalar_at(const uint8_t *text, size_t len, size_t at, size_t *step) {
  size_t n = femu_utf8_step(text, len, at);
  *step = n;
  uint8_t b0 = text[at];
  switch (n) {
    case 2U: return ((uint32_t)(b0 & 0x1FU) << 6) | (uint32_t)(text[at + 1U] & 0x3FU);
    case 3U:
      return ((uint32_t)(b0 & 0x0FU) << 12) | ((uint32_t)(text[at + 1U] & 0x3FU) << 6) |
             (uint32_t)(text[at + 2U] & 0x3FU);
    case 4U:
      return ((uint32_t)(b0 & 0x07U) << 18) | ((uint32_t)(text[at + 1U] & 0x3FU) << 12) |
             ((uint32_t)(text[at + 2U] & 0x3FU) << 6) | (uint32_t)(text[at + 3U] & 0x3FU);
    default: return b0;
  }
}

bool femu_ps_debug_escapes_scalar(uint32_t scalar) {
  return femu_ps_ranges_contain(femu_ps_debug_escape_first, femu_ps_debug_escape_last, femu_ps_debug_escape_count,
                                scalar);
}

void femu_ps_buf_debug_str(femu_ps_buf_t *b, const uint8_t *text, size_t len) {
  static const char kHex[] = "0123456789abcdef";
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
    const char *esc = NULL;
    switch (c) {
      case '"': esc = "\\\""; break;
      case '\\': esc = "\\\\"; break;
      case '\n': esc = "\\n"; break;
      case '\t': esc = "\\t"; break;
      case '\r': esc = "\\r"; break;
      case 0U: esc = "\\0"; break;
      default: break;
    }
    if (esc != NULL) {
      femu_ps_buf_str(b, esc);
    } else if (femu_ps_debug_escapes_scalar(c)) {
      char hex[8];
      size_t n = 0U;
      uint32_t v = c;
      do {
        hex[sizeof(hex) - 1U - n] = kHex[v & 0xFU];
        v >>= 4;
        n++;
      } while (v != 0U);
      femu_ps_buf_str(b, "\\u{");
      femu_ps_buf_bytes(b, hex + sizeof(hex) - n, n);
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
  free(err->message);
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

bool femu_ps_fail(femu_ps_error_t *err, femu_ps_code_t code, const char *message) {
  femu_ps_buf_t b;
  femu_ps_buf_init(&b);
  femu_ps_buf_str(&b, message);
  return femu_ps_fail_buf(err, code, &b);
}
