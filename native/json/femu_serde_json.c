#include "femu_serde_json.h"
#include "femu_serde_position.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
  const uint8_t *p;
  size_t n;
  size_t i;
  const char *msg; /* the first error */
  size_t at;       /* its byte position */
} sj_t;

/* `error`: the position is what was consumed. */
static bool sj_error(sj_t *s, const char *msg) {
  s->msg = msg;
  s->at = s->i;
  return false;
}

/* `peek_error`: the position includes the byte peeked at, if there is one. */
static bool sj_peek_error(sj_t *s, const char *msg) {
  s->msg = msg;
  s->at = femu_serde_peek_position(s->i, s->n);
  return false;
}

static void sj_ws(sj_t *s) {
  while (s->i < s->n && (s->p[s->i] == ' ' || s->p[s->i] == '\n' || s->p[s->i] == '\t' || s->p[s->i] == '\r')) s->i++;
}

static bool sj_digit(const sj_t *s) { return s->i < s->n && s->p[s->i] >= '0' && s->p[s->i] <= '9'; }

static bool sj_value(sj_t *s, uint32_t depth);

static bool sj_ident(sj_t *s, const char *rest) {
  for (; *rest != '\0'; rest++) {
    if (s->i >= s->n) return sj_error(s, "EOF while parsing a value");
    uint8_t ch = s->p[s->i++];
    if (ch != (uint8_t)*rest) return sj_error(s, "expected ident");
  }
  return true;
}

/* Whether the number text overflows an f64 (serde_json's NumberOutOfRange). */
static bool sj_out_of_range(const uint8_t *text, size_t len) {
  char small[64];
  char *copy = len < sizeof(small) ? small : (char *)malloc(len + 1U);
  if (copy == NULL) return false;
  memcpy(copy, text, len);
  copy[len] = '\0';
  double v = strtod(copy, NULL);
  if (copy != small) free(copy);
  return v == HUGE_VAL || v == -HUGE_VAL;
}

/* `parse_any_number` from its first byte (after a `-`). */
static bool sj_number(sj_t *s, size_t start) {
  if (s->i >= s->n) return sj_error(s, "EOF while parsing a value"); /* `-` at the end */
  uint8_t c = s->p[s->i++];
  bool zero_significand = c == '0';
  if (c == '0') {
    if (sj_digit(s)) return sj_peek_error(s, "invalid number");
  } else if (c >= '1' && c <= '9') {
    while (sj_digit(s)) s->i++;
  } else {
    return sj_error(s, "invalid number");
  }
  if (s->i < s->n && s->p[s->i] == '.') {
    s->i++;
    bool any = false;
    while (sj_digit(s)) {
      if (s->p[s->i] != '0') zero_significand = false;
      s->i++;
      any = true;
    }
    if (!any) return sj_peek_error(s, s->i < s->n ? "invalid number" : "EOF while parsing a value");
  }
  if (s->i < s->n && (s->p[s->i] == 'e' || s->p[s->i] == 'E')) {
    s->i++;
    bool positive_exp = true;
    if (s->i < s->n && (s->p[s->i] == '+' || s->p[s->i] == '-')) positive_exp = s->p[s->i++] == '+';
    if (s->i >= s->n) return sj_error(s, "EOF while parsing a value");
    uint8_t first = s->p[s->i++];
    if (first < '0' || first > '9') return sj_error(s, "invalid number");
    int64_t exp = first - '0';
    while (sj_digit(s)) {
      int64_t digit = s->p[s->i++] - '0';
      if (exp > (INT32_MAX - digit) / 10) {
        /* `parse_exponent_overflow`: past i32, a non-zero number with a positive exponent is out of range. */
        if (!zero_significand && positive_exp) return sj_error(s, "number out of range");
        while (sj_digit(s)) s->i++;
        return true;
      }
      exp = exp * 10 + digit;
    }
  }
  if (sj_out_of_range(s->p + start, s->i - start)) return sj_error(s, "number out of range");
  return true;
}

static int sj_hex(uint8_t ch) {
  if (ch >= '0' && ch <= '9') return ch - '0';
  if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
  if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
  return -1;
}

/* `SliceRead::decode_hex_escape`: fewer than four bytes left is EOF (at the end); otherwise all four are consumed
 * before a bad digit is reported. */
static bool sj_hex4(sj_t *s, uint32_t *out) {
  if (s->n - s->i < 4U) {
    s->i = s->n;
    return sj_error(s, "EOF while parsing a string");
  }
  uint32_t v = 0U;
  bool bad = false;
  for (int k = 0; k < 4; k++) {
    int h = sj_hex(s->p[s->i++]);
    bad |= h < 0;
    v = v * 16U + (uint32_t)(h < 0 ? 0 : h);
  }
  if (bad) return sj_error(s, "invalid escape");
  *out = v;
  return true;
}

/* `str::from_utf8(..).valid_up_to()`: the length of the longest prefix that is whole, valid UTF-8 (no overlong forms,
 * no surrogates, nothing above U+10FFFF). */
static size_t sj_utf8_valid_up_to(const uint8_t *p, size_t n) {
  size_t i = 0U;
  while (i < n) {
    uint8_t b = p[i];
    size_t w;
    uint8_t lo = 0x80U, hi = 0xBFU; /* the allowed range of the second byte */
    if (b < 0x80U) {
      i++;
      continue;
    } else if (b >= 0xC2U && b <= 0xDFU) {
      w = 2U;
    } else if (b >= 0xE0U && b <= 0xEFU) {
      w = 3U;
      if (b == 0xE0U) lo = 0xA0U;
      if (b == 0xEDU) hi = 0x9FU;
    } else if (b >= 0xF0U && b <= 0xF4U) {
      w = 4U;
      if (b == 0xF0U) lo = 0x90U;
      if (b == 0xF4U) hi = 0x8FU;
    } else {
      return i;
    }
    if (n - i < w || p[i + 1U] < lo || p[i + 1U] > hi) return i;
    for (size_t k = 2U; k < w; k++) {
      if ((p[i + k] & 0xC0U) != 0x80U) return i;
    }
    i += w;
  }
  return n;
}

/* `parse_str` after the opening quote. serde_json copies the raw runs and the decoded escapes into one buffer and checks
 * it as UTF-8 when the string closes; the error points at the first invalid byte by stepping back from the closing
 * quote by the buffer's length after that byte (`as_str`, approximate when escapes follow it). */
static bool sj_string(sj_t *s) {
  size_t run = s->i;     /* the raw run since the last escape */
  size_t decoded = 0U;   /* bytes in serde_json's buffer before `run` */
  size_t bad = SIZE_MAX; /* the buffer offset of the first invalid byte */
  for (;;) {
    if (s->i >= s->n) return sj_error(s, "EOF while parsing a string");
    uint8_t ch = s->p[s->i];
    if (ch == '"' || ch == '\\') {
      size_t len = s->i - run;
      if (bad == SIZE_MAX) {
        size_t ok = sj_utf8_valid_up_to(s->p + run, len);
        if (ok < len) bad = decoded + ok;
      }
      decoded += len;
    }
    if (ch == '"') {
      s->i++;
      if (bad == SIZE_MAX) return true;
      sj_error(s, "invalid unicode code point");
      size_t tail = decoded - bad;
      size_t line_start = s->at;
      while (line_start > 0U && s->p[line_start - 1U] != '\n') line_start--;
      s->at = s->at - line_start > tail ? s->at - tail : line_start; /* `column.saturating_sub` */
      return false;
    }
    if (ch == '\\') {
      s->i++;
      if (s->i >= s->n) return sj_error(s, "EOF while parsing a string");
      uint8_t e = s->p[s->i++];
      if (e == 'u') {
        uint32_t v;
        if (!sj_hex4(s, &v)) return false;
        if (v >= 0xDC00U && v <= 0xDFFFU) return sj_error(s, "lone leading surrogate in hex escape");
        if (v >= 0xD800U && v <= 0xDBFFU) {
          if (s->i >= s->n) return sj_error(s, "EOF while parsing a string");
          if (s->p[s->i++] != '\\') return sj_error(s, "unexpected end of hex escape");
          if (s->i >= s->n) return sj_error(s, "EOF while parsing a string");
          if (s->p[s->i++] != 'u') return sj_error(s, "unexpected end of hex escape");
          uint32_t low;
          if (!sj_hex4(s, &low)) return false;
          if (low < 0xDC00U || low > 0xDFFFU) return sj_error(s, "lone leading surrogate in hex escape");
          decoded += 4U;
        } else {
          decoded += v < 0x80U ? 1U : v < 0x800U ? 2U : 3U;
        }
      } else if (e != '"' && e != '\\' && e != '/' && e != 'b' && e != 'f' && e != 'n' && e != 'r' && e != 't') {
        return sj_error(s, "invalid escape");
      } else {
        decoded += 1U;
      }
      run = s->i;
      continue;
    }
    s->i++;
    if (ch < 0x20U) return sj_error(s, "control character (\\u0000-\\u001F) found while parsing a string");
  }
}

/* `visit_seq` with `has_next_element`. */
static bool sj_array(sj_t *s, uint32_t depth) {
  bool first = true;
  for (;;) {
    sj_ws(s);
    if (s->i >= s->n) return sj_peek_error(s, "EOF while parsing a list");
    uint8_t peek = s->p[s->i];
    if (peek == ']') {
      s->i++;
      return true;
    }
    if (first) {
      first = false;
    } else if (peek == ',') {
      s->i++;
      sj_ws(s);
      if (s->i >= s->n) return sj_peek_error(s, "EOF while parsing a value");
      if (s->p[s->i] == ']') return sj_peek_error(s, "trailing comma");
    } else {
      return sj_peek_error(s, "expected `,` or `]`");
    }
    if (!sj_value(s, depth)) return false;
  }
}

/* `visit_map` with `has_next_key` and `parse_object_colon`. */
static bool sj_object(sj_t *s, uint32_t depth) {
  bool first = true;
  for (;;) {
    sj_ws(s);
    if (s->i >= s->n) return sj_peek_error(s, "EOF while parsing an object");
    uint8_t peek = s->p[s->i];
    if (peek == '}') {
      s->i++;
      return true;
    }
    if (first) {
      first = false;
      if (peek != '"') return sj_peek_error(s, "key must be a string");
    } else if (peek == ',') {
      s->i++;
      sj_ws(s);
      if (s->i >= s->n) return sj_peek_error(s, "EOF while parsing a value");
      if (s->p[s->i] == '}') return sj_peek_error(s, "trailing comma");
      if (s->p[s->i] != '"') return sj_peek_error(s, "key must be a string");
    } else {
      return sj_peek_error(s, "expected `,` or `}`");
    }
    s->i++;
    if (!sj_string(s)) return false;
    sj_ws(s);
    if (s->i >= s->n) return sj_peek_error(s, "EOF while parsing an object");
    if (s->p[s->i] != ':') return sj_peek_error(s, "expected `:`");
    s->i++;
    if (!sj_value(s, depth)) return false;
  }
}

/* `deserialize_any`; `depth` is serde_json's `remaining_depth`. */
static bool sj_value(sj_t *s, uint32_t depth) {
  sj_ws(s);
  if (s->i >= s->n) return sj_peek_error(s, "EOF while parsing a value");
  size_t start = s->i;
  uint8_t c = s->p[s->i];
  switch (c) {
    case 'n': s->i++; return sj_ident(s, "ull");
    case 't': s->i++; return sj_ident(s, "rue");
    case 'f': s->i++; return sj_ident(s, "alse");
    case '-': s->i++; return sj_number(s, start);
    case '"': s->i++; return sj_string(s);
    case '[':
    case '{':
      if (depth <= 1U) return sj_peek_error(s, "recursion limit exceeded");
      s->i++;
      return c == '[' ? sj_array(s, depth - 1U) : sj_object(s, depth - 1U);
    default:
      if (c >= '0' && c <= '9') return sj_number(s, start);
      return sj_peek_error(s, "expected value");
  }
}

bool femu_serde_json_check(femu_slice_t text, char message[FEMU_SERDE_MESSAGE_SIZE]) {
  sj_t s = {text.ptr, text.len, 0U, NULL, 0U};
  bool ok = sj_value(&s, FEMU_SERDE_MAX_DEPTH + 1U);
  if (ok) {
    sj_ws(&s);
    if (s.i < s.n) ok = sj_peek_error(&s, "trailing characters");
  }
  if (ok) return true;
  /* `position_of_index`: lines count the newlines before the position; the column is the bytes since the last one. */
  size_t line = 1U, line_start = 0U;
  for (size_t k = 0U; k < s.at; k++) {
    if (text.ptr[k] == '\n') {
      line++;
      line_start = k + 1U;
    }
  }
  (void)snprintf(message, FEMU_SERDE_MESSAGE_SIZE, "%s at line %zu column %zu", s.msg, line, s.at - line_start);
  return false;
}
