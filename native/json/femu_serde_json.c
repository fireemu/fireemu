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
  femu_serde_code_t code; /* the first error */
  size_t at;       /* its byte position */
} sj_t;

/* `error`: the position is what was consumed. */
static bool sj_error(sj_t *s, femu_serde_code_t code) {
  s->code = code;
  s->at = s->i;
  return false;
}

/* `peek_error`: the position includes the byte peeked at, if there is one. */
static bool sj_peek_error(sj_t *s, femu_serde_code_t code) {
  s->code = code;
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
    if (s->i >= s->n) return sj_error(s, FEMU_SERDE_EOF_WHILE_PARSING_VALUE);
    uint8_t ch = s->p[s->i++];
    if (ch != (uint8_t)*rest) return sj_error(s, FEMU_SERDE_EXPECTED_SOME_IDENT);
  }
  return true;
}

#ifdef FEMU_TEST_ALLOC_COUNTERS
_Thread_local bool femu_serde_test_fail_allocation;
#endif

static char *sj_allocate_number(size_t size) {
#ifdef FEMU_TEST_ALLOC_COUNTERS
  if (femu_serde_test_fail_allocation) return NULL;
#endif
  return malloc(size);
}

/* Whether the number text overflows an f64 (serde_json's NumberOutOfRange). */
static bool sj_out_of_range(const uint8_t *text, size_t len) {
  char small[64];
  char *copy = len < sizeof small ? small : sj_allocate_number(len + 1U);
  if (copy == NULL) return false;
  memcpy(copy, text, len);
  copy[len] = '\0';
  double v = strtod(copy, NULL);
  if (copy != small) free(copy);
  return v == HUGE_VAL || v == -HUGE_VAL;
}

/* `parse_any_number` from its first byte (after a `-`). */
static bool sj_number(sj_t *s, size_t start) {
  if (s->i >= s->n) return sj_error(s, FEMU_SERDE_EOF_WHILE_PARSING_VALUE); /* `-` at the end */
  uint8_t c = s->p[s->i++];
  bool zero_significand = c == '0';
  if (c == '0') {
    if (sj_digit(s)) return sj_peek_error(s, FEMU_SERDE_INVALID_NUMBER);
  } else if (c >= '1' && c <= '9') {
    while (sj_digit(s)) s->i++;
  } else {
    return sj_error(s, FEMU_SERDE_INVALID_NUMBER);
  }
  if (s->i < s->n && s->p[s->i] == '.') {
    s->i++;
    bool any = false;
    while (sj_digit(s)) {
      if (s->p[s->i] != '0') zero_significand = false;
      s->i++;
      any = true;
    }
    if (!any) return sj_peek_error(s, s->i < s->n ? FEMU_SERDE_INVALID_NUMBER : FEMU_SERDE_EOF_WHILE_PARSING_VALUE);
  }
  if (s->i < s->n && (s->p[s->i] == 'e' || s->p[s->i] == 'E')) {
    s->i++;
    bool positive_exp = true;
    if (s->i < s->n && (s->p[s->i] == '+' || s->p[s->i] == '-')) positive_exp = s->p[s->i++] == '+';
    if (s->i >= s->n) return sj_error(s, FEMU_SERDE_EOF_WHILE_PARSING_VALUE);
    uint8_t first = s->p[s->i++];
    if (first < '0' || first > '9') return sj_error(s, FEMU_SERDE_INVALID_NUMBER);
    int64_t exp = first - '0';
    while (sj_digit(s)) {
      int64_t digit = s->p[s->i++] - '0';
      if (exp > (INT32_MAX - digit) / 10) {
        /* `parse_exponent_overflow`: past i32, a non-zero number with a positive exponent is out of range. */
        if (!zero_significand && positive_exp) return sj_error(s, FEMU_SERDE_NUMBER_OUT_OF_RANGE);
        while (sj_digit(s)) s->i++;
        return true;
      }
      exp = exp * 10 + digit;
    }
  }
  if (sj_out_of_range(s->p + start, s->i - start)) return sj_error(s, FEMU_SERDE_NUMBER_OUT_OF_RANGE);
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
    return sj_error(s, FEMU_SERDE_EOF_WHILE_PARSING_STRING);
  }
  uint32_t v = 0U;
  bool bad = false;
  for (int k = 0; k < 4; k++) {
    int h = sj_hex(s->p[s->i++]);
    bad |= h < 0;
    v = v * 16U + (uint32_t)(h < 0 ? 0 : h);
  }
  if (bad) return sj_error(s, FEMU_SERDE_INVALID_ESCAPE);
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
    if (s->i >= s->n) return sj_error(s, FEMU_SERDE_EOF_WHILE_PARSING_STRING);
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
      sj_error(s, FEMU_SERDE_INVALID_UNICODE_CODE_POINT);
      size_t tail = decoded - bad;
      size_t line_start = s->at;
      while (line_start > 0U && s->p[line_start - 1U] != '\n') line_start--;
      s->at = s->at - line_start > tail ? s->at - tail : line_start; /* `column.saturating_sub` */
      return false;
    }
    if (ch == '\\') {
      s->i++;
      if (s->i >= s->n) return sj_error(s, FEMU_SERDE_EOF_WHILE_PARSING_STRING);
      uint8_t e = s->p[s->i++];
      if (e == 'u') {
        uint32_t v;
        if (!sj_hex4(s, &v)) return false;
        if (v >= 0xDC00U && v <= 0xDFFFU) return sj_error(s, FEMU_SERDE_LONE_LEADING_SURROGATE_IN_HEX_ESCAPE);
        if (v >= 0xD800U && v <= 0xDBFFU) {
          if (s->i >= s->n) return sj_error(s, FEMU_SERDE_EOF_WHILE_PARSING_STRING);
          if (s->p[s->i++] != '\\') return sj_error(s, FEMU_SERDE_UNEXPECTED_END_OF_HEX_ESCAPE);
          if (s->i >= s->n) return sj_error(s, FEMU_SERDE_EOF_WHILE_PARSING_STRING);
          if (s->p[s->i++] != 'u') return sj_error(s, FEMU_SERDE_UNEXPECTED_END_OF_HEX_ESCAPE);
          uint32_t low;
          if (!sj_hex4(s, &low)) return false;
          if (low < 0xDC00U || low > 0xDFFFU) return sj_error(s, FEMU_SERDE_LONE_LEADING_SURROGATE_IN_HEX_ESCAPE);
          decoded += 4U;
        } else {
          decoded += v < 0x80U ? 1U : v < 0x800U ? 2U : 3U;
        }
      } else if (e != '"' && e != '\\' && e != '/' && e != 'b' && e != 'f' && e != 'n' && e != 'r' && e != 't') {
        return sj_error(s, FEMU_SERDE_INVALID_ESCAPE);
      } else {
        decoded += 1U;
      }
      run = s->i;
      continue;
    }
    s->i++;
    if (ch < 0x20U) return sj_error(s, FEMU_SERDE_CONTROL_CHARACTER_WHILE_PARSING_STRING);
  }
}

/* `visit_seq` with `has_next_element`. */
static bool sj_array(sj_t *s, uint32_t depth) {
  bool first = true;
  for (;;) {
    sj_ws(s);
    if (s->i >= s->n) return sj_peek_error(s, FEMU_SERDE_EOF_WHILE_PARSING_LIST);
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
      if (s->i >= s->n) return sj_peek_error(s, FEMU_SERDE_EOF_WHILE_PARSING_VALUE);
      if (s->p[s->i] == ']') return sj_peek_error(s, FEMU_SERDE_TRAILING_COMMA);
    } else {
      return sj_peek_error(s, FEMU_SERDE_EXPECTED_LIST_COMMA_OR_END);
    }
    if (!sj_value(s, depth)) return false;
  }
}

/* `visit_map` with `has_next_key` and `parse_object_colon`. */
static bool sj_object(sj_t *s, uint32_t depth) {
  bool first = true;
  for (;;) {
    sj_ws(s);
    if (s->i >= s->n) return sj_peek_error(s, FEMU_SERDE_EOF_WHILE_PARSING_OBJECT);
    uint8_t peek = s->p[s->i];
    if (peek == '}') {
      s->i++;
      return true;
    }
    if (first) {
      first = false;
      if (peek != '"') return sj_peek_error(s, FEMU_SERDE_KEY_MUST_BE_A_STRING);
    } else if (peek == ',') {
      s->i++;
      sj_ws(s);
      if (s->i >= s->n) return sj_peek_error(s, FEMU_SERDE_EOF_WHILE_PARSING_VALUE);
      if (s->p[s->i] == '}') return sj_peek_error(s, FEMU_SERDE_TRAILING_COMMA);
      if (s->p[s->i] != '"') return sj_peek_error(s, FEMU_SERDE_KEY_MUST_BE_A_STRING);
    } else {
      return sj_peek_error(s, FEMU_SERDE_EXPECTED_OBJECT_COMMA_OR_END);
    }
    s->i++;
    if (!sj_string(s)) return false;
    sj_ws(s);
    if (s->i >= s->n) return sj_peek_error(s, FEMU_SERDE_EOF_WHILE_PARSING_OBJECT);
    if (s->p[s->i] != ':') return sj_peek_error(s, FEMU_SERDE_EXPECTED_COLON);
    s->i++;
    if (!sj_value(s, depth)) return false;
  }
}

/* `deserialize_any`; `depth` is serde_json's `remaining_depth`. */
static bool sj_value(sj_t *s, uint32_t depth) {
  sj_ws(s);
  if (s->i >= s->n) return sj_peek_error(s, FEMU_SERDE_EOF_WHILE_PARSING_VALUE);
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
      if (depth <= 1U) return sj_peek_error(s, FEMU_SERDE_RECURSION_LIMIT_EXCEEDED);
      s->i++;
      return c == '[' ? sj_array(s, depth - 1U) : sj_object(s, depth - 1U);
    default:
      if (c >= '0' && c <= '9') return sj_number(s, start);
      return sj_peek_error(s, FEMU_SERDE_EXPECTED_SOME_VALUE);
  }
}

bool femu_serde_json_validate(femu_slice_t text, femu_serde_diag_t *out) {
  sj_t s = {text.ptr, text.len, 0U, FEMU_SERDE_MESSAGE, 0U};
  bool ok = sj_value(&s, FEMU_SERDE_MAX_DEPTH + 1U);
  if (ok) {
    sj_ws(&s);
    if (s.i < s.n) ok = sj_peek_error(&s, FEMU_SERDE_TRAILING_CHARACTERS);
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
  femu_serde_category_t category = FEMU_SERDE_SYNTAX;
  switch (s.code) {
    case FEMU_SERDE_EOF_WHILE_PARSING_LIST:
    case FEMU_SERDE_EOF_WHILE_PARSING_OBJECT:
    case FEMU_SERDE_EOF_WHILE_PARSING_STRING:
    case FEMU_SERDE_EOF_WHILE_PARSING_VALUE:
      category = FEMU_SERDE_EOF;
      break;
    default: break;
  }
  *out = (femu_serde_diag_t){s.code, category, line, s.at - line_start, s.at, NULL};
  return false;
}

void femu_json_render_serde(const femu_serde_diag_t *d, char *buf, size_t cap) {
  const char *msg;
  switch (d->code) {
    case FEMU_SERDE_MESSAGE:
    case FEMU_SERDE_IO_ERROR:
      msg = d->detail;
      break;
    case FEMU_SERDE_EOF_WHILE_PARSING_LIST: msg = "EOF while parsing a list"; break;
    case FEMU_SERDE_EOF_WHILE_PARSING_OBJECT: msg = "EOF while parsing an object"; break;
    case FEMU_SERDE_EOF_WHILE_PARSING_STRING: msg = "EOF while parsing a string"; break;
    case FEMU_SERDE_EOF_WHILE_PARSING_VALUE: msg = "EOF while parsing a value"; break;
    case FEMU_SERDE_EXPECTED_COLON: msg = "expected `:`"; break;
    case FEMU_SERDE_EXPECTED_LIST_COMMA_OR_END: msg = "expected `,` or `]`"; break;
    case FEMU_SERDE_EXPECTED_OBJECT_COMMA_OR_END: msg = "expected `,` or `}`"; break;
    case FEMU_SERDE_EXPECTED_SOME_IDENT: msg = "expected ident"; break;
    case FEMU_SERDE_EXPECTED_SOME_VALUE: msg = "expected value"; break;
    case FEMU_SERDE_EXPECTED_DOUBLE_QUOTE: msg = "expected `\"`"; break;
    case FEMU_SERDE_INVALID_ESCAPE: msg = "invalid escape"; break;
    case FEMU_SERDE_INVALID_NUMBER: msg = "invalid number"; break;
    case FEMU_SERDE_NUMBER_OUT_OF_RANGE: msg = "number out of range"; break;
    case FEMU_SERDE_INVALID_UNICODE_CODE_POINT: msg = "invalid unicode code point"; break;
    case FEMU_SERDE_CONTROL_CHARACTER_WHILE_PARSING_STRING: msg = "control character (\\u0000-\\u001F) found while parsing a string"; break;
    case FEMU_SERDE_KEY_MUST_BE_A_STRING: msg = "key must be a string"; break;
    case FEMU_SERDE_EXPECTED_NUMERIC_KEY: msg = "invalid value: expected key to be a number in quotes"; break;
    case FEMU_SERDE_FLOAT_KEY_MUST_BE_FINITE: msg = "float key must be finite (got NaN or +/-inf)"; break;
    case FEMU_SERDE_LONE_LEADING_SURROGATE_IN_HEX_ESCAPE: msg = "lone leading surrogate in hex escape"; break;
    case FEMU_SERDE_TRAILING_COMMA: msg = "trailing comma"; break;
    case FEMU_SERDE_TRAILING_CHARACTERS: msg = "trailing characters"; break;
    case FEMU_SERDE_UNEXPECTED_END_OF_HEX_ESCAPE: msg = "unexpected end of hex escape"; break;
    case FEMU_SERDE_RECURSION_LIMIT_EXCEEDED: msg = "recursion limit exceeded"; break;
    case FEMU_SERDE_NESTED_RAW_VALUE: msg = "unsupported nesting of RawValue"; break;
    case FEMU_SERDE_RAW_VALUE_WHITESPACE: msg = "RawValue has leading or trailing whitespace"; break;
    default: msg = ""; break;
  }
  if (d->line == 0U) {
    (void)snprintf(buf, cap, "%s", msg);
  } else {
    (void)snprintf(buf, cap, "%s at line %zu column %zu", msg, d->line, d->column);
  }
}

bool femu_serde_json_check(femu_slice_t text, char message[FEMU_SERDE_MESSAGE_SIZE]) {
  femu_serde_diag_t diag;
  if (femu_serde_json_validate(text, &diag)) return true;
  femu_json_render_serde(&diag, message, FEMU_SERDE_MESSAGE_SIZE);
  return false;
}
