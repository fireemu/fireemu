#include "femu_json_esf.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>

/* Production JsonStreamParser and the official emulator profile (rest/json_syntax.rs). */
static inline bool femu_json_esf_bare_letter(uint8_t byte)
  _ensures(return == ((byte >= 65 && byte <= 90) || (byte >= 97 && byte <= 122) || byte == 95 || byte == 36))
{
  return (byte >= 'A' && byte <= 'Z') || (byte >= 'a' && byte <= 'z') || byte == '_' || byte == '$';
}

static inline bool femu_json_esf_digit(uint8_t byte)
  _ensures(return == (byte >= 48 && byte <= 57))
{
  return byte >= '0' && byte <= '9';
}

static inline size_t femu_json_esf_frontend_ws(_array const uint8_t *body, size_t len, size_t at)
  _requires(body._length == len && at <= len)
  _ensures(return >= at && return <= len)
{
  size_t i = at;
  while (i < len)
    _invariant(body._length == len && i >= at && i <= len)
    _decreases(len - i)
  {
    uint8_t byte = body[i];
    if (byte != ' ' && (byte < 9U || byte > 13U)) break;
    i++;
  }
  return i;
}

static inline size_t femu_json_esf_caret_end(size_t at, size_t len)
  _requires(at <= len)
  _ensures(return >= at && return <= len && return - at <= 20)
  _ensures(((len - at <= 20) == (return == len)))
{
  return len - at > FEMU_JSON_ESF_CARET_CONTEXT ? at + FEMU_JSON_ESF_CARET_CONTEXT : len;
}

/* After femu_utf8_step rejects a scalar, consume the longest prefix that could
 * start a valid scalar. A lead byte that cannot start a scalar consumes one byte. */
static inline size_t femu_json_esf_invalid_utf8_prefix(_array const uint8_t *body, size_t len, size_t at)
  _requires(body._length == len && at < len)
  _ensures(return >= 1 && return <= 3 && return <= len - at)
{
  size_t remaining = len - at;
  uint8_t lead = body[at];
  if (remaining < 2U || lead < 0xE0U || lead > 0xF4U) return 1U;
  uint8_t second = body[at + 1U];
  uint8_t low = lead == 0xE0U ? 0xA0U : (lead == 0xF0U ? 0x90U : 0x80U);
  uint8_t high = lead == 0xEDU ? 0x9FU : (lead == 0xF4U ? 0x8FU : 0xBFU);
  if (second < low || second > high) return 1U;
  if (remaining < 3U || lead < 0xF0U) return 2U;
  uint8_t third = body[at + 2U];
  return third >= 0x80U && third <= 0xBFU ? 3U : 2U;
}

typedef struct {
  femu_arena_t *arena;
  uint8_t *buf;
  size_t len;
  size_t cap;
  bool oom;
} esf_buf_t;

static inline void esf_buf_init(esf_buf_t *b, femu_arena_t *arena, size_t init_cap) {
  memset(b, 0, sizeof(*b));
  b->arena = arena;
  if (init_cap > 0U) {
    b->buf = (uint8_t *)malloc(init_cap);
    if (b->buf == NULL) b->oom = true;
    else b->cap = init_cap;
  }
}

static inline void esf_buf_free(esf_buf_t *b) {
  free(b->buf);
  b->buf = NULL;
  b->len = 0U;
  b->cap = 0U;
}

static inline bool esf_buf_put(esf_buf_t *b, const void *src, size_t n) {
  if (b->oom) return false;
  if (n == 0U) return true;
  if (n > SIZE_MAX - b->len) {
    b->oom = true;
    return false;
  }
  size_t need = b->len + n;
  if (need > b->cap) {
    size_t ncap = b->cap == 0U ? 256U : b->cap;
    while (ncap < need) {
      if (ncap > SIZE_MAX / 2U) {
        ncap = need;
        break;
      }
      ncap *= 2U;
    }
    uint8_t *nb = (uint8_t *)realloc(b->buf, ncap);
    if (nb == NULL) {
      b->oom = true;
      return false;
    }
    b->buf = nb;
    b->cap = ncap;
  }
  memcpy(b->buf + b->len, src, n);
  b->len += n;
  return true;
}

static inline bool esf_buf_puts(esf_buf_t *b, const char *s) {
  return esf_buf_put(b, s, strlen(s));
}

static inline bool esf_buf_put_byte(esf_buf_t *b, uint8_t c) {
  return esf_buf_put(b, &c, 1U);
}

static inline bool esf_buf_finish_arena(esf_buf_t *b, femu_slice_t *out) {
  if (b->oom || b->len == SIZE_MAX) {
    esf_buf_free(b);
    return false;
  }
  uint8_t *dst = (uint8_t *)femu_arena_alloc(b->arena, b->len + 1U);
  if (dst == NULL) {
    esf_buf_free(b);
    return false;
  }
  if (b->len > 0U) memcpy(dst, b->buf, b->len);
  dst[b->len] = '\0';
  *out = femu_slice_from_bytes(dst, b->len);
  esf_buf_free(b);
  return true;
}

typedef enum {
  FS_JS_TOK_UNKNOWN = 0,
  FS_JS_TOK_STRING,
  FS_JS_TOK_NUMBER,
  FS_JS_TOK_TRUE,
  FS_JS_TOK_FALSE,
  FS_JS_TOK_NULL,
  FS_JS_TOK_BEGIN_OBJECT,
  FS_JS_TOK_END_OBJECT,
  FS_JS_TOK_BEGIN_ARRAY,
  FS_JS_TOK_END_ARRAY,
  FS_JS_TOK_COLON,
  FS_JS_TOK_COMMA,
  FS_JS_TOK_KEY
} fs_js_tok_t;

typedef struct {
  const uint8_t *body;
  size_t len;
  size_t at;
  bool finishing;
  size_t leftover;
  bool official;
  femu_arena_t *arena;
  femu_json_esf_error_t *err;
  femu_json_esf_visit_t visit;
  void *ctx;
} fs_js_parser_t;

typedef struct fs_js_arr_node {
  struct fs_js_arr_node *next;
  femu_json_val_t val;
} fs_js_arr_node_t;

static inline bool fs_js_is_alnum(uint8_t byte)
  _ensures(return == ((byte >= 65 && byte <= 90) || (byte >= 97 && byte <= 122) || byte == 95 || byte == 36 || (byte >= 48 && byte <= 57)))
{
  return femu_json_esf_bare_letter(byte) || femu_json_esf_digit(byte);
}

static void fs_js_stop_first_pass(fs_js_parser_t *p, size_t at) {
  if (!p->finishing) {
    p->finishing = true;
    p->leftover = at;
  }
}

/* Append lossy UTF-8 of `body[begin..end]` matching Rust `String::from_utf8_lossy`. */
static void fs_js_put_lossy_utf8(esf_buf_t *b, const uint8_t *body, size_t begin, size_t end) {
  for (size_t i = begin; i < end;) {
    size_t width = femu_utf8_step(body, end, i);
    if (width != 0U) {
      (void)esf_buf_put(b, body + i, width);
      i += width;
    } else {
      (void)esf_buf_puts(b, "\xef\xbf\xbd");
      i += femu_json_esf_invalid_utf8_prefix(body, end, i);
    }
  }
}

static const char *const messages[] = {
  [FEMU_JSON_ESF_HEX] = "Illegal hex string.",
  [FEMU_JSON_ESF_ESCAPE] = "Invalid escape sequence.",
  [FEMU_JSON_ESF_MISSING_LOW] = "Missing low surrogate.",
  [FEMU_JSON_ESF_LOW_SURROGATE] = "Invalid low surrogate.",
  [FEMU_JSON_ESF_CODE_POINT] = "Invalid unicode code point.",
  [FEMU_JSON_ESF_QUOTE] = "Closing quote expected in string.",
  [FEMU_JSON_ESF_UTF8] = "Encountered non UTF-8 code points.",
  [FEMU_JSON_ESF_NUMBER] = "Unable to parse number.",
  [FEMU_JSON_ESF_RANGE] = "Number exceeds the range of double.",
  [FEMU_JSON_ESF_OCTAL] = "Octal/hex numbers are not valid JSON values.",
  [FEMU_JSON_ESF_KEY_OR_END] = "Expected an object key or }.",
  [FEMU_JSON_ESF_KEY] = "Expected an object key.",
  [FEMU_JSON_ESF_COLON] = "Expected : between key:value pair.",
  [FEMU_JSON_ESF_OBJECT_SEPARATOR] = "Expected , or } after key:value pair.",
  [FEMU_JSON_ESF_ARRAY_VALUE] = "Expected a value or ] within an array.",
  [FEMU_JSON_ESF_VALUE] = "Expected a value.",
  [FEMU_JSON_ESF_ARRAY_SEPARATOR] = "Expected , or ] after array value.",
  [FEMU_JSON_ESF_TOKEN] = "Unexpected token.",
  [FEMU_JSON_ESF_TRAILING] = "Parsing terminated before end of input.",
};

bool femu_json_esf_render_storage_eof(femu_slice_t word, femu_arena_t *arena, femu_slice_t *message) {
  esf_buf_t b;
  esf_buf_init(&b, arena, 128U);
  (void)esf_buf_puts(&b, "Parse Error: Unexpected end of string. ");
  (void)esf_buf_puts(&b, messages[word.len ? FEMU_JSON_ESF_COLON : FEMU_JSON_ESF_KEY_OR_END]);
  (void)esf_buf_put_byte(&b, '\n');
  (void)esf_buf_put(&b, word.ptr, word.len);
  (void)esf_buf_put_byte(&b, '\n');
  for (size_t i = 0; i < word.len; ++i) (void)esf_buf_put_byte(&b, ' ');
  (void)esf_buf_put_byte(&b, '^');
  return esf_buf_finish_arena(&b, message);
}

bool femu_json_esf_render(const femu_json_esf_error_t *err, femu_slice_t body,
                          femu_arena_t *arena, femu_slice_t *message) {
  if ((unsigned)err->kind >= sizeof(messages) / sizeof(messages[0])) return false;
  esf_buf_t b;
  esf_buf_init(&b, arena, err->has_position ? 192U : 128U);
  (void)esf_buf_puts(&b, "Invalid JSON payload received. ");
  if (err->kind == FEMU_JSON_ESF_DEPTH) {
    femu_slice_t key = err->depth_key;
    (void)esf_buf_puts(&b, "Message too deep. Max recursion depth reached for key '");
    if (key.len <= FEMU_JSON_ESF_MAX_ECHO) {
      if (key.len > 0U) (void)esf_buf_put(&b, key.ptr, key.len);
    } else {
      size_t cut = FEMU_JSON_ESF_MAX_ECHO;
      while (cut > 0U && (key.ptr[cut] & 0xC0U) == 0x80U) {
        cut--;
      }
      if (cut > 0U) (void)esf_buf_put(&b, key.ptr, cut);
      (void)esf_buf_puts(&b, "...");
    }
    (void)esf_buf_put_byte(&b, '\'');
  } else {
    if (err->eof_prefix) (void)esf_buf_puts(&b, "Unexpected end of string. ");
    (void)esf_buf_puts(&b, messages[err->kind]);
  }
  if (err->has_position) {
    size_t at = err->position < body.len ? err->position : body.len;
    size_t begin = femu_json_esf_caret_begin(at, err->context_start);
    size_t end = femu_json_esf_caret_end(at, body.len);
    (void)esf_buf_put_byte(&b, '\n');
    fs_js_put_lossy_utf8(&b, body.ptr, begin, end);
    (void)esf_buf_put_byte(&b, '\n');
    for (size_t i = begin; i < at; i++) (void)esf_buf_put_byte(&b, ' ');
    (void)esf_buf_put_byte(&b, '^');
  }
  return esf_buf_finish_arena(&b, message);
}

static femu_json_esf_status_t fs_js_fail_pos(fs_js_parser_t *p, bool eof_prefix,
                                            femu_json_esf_kind_t kind, size_t at) {
  if (p->err != NULL) {
    *p->err = (femu_json_esf_error_t){.kind = kind, .has_position = true, .position = at,
                                      .context_start = p->finishing ? p->leftover : 0U,
                                      .eof_prefix = eof_prefix};
  }
  return FEMU_JSON_ESF_ERR_SYNTAX;
}

static femu_json_esf_status_t fs_js_fail_depth(fs_js_parser_t *p, femu_slice_t key) {
  if (p->err != NULL) {
    *p->err = (femu_json_esf_error_t){.kind = FEMU_JSON_ESF_DEPTH, .depth_key = key};
  }
  return FEMU_JSON_ESF_ERR_SYNTAX;
}

static femu_json_esf_status_t fs_js_unknown(fs_js_parser_t *p, femu_json_esf_kind_t kind) {
  fs_js_stop_first_pass(p, p->at);
  return fs_js_fail_pos(p, p->at == p->len, kind, p->at);
}

static fs_js_tok_t fs_js_next_token(fs_js_parser_t *p) {
  p->at = femu_json_esf_frontend_ws(p->body, p->len, p->at);
  if (p->at >= p->len) return FS_JS_TOK_UNKNOWN;
  uint8_t first = p->body[p->at];
  size_t rem = p->len - p->at;
  if (first == '"' || first == '\'') return FS_JS_TOK_STRING;
  if (first == '-' || femu_json_esf_digit(first)) return FS_JS_TOK_NUMBER;
  if (rem >= 4U && memcmp(p->body + p->at, "true", 4U) == 0) return FS_JS_TOK_TRUE;
  if (rem >= 5U && memcmp(p->body + p->at, "false", 5U) == 0) return FS_JS_TOK_FALSE;
  if (rem >= 4U && memcmp(p->body + p->at, "null", 4U) == 0) return FS_JS_TOK_NULL;
  switch (first) {
    case '{': return FS_JS_TOK_BEGIN_OBJECT;
    case '}': return FS_JS_TOK_END_OBJECT;
    case '[': return FS_JS_TOK_BEGIN_ARRAY;
    case ']': return FS_JS_TOK_END_ARRAY;
    case ':': return FS_JS_TOK_COLON;
    case ',': return FS_JS_TOK_COMMA;
    default:
      if (femu_json_esf_bare_letter(first)) return FS_JS_TOK_KEY;
      return FS_JS_TOK_UNKNOWN;
  }
}

static bool fs_js_hex4(const fs_js_parser_t *p, size_t at, uint32_t *out) {
  if (p->len - at < 4U) return false;
  uint32_t acc = 0U;
  for (size_t i = 0U; i < 4U; i++) {
    uint8_t nib = femu_json_esf_hex_nibble(p->body[at + i]);
    if (nib >= 16U) return false;
    acc = (acc << 4U) | (uint32_t)nib;
  }
  *out = acc;
  return true;
}

static size_t fs_js_encode_utf8(uint32_t cp, uint8_t out[4]) {
  if (cp <= 0x7FU) {
    out[0] = (uint8_t)cp;
    return 1U;
  }
  if (cp <= 0x7FFU) {
    out[0] = (uint8_t)(0xC0U | (cp >> 6U));
    out[1] = (uint8_t)(0x80U | (cp & 0x3FU));
    return 2U;
  }
  if (cp <= 0xFFFFU) {
    out[0] = (uint8_t)(0xE0U | (cp >> 12U));
    out[1] = (uint8_t)(0x80U | ((cp >> 6U) & 0x3FU));
    out[2] = (uint8_t)(0x80U | (cp & 0x3FU));
    return 3U;
  }
  out[0] = (uint8_t)(0xF0U | (cp >> 18U));
  out[1] = (uint8_t)(0x80U | ((cp >> 12U) & 0x3FU));
  out[2] = (uint8_t)(0x80U | ((cp >> 6U) & 0x3FU));
  out[3] = (uint8_t)(0x80U | (cp & 0x3FU));
  return 4U;
}

static femu_json_esf_status_t fs_js_unicode_escape(fs_js_parser_t *p,
                                                         size_t at,
                                                         size_t start,
                                                         uint32_t *out_cp,
                                                         size_t *out_consumed) {
  if (p->len - at < 6U) {
    fs_js_stop_first_pass(p, start);
    return fs_js_fail_pos(p, false, FEMU_JSON_ESF_HEX, at);
  }
  uint32_t code = 0U;
  if (!fs_js_hex4(p, at + 2U, &code)) {
    return fs_js_fail_pos(p, false, FEMU_JSON_ESF_ESCAPE, at);
  }
  if (code >= 0xD800U && code <= 0xDBFFU) {
    if (p->len - at < 12U) {
      fs_js_stop_first_pass(p, start);
      return fs_js_fail_pos(p, false, FEMU_JSON_ESF_MISSING_LOW, at);
    }
    if (p->body[at + 6U] != '\\' || p->body[at + 7U] != 'u') {
      return fs_js_fail_pos(p, false, FEMU_JSON_ESF_MISSING_LOW, at);
    }
    uint32_t low = 0U;
    if (!fs_js_hex4(p, at + 8U, &low)) {
      return fs_js_fail_pos(p, false, FEMU_JSON_ESF_ESCAPE, at);
    }
    if (low < 0xDC00U || low > 0xDFFFU) {
      return fs_js_fail_pos(p, false, FEMU_JSON_ESF_LOW_SURROGATE, at);
    }
    *out_cp = (((code & 0x3FFU) << 10U) | (low & 0x3FFU)) + 0x10000U;
    *out_consumed = 12U;
    return FEMU_JSON_ESF_OK;
  }
  if (code >= 0xDC00U && code <= 0xDFFFU) {
    return fs_js_fail_pos(p, false, FEMU_JSON_ESF_CODE_POINT, at);
  }
  *out_cp = code;
  *out_consumed = 6U;
  return FEMU_JSON_ESF_OK;
}

static femu_slice_t fs_js_bare_key(fs_js_parser_t *p) {
  size_t start = p->at;
  while (p->at < p->len && fs_js_is_alnum(p->body[p->at])) {
    p->at++;
  }
  if (p->at == p->len) {
    fs_js_stop_first_pass(p, start);
  }
  return femu_slice_from_bytes(p->body + start, p->at - start);
}

static femu_json_esf_status_t fs_js_string(fs_js_parser_t *p, femu_slice_t *out_str) {
  size_t start = p->at;
  uint8_t quote = p->body[start];
  esf_buf_t out;
  esf_buf_init(&out, p->arena, 64U);
  size_t i = start + 1U;
  for (;;) {
    if (i >= p->len) {
      esf_buf_free(&out);
      fs_js_stop_first_pass(p, p->len);
      return fs_js_fail_pos(p, false, FEMU_JSON_ESF_QUOTE, p->len);
    }
    uint8_t byte = p->body[i];
    if (byte == quote) {
      p->at = i + 1U;
      break;
    }
    if (byte != '\\') {
      if (!esf_buf_put_byte(&out, byte)) {
        esf_buf_free(&out);
        return FEMU_JSON_ESF_ERR_OOM;
      }
      i++;
      continue;
    }
    if (i + 1U >= p->len) {
      esf_buf_free(&out);
      fs_js_stop_first_pass(p, p->len);
      return fs_js_fail_pos(p, false, FEMU_JSON_ESF_QUOTE, p->len);
    }
    uint8_t escaped = p->body[i + 1U];
    if (escaped == 'u') {
      uint32_t cp = 0U;
      size_t consumed = 0U;
      femu_json_esf_status_t st = fs_js_unicode_escape(p, i, start, &cp, &consumed);
      if (st != FEMU_JSON_ESF_OK) {
        esf_buf_free(&out);
        return st;
      }
      uint8_t u8[4];
      size_t ulen = fs_js_encode_utf8(cp, u8);
      if (!esf_buf_put(&out, u8, ulen)) {
        esf_buf_free(&out);
        return FEMU_JSON_ESF_ERR_OOM;
      }
      i += consumed;
      continue;
    }
    uint8_t mapped = 0U;
    switch (escaped) {
      case 'b': mapped = 0x08U; break;
      case 'f': mapped = 0x0cU; break;
      case 'n': mapped = '\n'; break;
      case 'r': mapped = '\r'; break;
      case 't': mapped = '\t'; break;
      case 'v':
        if (p->official) {
          esf_buf_free(&out);
          return fs_js_fail_pos(p, false, FEMU_JSON_ESF_ESCAPE, i);
        }
        mapped = 0x0bU;
        break;
      case '"':
      case '\\':
      case '/':
        mapped = escaped;
        break;
      default:
        if (escaped == quote) {
          mapped = escaped;
        } else if (p->official) {
          esf_buf_free(&out);
          return fs_js_fail_pos(p, false, FEMU_JSON_ESF_ESCAPE, i);
        } else {
          mapped = escaped;
        }
        break;
    }
    if (!esf_buf_put_byte(&out, mapped)) {
      esf_buf_free(&out);
      return FEMU_JSON_ESF_ERR_OOM;
    }
    i += 2U;
  }

  if (!femu_utf8_validate(out.buf, out.len)) {
    esf_buf_free(&out);
    if (p->err != NULL) p->err->kind = FEMU_JSON_ESF_UTF8;
    return FEMU_JSON_ESF_ERR_SYNTAX;
  }
  if (!esf_buf_finish_arena(&out, out_str)) {
    return FEMU_JSON_ESF_ERR_OOM;
  }
  return FEMU_JSON_ESF_OK;
}

/* Validate Rust's `str::parse::<f64>()` decimal grammar for a token drawn from `[0-9+-x.eE]`. */
static bool fs_js_valid_rust_decimal_float(const uint8_t *text, size_t len) {
  size_t i = 0U;
  if (i < len && (text[i] == '-' || text[i] == '+')) i++;
  size_t int_digits = 0U;
  while (i < len && femu_json_esf_digit(text[i])) {
    int_digits++;
    i++;
  }
  size_t frac_digits = 0U;
  if (i < len && text[i] == '.') {
    i++;
    while (i < len && femu_json_esf_digit(text[i])) {
      frac_digits++;
      i++;
    }
  }
  if (int_digits + frac_digits == 0U) return false;
  if (i < len && (text[i] == 'e' || text[i] == 'E')) {
    i++;
    if (i < len && (text[i] == '+' || text[i] == '-')) i++;
    size_t exp_digits = 0U;
    while (i < len && femu_json_esf_digit(text[i])) {
      exp_digits++;
      i++;
    }
    if (exp_digits == 0U) return false;
  }
  return i == len;
}

static femu_json_esf_status_t fs_js_double(fs_js_parser_t *p,
                                                 const uint8_t *text,
                                                 size_t tlen,
                                                 size_t start,
                                                 femu_json_val_t *out_val) {
  if (!fs_js_valid_rust_decimal_float(text, tlen)) {
    return fs_js_fail_pos(p, false, FEMU_JSON_ESF_NUMBER, start);
  }
  char stack_buf[256];
  char *num_cstr = stack_buf;
  if (tlen >= sizeof(stack_buf)) {
    num_cstr = (char *)femu_arena_alloc_aligned(p->arena, tlen + 1U, 1U);
    if (num_cstr == NULL) return FEMU_JSON_ESF_ERR_OOM;
  }
  memcpy(num_cstr, text, tlen);
  num_cstr[tlen] = '\0';

  char *endptr = NULL;
  double dv = 0.0;
  if (!femu_json_parse_f64_c_locale(num_cstr, &endptr, &dv)) {
    return FEMU_JSON_ESF_ERR_OOM;
  }
  if (endptr != num_cstr + tlen) {
    return fs_js_fail_pos(p, false, FEMU_JSON_ESF_NUMBER, start);
  }
  if (!isfinite(dv)) {
    return fs_js_fail_pos(p, false, FEMU_JSON_ESF_RANGE, start);
  }
  out_val->kind = FEMU_JSON_DOUBLE;
  out_val->u.double_val = dv;
  return FEMU_JSON_ESF_OK;
}

static bool fs_js_parse_strict_u64(const uint8_t *text, size_t len, uint64_t limit, uint64_t *out) {
  if (len == 0U) return false;
  uint64_t acc = 0ULL;
  for (size_t i = 0U; i < len; i++) {
    if (!femu_json_esf_digit(text[i])) return false;
    uint8_t d = (uint8_t)(text[i] - '0');
    if (!femu_json_decimal_append(acc, limit, d, &acc)) return false;
  }
  *out = acc;
  return true;
}

static femu_json_esf_status_t fs_js_number(fs_js_parser_t *p, femu_json_val_t *out_val) {
  size_t start = p->at;
  size_t end = start;
  bool floating = false;
  while (end < p->len) {
    uint8_t byte = p->body[end];
    if (femu_json_esf_digit(byte) || byte == '+' || byte == '-' || byte == 'x') {
      /* part of token */
    } else if (byte == '.' || byte == 'e' || byte == 'E') {
      floating = true;
    } else {
      break;
    }
    end++;
  }
  if (end == p->len) {
    fs_js_stop_first_pass(p, start);
  }
  const uint8_t *text = p->body + start;
  size_t tlen = end - start;
  bool negative = tlen > 0U && text[0] == '-';
  bool octal = negative ? (tlen >= 3U && text[1] == '0') : (tlen >= 2U && text[0] == '0');

  femu_json_esf_status_t st = FEMU_JSON_ESF_OK;
  if (floating) {
    st = fs_js_double(p, text, tlen, start, out_val);
  } else if (octal) {
    return fs_js_fail_pos(p, false, FEMU_JSON_ESF_OCTAL, start);
  } else if (negative) {
    uint64_t mag = 0ULL;
    if (tlen >= 2U && fs_js_parse_strict_u64(text + 1U, tlen - 1U, 9223372036854775808ULL, &mag)) {
      out_val->kind = FEMU_JSON_INT64;
      if (mag == 9223372036854775808ULL) {
        out_val->u.int64_val = (-9223372036854775807LL - 1LL);
      } else {
        out_val->u.int64_val = -(int64_t)mag;
      }
    } else {
      st = fs_js_double(p, text, tlen, start, out_val);
    }
  } else {
    uint64_t uval = 0ULL;
    if (fs_js_parse_strict_u64(text, tlen, UINT64_MAX, &uval)) {
      if (uval <= (uint64_t)INT64_MAX) {
        out_val->kind = FEMU_JSON_INT64;
        out_val->u.int64_val = (int64_t)uval;
      } else {
        out_val->kind = FEMU_JSON_UINT64;
        out_val->u.uint64_val = uval;
      }
    } else {
      st = fs_js_double(p, text, tlen, start, out_val);
    }
  }
  if (st != FEMU_JSON_ESF_OK) return st;
  p->at = end;
  return FEMU_JSON_ESF_OK;
}

static femu_json_esf_status_t fs_js_value(fs_js_parser_t *p,
                                                size_t depth,
                                                femu_slice_t key,
                                                femu_json_val_t *out_val);

static femu_json_esf_status_t fs_js_object(fs_js_parser_t *p,
                                                 size_t depth,
                                                 femu_json_val_t *out_val) {
  femu_json_obj_node_t *head = NULL;
  femu_json_obj_node_t *tail = NULL;
  size_t raw_count = 0U;
  for (;;) {
    femu_slice_t key = femu_slice_from_bytes(NULL, 0U);
    fs_js_tok_t tok = fs_js_next_token(p);
    switch (tok) {
      case FS_JS_TOK_UNKNOWN:
        return fs_js_unknown(p, FEMU_JSON_ESF_KEY_OR_END);
      case FS_JS_TOK_END_OBJECT:
        if (p->official && raw_count > 0U) {
          return fs_js_fail_pos(p, false, FEMU_JSON_ESF_KEY, p->at);
        }
        p->at++;
        return femu_json_finalize_object(head, raw_count, p->arena, out_val) == FEMU_JSON_OK
                   ? FEMU_JSON_ESF_OK
                   : FEMU_JSON_ESF_ERR_OOM;
      case FS_JS_TOK_STRING: {
        femu_json_esf_status_t st = fs_js_string(p, &key);
        if (st != FEMU_JSON_ESF_OK) return st;
        break;
      }
      case FS_JS_TOK_KEY:
        key = fs_js_bare_key(p);
        break;
      case FS_JS_TOK_TRUE:
      case FS_JS_TOK_FALSE:
      case FS_JS_TOK_NULL:
        key = fs_js_bare_key(p);
        if (femu_slice_eq(key, femu_slice_from_cstr("true")) ||
            femu_slice_eq(key, femu_slice_from_cstr("false")) ||
            femu_slice_eq(key, femu_slice_from_cstr("null"))) {
          return fs_js_fail_pos(p, false, FEMU_JSON_ESF_KEY_OR_END, p->at);
        }
        break;
      default:
        return fs_js_fail_pos(p, false, FEMU_JSON_ESF_KEY_OR_END, p->at);
    }

    tok = fs_js_next_token(p);
    if (tok == FS_JS_TOK_UNKNOWN) {
      return fs_js_unknown(p, FEMU_JSON_ESF_COLON);
    }
    if (tok != FS_JS_TOK_COLON) {
      return fs_js_fail_pos(p, false, FEMU_JSON_ESF_COLON, p->at);
    }
    p->at++;

    femu_json_obj_node_t *node =
        (femu_json_obj_node_t *)femu_arena_calloc(p->arena, 1U, sizeof(femu_json_obj_node_t));
    if (node == NULL) return FEMU_JSON_ESF_ERR_OOM;
    node->key = key;
    node->seq_order = raw_count;

    femu_json_esf_status_t vst = fs_js_value(p, depth, key, &node->val);
    if (vst != FEMU_JSON_ESF_OK) return vst;

    if (tail == NULL) {
      head = node;
      tail = node;
    } else {
      tail->next = node;
      tail = node;
    }
    raw_count++;

    tok = fs_js_next_token(p);
    if (tok == FS_JS_TOK_UNKNOWN) {
      return fs_js_unknown(p, FEMU_JSON_ESF_OBJECT_SEPARATOR);
    }
    if (tok == FS_JS_TOK_END_OBJECT) {
      p->at++;
      return femu_json_finalize_object(head, raw_count, p->arena, out_val) == FEMU_JSON_OK
                 ? FEMU_JSON_ESF_OK
                 : FEMU_JSON_ESF_ERR_OOM;
    }
    if (tok == FS_JS_TOK_COMMA) {
      p->at++;
    } else {
      return fs_js_fail_pos(p, false, FEMU_JSON_ESF_OBJECT_SEPARATOR, p->at);
    }
  }
}

static femu_json_esf_status_t fs_js_finish_array(fs_js_arr_node_t *head,
                                                       size_t count,
                                                       femu_arena_t *arena,
                                                       femu_json_val_t *out_val) {
  out_val->kind = FEMU_JSON_ARRAY;
  out_val->u.array_val.count = count;
  if (count == 0U) {
    out_val->u.array_val.items = NULL;
    return FEMU_JSON_ESF_OK;
  }
  femu_json_val_t *items = (femu_json_val_t *)femu_arena_alloc(arena, count * sizeof(femu_json_val_t));
  if (items == NULL) return FEMU_JSON_ESF_ERR_OOM;
  size_t idx = 0U;
  for (fs_js_arr_node_t *n = head; n != NULL; n = n->next) {
    items[idx++] = n->val;
  }
  out_val->u.array_val.items = items;
  return FEMU_JSON_ESF_OK;
}

static femu_json_esf_status_t fs_js_array(fs_js_parser_t *p,
                                                size_t depth,
                                                femu_slice_t key,
                                                femu_json_val_t *out_val) {
  fs_js_arr_node_t *head = NULL;
  fs_js_arr_node_t *tail = NULL;
  size_t count = 0U;
  for (;;) {
    fs_js_tok_t tok = fs_js_next_token(p);
    if (tok == FS_JS_TOK_UNKNOWN) {
      return fs_js_unknown(p, FEMU_JSON_ESF_ARRAY_VALUE);
    }
    if (tok == FS_JS_TOK_END_ARRAY) {
      if (p->official && count > 0U) {
        return fs_js_fail_pos(p, false, FEMU_JSON_ESF_VALUE, p->at);
      }
      p->at++;
      return fs_js_finish_array(head, count, p->arena, out_val);
    }

    fs_js_arr_node_t *node =
        (fs_js_arr_node_t *)femu_arena_calloc(p->arena, 1U, sizeof(fs_js_arr_node_t));
    if (node == NULL) return FEMU_JSON_ESF_ERR_OOM;
    femu_json_esf_status_t vst = fs_js_value(p, depth, key, &node->val);
    if (vst != FEMU_JSON_ESF_OK) return vst;

    if (tail == NULL) {
      head = node;
      tail = node;
    } else {
      tail->next = node;
      tail = node;
    }
    count++;

    tok = fs_js_next_token(p);
    if (tok == FS_JS_TOK_UNKNOWN) {
      return fs_js_unknown(p, FEMU_JSON_ESF_ARRAY_SEPARATOR);
    }
    if (tok == FS_JS_TOK_END_ARRAY) {
      p->at++;
      return fs_js_finish_array(head, count, p->arena, out_val);
    }
    if (tok == FS_JS_TOK_COMMA) {
      p->at++;
    } else {
      return fs_js_fail_pos(p, false, FEMU_JSON_ESF_ARRAY_SEPARATOR, p->at);
    }
  }
}

static femu_json_esf_status_t fs_js_value(fs_js_parser_t *p,
                                                size_t depth,
                                                femu_slice_t key,
                                                femu_json_val_t *out_val) {
  fs_js_tok_t tok = fs_js_next_token(p);
  if (p->visit != NULL) {
    char type = tok == FS_JS_TOK_BEGIN_OBJECT ? '{' : tok == FS_JS_TOK_BEGIN_ARRAY ? '[' : 'v';
    p->visit(p->ctx, depth, key, type);
  }
  switch (tok) {
    case FS_JS_TOK_UNKNOWN:
      return fs_js_unknown(p, FEMU_JSON_ESF_VALUE);
    case FS_JS_TOK_BEGIN_OBJECT:
      if (depth >= FEMU_JSON_ESF_MAX_DEPTH) {
        return fs_js_fail_depth(p, key);
      }
      p->at++;
      return fs_js_object(p, depth + 1U, out_val);
    case FS_JS_TOK_BEGIN_ARRAY:
      if (depth >= FEMU_JSON_ESF_MAX_DEPTH) {
        return fs_js_fail_depth(p, key);
      }
      p->at++;
      return fs_js_array(p, depth + 1U, key, out_val);
    case FS_JS_TOK_STRING: {
      femu_slice_t s;
      femu_json_esf_status_t st = fs_js_string(p, &s);
      if (st != FEMU_JSON_ESF_OK) return st;
      out_val->kind = FEMU_JSON_STRING;
      out_val->u.str_val = s;
      return FEMU_JSON_ESF_OK;
    }
    case FS_JS_TOK_NUMBER:
      return fs_js_number(p, out_val);
    case FS_JS_TOK_TRUE:
      p->at += 4U;
      out_val->kind = FEMU_JSON_BOOL;
      out_val->u.bool_val = true;
      return FEMU_JSON_ESF_OK;
    case FS_JS_TOK_FALSE:
      p->at += 5U;
      out_val->kind = FEMU_JSON_BOOL;
      out_val->u.bool_val = false;
      return FEMU_JSON_ESF_OK;
    case FS_JS_TOK_NULL:
      p->at += 4U;
      out_val->kind = FEMU_JSON_NULL;
      return FEMU_JSON_ESF_OK;
    case FS_JS_TOK_END_OBJECT:
    case FS_JS_TOK_END_ARRAY:
    case FS_JS_TOK_COLON:
    case FS_JS_TOK_COMMA:
    case FS_JS_TOK_KEY:
      if (p->len - p->at < 5U) {
        fs_js_stop_first_pass(p, p->at);
      }
      return fs_js_fail_pos(p, false, FEMU_JSON_ESF_TOKEN, p->at);
  }
  return fs_js_fail_pos(p, false, FEMU_JSON_ESF_TOKEN, p->at);
}

femu_json_esf_status_t femu_json_esf_parse(femu_slice_t body, bool official, femu_arena_t *arena,
                                          femu_json_val_t *value, femu_json_esf_error_t *err) {
  return femu_json_esf_visit(body, official, arena, value, err, NULL, NULL);
}

femu_json_esf_status_t femu_json_esf_visit(femu_slice_t body, bool official, femu_arena_t *arena,
                                          femu_json_val_t *out_val, femu_json_esf_error_t *out_err,
                                          femu_json_esf_visit_t visit, void *ctx) {
  if (out_err != NULL) {
    memset(out_err, 0, sizeof(*out_err));
  }
  memset(out_val, 0, sizeof(*out_val));
  fs_js_parser_t p;
  p.body = body.ptr;
  p.len = body.len;
  p.at = 0U;
  p.finishing = false;
  p.leftover = 0U;
  p.official = official;
  p.arena = arena;
  p.err = out_err;
  p.visit = visit;
  p.ctx = ctx;

  femu_json_esf_status_t st = fs_js_value(&p, 0U, femu_slice_from_cstr(""), out_val);
  if (st != FEMU_JSON_ESF_OK) return st;
  if (!official) {
    p.at = femu_json_esf_frontend_ws(p.body, p.len, p.at);
    if (p.at < p.len) {
      return fs_js_fail_pos(&p, false, FEMU_JSON_ESF_TRAILING, p.at);
    }
  }
  return FEMU_JSON_ESF_OK;
}
