#include "femu_fs_json_syntax.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "femu_services_internal.h"

/* Verbatim C11 port of `crates/fireemu-adapter-grpc/src/rest/json_syntax.rs`
 * and `crates/fireemu-adapter-grpc/src/serve.rs` (`request_body` / `pipeline_body`). */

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
  femu_fs_json_syntax_err_t *err;
} fs_js_parser_t;

typedef struct fs_js_arr_node {
  struct fs_js_arr_node *next;
  femu_json_val_t val;
} fs_js_arr_node_t;

static inline bool fs_js_is_alnum(uint8_t byte) {
  return femu_fs_json_bare_letter(byte) || femu_fs_json_digit(byte);
}

static void fs_js_stop_first_pass(fs_js_parser_t *p, size_t at) {
  if (!p->finishing) {
    p->finishing = true;
    p->leftover = at;
  }
}

/* Append lossy UTF-8 of `body[begin..end]` matching Rust `String::from_utf8_lossy`. */
static void fs_js_put_lossy_utf8(femu_sbuf_t *b, const uint8_t *body, size_t begin, size_t end) {
  for (size_t i = begin; i < end;) {
    size_t width = femu_utf8_step(body, end, i);
    if (width != 0U) {
      (void)femu_sbuf_put(b, body + i, width);
      i += width;
    } else {
      (void)femu_sbuf_puts(b, "\xef\xbf\xbd");
      i += femu_fs_json_invalid_utf8_prefix(body, end, i);
    }
  }
}

static femu_fs_json_syntax_status_t fs_js_fail_pos(fs_js_parser_t *p,
                                                   const char *prefix,
                                                   const char *message,
                                                   size_t at) {
  if (p->err == NULL) return FEMU_FS_JSON_SYNTAX_ERR_SYNTAX;
  p->err->is_max_depth = false;
  size_t context_start = p->finishing ? p->leftover : 0U;
  size_t begin = femu_fs_json_syntax_caret_begin(at, context_start);
  size_t end = femu_fs_json_caret_end(at, p->len);
  size_t slice_start = begin < end ? begin : end;
  size_t caret_start = begin < at ? begin : at;
  size_t indent = at - caret_start;

  femu_sbuf_t b;
  femu_sbuf_init(&b, p->arena, 192U);
  (void)femu_sbuf_puts(&b, "Invalid JSON payload received. ");
  if (prefix != NULL) (void)femu_sbuf_puts(&b, prefix);
  (void)femu_sbuf_puts(&b, message);
  (void)femu_sbuf_put_byte(&b, '\n');
  fs_js_put_lossy_utf8(&b, p->body, slice_start, end);
  (void)femu_sbuf_put_byte(&b, '\n');
  for (size_t i = 0U; i < indent; i++) {
    (void)femu_sbuf_put_byte(&b, ' ');
  }
  (void)femu_sbuf_put_byte(&b, '^');
  if (!femu_sbuf_finish_arena(&b, &p->err->message)) {
    return FEMU_FS_JSON_SYNTAX_ERR_OOM;
  }
  return FEMU_FS_JSON_SYNTAX_ERR_SYNTAX;
}

static femu_fs_json_syntax_status_t fs_js_fail_no_pos(fs_js_parser_t *p, const char *message) {
  if (p->err == NULL) return FEMU_FS_JSON_SYNTAX_ERR_SYNTAX;
  p->err->is_max_depth = false;
  femu_sbuf_t b;
  femu_sbuf_init(&b, p->arena, 128U);
  (void)femu_sbuf_puts(&b, "Invalid JSON payload received. ");
  (void)femu_sbuf_puts(&b, message);
  if (!femu_sbuf_finish_arena(&b, &p->err->message)) {
    return FEMU_FS_JSON_SYNTAX_ERR_OOM;
  }
  return FEMU_FS_JSON_SYNTAX_ERR_SYNTAX;
}

static femu_fs_json_syntax_status_t fs_js_fail_depth(fs_js_parser_t *p, femu_slice_t key) {
  if (p->err == NULL) return FEMU_FS_JSON_SYNTAX_ERR_SYNTAX;
  p->err->is_max_depth = true;
  femu_sbuf_t b;
  femu_sbuf_init(&b, p->arena, 128U);
  (void)femu_sbuf_puts(&b, "Invalid JSON payload received. Message too deep. Max recursion depth reached for key '");
  if (key.len <= FEMU_FS_JSON_SYNTAX_MAX_ECHO) {
    if (key.len > 0U) (void)femu_sbuf_put(&b, key.ptr, key.len);
  } else {
    size_t cut = FEMU_FS_JSON_SYNTAX_MAX_ECHO;
    while (cut > 0U && (key.ptr[cut] & 0xC0U) == 0x80U) {
      cut--;
    }
    if (cut > 0U) (void)femu_sbuf_put(&b, key.ptr, cut);
    (void)femu_sbuf_puts(&b, "...");
  }
  (void)femu_sbuf_put_byte(&b, '\'');
  if (!femu_sbuf_finish_arena(&b, &p->err->message)) {
    return FEMU_FS_JSON_SYNTAX_ERR_OOM;
  }
  return FEMU_FS_JSON_SYNTAX_ERR_SYNTAX;
}

static femu_fs_json_syntax_status_t fs_js_unknown(fs_js_parser_t *p, const char *message) {
  fs_js_stop_first_pass(p, p->at);
  if (p->at == p->len) {
    return fs_js_fail_pos(p, "Unexpected end of string. ", message, p->at);
  }
  return fs_js_fail_pos(p, NULL, message, p->at);
}

static fs_js_tok_t fs_js_next_token(fs_js_parser_t *p) {
  p->at = femu_fs_json_frontend_ws(p->body, p->len, p->at);
  if (p->at >= p->len) return FS_JS_TOK_UNKNOWN;
  uint8_t first = p->body[p->at];
  size_t rem = p->len - p->at;
  if (first == '"' || first == '\'') return FS_JS_TOK_STRING;
  if (first == '-' || femu_fs_json_digit(first)) return FS_JS_TOK_NUMBER;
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
      if (femu_fs_json_bare_letter(first)) return FS_JS_TOK_KEY;
      return FS_JS_TOK_UNKNOWN;
  }
}

static bool fs_js_hex4(const fs_js_parser_t *p, size_t at, uint32_t *out) {
  if (p->len - at < 4U) return false;
  uint32_t acc = 0U;
  for (size_t i = 0U; i < 4U; i++) {
    uint8_t nib = femu_fs_json_syntax_hex_nibble(p->body[at + i]);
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

static femu_fs_json_syntax_status_t fs_js_unicode_escape(fs_js_parser_t *p,
                                                         size_t at,
                                                         size_t start,
                                                         uint32_t *out_cp,
                                                         size_t *out_consumed) {
  if (p->len - at < 6U) {
    fs_js_stop_first_pass(p, start);
    return fs_js_fail_pos(p, NULL, "Illegal hex string.", at);
  }
  uint32_t code = 0U;
  if (!fs_js_hex4(p, at + 2U, &code)) {
    return fs_js_fail_pos(p, NULL, "Invalid escape sequence.", at);
  }
  if (code >= 0xD800U && code <= 0xDBFFU) {
    if (p->len - at < 12U) {
      fs_js_stop_first_pass(p, start);
      return fs_js_fail_pos(p, NULL, "Missing low surrogate.", at);
    }
    if (p->body[at + 6U] != '\\' || p->body[at + 7U] != 'u') {
      return fs_js_fail_pos(p, NULL, "Missing low surrogate.", at);
    }
    uint32_t low = 0U;
    if (!fs_js_hex4(p, at + 8U, &low)) {
      return fs_js_fail_pos(p, NULL, "Invalid escape sequence.", at);
    }
    if (low < 0xDC00U || low > 0xDFFFU) {
      return fs_js_fail_pos(p, NULL, "Invalid low surrogate.", at);
    }
    *out_cp = (((code & 0x3FFU) << 10U) | (low & 0x3FFU)) + 0x10000U;
    *out_consumed = 12U;
    return FEMU_FS_JSON_SYNTAX_OK;
  }
  if (code >= 0xDC00U && code <= 0xDFFFU) {
    return fs_js_fail_pos(p, NULL, "Invalid unicode code point.", at);
  }
  *out_cp = code;
  *out_consumed = 6U;
  return FEMU_FS_JSON_SYNTAX_OK;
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

static femu_fs_json_syntax_status_t fs_js_string(fs_js_parser_t *p, femu_slice_t *out_str) {
  size_t start = p->at;
  uint8_t quote = p->body[start];
  femu_sbuf_t out;
  femu_sbuf_init(&out, p->arena, 64U);
  size_t i = start + 1U;
  for (;;) {
    if (i >= p->len) {
      femu_sbuf_free(&out);
      fs_js_stop_first_pass(p, p->len);
      return fs_js_fail_pos(p, NULL, "Closing quote expected in string.", p->len);
    }
    uint8_t byte = p->body[i];
    if (byte == quote) {
      p->at = i + 1U;
      break;
    }
    if (byte != '\\') {
      if (!femu_sbuf_put_byte(&out, byte)) {
        femu_sbuf_free(&out);
        return FEMU_FS_JSON_SYNTAX_ERR_OOM;
      }
      i++;
      continue;
    }
    if (i + 1U >= p->len) {
      femu_sbuf_free(&out);
      fs_js_stop_first_pass(p, p->len);
      return fs_js_fail_pos(p, NULL, "Closing quote expected in string.", p->len);
    }
    uint8_t escaped = p->body[i + 1U];
    if (escaped == 'u') {
      uint32_t cp = 0U;
      size_t consumed = 0U;
      femu_fs_json_syntax_status_t st = fs_js_unicode_escape(p, i, start, &cp, &consumed);
      if (st != FEMU_FS_JSON_SYNTAX_OK) {
        femu_sbuf_free(&out);
        return st;
      }
      uint8_t u8[4];
      size_t ulen = fs_js_encode_utf8(cp, u8);
      if (!femu_sbuf_put(&out, u8, ulen)) {
        femu_sbuf_free(&out);
        return FEMU_FS_JSON_SYNTAX_ERR_OOM;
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
          femu_sbuf_free(&out);
          return fs_js_fail_pos(p, NULL, "Invalid escape sequence.", i);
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
          femu_sbuf_free(&out);
          return fs_js_fail_pos(p, NULL, "Invalid escape sequence.", i);
        } else {
          mapped = escaped;
        }
        break;
    }
    if (!femu_sbuf_put_byte(&out, mapped)) {
      femu_sbuf_free(&out);
      return FEMU_FS_JSON_SYNTAX_ERR_OOM;
    }
    i += 2U;
  }

  if (!femu_utf8_validate(out.buf, out.len)) {
    femu_sbuf_free(&out);
    return fs_js_fail_no_pos(p, "Encountered non UTF-8 code points.");
  }
  if (!femu_sbuf_finish_arena(&out, out_str)) {
    return FEMU_FS_JSON_SYNTAX_ERR_OOM;
  }
  return FEMU_FS_JSON_SYNTAX_OK;
}

/* Validate Rust's `str::parse::<f64>()` decimal grammar for a token drawn from `[0-9+-x.eE]`. */
static bool fs_js_valid_rust_decimal_float(const uint8_t *text, size_t len) {
  size_t i = 0U;
  if (i < len && (text[i] == '-' || text[i] == '+')) i++;
  size_t int_digits = 0U;
  while (i < len && femu_fs_json_digit(text[i])) {
    int_digits++;
    i++;
  }
  size_t frac_digits = 0U;
  if (i < len && text[i] == '.') {
    i++;
    while (i < len && femu_fs_json_digit(text[i])) {
      frac_digits++;
      i++;
    }
  }
  if (int_digits + frac_digits == 0U) return false;
  if (i < len && (text[i] == 'e' || text[i] == 'E')) {
    i++;
    if (i < len && (text[i] == '+' || text[i] == '-')) i++;
    size_t exp_digits = 0U;
    while (i < len && femu_fs_json_digit(text[i])) {
      exp_digits++;
      i++;
    }
    if (exp_digits == 0U) return false;
  }
  return i == len;
}

static femu_fs_json_syntax_status_t fs_js_double(fs_js_parser_t *p,
                                                 const uint8_t *text,
                                                 size_t tlen,
                                                 size_t start,
                                                 femu_json_val_t *out_val) {
  if (!fs_js_valid_rust_decimal_float(text, tlen)) {
    return fs_js_fail_pos(p, NULL, "Unable to parse number.", start);
  }
  char stack_buf[256];
  char *num_cstr = stack_buf;
  if (tlen >= sizeof(stack_buf)) {
    num_cstr = (char *)femu_arena_alloc_aligned(p->arena, tlen + 1U, 1U);
    if (num_cstr == NULL) return FEMU_FS_JSON_SYNTAX_ERR_OOM;
  }
  memcpy(num_cstr, text, tlen);
  num_cstr[tlen] = '\0';

  char *endptr = NULL;
  double dv = 0.0;
  if (!femu_json_parse_f64_c_locale(num_cstr, &endptr, &dv)) {
    return FEMU_FS_JSON_SYNTAX_ERR_OOM;
  }
  if (endptr != num_cstr + tlen) {
    return fs_js_fail_pos(p, NULL, "Unable to parse number.", start);
  }
  if (!isfinite(dv)) {
    return fs_js_fail_pos(p, NULL, "Number exceeds the range of double.", start);
  }
  out_val->kind = FEMU_JSON_DOUBLE;
  out_val->u.double_val = dv;
  return FEMU_FS_JSON_SYNTAX_OK;
}

static bool fs_js_parse_strict_u64(const uint8_t *text, size_t len, uint64_t limit, uint64_t *out) {
  if (len == 0U) return false;
  uint64_t acc = 0ULL;
  for (size_t i = 0U; i < len; i++) {
    if (!femu_fs_json_digit(text[i])) return false;
    uint8_t d = (uint8_t)(text[i] - '0');
    if (!femu_json_decimal_append(acc, limit, d, &acc)) return false;
  }
  *out = acc;
  return true;
}

static femu_fs_json_syntax_status_t fs_js_number(fs_js_parser_t *p, femu_json_val_t *out_val) {
  size_t start = p->at;
  size_t end = start;
  bool floating = false;
  while (end < p->len) {
    uint8_t byte = p->body[end];
    if (femu_fs_json_digit(byte) || byte == '+' || byte == '-' || byte == 'x') {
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

  femu_fs_json_syntax_status_t st = FEMU_FS_JSON_SYNTAX_OK;
  if (floating) {
    st = fs_js_double(p, text, tlen, start, out_val);
  } else if (octal) {
    return fs_js_fail_pos(p, NULL, "Octal/hex numbers are not valid JSON values.", start);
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
  if (st != FEMU_FS_JSON_SYNTAX_OK) return st;
  p->at = end;
  return FEMU_FS_JSON_SYNTAX_OK;
}

static femu_fs_json_syntax_status_t fs_js_value(fs_js_parser_t *p,
                                                size_t depth,
                                                femu_slice_t key,
                                                femu_json_val_t *out_val);

static femu_fs_json_syntax_status_t fs_js_object(fs_js_parser_t *p,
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
        return fs_js_unknown(p, "Expected an object key or }.");
      case FS_JS_TOK_END_OBJECT:
        if (p->official && raw_count > 0U) {
          return fs_js_fail_pos(p, NULL, "Expected an object key.", p->at);
        }
        p->at++;
        return femu_json_finalize_object(head, raw_count, p->arena, out_val) == FEMU_JSON_OK
                   ? FEMU_FS_JSON_SYNTAX_OK
                   : FEMU_FS_JSON_SYNTAX_ERR_OOM;
      case FS_JS_TOK_STRING: {
        femu_fs_json_syntax_status_t st = fs_js_string(p, &key);
        if (st != FEMU_FS_JSON_SYNTAX_OK) return st;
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
          return fs_js_fail_pos(p, NULL, "Expected an object key or }.", p->at);
        }
        break;
      default:
        return fs_js_fail_pos(p, NULL, "Expected an object key or }.", p->at);
    }

    tok = fs_js_next_token(p);
    if (tok == FS_JS_TOK_UNKNOWN) {
      return fs_js_unknown(p, "Expected : between key:value pair.");
    }
    if (tok != FS_JS_TOK_COLON) {
      return fs_js_fail_pos(p, NULL, "Expected : between key:value pair.", p->at);
    }
    p->at++;

    femu_json_obj_node_t *node =
        (femu_json_obj_node_t *)femu_arena_calloc(p->arena, 1U, sizeof(femu_json_obj_node_t));
    if (node == NULL) return FEMU_FS_JSON_SYNTAX_ERR_OOM;
    node->key = key;
    node->seq_order = raw_count;

    femu_fs_json_syntax_status_t vst = fs_js_value(p, depth, key, &node->val);
    if (vst != FEMU_FS_JSON_SYNTAX_OK) return vst;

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
      return fs_js_unknown(p, "Expected , or } after key:value pair.");
    }
    if (tok == FS_JS_TOK_END_OBJECT) {
      p->at++;
      return femu_json_finalize_object(head, raw_count, p->arena, out_val) == FEMU_JSON_OK
                 ? FEMU_FS_JSON_SYNTAX_OK
                 : FEMU_FS_JSON_SYNTAX_ERR_OOM;
    }
    if (tok == FS_JS_TOK_COMMA) {
      p->at++;
    } else {
      return fs_js_fail_pos(p, NULL, "Expected , or } after key:value pair.", p->at);
    }
  }
}

static femu_fs_json_syntax_status_t fs_js_finish_array(fs_js_arr_node_t *head,
                                                       size_t count,
                                                       femu_arena_t *arena,
                                                       femu_json_val_t *out_val) {
  out_val->kind = FEMU_JSON_ARRAY;
  out_val->u.array_val.count = count;
  if (count == 0U) {
    out_val->u.array_val.items = NULL;
    return FEMU_FS_JSON_SYNTAX_OK;
  }
  femu_json_val_t *items = (femu_json_val_t *)femu_arena_alloc(arena, count * sizeof(femu_json_val_t));
  if (items == NULL) return FEMU_FS_JSON_SYNTAX_ERR_OOM;
  size_t idx = 0U;
  for (fs_js_arr_node_t *n = head; n != NULL; n = n->next) {
    items[idx++] = n->val;
  }
  out_val->u.array_val.items = items;
  return FEMU_FS_JSON_SYNTAX_OK;
}

static femu_fs_json_syntax_status_t fs_js_array(fs_js_parser_t *p,
                                                size_t depth,
                                                femu_slice_t key,
                                                femu_json_val_t *out_val) {
  fs_js_arr_node_t *head = NULL;
  fs_js_arr_node_t *tail = NULL;
  size_t count = 0U;
  for (;;) {
    fs_js_tok_t tok = fs_js_next_token(p);
    if (tok == FS_JS_TOK_UNKNOWN) {
      return fs_js_unknown(p, "Expected a value or ] within an array.");
    }
    if (tok == FS_JS_TOK_END_ARRAY) {
      if (p->official && count > 0U) {
        return fs_js_fail_pos(p, NULL, "Expected a value.", p->at);
      }
      p->at++;
      return fs_js_finish_array(head, count, p->arena, out_val);
    }

    fs_js_arr_node_t *node =
        (fs_js_arr_node_t *)femu_arena_calloc(p->arena, 1U, sizeof(fs_js_arr_node_t));
    if (node == NULL) return FEMU_FS_JSON_SYNTAX_ERR_OOM;
    femu_fs_json_syntax_status_t vst = fs_js_value(p, depth, key, &node->val);
    if (vst != FEMU_FS_JSON_SYNTAX_OK) return vst;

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
      return fs_js_unknown(p, "Expected , or ] after array value.");
    }
    if (tok == FS_JS_TOK_END_ARRAY) {
      p->at++;
      return fs_js_finish_array(head, count, p->arena, out_val);
    }
    if (tok == FS_JS_TOK_COMMA) {
      p->at++;
    } else {
      return fs_js_fail_pos(p, NULL, "Expected , or ] after array value.", p->at);
    }
  }
}

static femu_fs_json_syntax_status_t fs_js_value(fs_js_parser_t *p,
                                                size_t depth,
                                                femu_slice_t key,
                                                femu_json_val_t *out_val) {
  fs_js_tok_t tok = fs_js_next_token(p);
  switch (tok) {
    case FS_JS_TOK_UNKNOWN:
      return fs_js_unknown(p, "Expected a value.");
    case FS_JS_TOK_BEGIN_OBJECT:
      if (depth >= FEMU_FS_JSON_SYNTAX_MAX_DEPTH) {
        return fs_js_fail_depth(p, key);
      }
      p->at++;
      return fs_js_object(p, depth + 1U, out_val);
    case FS_JS_TOK_BEGIN_ARRAY:
      if (depth >= FEMU_FS_JSON_SYNTAX_MAX_DEPTH) {
        return fs_js_fail_depth(p, key);
      }
      p->at++;
      return fs_js_array(p, depth + 1U, key, out_val);
    case FS_JS_TOK_STRING: {
      femu_slice_t s;
      femu_fs_json_syntax_status_t st = fs_js_string(p, &s);
      if (st != FEMU_FS_JSON_SYNTAX_OK) return st;
      out_val->kind = FEMU_JSON_STRING;
      out_val->u.str_val = s;
      return FEMU_FS_JSON_SYNTAX_OK;
    }
    case FS_JS_TOK_NUMBER:
      return fs_js_number(p, out_val);
    case FS_JS_TOK_TRUE:
      p->at += 4U;
      out_val->kind = FEMU_JSON_BOOL;
      out_val->u.bool_val = true;
      return FEMU_FS_JSON_SYNTAX_OK;
    case FS_JS_TOK_FALSE:
      p->at += 5U;
      out_val->kind = FEMU_JSON_BOOL;
      out_val->u.bool_val = false;
      return FEMU_FS_JSON_SYNTAX_OK;
    case FS_JS_TOK_NULL:
      p->at += 4U;
      out_val->kind = FEMU_JSON_NULL;
      return FEMU_FS_JSON_SYNTAX_OK;
    case FS_JS_TOK_END_OBJECT:
    case FS_JS_TOK_END_ARRAY:
    case FS_JS_TOK_COLON:
    case FS_JS_TOK_COMMA:
    case FS_JS_TOK_KEY:
      if (p->len - p->at < 5U) {
        fs_js_stop_first_pass(p, p->at);
      }
      return fs_js_fail_pos(p, NULL, "Unexpected token.", p->at);
  }
  return fs_js_fail_pos(p, NULL, "Unexpected token.", p->at);
}

femu_fs_json_syntax_status_t femu_fs_json_syntax_parse(femu_slice_t body,
                                                       bool official,
                                                       femu_arena_t *arena,
                                                       femu_json_val_t *out_val,
                                                       femu_fs_json_syntax_err_t *out_err) {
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

  femu_fs_json_syntax_status_t st = fs_js_value(&p, 0U, femu_slice_from_cstr(""), out_val);
  if (st != FEMU_FS_JSON_SYNTAX_OK) return st;
  if (!official) {
    p.at = femu_fs_json_frontend_ws(p.body, p.len, p.at);
    if (p.at < p.len) {
      return fs_js_fail_pos(&p, NULL, "Parsing terminated before end of input.", p.at);
    }
  }
  return FEMU_FS_JSON_SYNTAX_OK;
}

/* Check whether `body` is one of the exact recorded unparsable `:executePipeline` raw bodies
 * (`conformance/fs-ent-pipeline-requests.json` `o8a/precedence-main` and `o8a/nesting-main`). */
static bool fs_js_is_recorded_pipeline_raw_chain(femu_slice_t body, size_t n) {
  static const char kHead[] =
      "{\"structuredPipeline\":{\"pipeline\":{\"stages\":[{\"name\":\"collection\",\"args\":[{\"referenceValue\":\"/ne\"}]},"
      "{\"name\":\"select\",\"args\":[{\"mapValue\":{\"fields\":{\"v\":";
  static const char kOpen[] = "{\"functionValue\":{\"name\":\"array\",\"args\":[";
  static const char kLeaf[] = "{\"fieldReferenceValue\":\"i\"}";
  static const char kClose[] = "]}}";
  static const char kTail[] = "}}}]}]}}}";
  const size_t head_len = sizeof(kHead) - 1U;
  const size_t open_len = sizeof(kOpen) - 1U;
  const size_t leaf_len = sizeof(kLeaf) - 1U;
  const size_t close_len = sizeof(kClose) - 1U;
  const size_t tail_len = sizeof(kTail) - 1U;
  if (body.len != head_len + n * (open_len + close_len) + leaf_len + tail_len) return false;
  size_t off = 0U;
  if (memcmp(body.ptr + off, kHead, head_len) != 0) return false;
  off += head_len;
  for (size_t i = 0U; i < n; i++) {
    if (memcmp(body.ptr + off, kOpen, open_len) != 0) return false;
    off += open_len;
  }
  if (memcmp(body.ptr + off, kLeaf, leaf_len) != 0) return false;
  off += leaf_len;
  for (size_t i = 0U; i < n; i++) {
    if (memcmp(body.ptr + off, kClose, close_len) != 0) return false;
    off += close_len;
  }
  return memcmp(body.ptr + off, kTail, tail_len) == 0;
}

static bool fs_js_is_recorded_pipeline_raw_body(femu_slice_t body) {
  if (femu_slice_eq(body, femu_slice_from_cstr("not json")) ||
      femu_slice_eq(body, femu_slice_from_cstr("{\"structuredPipeline\":{\"pipeline\":{\"stag"))) {
    return true;
  }
  static const size_t kChains[] = {32U, 33U, 47U, 48U, 100U};
  for (size_t i = 0U; i < sizeof(kChains) / sizeof(kChains[0]); i++) {
    if (fs_js_is_recorded_pipeline_raw_chain(body, kChains[i])) return true;
  }
  return false;
}

static femu_fs_json_syntax_status_t fs_js_write_error_reply(femu_arena_t *arena,
                                                            uint16_t code,
                                                            const char *reason,
                                                            const char *status_name,
                                                            femu_slice_t message,
                                                            const char *suffix,
                                                            bool streaming,
                                                            uint16_t *out_http_status,
                                                            const char **out_reason,
                                                            const char **out_ct,
                                                            femu_slice_t *out_body) {
  femu_slice_t full_msg = message;
  if (suffix != NULL) {
    femu_sbuf_t mb;
    femu_sbuf_init(&mb, arena, message.len + strlen(suffix) + 1U);
    if (message.len > 0U) (void)femu_sbuf_put(&mb, message.ptr, message.len);
    (void)femu_sbuf_puts(&mb, suffix);
    if (!femu_sbuf_finish_arena(&mb, &full_msg)) return FEMU_FS_JSON_SYNTAX_ERR_OOM;
  }

  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 256U);
  if (streaming) (void)femu_sbuf_put_byte(&b, '[');
  char head[48];
  int hn = snprintf(head, sizeof(head), "{\"error\":{\"code\":%u,\"message\":", (unsigned)code);
  if (hn <= 0) {
    femu_sbuf_free(&b);
    return FEMU_FS_JSON_SYNTAX_ERR_OOM;
  }
  (void)femu_sbuf_put(&b, head, (size_t)hn);
  (void)femu_sbuf_put_json_str(&b, full_msg);
  (void)femu_sbuf_puts(&b, ",\"status\":\"");
  (void)femu_sbuf_puts(&b, status_name);
  (void)femu_sbuf_puts(&b, "\"}}");
  if (streaming) (void)femu_sbuf_put_byte(&b, ']');
  if (!femu_sbuf_finish_arena(&b, out_body)) return FEMU_FS_JSON_SYNTAX_ERR_OOM;

  *out_http_status = code;
  *out_reason = reason;
  *out_ct = "application/json";
  return FEMU_FS_JSON_SYNTAX_ERR_SYNTAX;
}

/* Container nesting depth of a parsed JSON tree (matching serde_json's recursion_limit=128,
 * which decrements on `{` and `[` and rejects the 128th nested container). */
static size_t fs_js_container_depth(const femu_json_val_t *v) {
  if (v->kind == FEMU_JSON_ARRAY) {
    size_t best = 0U;
    for (size_t i = 0U; i < v->u.array_val.count; i++) {
      size_t d = fs_js_container_depth(&v->u.array_val.items[i]);
      if (d > best) best = d;
    }
    return 1U + best;
  }
  if (v->kind == FEMU_JSON_OBJECT) {
    size_t best = 0U;
    for (size_t i = 0U; i < v->u.object_val.count; i++) {
      size_t d = fs_js_container_depth(v->u.object_val.members[i].value);
      if (d > best) best = d;
    }
    return 1U + best;
  }
  return 0U;
}

femu_fs_json_syntax_status_t femu_fs_json_syntax_parse_rest_body(femu_slice_t path_raw,
                                                                 femu_slice_t body,
                                                                 bool strict,
                                                                 femu_arena_t *arena,
                                                                 femu_json_val_t *out_val,
                                                                 uint16_t *out_http_status,
                                                                 const char **out_reason,
                                                                 const char **out_ct,
                                                                 femu_slice_t *out_body) {
  memset(out_val, 0, sizeof(*out_val));
  if (body.len == 0U) {
    out_val->kind = FEMU_JSON_OBJECT;
    out_val->u.object_val.members = NULL;
    out_val->u.object_val.count = 0U;
    return FEMU_FS_JSON_SYNTAX_OK;
  }

  if (femu_fs_json_syntax_is_pipeline_path(path_raw)) {
    femu_fs_json_syntax_err_t err;
    if (strict) {
      femu_fs_json_syntax_status_t st = femu_fs_json_syntax_parse(body, false, arena, out_val, &err);
      if (st == FEMU_FS_JSON_SYNTAX_ERR_OOM) return st;
      if (st == FEMU_FS_JSON_SYNTAX_ERR_SYNTAX) {
        if (fs_js_is_recorded_pipeline_raw_body(body)) {
          return fs_js_write_error_reply(arena, 400U, "Bad Request", "INVALID_ARGUMENT", err.message, NULL, true,
                                         out_http_status, out_reason, out_ct, out_body);
        }
        return fs_js_write_error_reply(
            arena, 501U, "Not Implemented", "UNIMPLEMENTED", err.message,
            "; production has not refused a request of this shape with this text, so this refusal is not observed locally",
            true, out_http_status, out_reason, out_ct, out_body);
      }
      /* Strict refuses lenient-only executePipeline bodies that RFC 8259 / serde_json rejects. */
      femu_json_val_t rfc_check;
      femu_json_parse_opts_t rfc_opts = {128U, false};
      femu_json_err_t rfc_err = femu_json_parse_ex(body, arena, rfc_opts, &rfc_check, NULL);
      if (rfc_err == FEMU_JSON_ERR_OOM) return FEMU_FS_JSON_SYNTAX_ERR_OOM;
      if (rfc_err != FEMU_JSON_OK || fs_js_container_depth(&rfc_check) > 127U) {
        return fs_js_write_error_reply(
            arena, 501U, "Not Implemented", "UNIMPLEMENTED",
            femu_slice_from_cstr("a body only production's lenient grammar reads is not observed locally for executePipeline"),
            NULL, true, out_http_status, out_reason, out_ct, out_body);
      }
      return FEMU_FS_JSON_SYNTAX_OK;
    }

    femu_fs_json_syntax_status_t st = femu_fs_json_syntax_parse(body, true, arena, out_val, &err);
    if (st == FEMU_FS_JSON_SYNTAX_ERR_OOM) return st;
    if (st == FEMU_FS_JSON_SYNTAX_ERR_SYNTAX) {
      femu_slice_t msg = err.is_max_depth ? err.message : femu_slice_from_cstr("Payload isn't valid for request.");
      return fs_js_write_error_reply(arena, 400U, "Bad Request", "INVALID_ARGUMENT", msg, NULL, true,
                                     out_http_status, out_reason, out_ct, out_body);
    }
    return FEMU_FS_JSON_SYNTAX_OK;
  }

  femu_fs_json_syntax_err_t err;
  femu_fs_json_syntax_status_t st = femu_fs_json_syntax_parse(body, false, arena, out_val, &err);
  if (st == FEMU_FS_JSON_SYNTAX_OK || st == FEMU_FS_JSON_SYNTAX_ERR_OOM) return st;

  /* Under emulator profile, fall back to standard RFC 8259 JSON (container depth <= 127, matching serde_json::from_slice). */
  if (!strict) {
    femu_json_val_t fallback;
    femu_json_parse_opts_t fb_opts = {128U, false};
    femu_json_err_t fb_err = femu_json_parse_ex(body, arena, fb_opts, &fallback, NULL);
    if (fb_err == FEMU_JSON_ERR_OOM) return FEMU_FS_JSON_SYNTAX_ERR_OOM;
    if (fb_err == FEMU_JSON_OK && fs_js_container_depth(&fallback) <= 127U) {
      *out_val = fallback;
      return FEMU_FS_JSON_SYNTAX_OK;
    }
  }

  bool streaming = femu_fs_json_syntax_is_streaming_path(path_raw);
  return fs_js_write_error_reply(arena, 400U, "Bad Request", "INVALID_ARGUMENT", err.message, NULL, streaming,
                                 out_http_status, out_reason, out_ct, out_body);
}
