#ifndef FEMU_RTDB_JSON_SCRIPT_H
#define FEMU_RTDB_JSON_SCRIPT_H

/* A line-oriented script over the JSON reader and renderer, for the unit tests and the differential oracle
 * (`femu_cli diff-rtdb`, tools/diff-oracle/src/rtdb.rs). It is not part of the server: the library does not include
 * it. Every function is static so that each user compiles its own copy.
 *
 * A line is tab-separated; byte strings are in hex (`-` for the empty string).
 *
 *   R <mode> <text>      read -> ERR | <compact text> TAB <flags> TAB <bytes read> TAB <keys>
 *                        modes: p parse, x prefix, k with keys, c claims, f frame, F frame with keys, r lone
 *                        surrogates in values as `?`, a in keys too, u member union, o official members, O official
 *                        members from depth 1, n noting irregular bodies with keys. The flags are four digits:
 *                        replaced, irregular, mixed, iat is a number, each `-` in a mode whose reading in the
 *                        reference does not report it (replaced: f F r a n; irregular and mixed: n; iat: c). A key
 *                        is <hex>:<line>:<column>:<depth>, the keys joined by commas (`-` for none).
 *   P <text>             parse and render pretty -> ERR | <hex of the text>
 *   D <bits>             java_double of the double with these bits (16 hex digits) -> <text>
 *   Y <bytes>            decode_as_official -> <1 when UTF-8, else 0> TAB <hex of the text>
 *   M <bytes>            the malformed length -> <n>
 *   B <method> <strict> <bytes>   the REST reading, method p (PUT), o (POST) or a (PATCH), strict 0 or 1 ->
 *                        empty | not-utf8 | <compact text or ERR> TAB <measured or -> TAB <order, hex keys joined by
 *                        commas> TAB <line>:<column> of the first refused key or - TAB <utf8> <replaced>
 *   X <text>             extra_key_bytes -> - | <n>
 *   T <text>             parse, write at the root of a new tree and answer it -> ERR | <error name> |
 *                        Ok TAB <plain> TAB <export> TAB <wire> TAB <hex of the pretty export>
 *
 * A malformed line answers `?`. */

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "femu_arena.h"
#include "femu_rtdb_json.h"

typedef struct {
  char *text;
  size_t len;
  size_t cap;
  bool failed;
} femu_rtdb_json_script_out_t;

static void femu_rtdb_json_script_put(femu_rtdb_json_script_out_t *out, const char *bytes, size_t len) {
  if (out->len + len + 1U > out->cap) {
    size_t cap = (out->len + len + 1U) * 2U;
    char *grown = (char *)realloc(out->text, cap);
    if (grown == NULL) {
      out->failed = true;
      return;
    }
    out->text = grown;
    out->cap = cap;
  }
  if (len > 0U) memcpy(out->text + out->len, bytes, len);
  out->len += len;
  out->text[out->len] = '\0';
}

static void femu_rtdb_json_script_puts(femu_rtdb_json_script_out_t *out, const char *text) {
  femu_rtdb_json_script_put(out, text, strlen(text));
}

static void femu_rtdb_json_script_put_hex(femu_rtdb_json_script_out_t *out, const uint8_t *bytes, size_t len) {
  static const char digits[] = "0123456789abcdef";
  for (size_t i = 0U; i < len; i++) {
    char pair[2] = {digits[bytes[i] >> 4], digits[bytes[i] & 0x0FU]};
    femu_rtdb_json_script_put(out, pair, 2U);
  }
}

static void femu_rtdb_json_script_put_size(femu_rtdb_json_script_out_t *out, size_t value) {
  char number[32];
  (void)snprintf(number, sizeof(number), "%zu", value);
  femu_rtdb_json_script_puts(out, number);
}

static int femu_rtdb_json_script_nibble(char c)
  _ensures(return == ((c >= 48 && c <= 57) ? c - 48 : ((c >= 97 && c <= 102) ? c - 87 : -1)))
{
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  return -1;
}

/* The bytes a hex column stands for, in the arena; NULL when it is malformed. */
static const uint8_t *femu_rtdb_json_script_bytes(femu_arena_t *arena, const char *hex, size_t *len) {
  size_t n = strcmp(hex, "-") == 0 ? 0U : strlen(hex);
  uint8_t *bytes = (uint8_t *)femu_arena_alloc_aligned(arena, n / 2U + 1U, 1U);
  if (bytes == NULL || n % 2U != 0U) return NULL;
  for (size_t i = 0U; i < n; i += 2U) {
    int high = femu_rtdb_json_script_nibble(hex[i]);
    int low = femu_rtdb_json_script_nibble(hex[i + 1U]);
    if (high < 0 || low < 0) return NULL;
    bytes[i / 2U] = (uint8_t)(high * 16 + low);
  }
  *len = n / 2U;
  return bytes;
}

/* The rendered text of `json`, as it is or in hex. */
static void femu_rtdb_json_script_put_json(femu_rtdb_json_script_out_t *out, const femu_rtdb_json_t *json,
                                           femu_rtdb_json_style_t style, bool hex) {
  femu_rtdb_text_t text = {NULL, 0U, 0U};
  if (!femu_rtdb_json_render(json, style, &text)) {
    out->failed = true;
  } else if (hex) {
    femu_rtdb_json_script_put_hex(out, text.bytes, text.len);
  } else {
    femu_rtdb_json_script_put(out, (const char *)text.bytes, text.len);
  }
  femu_rtdb_text_free(&text);
}

static void femu_rtdb_json_script_put_keys(femu_rtdb_json_script_out_t *out, const femu_rtdb_json_key_at_t *keys,
                                           size_t count, bool positions) {
  if (count == 0U) femu_rtdb_json_script_puts(out, "-");
  for (size_t i = 0U; i < count; i++) {
    char place[80];
    if (i > 0U) femu_rtdb_json_script_puts(out, ",");
    femu_rtdb_json_script_put_hex(out, keys[i].key, keys[i].key_len);
    if (positions) {
      (void)snprintf(place, sizeof(place), ":%zu:%zu:%zu", keys[i].line, keys[i].column, keys[i].depth);
      femu_rtdb_json_script_puts(out, place);
    }
  }
}

static bool femu_rtdb_json_script_opts(char mode, femu_rtdb_json_read_opts_t *opts) {
  memset(opts, 0, sizeof(*opts));
  opts->lone_with = (uint32_t)'?';
  switch (mode) {
    case 'p': return true;
    case 'x': opts->prefix = true; return true;
    case 'k':
    case 'c': opts->record_keys = true; return true;
    case 'F': opts->record_keys = true; /* fallthrough */
    case 'f': opts->lone = FEMU_RTDB_JSON_LONE_FRAME; return true;
    case 'r': opts->lone = FEMU_RTDB_JSON_LONE_REPLACE; return true;
    case 'a': opts->lone = FEMU_RTDB_JSON_LONE_REPLACE_ALL; return true;
    case 'u':
      opts->lone = FEMU_RTDB_JSON_LONE_REPLACE;
      opts->members = FEMU_RTDB_JSON_MEMBERS_UNION;
      return true;
    case 'O': opts->official_from_depth = 1U; /* fallthrough */
    case 'o':
      opts->lone = FEMU_RTDB_JSON_LONE_REPLACE;
      opts->members = FEMU_RTDB_JSON_MEMBERS_OFFICIAL;
      return true;
    case 'n':
      opts->lone = FEMU_RTDB_JSON_LONE_REPLACE;
      opts->record_keys = true;
      return true;
    default: return false;
  }
}

static void femu_rtdb_json_script_read(femu_arena_t *arena, char mode, const uint8_t *text, size_t len,
                                       femu_rtdb_json_script_out_t *out) {
  femu_rtdb_json_read_opts_t opts;
  femu_rtdb_json_read_t read;
  char flags[8];
  if (!femu_rtdb_json_script_opts(mode, &opts)) {
    femu_rtdb_json_script_puts(out, "?");
    return;
  }
  femu_rtdb_json_read_err_t err = femu_rtdb_json_read(text, len, &opts, arena, &read);
  if (err != FEMU_RTDB_JSON_READ_OK) {
    femu_rtdb_json_script_puts(out, err == FEMU_RTDB_JSON_READ_SYNTAX ? "ERR" : "OOM");
    return;
  }
  femu_rtdb_json_script_put_json(out, read.json, FEMU_RTDB_JSON_COMPACT, false);
  (void)snprintf(flags, sizeof(flags), "\t%d%d%d%d\t", read.replaced ? 1 : 0, read.irregular ? 1 : 0,
                 read.mixed ? 1 : 0, read.iat_is_number ? 1 : 0);
  /* Only what the reference reports for the reading is shown, so that the answers compare as text. */
  const char *shown = mode == 'c' ? "---I" : (mode == 'n' ? "RIM-" : (strchr("fFra", mode) != NULL ? "R---" : "----"));
  for (size_t i = 0U; i < 4U; i++) {
    if (shown[i] == '-') flags[1U + i] = '-';
  }
  femu_rtdb_json_script_puts(out, flags);
  femu_rtdb_json_script_put_size(out, read.consumed);
  femu_rtdb_json_script_puts(out, "\t");
  femu_rtdb_json_script_put_keys(out, read.keys, read.key_count, true);
}

static void femu_rtdb_json_script_body(femu_arena_t *arena, char method, bool strict, const uint8_t *bytes, size_t len,
                                       femu_rtdb_json_script_out_t *out) {
  femu_rtdb_body_t body;
  femu_rtdb_body_method_t reading =
    method == 'o' ? FEMU_RTDB_BODY_POST : (method == 'a' ? FEMU_RTDB_BODY_PATCH : FEMU_RTDB_BODY_PUT);
  femu_rtdb_body_err_t err = femu_rtdb_body_read(bytes, len, reading, strict, arena, &body);
  if (err != FEMU_RTDB_BODY_OK) {
    femu_rtdb_json_script_puts(out, err == FEMU_RTDB_BODY_EMPTY ? "empty"
                                                                 : (err == FEMU_RTDB_BODY_NOT_UTF8 ? "not-utf8" : "OOM"));
    return;
  }
  if (body.json != NULL) {
    femu_rtdb_json_script_put_json(out, body.json, FEMU_RTDB_JSON_COMPACT, false);
  } else {
    femu_rtdb_json_script_puts(out, "ERR");
  }
  femu_rtdb_json_script_puts(out, "\t");
  if (body.measured != NULL) {
    femu_rtdb_json_script_put_json(out, body.measured, FEMU_RTDB_JSON_COMPACT, false);
  } else {
    femu_rtdb_json_script_puts(out, "-");
  }
  femu_rtdb_json_script_puts(out, "\t");
  femu_rtdb_json_script_put_keys(out, body.order, body.order_count, false);
  femu_rtdb_json_script_puts(out, "\t");
  if (body.has_refused_key) {
    femu_rtdb_json_script_put_size(out, body.refused_line);
    femu_rtdb_json_script_puts(out, ":");
    femu_rtdb_json_script_put_size(out, body.refused_column);
  } else {
    femu_rtdb_json_script_puts(out, "-");
  }
  femu_rtdb_json_script_puts(out, body.utf8 ? "\t1" : "\t0");
  femu_rtdb_json_script_puts(out, body.replaced_lone_surrogate ? "1" : "0");
}

static void femu_rtdb_json_script_tree(femu_arena_t *arena, const uint8_t *text, size_t len,
                                       femu_rtdb_json_script_out_t *out) {
  femu_rtdb_json_read_t read;
  femu_rtdb_tree_t tree;
  femu_rtdb_path_t root;
  femu_rtdb_sv_context_t context = {1};
  const femu_rtdb_json_t *plain = NULL, *exported = NULL, *wire = NULL;
  femu_rtdb_path_root(&root);
  if (femu_rtdb_json_read(text, len, NULL, arena, &read) != FEMU_RTDB_JSON_READ_OK) {
    femu_rtdb_json_script_puts(out, "ERR");
    return;
  }
  if (!femu_rtdb_tree_init(&tree, NULL)) {
    out->failed = true;
    return;
  }
  femu_rtdb_err_t err = femu_rtdb_tree_set(&tree, &root, read.json, context, NULL);
  femu_rtdb_json_script_puts(out, femu_rtdb_err_name(err));
  if (err == FEMU_RTDB_OK) {
    if (femu_rtdb_json_output(&tree, &root, FEMU_RTDB_FORMAT_PLAIN, arena, &plain) != FEMU_RTDB_OK ||
        femu_rtdb_json_output(&tree, &root, FEMU_RTDB_FORMAT_EXPORT, arena, &exported) != FEMU_RTDB_OK ||
        femu_rtdb_json_wire(&tree, &root, arena, &wire) != FEMU_RTDB_OK) {
      out->failed = true;
    } else {
      femu_rtdb_json_script_puts(out, "\t");
      femu_rtdb_json_script_put_json(out, plain, FEMU_RTDB_JSON_COMPACT, false);
      femu_rtdb_json_script_puts(out, "\t");
      femu_rtdb_json_script_put_json(out, exported, FEMU_RTDB_JSON_COMPACT, false);
      femu_rtdb_json_script_puts(out, "\t");
      femu_rtdb_json_script_put_json(out, wire, FEMU_RTDB_JSON_COMPACT, false);
      femu_rtdb_json_script_puts(out, "\t");
      femu_rtdb_json_script_put_json(out, exported, FEMU_RTDB_JSON_PRETTY, true);
    }
  }
  femu_rtdb_tree_destroy(&tree);
}

/* Runs the columns of one line; the answer (without a newline) is appended to `out`. */
static void femu_rtdb_json_script_run(femu_arena_t *arena, char **cols, size_t n, femu_rtdb_json_script_out_t *out) {
  const char op = cols[0][0];
  size_t len = 0U;
  const uint8_t *bytes = n >= 2U && op != 'D' ? femu_rtdb_json_script_bytes(arena, cols[n - 1U], &len) : NULL;
  if (cols[0][1] != '\0' || n < 2U || (op != 'D' && bytes == NULL)) {
    femu_rtdb_json_script_puts(out, "?");
    return;
  }
  if (op == 'R' && n == 3U) {
    femu_rtdb_json_script_read(arena, cols[1][0], bytes, len, out);
  } else if (op == 'P' && n == 2U) {
    femu_rtdb_json_read_t read;
    if (femu_rtdb_json_read(bytes, len, NULL, arena, &read) != FEMU_RTDB_JSON_READ_OK) {
      femu_rtdb_json_script_puts(out, "ERR");
    } else {
      femu_rtdb_json_script_put_json(out, read.json, FEMU_RTDB_JSON_PRETTY, true);
    }
  } else if (op == 'D' && n == 2U) {
    char text[FEMU_RTDB_JAVA_DOUBLE_MAX_BYTES];
    uint64_t bits = strtoull(cols[1], NULL, 16);
    double value = 0.0;
    memcpy(&value, &bits, sizeof(value));
    femu_rtdb_json_script_put(out, text, femu_rtdb_java_double(value, text));
  } else if (op == 'Y' && n == 2U) {
    const uint8_t *text = NULL;
    size_t text_len = 0U;
    bool utf8 = false;
    if (!femu_rtdb_body_decode(bytes, len, arena, &text, &text_len, &utf8)) {
      out->failed = true;
      return;
    }
    femu_rtdb_json_script_puts(out, utf8 ? "1\t" : "0\t");
    femu_rtdb_json_script_put_hex(out, text, text_len);
  } else if (op == 'M' && n == 2U) {
    femu_rtdb_json_script_put_size(out, femu_rtdb_body_malformed_len(bytes, len));
  } else if (op == 'B' && n == 4U) {
    femu_rtdb_json_script_body(arena, cols[1][0], cols[2][0] == '1', bytes, len, out);
  } else if (op == 'X' && n == 2U) {
    femu_rtdb_json_read_t read;
    size_t extra = 0U;
    if (femu_rtdb_json_read(bytes, len, NULL, arena, &read) != FEMU_RTDB_JSON_READ_OK) {
      femu_rtdb_json_script_puts(out, "ERR");
    } else if (!femu_rtdb_body_extra_key_bytes(read.json, &extra)) {
      femu_rtdb_json_script_puts(out, "-");
    } else {
      femu_rtdb_json_script_put_size(out, extra);
    }
  } else if (op == 'T' && n == 2U) {
    femu_rtdb_json_script_tree(arena, bytes, len, out);
  } else {
    femu_rtdb_json_script_puts(out, "?");
  }
}

/* Runs one line (modified in place: the tabs become terminators); the answer is appended to `out`. */
static void femu_rtdb_json_script_line(char *line, femu_rtdb_json_script_out_t *out) {
  char *cols[8];
  size_t n = 0U;
  femu_arena_t arena;
  char *p = line;
  cols[n++] = p;
  while ((p = strchr(p, '\t')) != NULL && n < 8U) {
    *p++ = '\0';
    cols[n++] = p;
  }
  if (!femu_arena_init(&arena, 4096U)) {
    out->failed = true;
    return;
  }
  femu_rtdb_json_script_run(&arena, cols, n, out);
  femu_arena_destroy(&arena);
}

#endif
