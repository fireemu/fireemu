#ifndef FEMU_RTDB_SCRIPT_H
#define FEMU_RTDB_SCRIPT_H

/* A line-oriented script over one tree, for the unit tests and the differential oracle (`femu_cli diff-rtdb`,
 * tools/diff-oracle/src/rtdb.rs). It is not part of the server: the library does not include it, and the reader of
 * request bodies is a separate unit. Every function is static so that each user compiles its own copy.
 *
 * A line is tab-separated printable ASCII. Values are written as JSON without white space, with two changes: a
 * double is `D` followed by the 16 hex digits of its bits (the reader also takes a decimal with `.` or `e`), and a
 * string escapes only `"`, `\` and, as `\xHH`, every byte outside 0x20..0x7E. A path is `p:<text>` (parsed) or
 * `k:<key>/<key>...` (built key by key without validation; `k:` is the root); the text uses the same escapes.
 *
 *   N [<depth> <path bytes> <string bytes>]   a new tree (the production limits by default)       -> ok
 *   T <millis>                                the server time of later writes                     -> ok
 *   W <path> <value>                          set            -> <error name>[ TAB <written, export format>]
 *   C <path> <key> <value>                    set_child      -> the same
 *   U <base path> (<relative path text> <value>)...          -> <error name>
 *   O <value>                                 replace_root with the node the value describes      -> <error name>
 *   G <path> p|e                              get_json       -> <value>
 *   H <path>                                  shallow        -> <value>
 *   I <path>                                  get            -> - | leaf <value> <priority> | children <priority>
 *   K <path>                                  the keys of the children in key order               -> <array>
 *   B <path>                                  retained bytes -> <n>
 *   Z <path>                                  depth below    -> <n>
 *   F <path> <value>                          Node::from_json at the path -> <error name>[ TAB <plain> TAB <export>]
 *   L <depth> <bytes> <value>                 within_path_limit -> 0|1
 *   M <value>                                 has_server_value  -> 0|1
 *   S                                         save_scope     -> ok
 *   V <path> p|e                              get_json of the saved tree -> <value>
 *   R                                         restore_scope  -> ok
 *   X c|r|d <name>                            checkpoint, restore, delete_checkpoint -> <store error number>
 *   Q b|s                                     rebaseline, reset_state                -> <store error number>
 *
 * A path that does not parse answers `path:<error name>`; a malformed line answers `?`. */

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "femu_arena.h"
#include "femu_dec2flt.h"
#include "femu_rtdb_tree.h"
#include "femu_rtbdata_lookup.h"
#include "femu_rtbdata_script.h"
#include "femu_rtbdata_storage.h"
#include "femu_rtbdata_render.h"

typedef struct {
  char *text;
  size_t len;
  size_t cap;
  bool failed;
} femu_rtdb_script_out_t;

typedef struct {
  femu_rtdb_tree_t tree;
  femu_rtdb_tree_t saved;
  bool has_saved;
  femu_rtdb_sv_context_t context;
} femu_rtdb_script_t;

static void femu_rtdb_script_put(femu_rtdb_script_out_t *out, const char *bytes, size_t len) {
  size_t cap = rtbdata_script_capacity(out->len, len, out->cap, SIZE_MAX);
  if (cap == 0U) {
    out->failed = true;
    return;
  }
  if (cap != out->cap) {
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

static void femu_rtdb_script_puts(femu_rtdb_script_out_t *out, const char *text) {
  femu_rtdb_script_put(out, text, strlen(text));
}

static void femu_rtdb_script_put_escaped(femu_rtdb_script_out_t *out, const uint8_t *bytes, size_t len) {
  for (size_t i = 0U; i < len; i++) {
    char buf[8];
    uint8_t c = bytes[i];
    size_t width = rtbdata_script_escape_width(c);
    if (width == 2U) {
      buf[0] = '\\';
      buf[1] = (char)c;
      femu_rtdb_script_put(out, buf, 2U);
    } else if (width == 4U) {
      (void)snprintf(buf, sizeof(buf), "\\x%02x", c);
      femu_rtdb_script_put(out, buf, 4U);
    } else {
      buf[0] = (char)c;
      femu_rtdb_script_put(out, buf, 1U);
    }
  }
}

static void femu_rtdb_script_put_number(femu_rtdb_script_out_t *out, femu_rtdb_number_t n) {
  char buf[32];
  if (n.is_double) {
    uint64_t bits = 0U;
    memcpy(&bits, &n.d, sizeof(bits));
    (void)snprintf(buf, sizeof(buf), "D%016" PRIx64, bits);
  } else {
    (void)snprintf(buf, sizeof(buf), "%" PRId64, n.i);
  }
  femu_rtdb_script_puts(out, buf);
}

static void femu_rtdb_script_put_json(femu_rtdb_script_out_t *out, const femu_rtdb_json_t *json) {
  switch (json->kind) {
    case FEMU_RTDB_JSON_NULL:
    case FEMU_RTDB_JSON_BOOL: {
      char word[5] = {0};
      bool is_null = json->kind == FEMU_RTDB_JSON_NULL;
      size_t n = rtbdata_json_literal(is_null, !is_null && json->boolean, word);
      femu_rtdb_script_put(out, word, n);
      break;
    }
    case FEMU_RTDB_JSON_NUMBER: femu_rtdb_script_put_number(out, json->number); break;
    case FEMU_RTDB_JSON_STRING:
      femu_rtdb_script_puts(out, "\"");
      femu_rtdb_script_put_escaped(out, json->text, json->text_len);
      femu_rtdb_script_puts(out, "\"");
      break;
    case FEMU_RTDB_JSON_ARRAY:
      femu_rtdb_script_puts(out, "[");
      for (size_t i = 0U; i < json->count; i++) {
        if (i > 0U) femu_rtdb_script_puts(out, ",");
        femu_rtdb_script_put_json(out, json->items[i]);
      }
      femu_rtdb_script_puts(out, "]");
      break;
    case FEMU_RTDB_JSON_OBJECT:
      femu_rtdb_script_puts(out, "{");
      for (size_t i = 0U; i < json->count; i++) {
        if (i > 0U) femu_rtdb_script_puts(out, ",");
        femu_rtdb_script_puts(out, "\"");
        femu_rtdb_script_put_escaped(out, json->members[i].key, json->members[i].key_len);
        femu_rtdb_script_puts(out, "\":");
        femu_rtdb_script_put_json(out, json->members[i].value);
      }
      femu_rtdb_script_puts(out, "}");
      break;
  }
}

static int femu_rtdb_script_hex(char c)
  _ensures(return == ((c >= 48 && c <= 57) ? c - 48 : ((c >= 97 && c <= 102) ? c - 87 : ((c >= 65 && c <= 70) ? c - 55 : -1))))
{
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

/* Unescapes text up to `stop` (or the end) into the arena. */
static const uint8_t *femu_rtdb_script_unescape(femu_arena_t *arena, const char **cursor, char stop, size_t *len) {
  const char *p = *cursor;
  size_t cap = 0U;
  while (p[cap] != '\0' && p[cap] != stop) {
    cap += p[cap] == '\\' && p[cap + 1U] != '\0' ? 2U : 1U;
  }
  uint8_t *bytes = (uint8_t *)femu_arena_alloc_aligned(arena, cap + 1U, 1U);
  size_t n = 0U;
  if (bytes == NULL) return NULL;
  while (*p != '\0' && *p != stop) {
    int high = p[0] == '\\' && p[1] == 'x' ? femu_rtdb_script_hex(p[2]) : -1;
    int low = high >= 0 ? femu_rtdb_script_hex(p[3]) : -1;
    size_t width;
    bytes[n++] = rtbdata_script_decode((uint8_t)p[0], (uint8_t)p[1], high, low, &width);
    p += width;
  }
  *cursor = p;
  *len = n;
  return bytes;
}

/* Reads one value; NULL when the text is malformed or memory ran out. */
static const femu_rtdb_json_t *femu_rtdb_script_read_json(femu_arena_t *arena, const char **cursor) {
  const char *p = *cursor;
  while (*p == ' ') p++;
  femu_rtdb_json_t *json = (femu_rtdb_json_t *)femu_arena_calloc(arena, 1U, sizeof(*json));
  if (json == NULL) return NULL;
  if (strncmp(p, "null", 4U) == 0) {
    json->kind = FEMU_RTDB_JSON_NULL;
    p += 4;
  } else if (strncmp(p, "true", 4U) == 0 || strncmp(p, "false", 5U) == 0) {
    json->kind = FEMU_RTDB_JSON_BOOL;
    json->boolean = *p == 't';
    p += json->boolean ? 4 : 5;
  } else if (*p == 'D') {
    uint64_t bits = 0U;
    for (int i = 1; i <= 16; i++) {
      int h = femu_rtdb_script_hex(p[i]);
      if (h < 0) return NULL;
      bits = bits << 4 | (uint64_t)h;
    }
    double d = 0.0;
    memcpy(&d, &bits, sizeof(d));
    json->kind = FEMU_RTDB_JSON_NUMBER;
    if (!femu_rtdb_number_from_f64(d, &json->number)) return NULL;
    p += 17;
  } else if (*p == '-' || (*p >= '0' && *p <= '9')) {
    size_t n = 1U;
    bool is_double = false;
    char *end = NULL;
    while ((p[n] >= '0' && p[n] <= '9') || p[n] == '.' || p[n] == 'e' || p[n] == 'E' || p[n] == '+' || p[n] == '-') {
      is_double = is_double || !(p[n] >= '0' && p[n] <= '9');
      n++;
    }
    json->kind = FEMU_RTDB_JSON_NUMBER;
    if (is_double) {
      double parsed = 0.0;
      if (!femu_parse_f64((const uint8_t *)p, n, &parsed) || !femu_rtdb_number_from_f64(parsed, &json->number))
        return NULL;
      end = (char *)p + n;
    } else {
      json->number = femu_rtdb_number_int(strtoll(p, &end, 10));
    }
    if (end != p + n) return NULL;
    p += n;
  } else if (*p == '"') {
    p++;
    json->kind = FEMU_RTDB_JSON_STRING;
    json->text = femu_rtdb_script_unescape(arena, &p, '"', &json->text_len);
    if (json->text == NULL || *p != '"') return NULL;
    p++;
  } else if (*p == '[' || *p == '{') {
    bool object = *p == '{';
    char close = object ? '}' : ']';
    size_t cap = 4U, count = 0U;
    femu_rtdb_member_t *members = (femu_rtdb_member_t *)malloc(cap * sizeof(*members));
    if (members == NULL) return NULL;
    p++;
    while (*p == ' ') p++;
    while (*p != close) {
      femu_rtdb_member_t member = {NULL, 0U, NULL};
      if (count > 0U) {
        if (*p != ',') break;
        p++;
        while (*p == ' ') p++;
      }
      if (object) {
        if (*p != '"') break;
        p++;
        member.key = femu_rtdb_script_unescape(arena, &p, '"', &member.key_len);
        if (member.key == NULL || p[0] != '"' || p[1] != ':') break;
        p += 2;
      }
      member.value = femu_rtdb_script_read_json(arena, &p);
      if (member.value == NULL) break;
      if (count == cap) {
        size_t next = rtbdata_grow_array(cap, 4U, SIZE_MAX / sizeof(*members));
        if (next == 0U) break;
        femu_rtdb_member_t *grown = (femu_rtdb_member_t *)realloc(members, next * sizeof(*members));
        if (grown == NULL) break;
        members = grown;
        cap = next;
      }
      members[count++] = member;
      while (*p == ' ') p++;
    }
    if (*p != close) {
      free(members);
      return NULL;
    }
    p++;
    if (object) {
      count = femu_rtdb_json_sort_members(members, count);
      femu_rtdb_member_t *kept = (femu_rtdb_member_t *)femu_arena_calloc(arena, count + 1U, sizeof(*kept));
      if (kept != NULL) memcpy(kept, members, count * sizeof(*kept));
      json->kind = FEMU_RTDB_JSON_OBJECT;
      json->members = kept;
      free(members);
      if (kept == NULL) return NULL;
    } else {
      const femu_rtdb_json_t **items =
        (const femu_rtdb_json_t **)femu_arena_calloc(arena, count + 1U, sizeof(*items));
      for (size_t i = 0U; items != NULL && i < count; i++) items[i] = members[i].value;
      json->kind = FEMU_RTDB_JSON_ARRAY;
      json->items = items;
      free(members);
      if (items == NULL) return NULL;
    }
    json->count = count;
  } else {
    return NULL;
  }
  *cursor = p;
  return json;
}

/* A whole column as a value. */
static const femu_rtdb_json_t *femu_rtdb_script_json(femu_arena_t *arena, const char *text) {
  const femu_rtdb_json_t *json = femu_rtdb_script_read_json(arena, &text);
  return json != NULL && *text == '\0' ? json : NULL;
}

/* A path column: `p:<text>` or `k:<keys>`. */
static femu_rtdb_err_t femu_rtdb_script_path(femu_arena_t *arena, const femu_rtdb_limits_t *limits, const char *text,
                                             femu_rtdb_path_t *out) {
  rtbdata_script_path_t kind = rtbdata_script_path_kind(text[0], text[0] == '\0' ? '\0' : text[1]);
  if (kind == RTBDATA_PATH_INVALID) return FEMU_RTDB_ERR_INVALID_PATH;
  const char *p = text + 2;
  size_t len = 0U;
  if (kind == RTBDATA_PATH_TEXT) {
    const uint8_t *bytes = femu_rtdb_script_unescape(arena, &p, '\0', &len);
    return bytes != NULL ? femu_rtdb_path_parse(bytes, len, limits, out) : FEMU_RTDB_ERR_OOM;
  }
  femu_rtdb_path_root(out);
  while (*p != '\0') {
    const uint8_t *key = femu_rtdb_script_unescape(arena, &p, '/', &len);
    if (key == NULL) return FEMU_RTDB_ERR_OOM;
    femu_rtdb_err_t err = femu_rtdb_path_child(out, key, len, out);
    if (err != FEMU_RTDB_OK) return err;
    if (*p == '/') p++;
  }
  return FEMU_RTDB_OK;
}

static bool femu_rtdb_script_init(femu_rtdb_script_t *script) {
  memset(script, 0, sizeof(*script));
  return femu_rtdb_tree_init(&script->tree, NULL);
}

static void femu_rtdb_script_destroy(femu_rtdb_script_t *script) {
  femu_rtdb_tree_destroy(&script->tree);
  if (script->has_saved) femu_rtdb_tree_destroy(&script->saved);
  script->has_saved = false;
}

static void femu_rtdb_script_put_tree(femu_rtdb_script_out_t *out, femu_arena_t *arena, const femu_rtdb_tree_t *tree,
                                      const femu_rtdb_path_t *path, femu_rtdb_format_t format) {
  const femu_rtdb_json_t *json = NULL;
  if (femu_rtdb_tree_get_json(tree, path, format, arena, &json) != FEMU_RTDB_OK) {
    out->failed = true;
    return;
  }
  femu_rtdb_script_put_json(out, json);
}

static void femu_rtdb_script_put_priority(femu_rtdb_script_out_t *out, const femu_rtdb_priority_t *priority) {
  femu_rtdb_index_kind_t tag = rtbdata_priority_tag(priority->kind);
  if (tag == FEMU_RTDB_INDEX_ABSENT) {
    femu_rtdb_script_puts(out, "null");
  } else if (tag == FEMU_RTDB_INDEX_NUMBER) {
    femu_rtdb_script_put_number(out, priority->number);
  } else {
    femu_rtdb_script_puts(out, "\"");
    femu_rtdb_script_put_escaped(out, priority->text, priority->text_len);
    femu_rtdb_script_puts(out, "\"");
  }
}

static void femu_rtdb_script_put_written(femu_rtdb_script_out_t *out, femu_arena_t *arena, femu_rtdb_err_t err,
                                         femu_rtdb_tree_t *written) {
  femu_rtdb_path_t root;
  femu_rtdb_path_root(&root);
  femu_rtdb_script_puts(out, femu_rtdb_err_name(err));
  if (err == FEMU_RTDB_OK) {
    femu_rtdb_script_puts(out, "\t");
    femu_rtdb_script_put_tree(out, arena, written, &root, FEMU_RTDB_FORMAT_EXPORT);
  }
  femu_rtdb_tree_destroy(written);
}

/* Runs the columns of one line; the answer (without a newline) is appended to `out`. */
static void femu_rtdb_script_run(femu_rtdb_script_t *script, femu_arena_t *arena, char **cols, size_t n,
                                 femu_rtdb_script_out_t *out) {
  const femu_rtdb_limits_t *limits = femu_rtdb_tree_limits(&script->tree);
  const char op = cols[0][0];
  char number[32];
  femu_rtdb_path_t path;
  femu_rtdb_path_root(&path);
  bool needs_path;
  size_t pairs;
  if (op == '\0' || !rtbdata_script_tree_header(op, cols[0][1], n, &needs_path)) {
    femu_rtdb_script_puts(out, "?");
    return;
  }
  if (needs_path) {
    femu_rtdb_err_t err = femu_rtdb_script_path(arena, limits, cols[1], &path);
    if (err != FEMU_RTDB_OK) {
      femu_rtdb_script_puts(out, "path:");
      femu_rtdb_script_puts(out, femu_rtdb_err_name(err));
      return;
    }
  }
  if (op == 'N' && (n == 1U || n == 4U)) {
    femu_rtdb_limits_t custom = femu_rtdb_limits_production();
    if (n == 4U) {
      custom.max_depth = (uint32_t)strtoul(cols[1], NULL, 10);
      custom.max_path_bytes = (uint32_t)strtoul(cols[2], NULL, 10);
      custom.max_string_bytes = strtoull(cols[3], NULL, 10);
    }
    femu_rtdb_script_destroy(script);
    femu_rtdb_script_puts(out, femu_rtdb_tree_init(&script->tree, &custom) ? "ok" : "?");
  } else if (op == 'T' && n == 2U) {
    script->context.now_millis = strtoll(cols[1], NULL, 10);
    femu_rtdb_script_puts(out, "ok");
  } else if ((op == 'W' && n == 3U) || (op == 'C' && n == 4U)) {
    const femu_rtdb_json_t *value = femu_rtdb_script_json(arena, cols[n - 1U]);
    femu_rtdb_tree_t written;
    if (value == NULL || !femu_rtdb_tree_init(&written, limits)) {
      femu_rtdb_script_puts(out, "?");
      return;
    }
    femu_rtdb_err_t err;
    if (op == 'W') {
      err = femu_rtdb_tree_set(&script->tree, &path, value, script->context, &written);
    } else {
      size_t key_len = 0U;
      const char *p = cols[2];
      const uint8_t *key = femu_rtdb_script_unescape(arena, &p, '\0', &key_len);
      err = key != NULL ? femu_rtdb_tree_set_child(&script->tree, &path, key, key_len, value, script->context, &written)
                        : FEMU_RTDB_ERR_OOM;
    }
    femu_rtdb_script_put_written(out, arena, err, &written);
  } else if (op == 'U' && rtbdata_script_update_pairs(n, &pairs)) {
    size_t count = pairs;
    femu_rtdb_update_entry_t *entries =
      (femu_rtdb_update_entry_t *)femu_arena_calloc(arena, count + 1U, sizeof(*entries));
    for (size_t i = 0U; entries != NULL && i < count; i++) {
      size_t value_col;
      size_t path_col = rtbdata_script_pair_at(n, i, &value_col);
      if (path_col == n) {
        entries = NULL;
        break;
      }
      const char *p = cols[path_col];
      entries[i].path = femu_rtdb_script_unescape(arena, &p, '\0', &entries[i].path_len);
      entries[i].value = femu_rtdb_script_json(arena, cols[value_col]);
      if (entries[i].path == NULL || entries[i].value == NULL) entries = NULL;
    }
    if (entries == NULL) {
      femu_rtdb_script_puts(out, "?");
      return;
    }
    femu_rtdb_script_puts(
      out, femu_rtdb_err_name(femu_rtdb_tree_update(&script->tree, &path, entries, count, script->context)));
  } else if ((op == 'O' && n == 2U) || (op == 'F' && n == 3U)) {
    const femu_rtdb_json_t *value = femu_rtdb_script_json(arena, cols[n - 1U]);
    femu_rtdb_tree_t node;
    if (value == NULL || !femu_rtdb_tree_init(&node, limits)) {
      femu_rtdb_script_puts(out, "?");
      return;
    }
    femu_rtdb_err_t err = femu_rtdb_node_from_json(value, &path, limits, &node);
    if (op == 'O' && err == FEMU_RTDB_OK) err = femu_rtdb_tree_replace_root(&script->tree, &node);
    femu_rtdb_script_puts(out, femu_rtdb_err_name(err));
    if (op == 'F' && err == FEMU_RTDB_OK) {
      femu_rtdb_path_t root;
      femu_rtdb_path_root(&root);
      femu_rtdb_script_puts(out, "\t");
      femu_rtdb_script_put_tree(out, arena, &node, &root, FEMU_RTDB_FORMAT_PLAIN);
      femu_rtdb_script_puts(out, "\t");
      femu_rtdb_script_put_tree(out, arena, &node, &root, FEMU_RTDB_FORMAT_EXPORT);
    }
    femu_rtdb_tree_destroy(&node);
  } else if ((op == 'G' || op == 'V') && n == 3U && (op == 'G' || script->has_saved)) {
    femu_rtdb_script_put_tree(out, arena, op == 'G' ? &script->tree : &script->saved, &path,
                              cols[2][0] == 'e' ? FEMU_RTDB_FORMAT_EXPORT : FEMU_RTDB_FORMAT_PLAIN);
  } else if (op == 'H' && n == 2U) {
    const femu_rtdb_json_t *json = NULL;
    if (femu_rtdb_tree_shallow(&script->tree, &path, arena, &json) != FEMU_RTDB_OK) {
      out->failed = true;
      return;
    }
    femu_rtdb_script_put_json(out, json);
  } else if (op == 'I' && n == 2U) {
    femu_rtdb_node_info_t info;
    if (!femu_rtdb_tree_get(&script->tree, &path, &info)) {
      femu_rtdb_script_puts(out, "-");
    } else if (info.has_children) {
      femu_rtdb_script_puts(out, "children\t");
      femu_rtdb_script_put_priority(out, &info.priority);
    } else {
      femu_rtdb_script_puts(out, "leaf\t");
      if (info.leaf.kind == FEMU_RTDB_LEAF_BOOL) {
        femu_rtdb_script_puts(out, info.leaf.boolean ? "true" : "false");
      } else if (info.leaf.kind == FEMU_RTDB_LEAF_NUMBER) {
        femu_rtdb_script_put_number(out, info.leaf.number);
      } else {
        femu_rtdb_script_puts(out, "\"");
        femu_rtdb_script_put_escaped(out, info.leaf.text, info.leaf.text_len);
        femu_rtdb_script_puts(out, "\"");
      }
      femu_rtdb_script_puts(out, "\t");
      femu_rtdb_script_put_priority(out, &info.priority);
    }
  } else if (op == 'K' && n == 2U) {
    uint8_t key[FEMU_RTDB_MAX_PATH_BYTES];
    size_t key_len = 0U;
    bool first = true;
    femu_rtdb_script_puts(out, "[");
    while (femu_rtdb_tree_next_child(&script->tree, &path, first ? NULL : key, key_len, key, sizeof(key), &key_len)) {
      femu_rtdb_script_puts(out, first ? "\"" : ",\"");
      femu_rtdb_script_put_escaped(out, key, key_len);
      femu_rtdb_script_puts(out, "\"");
      first = false;
    }
    femu_rtdb_script_puts(out, "]");
    (void)snprintf(number, sizeof(number), "\t%zu", femu_rtdb_tree_child_count(&script->tree, &path));
    femu_rtdb_script_puts(out, number);
  } else if ((op == 'B' || op == 'Z') && n == 2U) {
    uint64_t value = op == 'B' ? femu_rtdb_tree_retained_bytes(&script->tree, &path)
                               : (uint64_t)femu_rtdb_tree_depth_below(&script->tree, &path);
    (void)snprintf(number, sizeof(number), "%" PRIu64, value);
    femu_rtdb_script_puts(out, number);
  } else if ((op == 'L' && n == 4U) || (op == 'M' && n == 2U)) {
    const femu_rtdb_json_t *value = femu_rtdb_script_json(arena, cols[n - 1U]);
    if (value == NULL) {
      femu_rtdb_script_puts(out, "?");
      return;
    }
    bool yes = op == 'M' ? femu_rtdb_json_has_server_value(value)
                         : femu_rtdb_json_within_path_limit(value, (size_t)strtoull(cols[1], NULL, 10),
                                                            (size_t)strtoull(cols[2], NULL, 10), limits);
    femu_rtdb_script_puts(out, yes ? "1" : "0");
  } else if (op == 'S' && n == 1U) {
    if (script->has_saved) femu_rtdb_tree_destroy(&script->saved);
    femu_rtdb_tree_save_scope(&script->tree, &script->saved);
    script->has_saved = true;
    femu_rtdb_script_puts(out, "ok");
  } else if (op == 'R' && n == 1U && script->has_saved) {
    femu_rtdb_tree_restore_scope(&script->tree, &script->saved);
    script->has_saved = false;
    femu_rtdb_script_puts(out, "ok");
  } else if ((op == 'X' && n == 3U) || (op == 'Q' && n == 2U)) {
    femu_slice_t name = femu_slice_from_cstr(op == 'X' ? cols[2] : "");
    femu_store_err_t err = FEMU_STORE_ERR_INVALID_INPUT;
    switch (cols[1][0]) {
      case 'c': err = femu_rtdb_tree_checkpoint(&script->tree, name); break;
      case 'r': err = femu_rtdb_tree_restore(&script->tree, name); break;
      case 'd': err = femu_rtdb_tree_delete_checkpoint(&script->tree, name); break;
      case 'b': err = femu_rtdb_tree_rebaseline(&script->tree); break;
      case 's': err = femu_rtdb_tree_reset_state(&script->tree); break;
      default: break;
    }
    (void)snprintf(number, sizeof(number), "%d", (int)err);
    femu_rtdb_script_puts(out, number);
  } else {
    femu_rtdb_script_puts(out, "?");
  }
}

/* Runs one line (modified in place: the tabs become terminators); the answer is appended to `out`. */
static void femu_rtdb_script_line(femu_rtdb_script_t *script, char *line, femu_rtdb_script_out_t *out) {
  char *cols[1024];
  size_t n = 0U;
  femu_arena_t arena;
  char *p = line;
  cols[n++] = p;
  while ((p = strchr(p, '\t')) != NULL && n < 1024U) {
    *p++ = '\0';
    cols[n++] = p;
  }
  if (!femu_arena_init(&arena, 4096U)) {
    out->failed = true;
    return;
  }
  femu_rtdb_script_run(script, &arena, cols, n, out);
  femu_arena_destroy(&arena);
}

#endif
