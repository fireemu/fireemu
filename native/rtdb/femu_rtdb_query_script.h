#ifndef FEMU_RTDB_QUERY_SCRIPT_H
#define FEMU_RTDB_QUERY_SCRIPT_H

/* Script lines for node hashes and queries over the tree of a femu_rtdb_script_t (femu_rtdb_script.h), for the unit
 * tests and the differential oracle (`femu_cli diff-rtdb`, lines starting with `%`). Not part of the server. Values
 * and paths are written as femu_rtdb_script.h writes them.
 *
 *   H <path>                      node hash                                    -> <hash> | -
 *   E <path>                      the ETag of a read (femu_rtdb_etag_at)       -> <hash> | null_etag
 *   Q <path> <order> <start> <start key> <end> <end key> <limit> <hash order>
 *                                 validate, run, and the hash of the selection -> <error name> |
 *                                                                                  Ok TAB <array of keys> TAB <hash> | -
 *   X <path> <order> <key> <key>  compare_children of two children             -> -1 | 0 | 1 | ? (not both children)
 *
 * <order> is `p` (priority), `k` (key), `v` (value) or `c` followed by a path (`cp:<text>`, `ck:<keys>`). <start> is
 * `-`, `a:<value>` (startAt), `x:<value>` (startAfter) or `e:<value>` (equalTo, with <end> `-`); <end> is `-`,
 * `a:<value>` (endAt) or `b:<value>` (endBefore). A key column is `-` or `=<key>`. <limit> is `-`, `f<n>` or `l<n>`.
 * <hash order> is `q` (the keys are hashed in the order selected) or `r` (reversed). */

#include "femu_rtdb_hash.h"
#include "femu_rtdb_query.h"
#include "femu_rtdb_script.h"

/* Reads an <order> column into `query`; false when malformed. */
static bool femu_rtdb_query_script_order(femu_arena_t *arena, const femu_rtdb_limits_t *limits, const char *text,
                                         femu_rtdb_query_t *query) {
  femu_rtdb_path_t child;
  switch (text[0]) {
    case 'p': femu_rtdb_query_init(query, FEMU_RTDB_ORDER_PRIORITY, NULL); return text[1] == '\0';
    case 'k': femu_rtdb_query_init(query, FEMU_RTDB_ORDER_KEY, NULL); return text[1] == '\0';
    case 'v': femu_rtdb_query_init(query, FEMU_RTDB_ORDER_VALUE, NULL); return text[1] == '\0';
    case 'c':
      if (femu_rtdb_script_path(arena, limits, text + 1, &child) != FEMU_RTDB_OK) return false;
      femu_rtdb_query_init(query, FEMU_RTDB_ORDER_CHILD, &child);
      return true;
    default: return false;
  }
}

/* Reads a bound (its value column and its key column) into `query`; false when malformed. */
static bool femu_rtdb_query_script_bound(femu_arena_t *arena, bool is_start, const char *value_col,
                                         const char *key_col, femu_rtdb_query_t *query) {
  const uint8_t *key = NULL;
  size_t key_len = 0U;
  if (strcmp(value_col, "-") == 0) return strcmp(key_col, "-") == 0;
  if (value_col[0] == '\0' || value_col[1] != ':') return false;
  const femu_rtdb_json_t *value = femu_rtdb_script_json(arena, value_col + 2);
  if (value == NULL) return false;
  if (key_col[0] == '=') {
    const char *p = key_col + 1;
    key = femu_rtdb_script_unescape(arena, &p, '\0', &key_len);
    if (key == NULL) return false;
  } else if (strcmp(key_col, "-") != 0) {
    return false;
  }
  if (is_start && value_col[0] == 'a') {
    femu_rtdb_query_start_at(query, value, key, key_len);
  } else if (is_start && value_col[0] == 'x') {
    femu_rtdb_query_start_after(query, value, key, key_len);
  } else if (is_start && value_col[0] == 'e') {
    femu_rtdb_query_equal_to(query, value, key, key_len);
  } else if (!is_start && value_col[0] == 'a') {
    femu_rtdb_query_end_at(query, value, key, key_len);
  } else if (!is_start && value_col[0] == 'b') {
    femu_rtdb_query_end_before(query, value, key, key_len);
  } else {
    return false;
  }
  return true;
}

static void femu_rtdb_query_script_put_hash(femu_rtdb_script_out_t *out, femu_rtdb_err_t err, const char *hash) {
  if (err != FEMU_RTDB_OK) {
    out->failed = true;
  } else {
    femu_rtdb_script_puts(out, hash[0] != '\0' ? hash : "-");
  }
}

static void femu_rtdb_query_script_run(femu_rtdb_script_t *script, femu_arena_t *arena, char **cols, size_t n,
                                       femu_rtdb_script_out_t *out) {
  const femu_rtdb_limits_t *limits = femu_rtdb_tree_limits(&script->tree);
  const char op = cols[0][0];
  char hash[FEMU_RTDB_HASH_CAP];
  femu_rtdb_path_t path;
  femu_rtdb_query_t query;
  if (cols[0][1] != '\0' || n < 2U) {
    femu_rtdb_script_puts(out, "?");
    return;
  }
  femu_rtdb_err_t err = femu_rtdb_script_path(arena, limits, cols[1], &path);
  if (err != FEMU_RTDB_OK) {
    femu_rtdb_script_puts(out, "path:");
    femu_rtdb_script_puts(out, femu_rtdb_err_name(err));
    return;
  }
  if (op == 'H' && n == 2U) {
    femu_rtdb_query_script_put_hash(out, femu_rtdb_node_hash(&script->tree, &path, hash), hash);
  } else if (op == 'E' && n == 2U) {
    femu_rtdb_query_script_put_hash(out, femu_rtdb_etag_at(&script->tree, &path, hash), hash);
  } else if (op == 'Q' && n == 9U) {
    femu_rtdb_query_result_t result;
    if (!femu_rtdb_query_script_order(arena, limits, cols[2], &query) ||
        !femu_rtdb_query_script_bound(arena, true, cols[3], cols[4], &query) ||
        !femu_rtdb_query_script_bound(arena, false, cols[5], cols[6], &query) ||
        (cols[7][0] != '-' && cols[7][0] != 'f' && cols[7][0] != 'l') || (cols[8][0] != 'q' && cols[8][0] != 'r')) {
      femu_rtdb_script_puts(out, "?");
      return;
    }
    if (cols[7][0] == 'f') femu_rtdb_query_limit_to_first(&query, (uint32_t)strtoul(cols[7] + 1, NULL, 10));
    if (cols[7][0] == 'l') femu_rtdb_query_limit_to_last(&query, (uint32_t)strtoul(cols[7] + 1, NULL, 10));
    err = femu_rtdb_query_validate(&query);
    femu_rtdb_script_puts(out, femu_rtdb_err_name(err));
    if (err != FEMU_RTDB_OK) return;
    if (femu_rtdb_query_run(&query, &script->tree, &path, &result) != FEMU_RTDB_OK) {
      out->failed = true;
      return;
    }
    femu_rtdb_script_puts(out, "\t[");
    for (size_t i = 0U; i < result.count; i++) {
      femu_rtdb_script_puts(out, i == 0U ? "\"" : ",\"");
      femu_rtdb_script_put_escaped(out, result.keys[i].ptr, result.keys[i].len);
      femu_rtdb_script_puts(out, "\"");
    }
    femu_rtdb_script_puts(out, "]\t");
    if (cols[8][0] == 'r') {
      for (size_t i = 0U; i < result.count / 2U; i++) {
        femu_slice_t swap = result.keys[i];
        result.keys[i] = result.keys[result.count - 1U - i];
        result.keys[result.count - 1U - i] = swap;
      }
    }
    femu_rtdb_query_script_put_hash(out, femu_rtdb_children_hash(&script->tree, &path, result.keys, result.count, hash),
                                    hash);
    femu_rtdb_query_result_destroy(&result);
  } else if (op == 'X' && n == 5U) {
    femu_rtdb_index_t a, b;
    size_t a_len = 0U, b_len = 0U;
    const char *pa = cols[3], *pb = cols[4];
    const uint8_t *ka = femu_rtdb_script_unescape(arena, &pa, '\0', &a_len);
    const uint8_t *kb = femu_rtdb_script_unescape(arena, &pb, '\0', &b_len);
    if (ka == NULL || kb == NULL || !femu_rtdb_query_script_order(arena, limits, cols[2], &query)) {
      femu_rtdb_script_puts(out, "?");
      return;
    }
    bool has_a = femu_rtdb_query_index(&query, &script->tree, &path, ka, a_len, &a);
    bool has_b = femu_rtdb_query_index(&query, &script->tree, &path, kb, b_len, &b);
    if (!has_a || !has_b) {
      femu_rtdb_script_puts(out, "?");
      return;
    }
    char number[8];
    (void)snprintf(number, sizeof(number), "%d", femu_rtdb_query_compare_children(&query, ka, a_len, &a, kb, b_len, &b));
    femu_rtdb_script_puts(out, number);
  } else {
    femu_rtdb_script_puts(out, "?");
  }
}

/* Runs one line (modified in place); the answer is appended to `out`. */
static void femu_rtdb_query_script_line(femu_rtdb_script_t *script, char *line, femu_rtdb_script_out_t *out) {
  char *cols[16];
  size_t n = 0U;
  femu_arena_t arena;
  char *p = line;
  cols[n++] = p;
  while ((p = strchr(p, '\t')) != NULL && n < 16U) {
    *p++ = '\0';
    cols[n++] = p;
  }
  if (!femu_arena_init(&arena, 4096U)) {
    out->failed = true;
    return;
  }
  femu_rtdb_query_script_run(script, &arena, cols, n, out);
  femu_arena_destroy(&arena);
}

#endif
