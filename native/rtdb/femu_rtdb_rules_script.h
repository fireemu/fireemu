#ifndef FEMU_RTDB_RULES_SCRIPT_H
#define FEMU_RTDB_RULES_SCRIPT_H

/* A text form of a loaded rules file, for the tests (test/test_rtdb_12.inc), the fuzz target and the differential
 * oracle (tools/femu_cli_rtdb_rules.inc). Not part of the library.
 *
 * femu_rtdb_rules_script_dump writes the tree of a loaded file:
 *
 *   level   := `{` member (`;` member)* `}`            members in this order: rules, index names, children by key
 *   member  := `.read=` expr | `.write=` expr | `.validate=` expr | `.indexOn=[` name (`,` name)* `]`
 *            | `"` key `":` level                       (`$name` for the wildcard; `!"key"` for an unmatchable key)
 *   expr    := leaf | `(` head ` @` at `:` types (` ` expr)* `)`
 *   leaf    := `true` | `false` | `null` | `n:` number | `s:"` text `"` | `u:"` text `"` | `ord:"` path `"`
 *            | `re:/` pattern `/` [`i`] | `v:` name
 *   head    := `.` name | `[]` | `call` [`=` method] | `!` | `neg` | operator | operator `*` (a chain) | `?` | `array`
 *   types   := one letter per member of the type (S N B 0 J E V D R Q H O), then `m=` the first method, if any
 *
 * Bytes outside printable ASCII, `"` and `\` are written as `\xHH`. */

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "femu_json.h"
#include "femu_rtdb_rules.h"
#include "femu_rtdb_rules_dump_scan.h"
#include "femu_rtdb_rules_output_scan.h"
#include "femu_rtdb_rules_sizing_scan.h"
#include "femu_rtdb_rules_state_scan.h"

typedef struct {
  char *text;
  size_t len;
  size_t cap;
  bool failed;
} femu_rtdb_rules_script_out_t;

static inline void femu_rtdb_rules_script_put(femu_rtdb_rules_script_out_t *out, const char *bytes, size_t len) {
  if (out->failed) return;
  size_t need = femu_rtdb_rules_terminated(out->len, len, SIZE_MAX);
  if (need == 0U || need > out->cap) {
    size_t cap = need == 0U ? 0U : femu_rtdb_rules_buffer_cap(out->cap, 256U, need, SIZE_MAX);
    char *grown = cap == 0U ? NULL : (char *)realloc(out->text, cap);
    if (grown == NULL) {
      out->failed = true;
      return;
    }
    out->text = grown;
    out->cap = cap;
  }
  if (len > 0U) memcpy(out->text + out->len, bytes, len);
  out->len = need - 1U;
  out->text[out->len] = '\0';
}

static inline void femu_rtdb_rules_script_puts(femu_rtdb_rules_script_out_t *out, const char *text) {
  femu_rtdb_rules_script_put(out, text, strlen(text));
}

static inline void femu_rtdb_rules_script_printf(femu_rtdb_rules_script_out_t *out, const char *format, ...) {
  char buf[128];
  va_list args;
  va_start(args, format);
  int n = vsnprintf(buf, sizeof(buf), format, args);
  va_end(args);
  size_t len = femu_rtdb_rules_printed(n, sizeof(buf));
  if (len != 0U) femu_rtdb_rules_script_put(out, buf, len);
}

static inline void femu_rtdb_rules_script_escaped(femu_rtdb_rules_script_out_t *out, const uint8_t *bytes,
                                                  size_t len) {
  size_t at = 0U;
  while (at < len) {
    size_t end = femu_rtdb_report_raw_end(bytes, len, at, true);
    if (end > at) femu_rtdb_rules_script_put(out, (const char *)bytes + at, end - at);
    if (end == len) break;
    femu_rtdb_rules_script_printf(out, "\\x%02X", (unsigned)bytes[end]);
    at = end + 1U;
  }
}

static inline void femu_rtdb_rules_script_types(femu_rtdb_rules_script_out_t *out, femu_rtdb_rules_types_t types) {
  for (unsigned bit = 0U; bit < 12U; bit++) {
    char letter = (char)femu_rtdb_rules_type_letter(types.values, bit);
    if (letter != '\0') femu_rtdb_rules_script_put(out, &letter, 1U);
  }
  if (types.first_method != (uint8_t)FEMU_RTDB_RULES_M_NONE) {
    femu_rtdb_rules_script_puts(out, "m=");
    femu_rtdb_rules_script_puts(out, femu_rtdb_rules_method_name((femu_rtdb_rules_method_t)types.first_method));
  }
}

static inline void femu_rtdb_rules_script_expr(femu_rtdb_rules_script_out_t *out, const femu_rtdb_rules_rule_t *rule,
                                               uint32_t index) {
  const femu_rtdb_rules_expr_t *node = &rule->nodes[index];
  const uint8_t *text = rule->pool + node->text_off;
  switch ((femu_rtdb_rules_expr_kind_t)node->kind) {
    case FEMU_RTDB_RULES_EXPR_BOOL:
      femu_rtdb_rules_script_puts(out, node->boolean != 0U ? "true" : "false");
      return;
    case FEMU_RTDB_RULES_EXPR_NULL:
      femu_rtdb_rules_script_puts(out, "null");
      return;
    case FEMU_RTDB_RULES_EXPR_NUMBER: {
      char num[FEMU_JSON_F64_MAX_BYTES];
      size_t n = femu_json_format_f64(node->number, num);
      if (n >= 2U && num[n - 2U] == '.' && num[n - 1U] == '0') n -= 2U;
      femu_rtdb_rules_script_puts(out, "n:");
      if (n > 0U) femu_rtdb_rules_script_put(out, num, n);
      return;
    }
    case FEMU_RTDB_RULES_EXPR_STR:
    case FEMU_RTDB_RULES_EXPR_UNITS:
    case FEMU_RTDB_RULES_EXPR_ORDERING:
      femu_rtdb_rules_script_puts(out, node->kind == (uint8_t)FEMU_RTDB_RULES_EXPR_STR     ? "s:\""
                                       : node->kind == (uint8_t)FEMU_RTDB_RULES_EXPR_UNITS ? "u:\""
                                                                                           : "ord:\"");
      femu_rtdb_rules_script_escaped(out, text, node->text_len);
      femu_rtdb_rules_script_puts(out, "\"");
      return;
    case FEMU_RTDB_RULES_EXPR_REGEX:
      femu_rtdb_rules_script_puts(out, "re:/");
      femu_rtdb_rules_script_escaped(out, text, node->text_len);
      femu_rtdb_rules_script_puts(out, node->boolean != 0U ? "/i" : "/");
      return;
    case FEMU_RTDB_RULES_EXPR_NAME:
      femu_rtdb_rules_script_puts(out, "v:");
      femu_rtdb_rules_script_escaped(out, text, node->text_len);
      return;
    case FEMU_RTDB_RULES_EXPR_MEMBER:
      femu_rtdb_rules_script_puts(out, "(.");
      femu_rtdb_rules_script_escaped(out, text, node->text_len);
      break;
    case FEMU_RTDB_RULES_EXPR_INDEX:
      femu_rtdb_rules_script_puts(out, "([]");
      break;
    case FEMU_RTDB_RULES_EXPR_CALL:
      femu_rtdb_rules_script_puts(out, "(call");
      if (node->method != (uint8_t)FEMU_RTDB_RULES_M_NONE) {
        femu_rtdb_rules_script_puts(out, "=");
        femu_rtdb_rules_script_puts(out, femu_rtdb_rules_method_name((femu_rtdb_rules_method_t)node->method));
      }
      break;
    case FEMU_RTDB_RULES_EXPR_NOT:
      femu_rtdb_rules_script_puts(out, "(!");
      break;
    case FEMU_RTDB_RULES_EXPR_NEG:
      femu_rtdb_rules_script_puts(out, "(neg");
      break;
    case FEMU_RTDB_RULES_EXPR_BINARY:
    case FEMU_RTDB_RULES_EXPR_CHAIN:
      femu_rtdb_rules_script_puts(out, "(");
      femu_rtdb_rules_script_puts(out, op_symbol(node->op));
      if (node->kind == (uint8_t)FEMU_RTDB_RULES_EXPR_CHAIN) femu_rtdb_rules_script_puts(out, "*");
      break;
    case FEMU_RTDB_RULES_EXPR_TERNARY:
      femu_rtdb_rules_script_puts(out, "(?");
      break;
    case FEMU_RTDB_RULES_EXPR_ARRAY:
      femu_rtdb_rules_script_puts(out, "(array");
      break;
  }
  femu_rtdb_rules_script_printf(out, " @%u:", (unsigned)node->at);
  femu_rtdb_rules_script_types(out, node->types);
  for (uint32_t child = node->first_child; child != FEMU_RTDB_RULES_NONE; child = rule->nodes[child].next_sibling) {
    femu_rtdb_rules_script_puts(out, " ");
    femu_rtdb_rules_script_expr(out, rule, child);
  }
  femu_rtdb_rules_script_puts(out, ")");
}

static inline void femu_rtdb_rules_script_level(femu_rtdb_rules_script_out_t *out,
                                                const femu_rtdb_rules_level_t *level) {
  const femu_rtdb_rules_rule_t *rules[3] = {level->read, level->write, level->validate};
  const char *separator = "";
  femu_rtdb_rules_script_puts(out, "{");
  for (size_t i = 0U; i < 3U; i++) {
    if (rules[i] == NULL) continue;
    femu_rtdb_rules_script_puts(out, separator);
    femu_rtdb_rules_script_puts(out, femu_rtdb_rules_level_name((uint32_t)i));
    femu_rtdb_rules_script_expr(out, rules[i], rules[i]->root);
    separator = ";";
  }
  if (level->index_on_count != 0U) {
    femu_rtdb_rules_script_puts(out, separator);
    femu_rtdb_rules_script_puts(out, ".indexOn=[");
    for (size_t i = 0U; i < level->index_on_count; i++) {
      if (i != 0U) femu_rtdb_rules_script_puts(out, ",");
      femu_rtdb_rules_script_escaped(out, level->index_on[i].text, level->index_on[i].len);
    }
    femu_rtdb_rules_script_puts(out, "]");
    separator = ";";
  }
  for (size_t i = 0U; i < level->child_count; i++) {
    const femu_rtdb_rules_child_t *child = &level->children[i];
    femu_rtdb_rules_script_puts(out, separator);
    femu_rtdb_rules_script_puts(out, child->unmatchable ? "!\"" : "\"");
    femu_rtdb_rules_script_escaped(out, child->key, child->key_len);
    femu_rtdb_rules_script_puts(out, "\":");
    femu_rtdb_rules_script_level(out, child->level);
    separator = ";";
  }
  femu_rtdb_rules_script_puts(out, "}");
}

/* The dump of a loaded file (see the top of this header); nothing for a refused one. */
static inline void femu_rtdb_rules_script_dump(femu_rtdb_rules_script_out_t *out, const femu_rtdb_rules_t *rules) {
  bool complete = rules != NULL && rules->status == FEMU_RTDB_OK;
  uint8_t mode = femu_rtdb_rules_dump_mode(rules != NULL, complete, complete && rules->ok);
  if (mode == FEMU_RTDB_DUMP_TREE) femu_rtdb_rules_script_level(out, rules->root);
}

/* The outcome of a load in one line: `ok`, `oom`, or `err`, a tab and the text of the 400 the reference answers
 * (femu_rtdb_rules_error_detail), a tab and the load error (`line:column: message`). */
static inline void femu_rtdb_rules_script_outcome(femu_rtdb_rules_script_out_t *out, const femu_rtdb_rules_t *rules) {
  bool complete = rules != NULL && rules->status == FEMU_RTDB_OK;
  uint8_t mode = femu_rtdb_rules_dump_mode(rules != NULL, complete, complete && rules->ok);
  if (mode == FEMU_RTDB_DUMP_OOM) {
    femu_rtdb_rules_script_puts(out, "oom");
    return;
  }
  if (mode == FEMU_RTDB_DUMP_TREE) {
    femu_rtdb_rules_script_puts(out, "ok");
    return;
  }
  char *detail = NULL;
  size_t detail_len = 0U;
  if (!femu_rtdb_rules_error_detail(rules, &detail, &detail_len)) {
    femu_rtdb_rules_script_puts(out, "oom");
    return;
  }
  femu_rtdb_rules_script_puts(out, "err\t");
  femu_rtdb_rules_script_put(out, detail, detail_len);
  femu_rtdb_rules_script_printf(out, "\t%u:%u: ", (unsigned)rules->error->line, (unsigned)rules->error->column);
  femu_rtdb_rules_script_put(out, rules->error->message, rules->error->message_len);
  free(detail);
}

#endif
