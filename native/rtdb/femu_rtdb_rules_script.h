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

#include "femu_rtdb_rules.h"

typedef struct {
  char *text;
  size_t len;
  size_t cap;
  bool failed;
} femu_rtdb_rules_script_out_t;

static inline void femu_rtdb_rules_script_put(femu_rtdb_rules_script_out_t *out, const char *bytes, size_t len) {
  if (out->failed) return;
  if (out->len + len + 1U > out->cap) {
    size_t cap = out->cap == 0U ? 256U : out->cap;
    while (cap < out->len + len + 1U) cap *= 2U;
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

static inline void femu_rtdb_rules_script_puts(femu_rtdb_rules_script_out_t *out, const char *text) {
  femu_rtdb_rules_script_put(out, text, strlen(text));
}

static inline void femu_rtdb_rules_script_printf(femu_rtdb_rules_script_out_t *out, const char *format, ...) {
  char buf[128];
  va_list args;
  va_start(args, format);
  int n = vsnprintf(buf, sizeof(buf), format, args);
  va_end(args);
  if (n > 0) femu_rtdb_rules_script_put(out, buf, (size_t)n < sizeof(buf) ? (size_t)n : sizeof(buf) - 1U);
}

static inline void femu_rtdb_rules_script_escaped(femu_rtdb_rules_script_out_t *out, const uint8_t *bytes,
                                                  size_t len) {
  for (size_t i = 0U; i < len; i++) {
    uint8_t b = bytes[i];
    if (b >= 0x20U && b < 0x7FU && b != '"' && b != '\\') {
      femu_rtdb_rules_script_put(out, (const char *)&bytes[i], 1U);
    } else {
      femu_rtdb_rules_script_printf(out, "\\x%02X", (unsigned)b);
    }
  }
}

static inline void femu_rtdb_rules_script_types(femu_rtdb_rules_script_out_t *out, femu_rtdb_rules_types_t types) {
  static const char kLetters[] = "SNB0JEVDRQHO";
  for (unsigned bit = 0U; bit < 12U; bit++) {
    if ((types.values & (1U << bit)) != 0U) femu_rtdb_rules_script_put(out, &kLetters[bit], 1U);
  }
  if (types.first_method != (uint8_t)FEMU_RTDB_RULES_M_NONE) {
    femu_rtdb_rules_script_puts(out, "m=");
    femu_rtdb_rules_script_puts(out, femu_rtdb_rules_method_name((femu_rtdb_rules_method_t)types.first_method));
  }
}

static inline void femu_rtdb_rules_script_expr(femu_rtdb_rules_script_out_t *out, const femu_rtdb_rules_rule_t *rule,
                                               uint32_t index) {
  static const char *const kOps[] = {"+", "-", "*", "/", "%", "==", "!=", "<", "<=", ">", ">=", "&&", "||"};
  const femu_rtdb_rules_expr_t *node = &rule->nodes[index];
  const uint8_t *text = rule->pool + node->text_off;
  switch ((femu_rtdb_rules_expr_kind_t)node->kind) {
    case FEMU_RTDB_RULES_EXPR_BOOL:
      femu_rtdb_rules_script_puts(out, node->boolean != 0U ? "true" : "false");
      return;
    case FEMU_RTDB_RULES_EXPR_NULL:
      femu_rtdb_rules_script_puts(out, "null");
      return;
    case FEMU_RTDB_RULES_EXPR_NUMBER:
      femu_rtdb_rules_script_printf(out, "n:%.17g", node->number);
      return;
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
      femu_rtdb_rules_script_puts(out, kOps[node->op]);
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
  static const char *const kNames[3] = {".read=", ".write=", ".validate="};
  const char *separator = "";
  femu_rtdb_rules_script_puts(out, "{");
  for (size_t i = 0U; i < 3U; i++) {
    if (rules[i] == NULL) continue;
    femu_rtdb_rules_script_puts(out, separator);
    femu_rtdb_rules_script_puts(out, kNames[i]);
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
  if (rules != NULL && rules->status == FEMU_RTDB_OK && rules->ok) femu_rtdb_rules_script_level(out, rules->root);
}

/* The outcome of a load in one line: `ok`, `oom`, or `err`, a tab and the text of the 400 the reference answers
 * (femu_rtdb_rules_error_detail), a tab and the load error (`line:column: message`). */
static inline void femu_rtdb_rules_script_outcome(femu_rtdb_rules_script_out_t *out, const femu_rtdb_rules_t *rules) {
  if (rules == NULL || rules->status != FEMU_RTDB_OK) {
    femu_rtdb_rules_script_puts(out, "oom");
    return;
  }
  if (rules->ok) {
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
