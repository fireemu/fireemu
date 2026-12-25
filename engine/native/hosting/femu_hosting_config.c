#include "femu_hosting_config.h"
#include "femu_hosting_scan.h"
#include "femu_re2.h"
#include "femu_diagnostic.h"
#include "femu_ps_error.h"
#include <stdio.h>
#include <string.h>

static const femu_json_val_t *member(const femu_json_val_t *obj, const char *key) {
  return femu_json_object_get(obj, femu_slice_from_cstr(key));
}

static void copy_clipped(const uint8_t *text, size_t len, char *out, size_t cap) {
  static const char more[] = "...";
  size_t end = len < cap ? len : femu_hosting_clip(text, len, cap - sizeof(more));
  if (end) memcpy(out, text, end);
  strcpy(out + end, end < len ? more : "");
}

/* Escape user input separately from the line breaks in the diagnostic. A long one ends in `...`. */
void femu_hosting_display(femu_slice_t value, char *out, size_t cap) {
  if (!femu_utf8_has_control_char(value)) {
    copy_clipped(value.ptr, value.len, out, cap);
    return;
  }
  femu_ps_buf_t quoted;
  femu_ps_buf_init(&quoted);
  femu_ps_buf_debug_str(&quoted, value.ptr, value.len);
  if (quoted.failed || quoted.len < 2) snprintf(out, cap, "<unprintable>");
  else copy_clipped((const uint8_t *)quoted.ptr + 1, quoted.len - 2, out, cap);
  femu_ps_buf_free(&quoted);
}

/* The underline appears only below a pattern that is shown as it is. */
static const char *hosting_regex_error(femu_slice_t pattern, size_t start, size_t end, const char *why, char *message,
                                       size_t cap) {
  char display[200], underline[200];
  femu_hosting_display(pattern, display, sizeof(display));
  if (pattern.len >= sizeof(display) || femu_utf8_has_control_char(pattern)) {
    snprintf(message, cap, "hosting regex: regex parse error:\n    %s\nerror: %s", display, why);
    return message;
  }
  size_t column = femu_hosting_columns(pattern.ptr, start);
  size_t width = femu_hosting_columns(pattern.ptr, end) - column;
  memset(underline, '^', sizeof(underline));
  snprintf(message, cap, "hosting regex: regex parse error:\n    %s\n    %*s%.*s\nerror: %s", display, (int)column, "",
           (int)width, underline, why);
  return message;
}

/* RE2 names its own errors. These are the reference's words for the common ones. */
static const char *hosting_regex_refused(femu_slice_t pattern, char *message, size_t cap) {
  const uint8_t *text = pattern.ptr;
  size_t len = pattern.len, at = femu_hosting_unopened(text, len);
  const char *why = "unopened group";
  if (text[0] == '*' || text[0] == '+' || text[0] == '?') {
    at = 0;
    why = "repetition operator missing expression";
  } else if (at == len) {
    at = femu_hosting_open_class(text, len);
    why = "unclosed character class";
    if (at == len) {
      at = femu_hosting_group_at(text, len, femu_hosting_open_groups(text, len));
      why = "unclosed group";
    }
  }
  if (at == len) return hosting_regex_error(pattern, 0, len, "invalid regular expression", message, cap);
  return hosting_regex_error(pattern, at, at + 1U, why, message, cap);
}

static const char *hosting_regex(femu_slice_t pattern, char *message, size_t cap, bool *oom) {
  static const char *const brace_errors[] = {NULL, "repetition quantifier expects a valid decimal",
    "unclosed counted repetition", "repetition operator missing expression"};
  if (!pattern.len) return NULL;
  size_t at;
  int brace = femu_hosting_braces(pattern.ptr, pattern.len, &at);
  if (brace) return hosting_regex_error(pattern, at, brace == 2 ? pattern.len : at + 1U, brace_errors[brace], message, cap);
  femu_re2_prog_t prog;
  femu_re2_err_t status = femu_re2_compile(pattern, &prog);
  if (status == FEMU_RE2_OK) {
    femu_re2_destroy(&prog);
    return NULL;
  }
  if (status == FEMU_RE2_ERR_OOM) {
    *oom = true;
    return "hosting regex: out of memory";
  }
  return hosting_regex_refused(pattern, message, cap);
}

static const char frameworks[] = "Web Frameworks hosting (hosting.source) is not emulated";

void femu_hosting_print_note(const char *path, const char *reason) {
  fputs("note: ", stderr);
  femu_diagnostic_text(stderr, path);
  fprintf(stderr, ": hosting: %s; Hosting is not started (%s)\n", reason,
          !strcmp(reason, frameworks) ? "run your framework dev/start server directly" : "name it in --only to make this an error");
}

static const char *hosting_rule(const femu_json_val_t *rule, const char *not_object, char *message, size_t cap, bool *oom) {
  if (rule->kind != FEMU_JSON_OBJECT) return not_object;
  const femu_json_val_t *regex = member(rule, "regex");
  if (!regex) return NULL;
  if (regex->kind != FEMU_JSON_STRING) return "hosting regex must be a string";
  return hosting_regex(regex->u.str_val, message, cap, oom);
}

static const char *hosting_rules(const femu_json_val_t *site, char *message, size_t cap, bool *oom) {
  static const struct { const char *key, *not_array, *not_object; } lists[] = {
    {"rewrites", "hosting.rewrites must be an array", "hosting.rewrites entries must be objects"},
    {"redirects", "hosting.redirects must be an array", "hosting.redirects entries must be objects"},
    {"headers", "hosting.headers must be an array", "hosting.headers entries must be objects"}};
  for (size_t i = 0; i < sizeof(lists) / sizeof(lists[0]); ++i) {
    const femu_json_val_t *rules = member(site, lists[i].key);
    if (!rules) continue;
    if (rules->kind != FEMU_JSON_ARRAY) return lists[i].not_array;
    for (size_t j = 0; j < rules->u.array_val.count; ++j) {
      const char *error = hosting_rule(&rules->u.array_val.items[j], lists[i].not_object, message, cap, oom);
      if (error) return error;
    }
  }
  return NULL;
}

static bool absent_or_named(const femu_json_val_t *value) {
  return !value || (value->kind == FEMU_JSON_STRING && value->u.str_val.len);
}

static bool absent_or_bool(const femu_json_val_t *value) {
  return !value || value->kind == FEMU_JSON_BOOL;
}

static const char *hosting_site(const femu_json_val_t *site, char *message, size_t cap, bool *oom) {
  if (site->kind != FEMU_JSON_OBJECT) return "hosting site must be an object";
  const femu_json_val_t *directory = member(site, "public");
  if (!directory && member(site, "source")) return frameworks;
  if (!directory || directory->kind != FEMU_JSON_STRING) return "hosting.public must be a string";
  if (!absent_or_named(member(site, "site"))) return "hosting.site must be a string";
  if (!absent_or_named(member(site, "target"))) return "hosting.target must be a string";
  if (!absent_or_bool(member(site, "cleanUrls"))) return "hosting.cleanUrls must be a boolean";
  if (!absent_or_bool(member(site, "trailingSlash"))) return "hosting.trailingSlash must be a boolean";
  return hosting_rules(site, message, cap, oom);
}

const char *femu_hosting_validate(const femu_json_val_t *hosting, char *err, size_t cap, bool *oom) {
  if (!hosting) return NULL;
  bool array = hosting->kind == FEMU_JSON_ARRAY;
  if (!array && hosting->kind != FEMU_JSON_OBJECT) return "hosting must be an object or an array of site objects";
  size_t n = array ? hosting->u.array_val.count : 1;
  if (!n) return "hosting must contain at least one site";
  for (size_t i = 0; i < n; ++i) {
    const femu_json_val_t *site = array ? &hosting->u.array_val.items[i] : hosting;
    char message[768];
    const char *reason = hosting_site(site, message, sizeof(message), oom);
    if (reason) {
      if (!array) {
        snprintf(err, cap, "%s", reason);
        return err;
      }
      snprintf(err, cap, "hosting[%zu]: %s", i, reason);
      return err;
    }
    bool named = member(site, "site") != NULL, targeted = member(site, "target") != NULL;
    if (named == targeted && (array || named)) {
      if (!array) return "hosting must specify either site or target, not both";
      snprintf(err, cap, "hosting[%zu] must specify %s", i, named ? "either site or target, not both" : "site or target");
      return err;
    }
  }
  return NULL;
}
