#define _POSIX_C_SOURCE 200809L
#include "femu_ps_diff.h"
#include "femu_ps_diff_rules.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "femu_ps_error.h"
#include "femu_ps_filter.h"
#include "femu_ps_label.h"
#include "femu_ps_message.h"
#include "femu_ps_name.h"

#define DIFF_MAX_FIELDS 10U
#define DIFF_MAX_ATTRS 128U

typedef struct {
  uint8_t *ptr;
  size_t len;
} bytes_t;

/* Decodes hex (or `*<n>`: n bytes of 'a') into a fresh allocation. */
static bool decode(const char *field, bytes_t *out) {
  size_t n = strlen(field);
  if (field[0] == '*') {
    size_t count = (size_t)strtoull(field + 1, NULL, 10);
    out->ptr = malloc(count > 0U ? count : 1U);
    if (out->ptr == NULL) return false;
    memset(out->ptr, 'a', count);
    out->len = count;
    return true;
  }
  if (n % 2U != 0U) return false;
  out->ptr = malloc(n / 2U > 0U ? n / 2U : 1U);
  if (out->ptr == NULL) return false;
  if (!femu_ps_diff_unhex((const uint8_t *)field, n, true, out->ptr)) {
    free(out->ptr);
    return false;
  }
  out->len = n / 2U;
  return true;
}

static femu_slice_t sl(bytes_t b) {
  return femu_slice_from_bytes(b.ptr, b.len);
}

static void put_hex(FILE *out, const void *data, size_t len) {
  const uint8_t *p = data;
  for (size_t i = 0U; i < len; i++) fprintf(out, "%02x", p[i]);
}

static void answer_err(FILE *out, const femu_ps_error_t *err) {
  fprintf(out, "ERR\t%s\t", femu_ps_code_name(err->code));
  put_hex(out, err->message, err->message_len);
  fputc('\n', out);
}

/* Splits `line` in place at tabs. */
static size_t split(char *line, char **fields) {
  size_t n = 0U;
  char *at = line;
  while (femu_ps_diff_field_room(n, DIFF_MAX_FIELDS)) {
    fields[n++] = at;
    char *tab = strchr(at, '\t');
    if (tab == NULL) break;
    *tab = '\0';
    at = tab + 1;
  }
  return n;
}

/* Parses "-" or `hexkey=hexvalue,...` into `attrs` (the bytes go to `store`, freed by the caller). */
static bool parse_attrs(char *field, femu_ps_attr_t *attrs, size_t *count, bytes_t *store, size_t *nstore) {
  *count = 0U;
  if (femu_ps_text_equals(FEMU_PS_DIFF_WORD(field, "-"))) return true;
  char *at = field;
  for (;;) {
    char *comma = strchr(at, ',');
    if (comma != NULL) *comma = '\0';
    char *eq = strchr(at, '=');
    if (eq == NULL || *count >= DIFF_MAX_ATTRS) return false;
    *eq = '\0';
    bytes_t k;
    bytes_t v;
    if (!decode(at, &k)) return false;
    store[(*nstore)++] = k;
    if (!decode(eq + 1, &v)) return false;
    store[(*nstore)++] = v;
    attrs[*count].key = sl(k);
    attrs[*count].value = sl(v);
    (*count)++;
    if (comma == NULL) return true;
    at = comma + 1;
  }
}

static void answer_name(FILE *out, bool ok, const femu_ps_name_t *name, const char *collection,
                        const femu_ps_error_t *err) {
  if (!ok) {
    answer_err(out, err);
    return;
  }
  char full[1024];
  size_t n = femu_ps_name_format(name, collection, full, sizeof(full));
  fputs("OK\t", out);
  put_hex(out, full, n);
  fputc('\n', out);
}

static void handle_class(FILE *out, const char *first_hex, const char *last_hex) {
  uint32_t first = (uint32_t)strtoul(first_hex, NULL, 16);
  uint32_t last = (uint32_t)strtoul(last_hex, NULL, 16);
  for (uint32_t c = first; c <= last; c++) {
    uint32_t bits = femu_ps_diff_class_bits(femu_ps_is_lowercase_or_other_letter(c),
                                            femu_ps_is_lowercase_other_letter_or_number(c),
                                            femu_ps_is_label_value_char(c), femu_ps_debug_escapes_scalar(c));
    fputc("0123456789abcdef"[bits], out);
    if (c == UINT32_MAX) break;
  }
  fputc('\n', out);
}

static bool handle(FILE *out, char **f, size_t nf) {
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  bytes_t store[2U * DIFF_MAX_ATTRS + 4U];
  size_t nstore = 0U;
  bool understood = true;
  const char *cmd = f[0];
  if (femu_ps_diff_route(femu_ps_text_equals(FEMU_PS_DIFF_WORD(cmd, "PROJ")), nf, 2U)) {
    bytes_t p;
    if (!decode(f[1], &p)) return false;
    store[nstore++] = p;
    if (femu_ps_validate_project(sl(p), &err)) fputs("OK\n", out); else answer_err(out, &err);
  } else if (femu_ps_diff_route(femu_ps_text_equals(FEMU_PS_DIFF_WORD(cmd, "RID")), nf, 3U)) {
    bytes_t id;
    if (!decode(f[2], &id)) return false;
    store[nstore++] = id;
    if (femu_ps_validate_resource_id(sl(id), f[1], &err)) fputs("OK\n", out); else answer_err(out, &err);
  } else if (femu_ps_diff_route(femu_ps_text_equals(FEMU_PS_DIFF_WORD(cmd, "TPARSE")) || femu_ps_text_equals(FEMU_PS_DIFF_WORD(cmd, "SPARSE")), nf, 2U)) {
    bytes_t full;
    if (!decode(f[1], &full)) return false;
    store[nstore++] = full;
    femu_ps_name_t name;
    bool topic = cmd[0] == 'T';
    bool ok = topic ? femu_ps_topic_name_parse(sl(full), &name, &err)
                    : femu_ps_subscription_name_parse(sl(full), &name, &err);
    answer_name(out, ok, &name, topic ? "topics" : "subscriptions", &err);
  } else if (femu_ps_diff_route(femu_ps_text_equals(FEMU_PS_DIFF_WORD(cmd, "TNEW")) || femu_ps_text_equals(FEMU_PS_DIFF_WORD(cmd, "SNEW")), nf, 3U)) {
    bytes_t p;
    bytes_t id;
    if (!decode(f[1], &p)) return false;
    store[nstore++] = p;
    if (!decode(f[2], &id)) {
      free(p.ptr);
      return false;
    }
    store[nstore++] = id;
    femu_ps_name_t name;
    bool topic = cmd[0] == 'T';
    bool ok = topic ? femu_ps_topic_name_new(sl(p), sl(id), &name, &err)
                    : femu_ps_subscription_name_new(sl(p), sl(id), &name, &err);
    answer_name(out, ok, &name, topic ? "topics" : "subscriptions", &err);
  } else if (femu_ps_diff_route(femu_ps_text_equals(FEMU_PS_DIFF_WORD(cmd, "FILTER")), nf, 3U)) {
    bytes_t src;
    femu_ps_attr_t attrs[DIFF_MAX_ATTRS];
    size_t count = 0U;
    understood = decode(f[1], &src);
    if (understood) store[nstore++] = src;
    understood = understood && parse_attrs(f[2], attrs, &count, store, &nstore);
    if (understood) {
      femu_ps_filter_t *filter = malloc(sizeof(*filter));
      understood = filter != NULL;
      if (understood && femu_ps_filter_parse(filter, src.ptr, src.len, &err)) {
        femu_slice_t s = femu_ps_filter_source(filter);
        fputs("OK\t", out);
        put_hex(out, s.ptr, s.len);
        fprintf(out, "\t%d\n", femu_ps_filter_matches(filter, attrs, count) ? 1 : 0);
      } else if (understood) {
        answer_err(out, &err);
      }
      free(filter);
    }
  } else if (femu_ps_diff_route(femu_ps_text_equals(FEMU_PS_DIFF_WORD(cmd, "MSG")), nf, 4U)) {
    bytes_t data;
    bytes_t ord;
    femu_ps_attr_t attrs[DIFF_MAX_ATTRS];
    size_t count = 0U;
    understood = decode(f[1], &data);
    if (understood) store[nstore++] = data;
    understood = understood && parse_attrs(f[2], attrs, &count, store, &nstore) && decode(f[3], &ord);
    if (understood) {
      store[nstore++] = ord;
      femu_ps_message_t msg = {sl(data), attrs, count, sl(ord), 0U};
      if (femu_ps_message_validate(&msg, false, FEMU_PS_USER_PUBLISH, &err)) fputs("OK\n", out); else answer_err(out, &err);
    }
  } else if (femu_ps_diff_route(femu_ps_text_equals(FEMU_PS_DIFF_WORD(cmd, "LABEL")), nf, 3U)) {
    bytes_t k;
    bytes_t v;
    understood = decode(f[1], &k);
    if (understood) store[nstore++] = k;
    understood = understood && decode(f[2], &v);
    if (understood) {
      store[nstore++] = v;
      if (femu_ps_label_validate(sl(k), sl(v), &err)) fputs("OK\n", out); else answer_err(out, &err);
    }
  } else if (femu_ps_diff_route(femu_ps_text_equals(FEMU_PS_DIFF_WORD(cmd, "CLASS")), nf, 3U)) {
    handle_class(out, f[1], f[2]);
  } else if (femu_ps_diff_route(femu_ps_text_equals(FEMU_PS_DIFF_WORD(cmd, "DBG")), nf, 2U)) {
    bytes_t t;
    understood = decode(f[1], &t);
    if (understood) {
      store[nstore++] = t;
      femu_ps_buf_t b;
      femu_ps_buf_init(&b);
      femu_ps_buf_debug_str(&b, t.ptr, t.len);
      fputs("OK\t", out);
      put_hex(out, b.ptr, b.len);
      fputc('\n', out);
      femu_ps_buf_free(&b);
    }
  } else {
    understood = femu_ps_pb_diff_handle(out, f, nf) || femu_ps_registry_diff_handle(out, f, nf) ||
                 femu_ps_delivery_diff_handle(out, f, nf) || femu_ps_dead_letter_diff_handle(out, f, nf) ||
                 femu_ps_snapshot_diff_handle(out, f, nf);
  }
  for (size_t i = 0U; i < nstore; i++) free(store[i].ptr);
  femu_ps_error_reset(&err);
  return understood;
}

int femu_ps_diff_main(FILE *in, FILE *out) {
  char *line = NULL;
  size_t cap = 0U;
  ssize_t n;
  int status = 0;
  while ((n = getline(&line, &cap, in)) >= 0) {
    if (n > 0 && line[n - 1] == '\n') line[--n] = '\0';
    char *fields[DIFF_MAX_FIELDS];
    size_t nf = split(line, fields);
    if (!handle(out, fields, nf)) {
      fprintf(out, "BAD\n");
      status = 1;
    }
  }
  free(line);
  femu_ps_dead_letter_diff_end();
  femu_ps_registry_diff_end();
  fflush(out);
  return status;
}
