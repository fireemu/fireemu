#define _POSIX_C_SOURCE 200809L
/* The registry commands of the Pub/Sub differential oracle (femu_ps_diff.h). One registry lives for the whole run, so
 * a sequence of commands is a sequence of operations on it. Names, tokens, filters and endpoints are hex; numbers are
 * decimal.
 *
 *   REG NEW                                         a fresh registry
 *   REG T+ <topic> | T- <topic> | TX <topic>        create / delete / exists
 *   REG S+ <name> <topic> <config>                  create_subscription
 *   REG SG <name>                                   -> OK <topic> <config> <reported topic>
 *   REG SU <name> <strict> <update>                 update_subscription_configuration
 *   REG S- <name>
 *   REG N+ <requested> <subscription> <now>         create_snapshot -> OK <name> <topic> <created> <expires>
 *   REG NG <name> <now> | N- <name> <now>
 *   REG PG <resource>                               -> OK <version or -> <etag> <bindings>
 *   REG PS <resource> <etag> <version or -> <bindings>
 *   REG L <kind> <arg> <now> <page size> <token> <strict> <context>
 *                                                   one page of a list -> OK <names> <next token>; kind is T (topics
 *                                                   of project), S (subscriptions of project), TS (subscriptions of
 *                                                   topic), N (snapshots of project) or TN (snapshots of topic)
 *   REG CP <project>                                clear_project
 *   REG TOK <name>                                  the strict page token of a name
 *
 * <config> is nine comma-separated items: ack deadline, retain acked (0/1), retention, ordering (0/1), filter (hex),
 * dead letter (`-` or <topic hex>:<attempts>), retry (`-` or <min>:<max>), push endpoint (hex), expiration (`-`, `n`
 * for a policy without a TTL, or a duration). A duration is <seconds> or <seconds>.<nanos>; `-` is none. In an
 * <update> an item of `_` is not selected. <bindings> is `;`-separated <role hex>=<member hex>+<member hex>... */
#include "femu_ps_diff.h"
#include "femu_ps_diff_rules.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "femu_ps_error.h"
#include "femu_ps_registry.h"

#define REG_MAX_ITEMS 16U
#define REG_MAX_BINDINGS 8U
#define REG_MAX_MEMBERS 8U
#define REG_MAX_STORE 96U

static femu_ps_registry_t *g_reg;

typedef struct {
  uint8_t *ptrs[REG_MAX_STORE];
  size_t count;
} store_t;

static void store_free(store_t *s) {
  for (size_t i = 0U; i < s->count; i++) free(s->ptrs[i]);
  s->count = 0U;
}

/* Decodes `len` hex characters into bytes kept alive by `store`. */
static bool unhex(store_t *store, const char *text, size_t len, femu_slice_t *out) {
  if (len % 2U != 0U || store->count >= REG_MAX_STORE) return false;
  uint8_t *bytes = malloc(len / 2U + 1U);
  if (bytes == NULL) return false;
  store->ptrs[store->count++] = bytes;
  if (!femu_ps_diff_unhex((const uint8_t *)text, len, false, bytes)) return false;
  *out = femu_slice_from_bytes(bytes, len / 2U);
  return true;
}

static bool unhex_field(store_t *store, const char *text, femu_slice_t *out) {
  return unhex(store, text, strlen(text), out);
}

static void put_hex(FILE *out, femu_slice_t s) {
  for (size_t i = 0U; i < s.len; i++) fprintf(out, "%02x", s.ptr[i]);
}

static bool answer(FILE *out, bool ok, femu_ps_error_t *err) {
  if (ok) {
    fputs("OK\n", out);
  } else {
    fprintf(out, "ERR\t%s\t", femu_ps_code_name(err->code));
    put_hex(out, femu_slice_from_bytes((const uint8_t *)femu_ps_error_message(err), err->message_len));
    fputc('\n', out);
  }
  return true;
}

/* Splits `text` in place at `sep`. */
static size_t split_at(char *text, char sep, char **items, size_t max) {
  size_t n = 0U;
  char *at = text;
  while (femu_ps_diff_field_room(n, max)) {
    items[n++] = at;
    char *next = strchr(at, sep);
    if (next == NULL) break;
    *next = '\0';
    at = next + 1;
  }
  return n;
}

static bool parse_duration(const char *text, femu_ps_duration_t *out) {
  char *end = NULL;
  out->seconds = strtoll(text, &end, 10);
  out->nanos = 0;
  if (end == text) return false;
  if (*end == '.') {
    const char *frac = end + 1;
    out->nanos = (int32_t)strtol(frac, &end, 10);
    if (end == frac) return false;
  }
  return *end == '\0';
}

static void put_duration(FILE *out, femu_ps_duration_t d) {
  if (d.nanos != 0) {
    fprintf(out, "%lld.%d", (long long)d.seconds, (int)d.nanos);
  } else {
    fprintf(out, "%lld", (long long)d.seconds);
  }
}

static bool selected(const char *item) {
  return !femu_ps_text_equals(FEMU_PS_DIFF_WORD(item, "_"));
}

/* Reads a <config> or an <update>: every selected item lands in `update`. */
static bool parse_items(store_t *store, char *field, femu_ps_subscription_update_t *update, bool *ordering,
                        bool *set_filter, femu_slice_t *filter) {
  char *items[REG_MAX_ITEMS];
  if (split_at(field, ',', items, REG_MAX_ITEMS) != 9U) return false;
  memset(update, 0, sizeof(*update));
  *ordering = false;
  *set_filter = false;
  if (selected(items[0])) {
    update->set_ack_deadline = true;
    update->ack_deadline_seconds = (uint32_t)strtoul(items[0], NULL, 10);
  }
  if (selected(items[1])) {
    update->set_retain_acked_messages = true;
    update->retain_acked_messages = items[1][0] == '1';
  }
  if (selected(items[2])) {
    update->set_message_retention = true;
    update->has_message_retention = !femu_ps_text_equals(FEMU_PS_DIFF_WORD(items[2], "-"));
    if (update->has_message_retention && !parse_duration(items[2], &update->message_retention)) return false;
  }
  if (selected(items[3])) *ordering = items[3][0] == '1';
  if (selected(items[4])) {
    *set_filter = true;
    if (!unhex_field(store, items[4], filter)) return false;
  }
  if (selected(items[5])) {
    update->set_dead_letter_policy = true;
    update->has_dead_letter_policy = !femu_ps_text_equals(FEMU_PS_DIFF_WORD(items[5], "-"));
    if (update->has_dead_letter_policy) {
      char *colon = strchr(items[5], ':');
      if (colon == NULL) return false;
      if (!unhex(store, items[5], (size_t)(colon - items[5]), &update->dead_letter_topic)) return false;
      update->max_delivery_attempts = (uint32_t)strtoul(colon + 1, NULL, 10);
    }
  }
  if (selected(items[6])) {
    update->set_retry_policy = true;
    update->has_retry_policy = !femu_ps_text_equals(FEMU_PS_DIFF_WORD(items[6], "-"));
    if (update->has_retry_policy) {
      char *colon = strchr(items[6], ':');
      if (colon == NULL) return false;
      *colon = '\0';
      if (!parse_duration(items[6], &update->retry_minimum_backoff) ||
          !parse_duration(colon + 1, &update->retry_maximum_backoff)) {
        return false;
      }
    }
  }
  if (selected(items[7])) {
    update->set_push_config = true;
    if (!unhex_field(store, items[7], &update->push_endpoint)) return false;
  }
  if (selected(items[8])) {
    update->set_expiration_policy = true;
    update->has_expiration_policy = !femu_ps_text_equals(FEMU_PS_DIFF_WORD(items[8], "-"));
    update->has_expiration_ttl = update->has_expiration_policy && !femu_ps_text_equals(FEMU_PS_DIFF_WORD(items[8], "n"));
    if (update->has_expiration_ttl && !parse_duration(items[8], &update->expiration_ttl)) return false;
  }
  return true;
}

static void put_config(FILE *out, const femu_ps_subscription_config_t *c) {
  fprintf(out, "%u,%d,", (unsigned)c->ack_deadline_seconds, c->retain_acked_messages ? 1 : 0);
  if (c->has_message_retention) {
    put_duration(out, c->message_retention);
  } else {
    fputc('-', out);
  }
  fprintf(out, ",%d,", c->enable_message_ordering ? 1 : 0);
  put_hex(out, c->filter);
  fputc(',', out);
  if (c->has_dead_letter_policy) {
    put_hex(out, c->dead_letter_topic);
    fprintf(out, ":%u", (unsigned)c->max_delivery_attempts);
  } else {
    fputc('-', out);
  }
  fputc(',', out);
  if (c->has_retry_policy) {
    put_duration(out, c->retry_minimum_backoff);
    fputc(':', out);
    put_duration(out, c->retry_maximum_backoff);
  } else {
    fputc('-', out);
  }
  fputc(',', out);
  put_hex(out, c->push_endpoint);
  fputc(',', out);
  switch (femu_ps_diff_expiration_form(c->has_expiration_policy, c->has_expiration_ttl)) {
  case 0U: fputc('-', out); break;
  case 1U: fputc('n', out); break;
  default: put_duration(out, c->expiration_ttl); break;
  }
}

static void put_policy(FILE *out, const femu_ps_policy_t *p) {
  fputs("OK\t", out);
  if (p->has_version) {
    fprintf(out, "%u", (unsigned)p->version);
  } else {
    fputc('-', out);
  }
  fputc('\t', out);
  put_hex(out, p->etag);
  fputc('\t', out);
  for (size_t i = 0U; i < p->binding_count; i++) {
    if (femu_ps_diff_separated(i)) fputc(';', out);
    put_hex(out, p->bindings[i].role);
    fputc('=', out);
    for (size_t k = 0U; k < p->bindings[i].member_count; k++) {
      if (femu_ps_diff_separated(k)) fputc('+', out);
      put_hex(out, p->bindings[i].members[k]);
    }
  }
  fputc('\n', out);
}

static bool parse_bindings(store_t *store, char *field, femu_ps_binding_t *bindings,
                           femu_slice_t members[REG_MAX_BINDINGS][REG_MAX_MEMBERS], size_t *count) {
  *count = 0U;
  if (field[0] == '\0') return true;
  char *items[REG_MAX_BINDINGS];
  size_t n = split_at(field, ';', items, REG_MAX_BINDINGS);
  for (size_t i = 0U; i < n; i++) {
    size_t len = strlen(items[i]);
    size_t at = femu_ps_diff_find((const uint8_t *)items[i], len, '=');
    if (at == len) return false;
    char *eq = items[i] + at;
    if (!unhex(store, items[i], at, &bindings[i].role)) return false;
    bindings[i].members = members[i];
    bindings[i].member_count = 0U;
    if (eq[1] != '\0') {
      char *parts[REG_MAX_MEMBERS];
      size_t m = split_at(eq + 1, '+', parts, REG_MAX_MEMBERS);
      for (size_t k = 0U; k < m; k++) {
        if (!unhex_field(store, parts[k], &members[i][k])) return false;
      }
      bindings[i].member_count = m;
    }
  }
  *count = n;
  return true;
}

static int64_t seconds_to_nanos(const char *text) {
  return femu_ps_diff_seconds_nanos((int64_t)strtoll(text, NULL, 10));
}

static bool handle_list(FILE *out, store_t *store, char **f, size_t nf, femu_ps_error_t *err) {
  if (nf != 9U) return false;
  femu_slice_t arg, token, context;
  if (!unhex_field(store, f[3], &arg) || !unhex_field(store, f[6], &token) || !unhex_field(store, f[8], &context)) {
    return false;
  }
  int64_t now = seconds_to_nanos(f[4]);
  int32_t page_size = (int32_t)strtol(f[5], NULL, 10);
  bool strict = f[7][0] == '1';
  femu_ps_names_t names = {NULL, 0U};
  bool ok;
  if (femu_ps_text_equals(FEMU_PS_DIFF_WORD(f[2], "T"))) {
    ok = femu_ps_registry_list_topics(g_reg, arg, &names);
  } else if (femu_ps_text_equals(FEMU_PS_DIFF_WORD(f[2], "S"))) {
    ok = femu_ps_registry_list_subscriptions(g_reg, arg, &names);
  } else if (femu_ps_text_equals(FEMU_PS_DIFF_WORD(f[2], "TS"))) {
    ok = femu_ps_registry_topic_subscriptions(g_reg, arg, &names, err);
  } else if (femu_ps_text_equals(FEMU_PS_DIFF_WORD(f[2], "N"))) {
    ok = femu_ps_registry_list_snapshots(g_reg, arg, now, &names);
  } else if (femu_ps_text_equals(FEMU_PS_DIFF_WORD(f[2], "TN"))) {
    ok = femu_ps_registry_list_topic_snapshots(g_reg, arg, now, &names, err);
  } else {
    return false;
  }
  femu_ps_page_t page;
  ok = ok && femu_ps_registry_paginate(g_reg, context, names.items, names.count, page_size, token, strict, &page, err);
  if (!ok) {
    femu_ps_names_free(&names);
    return answer(out, false, err);
  }
  fputs("OK\t", out);
  for (size_t i = 0U; i < page.count; i++) {
    if (i > 0U) fputc(',', out);
    put_hex(out, names.items[page.first + i]);
  }
  fputc('\t', out);
  put_hex(out, page.next_page_token);
  fputc('\n', out);
  femu_ps_names_free(&names);
  return true;
}

static bool handle_subscription(FILE *out, store_t *store, char **f, size_t nf, femu_ps_error_t *err) {
  const char *op = f[1];
  femu_slice_t name;
  if (nf < 3U || !unhex_field(store, f[2], &name)) return false;
  if (femu_ps_diff_route(femu_ps_text_equals(FEMU_PS_DIFF_WORD(op, "S-")), nf, 3U)) return answer(out, femu_ps_registry_delete_subscription(g_reg, name, err), err);
  if (femu_ps_diff_route(femu_ps_text_equals(FEMU_PS_DIFF_WORD(op, "SG")), nf, 3U)) {
    femu_ps_subscription_config_t config;
    if (!femu_ps_registry_get_subscription(g_reg, name, &config, err)) return answer(out, false, err);
    fputs("OK\t", out);
    put_hex(out, config.topic);
    fputc('\t', out);
    put_config(out, &config);
    fputc('\t', out);
    put_hex(out, femu_ps_registry_reported_topic(g_reg, name));
    fputc('\n', out);
    return true;
  }
  femu_ps_subscription_update_t update;
  bool ordering = false;
  bool set_filter = false;
  femu_slice_t filter = femu_slice_from_bytes(NULL, 0U);
  if (femu_ps_diff_route(femu_ps_text_equals(FEMU_PS_DIFF_WORD(op, "SU")), nf, 5U)) {
    if (!parse_items(store, f[4], &update, &ordering, &set_filter, &filter)) return false;
    return answer(out, femu_ps_registry_update_subscription(g_reg, name, &update, f[3][0] == '1', err), err);
  }
  if (femu_ps_diff_route(femu_ps_text_equals(FEMU_PS_DIFF_WORD(op, "S+")), nf, 5U)) {
    femu_ps_subscription_config_t config;
    memset(&config, 0, sizeof(config));
    config.name = name;
    if (!unhex_field(store, f[3], &config.topic)) return false;
    if (!parse_items(store, f[4], &update, &ordering, &set_filter, &filter)) return false;
    config.ack_deadline_seconds = update.ack_deadline_seconds;
    config.retain_acked_messages = update.retain_acked_messages;
    config.has_message_retention = update.has_message_retention;
    config.message_retention = update.message_retention;
    config.enable_message_ordering = ordering;
    config.filter = filter;
    config.has_dead_letter_policy = update.has_dead_letter_policy;
    config.dead_letter_topic = update.dead_letter_topic;
    config.max_delivery_attempts = update.max_delivery_attempts;
    config.has_retry_policy = update.has_retry_policy;
    config.retry_minimum_backoff = update.retry_minimum_backoff;
    config.retry_maximum_backoff = update.retry_maximum_backoff;
    config.push_endpoint = update.push_endpoint;
    config.has_expiration_policy = update.has_expiration_policy;
    config.has_expiration_ttl = update.has_expiration_ttl;
    config.expiration_ttl = update.expiration_ttl;
    return answer(out, femu_ps_registry_create_subscription(g_reg, &config, err), err);
  }
  return false;
}

static bool handle_snapshot(FILE *out, store_t *store, char **f, size_t nf, femu_ps_error_t *err) {
  const char *op = f[1];
  femu_slice_t name;
  femu_ps_snapshot_t snapshot;
  if (nf < 4U || !unhex_field(store, f[2], &name)) return false;
  bool ok;
  if (femu_ps_diff_route(femu_ps_text_equals(FEMU_PS_DIFF_WORD(op, "N+")), nf, 5U)) {
    femu_slice_t subscription;
    if (!unhex_field(store, f[3], &subscription)) return false;
    femu_ps_snapshot_source_t source = {false, 0};
    ok = femu_ps_registry_create_snapshot(g_reg, name, subscription, NULL, 0U, seconds_to_nanos(f[4]), &source,
                                          &snapshot, err);
  } else if (femu_ps_diff_route(femu_ps_text_equals(FEMU_PS_DIFF_WORD(op, "NG")), nf, 4U)) {
    ok = femu_ps_registry_get_snapshot(g_reg, name, seconds_to_nanos(f[3]), &snapshot, err);
  } else if (femu_ps_diff_route(femu_ps_text_equals(FEMU_PS_DIFF_WORD(op, "N-")), nf, 4U)) {
    return answer(out, femu_ps_registry_delete_snapshot(g_reg, name, seconds_to_nanos(f[3]), err), err);
  } else {
    return false;
  }
  if (!ok) return answer(out, false, err);
  fputs("OK\t", out);
  put_hex(out, snapshot.name);
  fputc('\t', out);
  put_hex(out, snapshot.topic);
  fprintf(out, "\t%lld\t%lld\n", (long long)snapshot.created_at_nanos, (long long)snapshot.expire_at_nanos);
  return true;
}

static bool handle_policy(FILE *out, store_t *store, char **f, size_t nf, femu_ps_error_t *err) {
  femu_slice_t resource;
  femu_ps_policy_t policy;
  if (nf < 3U || !unhex_field(store, f[2], &resource)) return false;
  if (femu_ps_diff_route(femu_ps_text_equals(FEMU_PS_DIFF_WORD(f[1], "PG")), nf, 3U)) {
    if (!femu_ps_registry_get_policy(g_reg, resource, &policy, err)) return answer(out, false, err);
    put_policy(out, &policy);
    return true;
  }
  if (femu_ps_diff_route(femu_ps_text_equals(FEMU_PS_DIFF_WORD(f[1], "PS")), nf, 6U)) {
    femu_slice_t etag;
    femu_ps_binding_t bindings[REG_MAX_BINDINGS];
    static femu_slice_t members[REG_MAX_BINDINGS][REG_MAX_MEMBERS];
    size_t count = 0U;
    if (!unhex_field(store, f[3], &etag) || !parse_bindings(store, f[5], bindings, members, &count)) return false;
    bool has_version = !femu_ps_text_equals(FEMU_PS_DIFF_WORD(f[4], "-"));
    uint32_t version = has_version ? (uint32_t)strtoul(f[4], NULL, 10) : 0U;
    if (!femu_ps_registry_set_policy(g_reg, resource, etag, has_version, version, bindings, count, &policy, err)) {
      return answer(out, false, err);
    }
    put_policy(out, &policy);
    return true;
  }
  return false;
}

static bool handle_topic(FILE *out, store_t *store, char **f, size_t nf, femu_ps_error_t *err) {
  femu_slice_t name;
  if (nf != 3U || !unhex_field(store, f[2], &name)) return false;
  if (femu_ps_text_equals(FEMU_PS_DIFF_WORD(f[1], "T+"))) {
    femu_ps_topic_t topic;
    memset(&topic, 0, sizeof(topic));
    topic.name = name;
    return answer(out, femu_ps_registry_create_topic(g_reg, &topic, err), err);
  }
  if (femu_ps_text_equals(FEMU_PS_DIFF_WORD(f[1], "T-"))) return answer(out, femu_ps_registry_delete_topic(g_reg, name, err), err);
  if (femu_ps_text_equals(FEMU_PS_DIFF_WORD(f[1], "TX"))) {
    fprintf(out, "OK\t%d\n", femu_ps_registry_topic_exists(g_reg, name) ? 1 : 0);
    return true;
  }
  if (femu_ps_text_equals(FEMU_PS_DIFF_WORD(f[1], "CP"))) {
    femu_ps_registry_clear_project(g_reg, name);
    fputs("OK\n", out);
    return true;
  }
  if (femu_ps_text_equals(FEMU_PS_DIFF_WORD(f[1], "TOK"))) {
    char token[FEMU_PS_PAGE_TOKEN_LEN + 1U];
    femu_ps_page_token(name.ptr, name.len, token);
    fprintf(out, "OK\t%s\n", token);
    return true;
  }
  return false;
}

bool femu_ps_registry_diff_handle(FILE *out, char **f, size_t nf) {
  if (nf < 2U || !femu_ps_text_equals(FEMU_PS_DIFF_WORD(f[0], "REG"))) return false;
  if (femu_ps_text_equals(FEMU_PS_DIFF_WORD(f[1], "NEW"))) {
    femu_ps_registry_free(g_reg);
    g_reg = femu_ps_registry_new();
    if (g_reg == NULL) return false;
    fputs("OK\n", out);
    return true;
  }
  if (g_reg == NULL) return false;
  store_t store;
  store.count = 0U;
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  bool understood;
  const char *op = f[1];
  if (femu_ps_text_equals(FEMU_PS_DIFF_WORD(op, "L"))) {
    understood = handle_list(out, &store, f, nf, &err);
  } else if (op[0] == 'S') {
    understood = handle_subscription(out, &store, f, nf, &err);
  } else if (op[0] == 'N') {
    understood = handle_snapshot(out, &store, f, nf, &err);
  } else if (op[0] == 'P') {
    understood = handle_policy(out, &store, f, nf, &err);
  } else {
    understood = handle_topic(out, &store, f, nf, &err);
  }
  femu_ps_error_reset(&err);
  store_free(&store);
  return understood;
}

femu_ps_registry_t *femu_ps_registry_diff_registry(void) { return g_reg; }

void femu_ps_registry_diff_end(void) {
  femu_ps_registry_free(g_reg);
  g_reg = NULL;
}
