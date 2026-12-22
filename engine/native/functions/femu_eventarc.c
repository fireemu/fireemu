#include "femu_eventarc.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "femu_arena.h"
#include "femu_eventarc_rules.h"
#include "femu_eventarc_registry_impl.h"
#include "femu_eventarc_template.h"

static char *ea_strdup_n(const char *s, size_t n) {
  char *out = malloc(n + 1U);
  if (!out) return NULL;
  if (n > 0U) memcpy(out, s, n);
  out[n] = '\0';
  return out;
}

static char *ea_strdup(const char *s) {
  return s ? ea_strdup_n(s, strlen(s)) : NULL;
}

void femu_ea_buf_init(femu_ea_buf_t *b, size_t initial_cap) {
  memset(b, 0, sizeof(*b));
  if (initial_cap == 0U) initial_cap = 128U;
  b->buf = malloc(initial_cap);
  if (!b->buf) {
    b->oom = true;
    return;
  }
  b->cap = initial_cap;
  b->buf[0] = '\0';
}

void femu_ea_buf_free(femu_ea_buf_t *b) {
  free(b->buf);
  memset(b, 0, sizeof(*b));
}

static bool ea_buf_reserve(femu_ea_buf_t *b, size_t extra) {
  if (b->oom) return false;
  uint64_t ncap = 0U;
  uint32_t plan = femu_ea_buf_plan(b->len, extra, b->cap, SIZE_MAX, &ncap);
  if (plan == 0U) return true;
  char *nb = plan == 1U ? realloc(b->buf, (size_t)ncap) : NULL;
  if (!nb) {
    b->oom = true;
    return false;
  }
  b->buf = nb;
  b->cap = (size_t)ncap;
  return true;
}

void femu_ea_buf_put_bytes(femu_ea_buf_t *b, const void *data, size_t n) {
  if (n == 0U) return;
  if (!ea_buf_reserve(b, n)) return;
  memcpy(b->buf + b->len, data, n);
  b->len += n;
  b->buf[b->len] = '\0';
}

void femu_ea_buf_puts(femu_ea_buf_t *b, const char *s) {
  if (!s) return;
  femu_ea_buf_put_bytes(b, s, strlen(s));
}

void femu_ea_buf_putc(femu_ea_buf_t *b, char c) {
  femu_ea_buf_put_bytes(b, &c, 1U);
}

void femu_ea_buf_printf(femu_ea_buf_t *b, const char *fmt, ...) {
  if (b->oom) return;
  va_list ap;
  va_start(ap, fmt);
  va_list ap2;
  va_copy(ap2, ap);
  int need = vsnprintf(NULL, 0, fmt, ap);
  va_end(ap);
  if (need < 0) {
    va_end(ap2);
    b->oom = true;
    return;
  }
  if (!ea_buf_reserve(b, (size_t)need)) {
    va_end(ap2);
    return;
  }
  (void)vsnprintf(b->buf + b->len, (size_t)need + 1U, fmt, ap2);
  va_end(ap2);
  b->len += (size_t)need;
}

void femu_ea_buf_put_json_str(femu_ea_buf_t *b, const char *s, size_t n) {
  femu_ea_buf_putc(b, '"');
  size_t at = 0U;
  while (at < n) {
    uint8_t escape[6] = {0};
    size_t end;
    size_t bytes = femu_ea_json_piece((const uint8_t *)s, n, at, &end, escape);
    if (end != at) femu_ea_buf_put_bytes(b, s + at, end - at);
    if (!bytes) break;
    femu_ea_buf_put_bytes(b, escape, bytes);
    at = end + 1U;
  }
  femu_ea_buf_putc(b, '"');
}

void femu_ea_buf_put_json_val(femu_ea_buf_t *b, const femu_json_val_t *v) {
  if (!v) {
    femu_ea_buf_puts(b, "null");
    return;
  }
  switch (v->kind) {
    case FEMU_JSON_NULL:
      femu_ea_buf_puts(b, "null");
      break;
    case FEMU_JSON_BOOL:
      femu_ea_buf_puts(b, v->u.bool_val ? "true" : "false");
      break;
    case FEMU_JSON_INT64:
      femu_ea_buf_printf(b, "%lld", (long long)v->u.int64_val);
      break;
    case FEMU_JSON_UINT64:
      femu_ea_buf_printf(b, "%llu", (unsigned long long)v->u.uint64_val);
      break;
    case FEMU_JSON_DOUBLE: {
      char num[FEMU_JSON_F64_MAX_BYTES];
      size_t n = femu_json_format_f64(v->u.double_val, num);
      if (n > 0U && n < sizeof(num)) {
        femu_ea_buf_put_bytes(b, num, n);
        const uint8_t *digits = (const uint8_t *)num;
        if (!femu_ea_has_either(digits, n, '.', 'e') && !femu_ea_has_either(digits, n, 'E', 'E')) {
          femu_ea_buf_puts(b, ".0");
        }
      }
      break;
    }
    case FEMU_JSON_STRING:
      femu_ea_buf_put_json_str(b, (const char *)v->u.str_val.ptr, v->u.str_val.len);
      break;
    case FEMU_JSON_ARRAY:
      femu_ea_buf_putc(b, '[');
      for (size_t i = 0U; i < v->u.array_val.count; i++) {
        if (i > 0U) femu_ea_buf_putc(b, ',');
        femu_ea_buf_put_json_val(b, &v->u.array_val.items[i]);
      }
      femu_ea_buf_putc(b, ']');
      break;
    case FEMU_JSON_OBJECT:
      femu_ea_buf_putc(b, '{');
      for (size_t i = 0U; i < v->u.object_val.count; i++) {
        if (i > 0U) femu_ea_buf_putc(b, ',');
        femu_ea_buf_put_json_str(b, (const char *)v->u.object_val.members[i].key.ptr,
                                 v->u.object_val.members[i].key.len);
        femu_ea_buf_putc(b, ':');
        femu_ea_buf_put_json_val(b, v->u.object_val.members[i].value);
      }
      femu_ea_buf_putc(b, '}');
      break;
  }
}

static void ea_kv_array_free(femu_ea_kv_t *arr, size_t n) {
  if (!arr) return;
  for (size_t i = 0U; i < n; i++) {
    free(arr[i].key);
    free(arr[i].val);
  }
  free(arr);
}

static bool ea_kv_set(femu_ea_kv_t **arr, size_t *count, size_t *cap,
                      const char *key, size_t klen, const char *val, size_t vlen) {
  for (size_t i = 0U; i < *count; i++) {
    if (femu_ea_same_text((const uint8_t *)(*arr)[i].key, (*arr)[i].key_len, (const uint8_t *)key, klen)) {
      char *nv = ea_strdup_n(val, vlen);
      if (!nv) return false;
      free((*arr)[i].val);
      (*arr)[i].val = nv;
      (*arr)[i].val_len = vlen;
      return true;
    }
  }
  if (*count == *cap) {
    uint64_t ncap = 0U;
    if (!femu_ea_next_cap(*cap, 8U, SIZE_MAX / sizeof(**arr), &ncap)) return false;
    femu_ea_kv_t *na = realloc(*arr, (size_t)ncap * sizeof(*na));
    if (!na) return false;
    *arr = na;
    *cap = (size_t)ncap;
  }
  char *nk = ea_strdup_n(key, klen);
  char *nv = ea_strdup_n(val, vlen);
  if (!nk || !nv) {
    free(nk);
    free(nv);
    return false;
  }
  (*arr)[*count].key = nk;
  (*arr)[*count].key_len = klen;
  (*arr)[*count].val = nv;
  (*arr)[*count].val_len = vlen;
  (*count)++;
  return true;
}

void femu_ea_published_event_free(femu_ea_published_event_t *ev) {
  if (!ev) return;
  free(ev->event_type);
  ea_kv_array_free(ev->attrs, ev->attr_count);
  free(ev->event_json);
  free(ev->raw_data);
  memset(ev, 0, sizeof(*ev));
}

bool femu_ea_route_emulator(const char *path, femu_ea_route_t *out) {
  memset(out, 0, sizeof(*out));
  if (!path) return false;
  const uint8_t *s = (const uint8_t *)path;
  size_t plen = strlen(path);
  if (femu_ea_same_text(s, plen, EA_LIT("/google/getTriggers"))) {
    out->kind = FEMU_EA_ROUTE_GET_TRIGGERS;
    return true;
  }
  if (femu_ea_same_text(s, plen, EA_LIT("/google/publishEvents"))) {
    out->kind = FEMU_EA_ROUTE_PUBLISH;
    snprintf(out->channel, sizeof(out->channel), "%s", FEMU_EA_GOOGLE_CHANNEL);
    out->has_project = false;
    return true;
  }
  const size_t suffix = sizeof(":publishEvents") - 1U;
  if (plen > suffix && femu_ea_match_at(s, plen, plen - suffix, EA_LIT(":publishEvents"))) {
    size_t end = plen - suffix;
    size_t lead = femu_ea_skip_byte(s, 0U, end, '/');
    size_t project = femu_ea_resource_end(s, end, lead, EA_LIT("projects/"));
    if (!project) return false;
    size_t location = femu_ea_resource_end(s, end, project, EA_LIT("/locations/"));
    if (!location || femu_ea_resource_end(s, end, location, EA_LIT("/channels/")) != end) return false;
    size_t start = lead + sizeof("projects/") - 1U;
    size_t project_len = project - start;
    size_t channel_len = end - lead;
    if (!femu_ea_text_fits(project_len, sizeof(out->project)) || !femu_ea_text_fits(channel_len, sizeof(out->channel))) return false;
    out->kind = FEMU_EA_ROUTE_PUBLISH;
    memcpy(out->project, s + start, project_len);
    out->project[project_len] = '\0';
    out->has_project = true;
    memcpy(out->channel, s + lead, channel_len);
    out->channel[channel_len] = '\0';
    return true;
  }
  bool is_remove = femu_ea_match_at(s, plen, 0U, EA_LIT("/emulator/v1/remove/projects/"));
  if (!is_remove && !femu_ea_match_at(s, plen, 0U, EA_LIT("/emulator/v1/projects/"))) return false;
  size_t start = is_remove ? sizeof("/emulator/v1/remove/projects/") - 1U : sizeof("/emulator/v1/projects/") - 1U;
  size_t sep = femu_ea_find_text(s, plen, start, EA_LIT("/triggers/"));
  bool found = sep < plen;
  size_t trigger = found ? sep + sizeof("/triggers/") - 1U : plen;
  if (!femu_ea_trigger_path_ok(found, sep - start, plen - trigger, sizeof(out->project), sizeof(out->trigger))) {
    return false;
  }
  out->kind = is_remove ? FEMU_EA_ROUTE_REMOVE : FEMU_EA_ROUTE_REGISTER;
  memcpy(out->project, s + start, sep - start);
  out->project[sep - start] = '\0';
  out->has_project = true;
  memcpy(out->trigger, s + trigger, plen - trigger);
  out->trigger[plen - trigger] = '\0';
  return true;
}

void femu_ea_parsed_trigger_free(femu_ea_parsed_trigger_t *p) {
  if (!p) return;
  free(p->event_trigger_json);
  free(p->event_type);
  free(p->display_key);
  free(p->match_key);
  free(p->match_channel);
  ea_kv_array_free(p->filters, p->filter_count);
  memset(p, 0, sizeof(*p));
}

static bool validate_field(const char *name, const char *val, size_t len, size_t max_len,
                           char *err, size_t err_cap) {
  if (!femu_ea_field_valid((const uint8_t *)val, len, max_len)) {
    snprintf(err, err_cap, "Eventarc trigger %s is invalid.", name);
    return false;
  }
  return true;
}

static bool canonical_channel(const char *project, const char *channel, size_t clen,
                              char **out, char *err, size_t err_cap) {
  const uint8_t *ch = (const uint8_t *)channel;
  uint32_t form = femu_ea_channel_form(clen, femu_ea_match_at(ch, clen, 0U, EA_LIT(FEMU_EA_GOOGLE_CHANNEL)),
                                       femu_ea_match_at(ch, clen, 0U, EA_LIT("projects/")),
                                       femu_ea_match_at(ch, clen, 0U, EA_LIT("locations/")), project[0] != '\0');
  if (form <= 1U) {
    *out = ea_strdup_n(channel, clen);
    return *out != NULL;
  }
  if (form == 2U) {
    size_t plen = strlen(project);
    size_t need = 9U + plen + 1U + clen;
    char *buf = malloc(need + 1U);
    if (!buf) return false;
    snprintf(buf, need + 1U, "projects/%s/%.*s", project, (int)clen, channel);
    *out = buf;
    return true;
  }
  snprintf(err, err_cap, "Eventarc trigger channel must be a full or project-relative resource name.");
  return false;
}

static bool ea_set_err(char *err, size_t err_cap, const char *msg) {
  snprintf(err, err_cap, "%s", msg);
  return false;
}

bool femu_ea_parse_trigger(const char *project, const char *trigger, const uint8_t *body, size_t body_len,
                           femu_ea_parsed_trigger_t *out, char *err, size_t err_cap) {
  memset(out, 0, sizeof(*out));
  if (!validate_field("project", project, strlen(project), FEMU_EA_MAX_PROJECT_ID_BYTES, err, err_cap)) {
    return false;
  }
  if (!validate_field("trigger name", trigger, strlen(trigger), FEMU_EA_MAX_TRIGGER_NAME_BYTES, err, err_cap)) {
    return false;
  }
  if (!femu_ea_definition_fits(body_len, FEMU_EA_MAX_TRIGGER_DEFINITION_BYTES)) {
    return ea_set_err(err, err_cap, "Eventarc trigger definition is too large.");
  }
  if (!femu_utf8_validate(body, body_len)) {
    return ea_set_err(err, err_cap, "Eventarc trigger body is not UTF-8.");
  }
  static const char k_ph[] = "${PROJECT_ID}";
  const size_t ph_len = sizeof(k_ph) - 1U;
  const size_t proj_len = strlen(project);
  size_t ph_count = femu_ea_template_count(body, body_len, EA_LIT(k_ph));
  size_t base_len = body_len - ph_count * ph_len;
  uint64_t expanded_len = 0U;
  if (!femu_ea_expansion_fits(base_len, ph_count, proj_len, FEMU_EA_MAX_TRIGGER_DEFINITION_BYTES, &expanded_len)) {
    return ea_set_err(err, err_cap, "Eventarc trigger definition is too large.");
  }
  char *expanded = malloc(expanded_len + 1U);
  if (!expanded) return ea_set_err(err, err_cap, "out of memory");
  size_t wi = 0U;
  for (size_t i = 0U; i < body_len;) {
    size_t at, end;
    if (!femu_ea_template_piece(body, body_len, i, EA_LIT(k_ph), wi, (size_t)expanded_len, proj_len, &at, &end)) {
      free(expanded);
      return ea_set_err(err, err_cap, "Eventarc trigger definition is too large.");
    }
    if (at > i) memcpy(expanded + wi, body + i, at - i);
    if (at < body_len) memcpy(expanded + end - proj_len, project, proj_len);
    wi = end;
    i = at == body_len ? at : at + ph_len;
  }
  expanded[wi] = '\0';

  femu_arena_t arena;
  if (!femu_arena_init(&arena, 8192U)) {
    free(expanded);
    return ea_set_err(err, err_cap, "out of memory");
  }
  femu_json_val_t root;
  bool ok = false;
  femu_json_err_t pst = femu_json_parse_preserve_number_kinds(
      femu_slice_from_bytes((const uint8_t *)expanded, expanded_len), &arena, &root);
  if (pst != FEMU_JSON_OK) {
    ea_set_err(err, err_cap, pst == FEMU_JSON_ERR_OOM ? "out of memory" : "Eventarc trigger body is not JSON.");
    goto cleanup;
  }
  const femu_json_val_t *et = (root.kind == FEMU_JSON_OBJECT)
                                  ? femu_json_object_get(&root, femu_slice_from_cstr("eventTrigger"))
                                  : NULL;
  if (!et) {
    snprintf(err, err_cap, "Missing event trigger for %s.", trigger);
    goto cleanup;
  }
  if (et->kind != FEMU_JSON_OBJECT) {
    ea_set_err(err, err_cap, "Eventarc eventTrigger must be an object.");
    goto cleanup;
  }
  const femu_json_val_t *jevt = femu_json_object_get(et, femu_slice_from_cstr("eventType"));
  if (!jevt || jevt->kind != FEMU_JSON_STRING) {
    ea_set_err(err, err_cap, "Eventarc trigger eventType must be a string.");
    goto cleanup;
  }
  if (!validate_field("eventType", (const char *)jevt->u.str_val.ptr, jevt->u.str_val.len,
                      FEMU_EA_MAX_EVENT_TYPE_BYTES, err, err_cap)) {
    goto cleanup;
  }
  const femu_json_val_t *jch = femu_json_object_get(et, femu_slice_from_cstr("channel"));
  const char *raw_ch = FEMU_EA_GOOGLE_CHANNEL;
  size_t raw_ch_len = 6U;
  if (jch) {
    if (jch->kind != FEMU_JSON_STRING) {
      ea_set_err(err, err_cap, "Eventarc trigger channel must be a string.");
      goto cleanup;
    }
    raw_ch = (const char *)jch->u.str_val.ptr;
    raw_ch_len = jch->u.str_val.len;
    if (!validate_field("channel", raw_ch, raw_ch_len, FEMU_EA_MAX_CHANNEL_BYTES, err, err_cap)) {
      goto cleanup;
    }
    if (!canonical_channel(project, raw_ch, raw_ch_len, &out->match_channel, err, err_cap)) {
      goto cleanup;
    }
  } else {
    out->match_channel = ea_strdup(FEMU_EA_GOOGLE_CHANNEL);
    if (!out->match_channel) {
      ea_set_err(err, err_cap, "out of memory");
      goto cleanup;
    }
  }

  const femu_json_val_t *jflt = femu_json_object_get(et, femu_slice_from_cstr("eventFilters"));
  if (jflt) {
    if (jflt->kind != FEMU_JSON_OBJECT) {
      ea_set_err(err, err_cap, "Eventarc trigger eventFilters must be an object.");
      goto cleanup;
    }
    if (!femu_ea_filter_count_ok(jflt->u.object_val.count)) {
      ea_set_err(err, err_cap, "Eventarc trigger eventFilters are invalid.");
      goto cleanup;
    }
    size_t fcap = 0U;
    for (size_t i = 0U; i < jflt->u.object_val.count; i++) {
      femu_slice_t fk = jflt->u.object_val.members[i].key;
      const femu_json_val_t *fv = jflt->u.object_val.members[i].value;
      bool text = fv->kind == FEMU_JSON_STRING;
      if (!femu_ea_filter_ok(fk.len, text, text ? fv->u.str_val.len : 0U, FEMU_EA_MAX_EVENT_FILTER_FIELD_BYTES)) {
        ea_set_err(err, err_cap, "Eventarc trigger eventFilters are invalid.");
        goto cleanup;
      }
      if (!ea_kv_set(&out->filters, &out->filter_count, &fcap,
                     (const char *)fk.ptr, fk.len,
                     (const char *)fv->u.str_val.ptr, fv->u.str_val.len)) {
        ea_set_err(err, err_cap, "out of memory");
        goto cleanup;
      }
    }
  }

  femu_ea_buf_t b;
  femu_ea_buf_init(&b, 256U);
  femu_ea_buf_put_json_val(&b, et);
  if (b.oom) {
    femu_ea_buf_free(&b);
    ea_set_err(err, err_cap, "out of memory");
    goto cleanup;
  }
  out->event_trigger_json = b.buf;

  out->event_type = ea_strdup_n((const char *)jevt->u.str_val.ptr, jevt->u.str_val.len);
  size_t dk_len = jevt->u.str_val.len + 1U + raw_ch_len;
  out->display_key = malloc(dk_len + 1U);
  size_t mk_len = jevt->u.str_val.len + 1U + strlen(out->match_channel);
  out->match_key = malloc(mk_len + 1U);
  if (!out->event_type || !out->display_key || !out->match_key) {
    ea_set_err(err, err_cap, "out of memory");
    goto cleanup;
  }
  snprintf(out->display_key, dk_len + 1U, "%.*s-%.*s",
           (int)jevt->u.str_val.len, (const char *)jevt->u.str_val.ptr, (int)raw_ch_len, raw_ch);
  snprintf(out->match_key, mk_len + 1U, "%.*s-%s",
           (int)jevt->u.str_val.len, (const char *)jevt->u.str_val.ptr, out->match_channel);
  ok = true;

cleanup:
  femu_arena_destroy(&arena);
  free(expanded);
  if (!ok) femu_ea_parsed_trigger_free(out);
  return ok;
}

static void ea_entry_free(femu_ea_reg_entry_t *e) {
  free(e->project_id);
  free(e->trigger_name);
  free(e->event_trigger_json);
  free(e->event_type);
  free(e->display_key);
  free(e->match_key);
  free(e->match_channel);
  free(e->function_name);
  ea_kv_array_free(e->filters, e->filter_count);
  memset(e, 0, sizeof(*e));
}

void femu_ea_registry_clear(femu_ea_registry_t *reg) {
  for (size_t i = 0U; i < reg->count; i++) ea_entry_free(&reg->entries[i]);
  reg->count = 0U;
  reg->retained_bytes = 0U;
}

void femu_ea_registry_destroy(femu_ea_registry_t *reg) {
  femu_ea_registry_clear(reg);
  free(reg->entries);
  memset(reg, 0, sizeof(*reg));
}

bool femu_ea_registry_register_parsed(femu_ea_registry_t *reg, const char *project, const char *trigger,
                                      femu_ea_parsed_trigger_t *parsed, const char *function_name,
                                      char *err, size_t err_cap) {
  const size_t parts[] = {strlen(project), strlen(trigger), strlen(parsed->event_trigger_json), strlen(parsed->display_key),
                          strlen(parsed->match_key), strlen(parsed->match_channel), function_name ? strlen(function_name) : 0U};
  size_t bytes;
  if (!femu_ea_registry_charge(parts, sizeof(parts) / sizeof(parts[0]), reg->max_bytes, &bytes) ||
      !femu_ea_registry_admits(reg->count, reg->max_count, bytes, reg->max_bytes, reg->retained_bytes)) {
    return ea_set_err(err, err_cap, "Eventarc trigger registry limit exceeded.");
  }
  if (reg->count == reg->cap) {
    uint64_t ncap = 0U;
    femu_ea_reg_entry_t *ne = femu_ea_next_cap(reg->cap, 16U, SIZE_MAX / sizeof(*ne), &ncap)
                                  ? realloc(reg->entries, (size_t)ncap * sizeof(*ne))
                                  : NULL;
    if (!ne) return ea_set_err(err, err_cap, "out of memory");
    reg->entries = ne;
    reg->cap = (size_t)ncap;
  }
  femu_ea_reg_entry_t e;
  memset(&e, 0, sizeof(e));
  e.project_id = ea_strdup(project);
  e.trigger_name = ea_strdup(trigger);
  e.function_name = function_name ? ea_strdup(function_name) : NULL;
  if (!e.project_id || !e.trigger_name || (function_name && !e.function_name)) {
    free(e.project_id);
    free(e.trigger_name);
    free(e.function_name);
    return ea_set_err(err, err_cap, "out of memory");
  }
  e.event_trigger_json = parsed->event_trigger_json;
  e.event_type = parsed->event_type;
  e.display_key = parsed->display_key;
  e.match_key = parsed->match_key;
  e.match_channel = parsed->match_channel;
  e.filters = parsed->filters;
  e.filter_count = parsed->filter_count;
  e.retained_bytes = bytes;
  memset(parsed, 0, sizeof(*parsed));

  reg->entries[reg->count++] = e;
  reg->retained_bytes += bytes;
  return true;
}

static bool ea_json_eq_str(const char *a, const char *b, bool *oom) {
  if (oom) *oom = false;
  if (strcmp(a, b) == 0) return true;
  femu_arena_t ar;
  if (!femu_arena_init(&ar, 4096U)) {
    if (oom) *oom = true;
    return false;
  }
  femu_json_val_t va, vb;
  femu_json_err_t ea = femu_json_parse_preserve_number_kinds(femu_slice_from_cstr(a), &ar, &va);
  femu_json_err_t eb = (ea == FEMU_JSON_OK)
                           ? femu_json_parse_preserve_number_kinds(femu_slice_from_cstr(b), &ar, &vb)
                           : FEMU_JSON_ERR_SYNTAX;
  bool parsed = ea == FEMU_JSON_OK && eb == FEMU_JSON_OK;
  uint32_t same = femu_ea_json_same(ea == FEMU_JSON_ERR_OOM || eb == FEMU_JSON_ERR_OOM, parsed,
                                    parsed && femu_json_value_eq(&va, &vb));
  femu_arena_destroy(&ar);
  if (oom) *oom = same == 2U;
  return same == 1U;
}

bool femu_ea_registry_remove_parsed(femu_ea_registry_t *reg, const char *project, const char *trigger,
                                    const femu_ea_parsed_trigger_t *parsed, char *err, size_t err_cap) {
  for (size_t i = 0U; i < reg->count; i++) {
    femu_ea_reg_entry_t *e = &reg->entries[i];
    if (strcmp(e->match_key, parsed->match_key) == 0 &&
        strcmp(e->project_id, project) == 0 &&
        strcmp(e->trigger_name, trigger) == 0) {
      bool oom = false;
      if (ea_json_eq_str(e->event_trigger_json, parsed->event_trigger_json, &oom)) {
        reg->retained_bytes -= e->retained_bytes;
        ea_entry_free(e);
        memmove(e, e + 1, (size_t)femu_ea_items_after(reg->count, i) * sizeof(*e));
        reg->count--;
        return true;
      }
      if (oom) {
        return ea_set_err(err, err_cap, "out of memory");
      }
    }
  }
  snprintf(err, err_cap, "Unable to delete function trigger %s", trigger);
  return false;
}

static int cmp_cstr_ptr(const void *a, const void *b) {
  const char *sa = *(const char *const *)a;
  const char *sb = *(const char *const *)b;
  return strcmp(sa, sb);
}

bool femu_ea_registry_as_json(const femu_ea_registry_t *reg, char **out_json, size_t *out_len) {
  femu_ea_buf_t b;
  femu_ea_buf_init(&b, 256U);
  femu_ea_buf_putc(&b, '{');
  if (reg->count > 0U) {
    /* Collect unique sorted display_keys to match Rust BTreeMap ordering */
    const char **keys = malloc(reg->count * sizeof(*keys));
    if (!keys) {
      femu_ea_buf_free(&b);
      return false;
    }
    for (size_t i = 0U; i < reg->count; i++) keys[i] = reg->entries[i].display_key;
    qsort(keys, reg->count, sizeof(*keys), cmp_cstr_ptr);
    size_t ucount = 0U;
    for (size_t i = 0U; i < reg->count; i++) {
      if (femu_ea_starts_run(ucount, ucount > 0U && strcmp(keys[i], keys[ucount - 1U]) == 0)) keys[ucount++] = keys[i];
    }
    for (size_t k = 0U; k < ucount; k++) {
      if (k > 0U) femu_ea_buf_putc(&b, ',');
      femu_ea_buf_put_json_str(&b, keys[k], strlen(keys[k]));
      femu_ea_buf_puts(&b, ":[");
      bool first = true;
      for (size_t i = 0U; i < reg->count; i++) {
        const femu_ea_reg_entry_t *e = &reg->entries[i];
        if (strcmp(e->display_key, keys[k]) != 0) continue;
        if (!first) femu_ea_buf_putc(&b, ',');
        first = false;
        femu_ea_buf_puts(&b, "{\"eventTrigger\":");
        femu_ea_buf_puts(&b, e->event_trigger_json);
        femu_ea_buf_puts(&b, ",\"projectId\":");
        femu_ea_buf_put_json_str(&b, e->project_id, strlen(e->project_id));
        femu_ea_buf_puts(&b, ",\"triggerName\":");
        femu_ea_buf_put_json_str(&b, e->trigger_name, strlen(e->trigger_name));
        femu_ea_buf_putc(&b, '}');
      }
      femu_ea_buf_putc(&b, ']');
    }
    free(keys);
  }
  femu_ea_buf_putc(&b, '}');
  if (b.oom) {
    femu_ea_buf_free(&b);
    return false;
  }
  *out_json = b.buf;
  if (out_len) *out_len = b.len;
  return true;
}

bool femu_ea_registry_declares_channel(const femu_ea_registry_t *reg, const char *channel) {
  for (size_t i = 0U; i < reg->count; i++) {
    if (strcmp(reg->entries[i].match_channel, channel) == 0) return true;
  }
  return false;
}

bool femu_ea_registry_declared_channels_in(const femu_ea_registry_t *reg, const char *project, const char *location,
                                           char ***out_names, size_t *out_count) {
  *out_names = NULL;
  *out_count = 0U;
  char prefix[256];
  int n;
  if (strcmp(location, "-") == 0) {
    n = snprintf(prefix, sizeof(prefix), "projects/%s/locations/", project);
  } else {
    n = snprintf(prefix, sizeof(prefix), "projects/%s/locations/%s/channels/", project, location);
  }
  if (n < 0 || (size_t)n >= sizeof(prefix)) return true;
  size_t plen = (size_t)n;
  const char **raw = NULL;
  size_t rcount = 0U;
  if (reg->count > 0U) {
    raw = malloc(reg->count * sizeof(*raw));
    if (!raw) return false;
    for (size_t i = 0U; i < reg->count; i++) {
      if (strncmp(reg->entries[i].match_channel, prefix, plen) == 0) {
        raw[rcount++] = reg->entries[i].match_channel;
      }
    }
  }
  if (rcount == 0U) {
    free(raw);
    return true;
  }
  qsort(raw, rcount, sizeof(*raw), cmp_cstr_ptr);
  char **res = malloc(rcount * sizeof(*res));
  if (!res) {
    free(raw);
    return false;
  }
  size_t u = 0U;
  for (size_t i = 0U; i < rcount; i++) {
    if (!femu_ea_starts_run(i, i > 0U && strcmp(raw[i], raw[i - 1U]) == 0)) continue;
    res[u] = ea_strdup(raw[i]);
    if (!res[u]) {
      for (size_t j = 0U; j < u; j++) free(res[j]);
      free(res);
      free(raw);
      return false;
    }
    u++;
  }
  free(raw);
  *out_names = res;
  *out_count = u;
  return true;
}

static const femu_ea_kv_t *ea_kv_find(const femu_ea_kv_t *attrs, size_t n, const char *key, size_t klen) {
  for (size_t i = 0U; i < n; i++) {
    if (femu_ea_same_text((const uint8_t *)attrs[i].key, attrs[i].key_len, (const uint8_t *)key, klen)) {
      return &attrs[i];
    }
  }
  return NULL;
}

bool femu_ea_registry_match(const femu_ea_registry_t *reg, const char *channel, const char *event_type,
                            size_t event_type_len, const femu_ea_kv_t *attrs, size_t attr_count, size_t limit,
                            const char ***out_fns, const char ***out_regions, size_t *out_count, bool *limit_exceeded) {
  *out_fns = NULL;
  if (out_regions) *out_regions = NULL;
  *out_count = 0U;
  if (limit_exceeded) *limit_exceeded = false;
  if (reg->count == 0U) return true;
  const char **fns = malloc(reg->count * sizeof(*fns));
  const char **regs = out_regions ? malloc(reg->count * sizeof(*regs)) : NULL;
  if (!fns || (out_regions && !regs)) {
    free(fns);
    free(regs);
    return false;
  }
  size_t found = 0U;
  for (size_t i = 0U; i < reg->count; i++) {
    const femu_ea_reg_entry_t *e = &reg->entries[i];
    if (!e->function_name) continue;
    if (!femu_ea_same_text((const uint8_t *)e->event_type, strlen(e->event_type), (const uint8_t *)event_type,
                           event_type_len) ||
        strcmp(e->match_channel, channel) != 0) {
      continue;
    }
    bool all_match = true;
    for (size_t f = 0U; f < e->filter_count; f++) {
      const femu_ea_kv_t *actual = ea_kv_find(attrs, attr_count, e->filters[f].key, e->filters[f].key_len);
      if (!actual || !femu_ea_same_text((const uint8_t *)actual->val, actual->val_len,
                                        (const uint8_t *)e->filters[f].val, e->filters[f].val_len)) {
        all_match = false;
        break;
      }
    }
    if (!all_match) continue;
    if (!femu_ea_match_takes(found, limit)) {
      free(fns);
      free(regs);
      if (limit_exceeded) *limit_exceeded = true;
      return false;
    }
    fns[found] = e->function_name;
    if (regs) regs[found] = e->function_region[0] ? e->function_region : NULL;
    found++;
  }
  if (found == 0U) {
    free(fns);
    free(regs);
    return true;
  }
  *out_fns = fns;
  if (out_regions) *out_regions = regs;
  *out_count = found;
  return true;
}

_Static_assert(FEMU_JSON_NULL == 0 && FEMU_JSON_BOOL == 1 && FEMU_JSON_INT64 == 2 && FEMU_JSON_DOUBLE == 3 &&
                   FEMU_JSON_STRING == 4 && FEMU_JSON_ARRAY == 5 && FEMU_JSON_OBJECT == 6 && FEMU_JSON_UINT64 == 7,
               "femu_ea_falsy reads these kinds");

bool femu_ea_missing_type(const femu_json_val_t *event) {
  if (!event || event->kind != FEMU_JSON_OBJECT) return true;
  const femu_json_val_t *t = femu_json_object_get(event, femu_slice_from_cstr("type"));
  if (!t) return true;
  bool zero = (t->kind == FEMU_JSON_BOOL && !t->u.bool_val) || (t->kind == FEMU_JSON_INT64 && t->u.int64_val == 0) ||
              (t->kind == FEMU_JSON_UINT64 && t->u.uint64_val == 0U) ||
              (t->kind == FEMU_JSON_DOUBLE && t->u.double_val == 0.0) ||
              (t->kind == FEMU_JSON_STRING && t->u.str_val.len == 0U);
  return femu_ea_falsy((uint32_t)t->kind, zero);
}

static const femu_json_val_t *proto_attr_str(const femu_json_val_t *proto, const char *name, const char *kind) {
  const femu_json_val_t *attrs = femu_json_object_get(proto, femu_slice_from_cstr("attributes"));
  if (!attrs || attrs->kind != FEMU_JSON_OBJECT) return NULL;
  const femu_json_val_t *entry = femu_json_object_get(attrs, femu_slice_from_cstr(name));
  if (!entry || entry->kind != FEMU_JSON_OBJECT) return NULL;
  const femu_json_val_t *val = femu_json_object_get(entry, femu_slice_from_cstr(kind));
  if (!val || val->kind != FEMU_JSON_STRING) return NULL;
  return val;
}

bool femu_ea_convert(const femu_json_val_t *proto, bool strict, femu_ea_published_event_t *out,
                     bool *oom, char *err, size_t err_cap) {
  memset(out, 0, sizeof(*out));
  if (oom) *oom = false;
  if (!proto || proto->kind != FEMU_JSON_OBJECT) {
    return ea_set_err(err, err_cap, "CloudEvent 'id' is required.");
  }
  static const char *const k_req[4] = {"id", "type", "specVersion", "source"};
  femu_slice_t req_vals[4];
  for (size_t i = 0U; i < 4U; i++) {
    const femu_json_val_t *v = femu_json_object_get(proto, femu_slice_from_cstr(k_req[i]));
    if (!v || v->kind != FEMU_JSON_STRING) {
      snprintf(err, err_cap, "CloudEvent '%s' is required.", k_req[i]);
      return false;
    }
    req_vals[i] = v->u.str_val;
  }
  const femu_json_val_t *jtime = proto_attr_str(proto, "time", "ceTimestamp");
  if (!strict && !jtime) return ea_set_err(err, err_cap, "CloudEvent must contain time attribute");
  const femu_json_val_t *jct = proto_attr_str(proto, "datacontenttype", "ceString");
  if (!strict && !jct) return ea_set_err(err, err_cap, "CloudEvent must contain datacontenttype attribute");
  const femu_json_val_t *jsubj = proto_attr_str(proto, "subject", "ceString");

  femu_slice_t ct = jct ? jct->u.str_val : femu_slice_from_cstr("application/json");
  const femu_json_val_t *jtd = femu_json_object_get(proto, femu_slice_from_cstr("textData"));
  femu_slice_t td = (jtd && jtd->kind == FEMU_JSON_STRING) ? jtd->u.str_val : femu_slice_from_cstr("");

  femu_arena_t arena;
  if (!femu_arena_init(&arena, 4096U)) {
    if (oom) *oom = true;
    return ea_set_err(err, err_cap, "out of memory");
  }
  femu_json_val_t parsed_data;
  uint32_t form = femu_ea_content_form(femu_slice_eq(ct, femu_slice_from_cstr("application/json")),
                                       femu_slice_eq(ct, femu_slice_from_cstr("text/plain")));
  bool is_json_ct = form == 1U;
  bool ok = false;

  if (is_json_ct) {
    femu_json_err_t dst = femu_json_parse_preserve_number_kinds(td, &arena, &parsed_data);
    if (dst != FEMU_JSON_OK) {
      if (dst == FEMU_JSON_ERR_OOM) {
        if (oom) *oom = true;
        ea_set_err(err, err_cap, "out of memory");
      } else {
        ea_set_err(err, err_cap, "CloudEvent textData is not JSON");
      }
      goto cleanup;
    }
  } else if (form == 0U) {
    snprintf(err, err_cap, "Unsupported content type: %.*s", (int)ct.len, (const char *)ct.ptr);
    goto cleanup;
  }

  out->event_type = ea_strdup_n((const char *)req_vals[1].ptr, req_vals[1].len);
  if (!out->event_type) {
    if (oom) *oom = true;
    ea_set_err(err, err_cap, "out of memory");
    goto cleanup;
  }
  out->event_type_len = req_vals[1].len;
  if (strict && is_json_ct) {
    out->raw_data = ea_strdup_n((const char *)td.ptr, td.len);
    if (!out->raw_data) {
      if (oom) *oom = true;
      ea_set_err(err, err_cap, "out of memory");
      goto cleanup;
    }
  }

  for (size_t i = 0U; i < 4U; i++) {
    if (!ea_kv_set(&out->attrs, &out->attr_count, &out->attr_cap,
                   k_req[i], strlen(k_req[i]),
                   (const char *)req_vals[i].ptr, req_vals[i].len)) {
      if (oom) *oom = true;
      ea_set_err(err, err_cap, "out of memory");
      goto cleanup;
    }
  }
  if (jtime && !ea_kv_set(&out->attrs, &out->attr_count, &out->attr_cap, "time", 4U,
                          (const char *)jtime->u.str_val.ptr, jtime->u.str_val.len)) {
    if (oom) *oom = true;
    ea_set_err(err, err_cap, "out of memory");
    goto cleanup;
  }
  if (jct && !ea_kv_set(&out->attrs, &out->attr_count, &out->attr_cap, "datacontenttype", 15U,
                        (const char *)jct->u.str_val.ptr, jct->u.str_val.len)) {
    if (oom) *oom = true;
    ea_set_err(err, err_cap, "out of memory");
    goto cleanup;
  }
  if (jsubj && !ea_kv_set(&out->attrs, &out->attr_count, &out->attr_cap, "subject", 7U,
                          (const char *)jsubj->u.str_val.ptr, jsubj->u.str_val.len)) {
    if (oom) *oom = true;
    ea_set_err(err, err_cap, "out of memory");
    goto cleanup;
  }

  femu_ea_buf_t b;
  femu_ea_buf_init(&b, 256U);
  femu_ea_buf_puts(&b, "{\"id\":");
  femu_ea_buf_put_json_str(&b, (const char *)req_vals[0].ptr, req_vals[0].len);
  femu_ea_buf_puts(&b, ",\"type\":");
  femu_ea_buf_put_json_str(&b, (const char *)req_vals[1].ptr, req_vals[1].len);
  femu_ea_buf_puts(&b, ",\"specversion\":");
  femu_ea_buf_put_json_str(&b, (const char *)req_vals[2].ptr, req_vals[2].len);
  femu_ea_buf_puts(&b, ",\"source\":");
  femu_ea_buf_put_json_str(&b, (const char *)req_vals[3].ptr, req_vals[3].len);
  if (jsubj) {
    femu_ea_buf_puts(&b, ",\"subject\":");
    femu_ea_buf_put_json_str(&b, (const char *)jsubj->u.str_val.ptr, jsubj->u.str_val.len);
  }
  if (jtime) {
    femu_ea_buf_puts(&b, ",\"time\":");
    femu_ea_buf_put_json_str(&b, (const char *)jtime->u.str_val.ptr, jtime->u.str_val.len);
  }
  femu_ea_buf_puts(&b, ",\"data\":");
  if (is_json_ct) {
    if (strict) {
      femu_ea_buf_put_bytes(&b, td.ptr, td.len);
    } else {
      femu_ea_buf_put_json_val(&b, &parsed_data);
    }
  } else {
    femu_ea_buf_put_json_str(&b, (const char *)td.ptr, td.len);
  }
  if (jct && !strict) {
    femu_ea_buf_puts(&b, ",\"datacontenttype\":");
    femu_ea_buf_put_json_str(&b, (const char *)jct->u.str_val.ptr, jct->u.str_val.len);
  }

  const femu_json_val_t *extra = femu_json_object_get(proto, femu_slice_from_cstr("attributes"));
  if (extra && extra->kind == FEMU_JSON_OBJECT) {
    for (size_t i = 0U; i < extra->u.object_val.count; i++) {
      femu_slice_t name = extra->u.object_val.members[i].key;
      const femu_json_val_t *val = extra->u.object_val.members[i].value;
      if (femu_ea_attribute_taken(jtime != NULL, femu_slice_eq(name, femu_slice_from_cstr("time")), jct != NULL,
                                  femu_slice_eq(name, femu_slice_from_cstr("datacontenttype")), jsubj != NULL,
                                  femu_slice_eq(name, femu_slice_from_cstr("subject")))) {
        continue;
      }
      const femu_json_val_t *inner = NULL;
      const femu_json_val_t *bval = NULL;
      const femu_json_val_t *ival = NULL;
      if (val->kind == FEMU_JSON_OBJECT) {
        inner = femu_json_object_get(val, femu_slice_from_cstr("ceString"));
        if (!inner) inner = femu_json_object_get(val, femu_slice_from_cstr("ceTimestamp"));
        if (!inner && strict) {
          inner = femu_json_object_get(val, femu_slice_from_cstr("ceBytes"));
          if (!inner) inner = femu_json_object_get(val, femu_slice_from_cstr("ceUri"));
          if (!inner) inner = femu_json_object_get(val, femu_slice_from_cstr("ceUriRef"));
          if (!inner) bval = femu_json_object_get(val, femu_slice_from_cstr("ceBoolean"));
          if (!inner && !bval) ival = femu_json_object_get(val, femu_slice_from_cstr("ceInteger"));
        }
      }
      uint32_t extra_form = femu_ea_extra_form(bval && bval->kind == FEMU_JSON_BOOL,
                                               ival && (ival->kind == FEMU_JSON_INT64 || ival->kind == FEMU_JSON_UINT64),
                                               inner && inner->kind == FEMU_JSON_STRING);
      if (extra_form == 1U) {
        if (femu_slice_eq(name, femu_slice_from_cstr("data"))) {
          free(out->raw_data);
          out->raw_data = NULL;
        }
        const char *bs = bval->u.bool_val ? "true" : "false";
        femu_ea_buf_putc(&b, ',');
        femu_ea_buf_put_json_str(&b, (const char *)name.ptr, name.len);
        femu_ea_buf_putc(&b, ':');
        femu_ea_buf_puts(&b, bs);
        if (!ea_kv_set(&out->attrs, &out->attr_count, &out->attr_cap,
                       (const char *)name.ptr, name.len, bs, strlen(bs))) {
          femu_ea_buf_free(&b);
          if (oom) *oom = true;
          ea_set_err(err, err_cap, "out of memory");
          goto cleanup;
        }
        continue;
      }
      if (extra_form == 2U) {
        if (femu_slice_eq(name, femu_slice_from_cstr("data"))) {
          free(out->raw_data);
          out->raw_data = NULL;
        }
        char nbuf[32];
        int nn = (ival->kind == FEMU_JSON_INT64)
                     ? snprintf(nbuf, sizeof(nbuf), "%lld", (long long)ival->u.int64_val)
                     : snprintf(nbuf, sizeof(nbuf), "%llu", (unsigned long long)ival->u.uint64_val);
        femu_ea_buf_putc(&b, ',');
        femu_ea_buf_put_json_str(&b, (const char *)name.ptr, name.len);
        femu_ea_buf_putc(&b, ':');
        femu_ea_buf_put_bytes(&b, nbuf, (size_t)nn);
        if (!ea_kv_set(&out->attrs, &out->attr_count, &out->attr_cap,
                       (const char *)name.ptr, name.len, nbuf, (size_t)nn)) {
          femu_ea_buf_free(&b);
          if (oom) *oom = true;
          ea_set_err(err, err_cap, "out of memory");
          goto cleanup;
        }
        continue;
      }
      if (extra_form == 0U) {
        femu_ea_buf_free(&b);
        snprintf(err, err_cap, "CloudEvent must contain %.*s attribute", (int)name.len, (const char *)name.ptr);
        goto cleanup;
      }
      if (femu_slice_eq(name, femu_slice_from_cstr("data"))) {
        free(out->raw_data);
        out->raw_data = NULL;
      }
      femu_ea_buf_putc(&b, ',');
      femu_ea_buf_put_json_str(&b, (const char *)name.ptr, name.len);
      femu_ea_buf_putc(&b, ':');
      femu_ea_buf_put_json_str(&b, (const char *)inner->u.str_val.ptr, inner->u.str_val.len);
      if (!ea_kv_set(&out->attrs, &out->attr_count, &out->attr_cap,
                     (const char *)name.ptr, name.len,
                     (const char *)inner->u.str_val.ptr, inner->u.str_val.len)) {
        femu_ea_buf_free(&b);
        if (oom) *oom = true;
        ea_set_err(err, err_cap, "out of memory");
        goto cleanup;
      }
    }
  }
  femu_ea_buf_putc(&b, '}');
  if (b.oom) {
    femu_ea_buf_free(&b);
    if (oom) *oom = true;
    ea_set_err(err, err_cap, "out of memory");
    goto cleanup;
  }
  out->event_json = b.buf;
  out->event_json_len = b.len;
  ok = true;

cleanup:
  femu_arena_destroy(&arena);
  if (!ok) femu_ea_published_event_free(out);
  return ok;
}

bool femu_ea_accept_verbatim(const femu_json_val_t *event, femu_ea_published_event_t *out,
                             bool *oom, char *err, size_t err_cap) {
  memset(out, 0, sizeof(*out));
  if (oom) *oom = false;
  if (!event || event->kind != FEMU_JSON_OBJECT) {
    return ea_set_err(err, err_cap, "CloudEvent 'type' is required.");
  }
  const femu_json_val_t *jt = femu_json_object_get(event, femu_slice_from_cstr("type"));
  if (!jt || jt->kind != FEMU_JSON_STRING) {
    return ea_set_err(err, err_cap, "CloudEvent 'type' is required.");
  }
  out->event_type = ea_strdup_n((const char *)jt->u.str_val.ptr, jt->u.str_val.len);
  if (!out->event_type) {
    if (oom) *oom = true;
    return ea_set_err(err, err_cap, "out of memory");
  }
  out->event_type_len = jt->u.str_val.len;

  const femu_json_val_t *extra = femu_json_object_get(event, femu_slice_from_cstr("attributes"));
  if (extra && extra->kind == FEMU_JSON_OBJECT) {
    for (size_t i = 0U; i < extra->u.object_val.count; i++) {
      femu_slice_t name = extra->u.object_val.members[i].key;
      const femu_json_val_t *v = extra->u.object_val.members[i].value;
      const femu_json_val_t *s = NULL;
      if (v->kind == FEMU_JSON_OBJECT) {
        s = femu_json_object_get(v, femu_slice_from_cstr("ceString"));
        if (!s) s = femu_json_object_get(v, femu_slice_from_cstr("ceTimestamp"));
      }
      uint32_t source = femu_ea_verbatim_source(s != NULL, s && s->kind == FEMU_JSON_STRING,
                                                v->kind == FEMU_JSON_STRING);
      if (source == 2U) s = v;
      if (source != 0U) {
        if (!ea_kv_set(&out->attrs, &out->attr_count, &out->attr_cap,
                       (const char *)name.ptr, name.len,
                       (const char *)s->u.str_val.ptr, s->u.str_val.len)) {
          femu_ea_published_event_free(out);
          if (oom) *oom = true;
          return ea_set_err(err, err_cap, "out of memory");
        }
      }
    }
  }
  for (size_t i = 0U; i < event->u.object_val.count; i++) {
    femu_slice_t name = event->u.object_val.members[i].key;
    const femu_json_val_t *v = event->u.object_val.members[i].value;
    if (v->kind == FEMU_JSON_STRING) {
      if (!ea_kv_set(&out->attrs, &out->attr_count, &out->attr_cap,
                     (const char *)name.ptr, name.len,
                     (const char *)v->u.str_val.ptr, v->u.str_val.len)) {
        femu_ea_published_event_free(out);
        if (oom) *oom = true;
        return ea_set_err(err, err_cap, "out of memory");
      }
    }
  }

  femu_ea_buf_t b;
  femu_ea_buf_init(&b, 256U);
  femu_ea_buf_put_json_val(&b, event);
  if (b.oom) {
    femu_ea_buf_free(&b);
    femu_ea_published_event_free(out);
    if (oom) *oom = true;
    return ea_set_err(err, err_cap, "out of memory");
  }
  out->event_json = b.buf;
  out->event_json_len = b.len;
  return true;
}
