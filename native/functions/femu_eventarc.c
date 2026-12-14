#include "femu_eventarc.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "femu_arena.h"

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
  if (extra > SIZE_MAX - b->len - 1U) {
    b->oom = true;
    return false;
  }
  size_t need = b->len + extra + 1U;
  if (need <= b->cap) return true;
  size_t ncap = b->cap ? b->cap : 128U;
  while (ncap < need) {
    if (ncap > SIZE_MAX / 2U) {
      ncap = need;
      break;
    }
    ncap *= 2U;
  }
  char *nb = realloc(b->buf, ncap);
  if (!nb) {
    b->oom = true;
    return false;
  }
  b->buf = nb;
  b->cap = ncap;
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
  for (size_t i = 0U; i < n; i++) {
    unsigned char ch = (unsigned char)s[i];
    switch (ch) {
      case '"': femu_ea_buf_puts(b, "\\\""); break;
      case '\\': femu_ea_buf_puts(b, "\\\\"); break;
      case '\b': femu_ea_buf_puts(b, "\\b"); break;
      case '\f': femu_ea_buf_puts(b, "\\f"); break;
      case '\n': femu_ea_buf_puts(b, "\\n"); break;
      case '\r': femu_ea_buf_puts(b, "\\r"); break;
      case '\t': femu_ea_buf_puts(b, "\\t"); break;
      default:
        if (ch < 0x20U) {
          femu_ea_buf_printf(b, "\\u%04x", (unsigned)ch);
        } else {
          femu_ea_buf_putc(b, (char)ch);
        }
        break;
    }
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
      char num[64];
      int n = snprintf(num, sizeof(num), "%.17g", v->u.double_val);
      if (n > 0 && (size_t)n < sizeof(num)) {
        femu_ea_buf_put_bytes(b, num, (size_t)n);
        if (!strchr(num, '.') && !strchr(num, 'e') && !strchr(num, 'E')) {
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
    if ((*arr)[i].key_len == klen && (klen == 0U || memcmp((*arr)[i].key, key, klen) == 0)) {
      char *nv = ea_strdup_n(val, vlen);
      if (!nv) return false;
      free((*arr)[i].val);
      (*arr)[i].val = nv;
      (*arr)[i].val_len = vlen;
      return true;
    }
  }
  if (*count == *cap) {
    size_t ncap = *cap ? *cap * 2U : 8U;
    femu_ea_kv_t *na = realloc(*arr, ncap * sizeof(*na));
    if (!na) return false;
    *arr = na;
    *cap = ncap;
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
  if (strcmp(path, "/google/getTriggers") == 0) {
    out->kind = FEMU_EA_ROUTE_GET_TRIGGERS;
    return true;
  }
  if (strcmp(path, "/google/publishEvents") == 0) {
    out->kind = FEMU_EA_ROUTE_PUBLISH;
    snprintf(out->channel, sizeof(out->channel), "%s", FEMU_EA_GOOGLE_CHANNEL);
    out->has_project = false;
    return true;
  }
  size_t plen = strlen(path);
  static const char k_pub_suffix[] = ":publishEvents";
  size_t slen = sizeof(k_pub_suffix) - 1U;
  if (plen > slen && strcmp(path + plen - slen, k_pub_suffix) == 0) {
    const char *p = path;
    while (*p == '/') p++;
    size_t rlen = (size_t)((path + plen - slen) - p);
    /* Expect projects/{project}/locations/{location}/channels/{channel} */
    const char *parts[7];
    size_t lens[7];
    size_t np = 0U;
    size_t pos = 0U;
    while (pos <= rlen && np < 7U) {
      size_t start = pos;
      while (pos < rlen && p[pos] != '/') pos++;
      parts[np] = p + start;
      lens[np] = pos - start;
      np++;
      if (pos == rlen) break;
      pos++;
    }
    if (np == 6U &&
        lens[0] == 8U && memcmp(parts[0], "projects", 8U) == 0 && lens[1] > 0U &&
        lens[2] == 9U && memcmp(parts[2], "locations", 9U) == 0 && lens[3] > 0U &&
        lens[4] == 8U && memcmp(parts[4], "channels", 8U) == 0 && lens[5] > 0U &&
        lens[1] < sizeof(out->project) && rlen < sizeof(out->channel)) {
      out->kind = FEMU_EA_ROUTE_PUBLISH;
      memcpy(out->project, parts[1], lens[1]);
      out->project[lens[1]] = '\0';
      out->has_project = true;
      memcpy(out->channel, p, rlen);
      out->channel[rlen] = '\0';
      return true;
    }
    return false;
  }
  static const char k_rem_prefix[] = "/emulator/v1/remove/projects/";
  static const char k_reg_prefix[] = "/emulator/v1/projects/";
  bool is_remove = false;
  const char *rest = NULL;
  if (strncmp(path, k_rem_prefix, sizeof(k_rem_prefix) - 1U) == 0) {
    is_remove = true;
    rest = path + (sizeof(k_rem_prefix) - 1U);
  } else if (strncmp(path, k_reg_prefix, sizeof(k_reg_prefix) - 1U) == 0) {
    is_remove = false;
    rest = path + (sizeof(k_reg_prefix) - 1U);
  }
  if (rest) {
    const char *sep = strstr(rest, "/triggers/");
    if (sep && sep > rest) {
      size_t proj_len = (size_t)(sep - rest);
      const char *trig = sep + 10U;
      size_t trig_len = strlen(trig);
      if (trig_len > 0U && proj_len < sizeof(out->project) && trig_len < sizeof(out->trigger)) {
        out->kind = is_remove ? FEMU_EA_ROUTE_REMOVE : FEMU_EA_ROUTE_REGISTER;
        memcpy(out->project, rest, proj_len);
        out->project[proj_len] = '\0';
        out->has_project = true;
        memcpy(out->trigger, trig, trig_len);
        out->trigger[trig_len] = '\0';
        return true;
      }
    }
  }
  return false;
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

static bool has_control_char(const char *s, size_t n) {
  for (size_t i = 0U; i < n; i++) {
    unsigned char ch = (unsigned char)s[i];
    if (ch < 0x20U || ch == 0x7FU) return true;
    /* UTF-8 C1 control characters U+0080..U+009F are 0xC2 0x80..0x9F */
    if (ch == 0xC2U && i + 1U < n) {
      unsigned char b2 = (unsigned char)s[i + 1U];
      if (b2 >= 0x80U && b2 <= 0x9FU) return true;
    }
  }
  return false;
}

static bool validate_field(const char *name, const char *val, size_t len, size_t max_len,
                           char *err, size_t err_cap) {
  if (len == 0U || len > max_len || has_control_char(val, len)) {
    snprintf(err, err_cap, "Eventarc trigger %s is invalid.", name);
    return false;
  }
  return true;
}

static bool canonical_channel(const char *project, const char *channel, size_t clen,
                              char **out, char *err, size_t err_cap) {
  if (clen == 6U && memcmp(channel, FEMU_EA_GOOGLE_CHANNEL, 6U) == 0) {
    *out = ea_strdup(FEMU_EA_GOOGLE_CHANNEL);
    return *out != NULL;
  }
  if (clen >= 9U && memcmp(channel, "projects/", 9U) == 0) {
    *out = ea_strdup_n(channel, clen);
    return *out != NULL;
  }
  if (clen >= 10U && memcmp(channel, "locations/", 10U) == 0 && project[0] != '\0') {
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

static bool extract_raw_member(const char *s, size_t n, const char *want, const char **out_ptr, size_t *out_len);

bool femu_ea_parse_trigger(const char *project, const char *trigger, const uint8_t *body, size_t body_len,
                           femu_ea_parsed_trigger_t *out, char *err, size_t err_cap) {
  memset(out, 0, sizeof(*out));
  if (!validate_field("project", project, strlen(project), FEMU_EA_MAX_PROJECT_ID_BYTES, err, err_cap)) {
    return false;
  }
  if (!validate_field("trigger name", trigger, strlen(trigger), FEMU_EA_MAX_TRIGGER_NAME_BYTES, err, err_cap)) {
    return false;
  }
  if (body_len > FEMU_EA_MAX_TRIGGER_DEFINITION_BYTES) {
    return ea_set_err(err, err_cap, "Eventarc trigger definition is too large.");
  }
  if (!femu_utf8_validate(body, body_len)) {
    return ea_set_err(err, err_cap, "Eventarc trigger body is not UTF-8.");
  }
  static const char k_ph[] = "${PROJECT_ID}";
  const size_t ph_len = sizeof(k_ph) - 1U;
  const size_t proj_len = strlen(project);
  size_t ph_count = 0U;
  for (size_t i = 0U; i + ph_len <= body_len;) {
    if (memcmp(body + i, k_ph, ph_len) == 0) {
      ph_count++;
      i += ph_len;
    } else {
      i++;
    }
  }
  size_t base_len = body_len - ph_count * ph_len;
  if (ph_count > 0U && proj_len > (FEMU_EA_MAX_TRIGGER_DEFINITION_BYTES - base_len) / ph_count) {
    return ea_set_err(err, err_cap, "Eventarc trigger definition is too large.");
  }
  size_t expanded_len = base_len + ph_count * proj_len;
  if (expanded_len > FEMU_EA_MAX_TRIGGER_DEFINITION_BYTES) {
    return ea_set_err(err, err_cap, "Eventarc trigger definition is too large.");
  }
  char *expanded = malloc(expanded_len + 1U);
  if (!expanded) return ea_set_err(err, err_cap, "out of memory");
  size_t wi = 0U;
  for (size_t i = 0U; i < body_len;) {
    if (i + ph_len <= body_len && memcmp(body + i, k_ph, ph_len) == 0) {
      memcpy(expanded + wi, project, proj_len);
      wi += proj_len;
      i += ph_len;
    } else {
      expanded[wi++] = (char)body[i++];
    }
  }
  expanded[wi] = '\0';

  femu_arena_t arena;
  if (!femu_arena_init(&arena, 8192U)) {
    free(expanded);
    return ea_set_err(err, err_cap, "out of memory");
  }
  femu_json_val_t root;
  bool ok = false;
  if (femu_json_parse(femu_slice_from_bytes((const uint8_t *)expanded, expanded_len), &arena, &root) != FEMU_JSON_OK) {
    ea_set_err(err, err_cap, "Eventarc trigger body is not JSON.");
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
    if (jflt->u.object_val.count > FEMU_EA_MAX_EVENT_FILTERS) {
      ea_set_err(err, err_cap, "Eventarc trigger eventFilters are invalid.");
      goto cleanup;
    }
    size_t fcap = 0U;
    for (size_t i = 0U; i < jflt->u.object_val.count; i++) {
      femu_slice_t fk = jflt->u.object_val.members[i].key;
      const femu_json_val_t *fv = jflt->u.object_val.members[i].value;
      if (fk.len == 0U || fk.len > FEMU_EA_MAX_EVENT_FILTER_FIELD_BYTES ||
          fv->kind != FEMU_JSON_STRING || fv->u.str_val.len > FEMU_EA_MAX_EVENT_FILTER_FIELD_BYTES) {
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

  const char *raw_et = NULL;
  size_t raw_et_len = 0U;
  if (extract_raw_member(expanded, expanded_len, "eventTrigger", &raw_et, &raw_et_len)) {
    out->event_trigger_json = ea_strdup_n(raw_et, raw_et_len);
    if (!out->event_trigger_json) {
      ea_set_err(err, err_cap, "out of memory");
      goto cleanup;
    }
  } else {
    femu_ea_buf_t b;
    femu_ea_buf_init(&b, 256U);
    femu_ea_buf_put_json_val(&b, et);
    if (b.oom) {
      femu_ea_buf_free(&b);
      ea_set_err(err, err_cap, "out of memory");
      goto cleanup;
    }
    out->event_trigger_json = b.buf;
  }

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

void femu_ea_registry_init(femu_ea_registry_t *reg, size_t max_count, size_t max_bytes) {
  memset(reg, 0, sizeof(*reg));
  reg->max_count = max_count ? max_count : FEMU_EA_MAX_REGISTERED_TRIGGERS;
  reg->max_bytes = max_bytes ? max_bytes : FEMU_EA_MAX_REGISTERED_TRIGGER_BYTES;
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
  size_t bytes = strlen(project) + strlen(trigger) + strlen(parsed->event_trigger_json) +
                 strlen(parsed->display_key) + strlen(parsed->match_key) +
                 strlen(parsed->match_channel) + (function_name ? strlen(function_name) : 0U);
  if (reg->count >= reg->max_count || bytes > reg->max_bytes - reg->retained_bytes) {
    return ea_set_err(err, err_cap, "Eventarc trigger registry limit exceeded.");
  }
  if (reg->count == reg->cap) {
    size_t ncap = reg->cap ? reg->cap * 2U : 16U;
    femu_ea_reg_entry_t *ne = realloc(reg->entries, ncap * sizeof(*ne));
    if (!ne) return ea_set_err(err, err_cap, "out of memory");
    reg->entries = ne;
    reg->cap = ncap;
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

/* Extract the raw JSON value slice for top-level member "eventTrigger" so large integers
 * (> INT64_MAX) and float vs integer distinctions survive lossless comparison in remove_parsed. */
static bool extract_raw_member(const char *s, size_t n, const char *want, const char **out_ptr, size_t *out_len) {
  size_t i = 0U;
  while (i < n && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n')) i++;
  if (i >= n || s[i] != '{') return false;
  i++;
  size_t wlen = strlen(want);
  while (i < n) {
    while (i < n && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n')) i++;
    if (i >= n || s[i] == '}') return false;
    if (s[i] != '"') return false;
    size_t ks = ++i;
    while (i < n && s[i] != '"') {
      if (s[i] == '\\') i++;
      if (i < n) i++;
    }
    if (i >= n) return false;
    size_t ke = i++;
    while (i < n && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n')) i++;
    if (i >= n || s[i] != ':') return false;
    i++;
    while (i < n && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n')) i++;
    size_t vs = i;
    int depth = 0;
    bool in_str = false;
    while (i < n) {
      char c = s[i];
      if (in_str) {
        if (c == '\\') i++;
        else if (c == '"') in_str = false;
        i++;
      } else {
        if (c == '"') { in_str = true; i++; }
        else if (c == '{' || c == '[') { depth++; i++; }
        else if (c == '}' || c == ']') {
          if (depth == 0) break;
          depth--;
          i++;
        } else if (c == ',' && depth == 0) {
          break;
        } else {
          i++;
        }
      }
    }
    size_t ve = i;
    while (ve > vs && (s[ve - 1U] == ' ' || s[ve - 1U] == '\t' || s[ve - 1U] == '\r' || s[ve - 1U] == '\n')) ve--;
    if (ke - ks == wlen && memcmp(s + ks, want, wlen) == 0) {
      *out_ptr = s + vs;
      *out_len = ve - vs;
      return true;
    }
    if (i < n && s[i] == ',') i++;
  }
  return false;
}

static bool raw_json_eq(const char *a, size_t alen, const char *b, size_t blen);

static size_t skip_ws(const char *s, size_t n, size_t i) {
  while (i < n && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n')) i++;
  return i;
}

static size_t skip_val(const char *s, size_t n, size_t i) {
  i = skip_ws(s, n, i);
  if (i >= n) return i;
  if (s[i] == '"') {
    i++;
    while (i < n && s[i] != '"') { if (s[i] == '\\') i++; if (i < n) i++; }
    return i < n ? i + 1U : n;
  }
  if (s[i] == '{' || s[i] == '[') {
    int d = 1;
    i++;
    bool in_s = false;
    while (i < n && d > 0) {
      if (in_s) { if (s[i] == '\\') i++; else if (s[i] == '"') in_s = false; }
      else if (s[i] == '"') in_s = true;
      else if (s[i] == '{' || s[i] == '[') d++;
      else if (s[i] == '}' || s[i] == ']') d--;
      i++;
    }
    return i;
  }
  while (i < n && s[i] != ',' && s[i] != '}' && s[i] != ']' &&
         s[i] != ' ' && s[i] != '\t' && s[i] != '\r' && s[i] != '\n') i++;
  return i;
}

static bool raw_json_eq(const char *a, size_t alen, const char *b, size_t blen) {
  size_t ia = skip_ws(a, alen, 0U), ib = skip_ws(b, blen, 0U);
  while (alen > ia && (a[alen - 1U] == ' ' || a[alen - 1U] == '\t' || a[alen - 1U] == '\r' || a[alen - 1U] == '\n')) alen--;
  while (blen > ib && (b[blen - 1U] == ' ' || b[blen - 1U] == '\t' || b[blen - 1U] == '\r' || b[blen - 1U] == '\n')) blen--;
  if (ia >= alen || ib >= blen) return ia >= alen && ib >= blen;
  char ca = a[ia], cb = b[ib];
  if (ca != cb) {
    if (!((ca == '-' || (ca >= '0' && ca <= '9')) && (cb == '-' || (cb >= '0' && cb <= '9')))) return false;
  }
  if (ca == '{') {
    size_t pa = skip_ws(a, alen, ia + 1U), pb = skip_ws(b, blen, ib + 1U);
    size_t ca_cnt = 0U, cb_cnt = 0U;
    /* Count members in b */
    size_t tb = pb;
    while (tb < blen && b[tb] != '}') {
      tb = skip_val(b, blen, tb);
      tb = skip_ws(b, blen, tb);
      if (tb < blen && b[tb] == ':') tb++;
      tb = skip_val(b, blen, tb);
      tb = skip_ws(b, blen, tb);
      cb_cnt++;
      if (tb < blen && b[tb] == ',') tb = skip_ws(b, blen, tb + 1U);
    }
    while (pa < alen && a[pa] != '}') {
      size_t ks = pa, ke = skip_val(a, alen, pa);
      pa = skip_ws(a, alen, ke);
      if (pa >= alen || a[pa] != ':') return false;
      size_t vs = skip_ws(a, alen, pa + 1U), ve = skip_val(a, alen, vs);
      ca_cnt++;
      /* Find matching key in b */
      bool found = false;
      size_t sb = pb;
      while (sb < blen && b[sb] != '}') {
        size_t bks = sb, bke = skip_val(b, blen, sb);
        sb = skip_ws(b, blen, bke);
        if (sb >= blen || b[sb] != ':') return false;
        size_t bvs = skip_ws(b, blen, sb + 1U), bve = skip_val(b, blen, bvs);
        if (raw_json_eq(a + ks, ke - ks, b + bks, bke - bks)) {
          if (!raw_json_eq(a + vs, ve - vs, b + bvs, bve - bvs)) return false;
          found = true;
          break;
        }
        sb = skip_ws(b, blen, bve);
        if (sb < blen && b[sb] == ',') sb = skip_ws(b, blen, sb + 1U);
      }
      if (!found) return false;
      pa = skip_ws(a, alen, ve);
      if (pa < alen && a[pa] == ',') pa = skip_ws(a, alen, pa + 1U);
    }
    return ca_cnt == cb_cnt;
  }
  if (ca == '[') {
    size_t pa = skip_ws(a, alen, ia + 1U), pb = skip_ws(b, blen, ib + 1U);
    while (pa < alen && a[pa] != ']' && pb < blen && b[pb] != ']') {
      size_t ea = skip_val(a, alen, pa), eb = skip_val(b, blen, pb);
      if (!raw_json_eq(a + pa, ea - pa, b + pb, eb - pb)) return false;
      pa = skip_ws(a, alen, ea);
      pb = skip_ws(b, blen, eb);
      if (pa < alen && a[pa] == ',') pa = skip_ws(a, alen, pa + 1U);
      if (pb < blen && b[pb] == ',') pb = skip_ws(b, blen, pb + 1U);
    }
    return pa < alen && a[pa] == ']' && pb < blen && b[pb] == ']';
  }
  if (ca == '"') {
    femu_arena_t ar;
    if (!femu_arena_init(&ar, 512U)) return (alen - ia == blen - ib) && memcmp(a + ia, b + ib, alen - ia) == 0;
    femu_json_val_t va, vb;
    bool eq = (femu_json_parse(femu_slice_from_bytes((const uint8_t *)(a + ia), alen - ia), &ar, &va) == FEMU_JSON_OK &&
               femu_json_parse(femu_slice_from_bytes((const uint8_t *)(b + ib), blen - ib), &ar, &vb) == FEMU_JSON_OK &&
               va.kind == FEMU_JSON_STRING && vb.kind == FEMU_JSON_STRING &&
               femu_slice_eq(va.u.str_val, vb.u.str_val));
    femu_arena_destroy(&ar);
    return eq;
  }
  /* Numbers, booleans, null: exact token comparison preserves int vs float and u64 precision. */
  return (alen - ia == blen - ib) && memcmp(a + ia, b + ib, alen - ia) == 0;
}

bool femu_ea_registry_remove_parsed(femu_ea_registry_t *reg, const char *project, const char *trigger,
                                    const femu_ea_parsed_trigger_t *parsed, char *err, size_t err_cap) {
  for (size_t i = 0U; i < reg->count; i++) {
    femu_ea_reg_entry_t *e = &reg->entries[i];
    if (strcmp(e->match_key, parsed->match_key) == 0 &&
        strcmp(e->project_id, project) == 0 &&
        strcmp(e->trigger_name, trigger) == 0 &&
        raw_json_eq(e->event_trigger_json, strlen(e->event_trigger_json),
                    parsed->event_trigger_json, strlen(parsed->event_trigger_json))) {
      reg->retained_bytes -= e->retained_bytes;
      ea_entry_free(e);
      if (i + 1U < reg->count) {
        memmove(&reg->entries[i], &reg->entries[i + 1U], (reg->count - i - 1U) * sizeof(*e));
      }
      reg->count--;
      return true;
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
      if (ucount == 0U || strcmp(keys[i], keys[ucount - 1U]) != 0) keys[ucount++] = keys[i];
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
    if (i > 0U && strcmp(raw[i], raw[i - 1U]) == 0) continue;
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
    if (attrs[i].key_len == klen && (klen == 0U || memcmp(attrs[i].key, key, klen) == 0)) return &attrs[i];
  }
  return NULL;
}

bool femu_ea_registry_match(const femu_ea_registry_t *reg, const char *channel, const char *event_type,
                            const femu_ea_kv_t *attrs, size_t attr_count, size_t limit,
                            const char ***out_fns, size_t *out_count, bool *limit_exceeded) {
  *out_fns = NULL;
  *out_count = 0U;
  if (limit_exceeded) *limit_exceeded = false;
  if (reg->count == 0U) return true;
  const char **fns = malloc(reg->count * sizeof(*fns));
  if (!fns) return false;
  size_t found = 0U;
  for (size_t i = 0U; i < reg->count; i++) {
    const femu_ea_reg_entry_t *e = &reg->entries[i];
    if (!e->function_name) continue;
    if (strcmp(e->event_type, event_type) != 0 || strcmp(e->match_channel, channel) != 0) continue;
    bool all_match = true;
    for (size_t f = 0U; f < e->filter_count; f++) {
      const femu_ea_kv_t *actual = ea_kv_find(attrs, attr_count, e->filters[f].key, e->filters[f].key_len);
      if (!actual || actual->val_len != e->filters[f].val_len ||
          (actual->val_len > 0U && memcmp(actual->val, e->filters[f].val, actual->val_len) != 0)) {
        all_match = false;
        break;
      }
    }
    if (!all_match) continue;
    if (found == limit) {
      free(fns);
      if (limit_exceeded) *limit_exceeded = true;
      return false;
    }
    fns[found++] = e->function_name;
  }
  if (found == 0U) {
    free(fns);
    return true;
  }
  *out_fns = fns;
  *out_count = found;
  return true;
}

bool femu_ea_missing_type(const femu_json_val_t *event) {
  if (!event || event->kind != FEMU_JSON_OBJECT) return true;
  const femu_json_val_t *t = femu_json_object_get(event, femu_slice_from_cstr("type"));
  if (!t) return true;
  switch (t->kind) {
    case FEMU_JSON_NULL: return true;
    case FEMU_JSON_BOOL: return !t->u.bool_val;
    case FEMU_JSON_INT64: return t->u.int64_val == 0;
    case FEMU_JSON_UINT64: return t->u.uint64_val == 0U;
    case FEMU_JSON_DOUBLE: return t->u.double_val == 0.0;
    case FEMU_JSON_STRING: return t->u.str_val.len == 0U;
    case FEMU_JSON_ARRAY:
    case FEMU_JSON_OBJECT: return false;
  }
  return true;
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
  bool is_json_ct = femu_slice_eq(ct, femu_slice_from_cstr("application/json"));
  bool is_plain_ct = femu_slice_eq(ct, femu_slice_from_cstr("text/plain"));
  bool ok = false;

  if (is_json_ct) {
    if (femu_json_parse(td, &arena, &parsed_data) != FEMU_JSON_OK) {
      ea_set_err(err, err_cap, "CloudEvent textData is not JSON");
      goto cleanup;
    }
  } else if (!is_plain_ct) {
    snprintf(err, err_cap, "Unsupported content type: %.*s", (int)ct.len, (const char *)ct.ptr);
    goto cleanup;
  }

  out->event_type = ea_strdup_n((const char *)req_vals[1].ptr, req_vals[1].len);
  if (!out->event_type) {
    if (oom) *oom = true;
    ea_set_err(err, err_cap, "out of memory");
    goto cleanup;
  }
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
      if (femu_slice_eq(name, femu_slice_from_cstr("time")) ||
          femu_slice_eq(name, femu_slice_from_cstr("datacontenttype")) ||
          femu_slice_eq(name, femu_slice_from_cstr("subject"))) {
        continue;
      }
      const femu_json_val_t *inner = NULL;
      if (val->kind == FEMU_JSON_OBJECT) {
        inner = femu_json_object_get(val, femu_slice_from_cstr("ceString"));
        if (!inner) inner = femu_json_object_get(val, femu_slice_from_cstr("ceTimestamp"));
        if (!inner && strict) inner = femu_json_object_get(val, femu_slice_from_cstr("ceBytes"));
      }
      if (!inner || inner->kind != FEMU_JSON_STRING) {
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
      if (!s && v->kind == FEMU_JSON_STRING) s = v;
      if (s && s->kind == FEMU_JSON_STRING) {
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
