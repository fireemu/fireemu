#include "femu_slice.h"

#define SAML_CERTIFICATE_BYTES 16384U
#define SAML_TEXT_BYTE(b) ((b) == 9 || (b) == 10 || (b) == 13 || ((b) >= 32 && (b) != 127))

/* PEM line endings and tabs are valid configuration text. */
static bool saml_certificate_text_ok(_array const uint8_t *bytes, size_t len)
  _requires(bytes._length == len)
  _ensures(return == (len > 0 && len <= 16384 && _forall(size_t k, k < len ==> SAML_TEXT_BYTE(bytes[k]))))
{
  if (len == 0U || len > SAML_CERTIFICATE_BYTES) return false;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len == bytes._length)
    _invariant(_forall(size_t k, k < i ==> SAML_TEXT_BYTE(bytes[k])))
    _decreases(len - i)
  {
    uint8_t byte = bytes[i];
    if ((byte < 32U && byte != 9U && byte != 10U && byte != 13U) || byte == 127U) return false;
    i = i + 1U;
  }
  return true;
}

#ifndef C2PULSE
#include "femu_auth_internal.h"
#include "femu_auth_management_reply.h"
#include "femu_auth_saml_store.h"
#include "femu_auth_provider_scan.h"
#include "femu_auth_provider_actions.h"
#include "femu_auth_provider_records.h"
#include "femu_auth_provider_fields.h"
#include "femu_auth_saml_scan.h"
#include "femu_auth_extra_scan.h"
#include "femu_auth_pair_scan.h"
#include "femu_rtdb_rest.h"

/* Management configuration only. Certificates are stored as text, as in Rust's parse_saml and patch_saml. */
#define SAML_MAX_CONFIGS 1000U
#define SAML_ID_BYTES 128U

static const char kSamlPrefix[] = "saml/";
#define SAML_KEY_PREFIX_BYTES (sizeof(kSamlPrefix) - 1U)
static const char kSamlEnd[] = "saml0";

typedef struct {
  femu_slice_t display_name;
  femu_slice_t idp_entity;
  femu_slice_t sso_url;
  const femu_json_val_t *certificates;
  femu_slice_t sp_entity;
  femu_slice_t callback_uri;
  bool enabled;
  bool sign_request;
} saml_config_t;

typedef struct {
  femu_slice_t id;
  femu_slice_t document;
  uint64_t sequence;
} saml_row_t;

static const femu_range_bound_t kSamlStart = {FEMU_BOUND_INCLUDED, {(const uint8_t *)kSamlPrefix, sizeof(kSamlPrefix) - 1U}};
static const femu_range_bound_t kSamlStop = {FEMU_BOUND_EXCLUDED, {(const uint8_t *)kSamlEnd, sizeof(kSamlEnd) - 1U}};

typedef struct {
  femu_cow_btree_t *staged;
  bool remove;
  bool ok;
} saml_copy_t;

static bool saml_copy_row(femu_slice_t key, femu_slice_t value, void *ctx) {
  saml_copy_t *copy = ctx;
  femu_store_err_t status = copy->remove ? femu_btree_remove(copy->staged, key, NULL)
                                         : femu_btree_upsert(copy->staged, key, value, NULL);
  copy->ok = status == FEMU_STORE_OK;
  return copy->ok;
}

static bool saml_transfer_rows(const femu_cow_btree_t *source, femu_cow_btree_t *staged, bool remove,
                               femu_range_bound_t from, femu_range_bound_t to, femu_slice_t sequence_key) {
  saml_copy_t copy = {staged, remove, true};
  (void)femu_btree_range_scan(source, from, to, false, 0U, 0U, saml_copy_row, &copy);
  if (!copy.ok) return false;
  femu_slice_t value;
  return !femu_btree_get(source, sequence_key, &value) || saml_copy_row(sequence_key, value, &copy);
}

bool auth_provider_transfer_prefixed(const femu_cow_btree_t *source, femu_cow_btree_t *staged,
                                         femu_slice_t prefix, bool remove) {
  uint8_t first[FEMU_AUTH_TENANT_DATA_PREFIX_MAX + sizeof(kSamlPrefix) - 1U];
  uint8_t end[FEMU_AUTH_TENANT_DATA_PREFIX_MAX + sizeof(kSamlEnd) - 1U];
  uint8_t sequence[FEMU_AUTH_TENANT_DATA_PREFIX_MAX + sizeof(kSamlSequence) - 1U];
  _Static_assert(sizeof(kSamlPrefix) == 6U && sizeof(kSamlEnd) == 6U && sizeof(kSamlSequence) == 8U, "The range and counter suffix widths must agree");
  size_t key_length, sequence_length;
  if (!femu_idp_range_lengths(prefix.len, FEMU_AUTH_TENANT_DATA_PREFIX_MAX, sizeof(first), sizeof(sequence), &key_length, &sequence_length)) return false;
  const uint8_t *base = prefix.len > 0U ? prefix.ptr : (const uint8_t *)"";
  static const struct {
    char start[sizeof(kSamlPrefix)], stop[sizeof(kSamlEnd)], seq[sizeof(kSamlSequence)];
  } ranges[] = {{"saml/", "saml0", "samlseq"}, {"oidc/", "oidc0", "oidcseq"}, {"didp/", "didp0", "didpseq"}};
  for (size_t i = 0U; i < sizeof(ranges) / sizeof(ranges[0]); ++i) {
    femu_auth_key_text(base, prefix.len, (const uint8_t *)ranges[i].start, sizeof(ranges[i].start) - 1U, first, sizeof(first));
    femu_auth_key_text(base, prefix.len, (const uint8_t *)ranges[i].stop, sizeof(ranges[i].stop) - 1U, end, sizeof(end));
    femu_auth_key_text(base, prefix.len, (const uint8_t *)ranges[i].seq, sizeof(ranges[i].seq) - 1U, sequence, sizeof(sequence));
    femu_range_bound_t from = {FEMU_BOUND_INCLUDED, femu_slice_from_bytes(first, key_length)};
    femu_range_bound_t to = {FEMU_BOUND_EXCLUDED, femu_slice_from_bytes(end, key_length)};
    femu_slice_t key = femu_slice_from_bytes(sequence, sequence_length);
    if (!saml_transfer_rows(source, staged, remove, from, to, key)) return false;
  }
  return true;
}

bool auth_saml_config_copy(const femu_cow_btree_t *source, femu_cow_btree_t *staged) {
  return saml_transfer_rows(source, staged, false, kSamlStart, kSamlStop, femu_slice_from_cstr(kSamlSequence));
}

bool auth_saml_config_drop(femu_cow_btree_t *staged) {
  /* Traverse a stable view while removing keys from the staged root. */
  femu_cow_btree_t source;
  femu_btree_fork_view(staged, &source);
  bool ok = saml_transfer_rows(&source, staged, true, kSamlStart, kSamlStop, femu_slice_from_cstr(kSamlSequence));
  femu_btree_destroy(&source);
  return ok;
}

static bool saml_string(const femu_json_val_t *value, bool optional, bool patch, femu_slice_t *out) {
  bool text = value != NULL && value->kind == FEMU_JSON_STRING;
  bool plain = text && femu_auth_plain_text_ok(value->u.str_val.ptr, value->u.str_val.len, AUTH_IDP_MAX_TEXT);
  uint32_t field = femu_idp_string_edit(value == NULL, value != NULL && value->kind == FEMU_JSON_NULL, patch, optional,
                                         text, text ? value->u.str_val.len : 0U, plain);
  if (field == FEMU_IDP_KEEP) return true;
  if (field == FEMU_IDP_INVALID) return false;
  *out = field == FEMU_IDP_VALUE ? value->u.str_val : femu_slice_from_bytes(NULL, 0U);
  return true;
}

static bool saml_bool(const femu_json_val_t *value, bool allow_null, bool *out) {
  bool boolean = value != NULL && value->kind == FEMU_JSON_BOOL;
  uint32_t flag = femu_idp_boolean(value != NULL, value != NULL && value->kind == FEMU_JSON_NULL, allow_null, boolean,
                                   boolean && value->u.bool_val, false);
  if (flag == FEMU_IDP_INVALID) return false;
  *out = flag == FEMU_IDP_TRUE;
  return true;
}

static bool saml_certificates(const femu_json_val_t *value, const femu_json_val_t **out) {
  bool array = value != NULL && value->kind == FEMU_JSON_ARRAY;
  if (!femu_saml_certificate_count(array, array ? value->u.array_val.count : 0U)) return false;
  for (size_t i = 0U; i < value->u.array_val.count; i++) {
    const femu_json_val_t *text = femu_json_object_get(&value->u.array_val.items[i], femu_slice_from_cstr("x509Certificate"));
    if (text == NULL || text->kind != FEMU_JSON_STRING ||
        !saml_certificate_text_ok(text->u.str_val.ptr, text->u.str_val.len)) return false;
  }
  *out = value;
  return true;
}

/* Both addresses are URLs; the Rust URL grammar excludes Unicode whitespace and control scalars from the part after the
 * scheme. */
static bool saml_config_valid(const saml_config_t *config) {
  const femu_slice_t urls[2] = {config->sso_url, config->callback_uri};
  for (size_t i = 0U; i < 2U; i++) {
    if (!femu_auth_valid_url(urls[i].ptr, urls[i].len, false) || !femu_utf8_validate(urls[i].ptr, urls[i].len) ||
        femu_utf8_has_control_char(urls[i]) || femu_auth_wide_space(urls[i].ptr, urls[i].len)) return false;
  }
  return true;
}

static bool saml_read_config(const femu_json_val_t *body, saml_config_t *config) {
  const femu_json_val_t *idp = femu_json_object_get(body, femu_slice_from_cstr("idpConfig"));
  const femu_json_val_t *sp = femu_json_object_get(body, femu_slice_from_cstr("spConfig"));
  return saml_string(femu_json_object_get(body, femu_slice_from_cstr("displayName")), true, false, &config->display_name) &&
         saml_bool(femu_json_object_get(body, femu_slice_from_cstr("enabled")), false, &config->enabled) &&
         saml_string(femu_json_object_get(idp, femu_slice_from_cstr("idpEntityId")), false, false, &config->idp_entity) &&
         saml_string(femu_json_object_get(idp, femu_slice_from_cstr("ssoUrl")), false, false, &config->sso_url) &&
         saml_certificates(femu_json_object_get(idp, femu_slice_from_cstr("idpCertificates")), &config->certificates) &&
         saml_bool(femu_json_object_get(idp, femu_slice_from_cstr("signRequest")), false, &config->sign_request) &&
         saml_string(femu_json_object_get(sp, femu_slice_from_cstr("spEntityId")), false, false, &config->sp_entity) &&
         saml_string(femu_json_object_get(sp, femu_slice_from_cstr("callbackUri")), false, false, &config->callback_uri) &&
         saml_config_valid(config);
}

typedef enum {
  SAML_DISPLAY, SAML_ENABLED, SAML_IDP, SAML_IDP_ENTITY, SAML_SSO, SAML_CERTS, SAML_SIGN,
  SAML_SP, SAML_SP_ENTITY, SAML_CALLBACK, SAML_NAME, SAML_FIELD_COUNT
} saml_field_t;

static bool saml_apply_field(saml_config_t *config, const femu_json_val_t *body, saml_field_t field) {
  const femu_json_val_t *idp = femu_json_object_get(body, femu_slice_from_cstr("idpConfig"));
  const femu_json_val_t *sp = femu_json_object_get(body, femu_slice_from_cstr("spConfig"));
  const femu_json_val_t *sign = femu_json_object_get(idp, femu_slice_from_cstr("signRequest"));
  const femu_json_val_t *certs = femu_json_object_get(idp, femu_slice_from_cstr("idpCertificates"));
  _Static_assert(SAML_IDP == 2 && SAML_SIGN == 6 && SAML_SP == 7 && SAML_CALLBACK == 9 && SAML_NAME == 10, "Nested mask ranges must match the field table");
  if (!femu_saml_patch_parent((size_t)field, idp != NULL && idp->kind == FEMU_JSON_OBJECT,
                              idp == NULL || idp->kind == FEMU_JSON_NULL, sp != NULL && sp->kind == FEMU_JSON_OBJECT)) return false;
  switch (field) {
    case SAML_DISPLAY: return saml_string(femu_json_object_get(body, femu_slice_from_cstr("displayName")), true, false, &config->display_name);
    case SAML_ENABLED: return saml_bool(femu_json_object_get(body, femu_slice_from_cstr("enabled")), false, &config->enabled);
    case SAML_IDP:
      return saml_string(femu_json_object_get(idp, femu_slice_from_cstr("idpEntityId")), false, true, &config->idp_entity) &&
             saml_string(femu_json_object_get(idp, femu_slice_from_cstr("ssoUrl")), false, true, &config->sso_url) &&
             (certs == NULL || saml_certificates(certs, &config->certificates)) &&
             (sign == NULL || saml_bool(sign, false, &config->sign_request));
    case SAML_IDP_ENTITY:
      return saml_string(femu_json_object_get(idp, femu_slice_from_cstr("idpEntityId")), false, true, &config->idp_entity);
    case SAML_SSO:
      return saml_string(femu_json_object_get(idp, femu_slice_from_cstr("ssoUrl")), false, true, &config->sso_url);
    case SAML_CERTS:
      return (certs == NULL || saml_certificates(certs, &config->certificates));
    case SAML_SIGN:
      return saml_bool(sign, true, &config->sign_request);
    case SAML_SP:
      return saml_string(femu_json_object_get(sp, femu_slice_from_cstr("spEntityId")), false, true, &config->sp_entity) &&
             saml_string(femu_json_object_get(sp, femu_slice_from_cstr("callbackUri")), false, true, &config->callback_uri);
    case SAML_SP_ENTITY:
      return saml_string(femu_json_object_get(sp, femu_slice_from_cstr("spEntityId")), false, true, &config->sp_entity);
    case SAML_CALLBACK:
      return saml_string(femu_json_object_get(sp, femu_slice_from_cstr("callbackUri")), false, true, &config->callback_uri);
    case SAML_NAME: return true;
    case SAML_FIELD_COUNT: return false;
  }
  return false;
}

/* List and create use the last value of a repeated key. PATCH reads every pair and permits one update mask. */
static bool saml_query_params(femu_slice_t raw, bool patch, femu_arena_t *arena, femu_qparams_t *out) {
  memset(out, 0, sizeof(*out));
  for (size_t at = 0U; at < raw.len;) {
    size_t key_end = at, value_start = at, value_end = at;
    size_t next = femu_auth_query_pair(raw.ptr, at, raw.len, &key_end, &value_start, &value_end);
    femu_slice_t key = femu_slice_from_bytes(raw.ptr + at, key_end - at);
    femu_slice_t value = femu_slice_from_bytes(raw.ptr + value_start, value_end - value_start);
    at = next;
    if (patch && (!femu_rtdb_escapes_well_formed(key.ptr, key.len) ||
                  !femu_rtdb_escapes_well_formed(value.ptr, value.len))) return false;
    if (key.len > 3U * (sizeof("inboundSamlConfigId") - 1U)) continue;
    if (memchr(key.ptr, '%', key.len) != NULL && !femu_rtdb_percent_decode(key.ptr, key.len, true, arena, &key)) return false;
    bool wanted = femu_saml_query_key(patch,
          femu_auth_text_is(key.ptr, key.len, (const uint8_t *)"updateMask", sizeof("updateMask") - 1U),
          femu_auth_text_is(key.ptr, key.len, (const uint8_t *)"inboundSamlConfigId", sizeof("inboundSamlConfigId") - 1U),
          femu_auth_text_is(key.ptr, key.len, (const uint8_t *)"pageSize", sizeof("pageSize") - 1U),
          femu_auth_text_is(key.ptr, key.len, (const uint8_t *)"pageToken", sizeof("pageToken") - 1U));
    if (!wanted) continue;
    size_t slot = 0U;
    while (slot < out->count && !femu_slice_eq(out->keys[slot], key)) slot++;
    uint32_t action = femu_saml_query_slot(patch, slot, out->count, sizeof(out->keys) / sizeof(out->keys[0]));
    if (action == FEMU_SAML_QUERY_REJECT) return false;
    if (action == FEMU_SAML_QUERY_APPEND) out->keys[out->count++] = key;
    if (!femu_rtdb_percent_decode(value.ptr, value.len, true, arena, &out->vals[slot])) return false;
  }
  return true;
}

static bool saml_patch(saml_config_t *config, const femu_json_val_t *body, femu_slice_t mask) {
  static const char *const fields[SAML_FIELD_COUNT] = {
      "displayName", "enabled", "idpConfig", "idpConfig.idpEntityId", "idpConfig.ssoUrl", "idpConfig.idpCertificates",
      "idpConfig.signRequest", "spConfig", "spConfig.spEntityId", "spConfig.callbackUri", "name",
  };
  uint8_t seen[SAML_FIELD_COUNT] = {0U};
  for (size_t start = 0U; mask.len > 0U && start <= mask.len;) {
    size_t width, next;
    bool more = femu_idp_mask_part(mask.ptr, mask.len, start, &width, &next);
    femu_slice_t member = femu_slice_from_bytes(mask.ptr + start, width);
    size_t field = 0U;
    while (field < SAML_FIELD_COUNT && !femu_auth_text_is(member.ptr, member.len, (const uint8_t *)fields[field], strlen(fields[field]))) field++;
    if (!femu_saml_mark(seen, SAML_FIELD_COUNT, field) || !saml_apply_field(config, body, (saml_field_t)field)) return false;
    if (!more) break;
    start = next;
  }
  return saml_config_valid(config);
}

static void saml_put_string(femu_sbuf_t *b, const char *prefix, femu_slice_t value) {
  (void)femu_sbuf_puts(b, prefix);
  (void)femu_sbuf_put_json_str(b, value);
}

static bool saml_write_config(bool emulator, const saml_config_t *config, uint64_t sequence, femu_arena_t *arena, femu_slice_t *out) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 256U);
  uint8_t stamp[8];
  femu_tx_pack_u64_be(stamp, sequence);
  (void)femu_sbuf_put(&b, stamp, sizeof(stamp));
  saml_put_string(&b, "{\"idpConfig\":{\"idpEntityId\":", config->idp_entity);
  saml_put_string(&b, ",\"ssoUrl\":", config->sso_url);
  (void)femu_sbuf_puts(&b, ",\"idpCertificates\":[");
  for (size_t i = 0U; i < config->certificates->u.array_val.count; i++) {
    if (i > 0U) (void)femu_sbuf_put_byte(&b, ',');
    const femu_json_val_t *text = femu_json_object_get(&config->certificates->u.array_val.items[i], femu_slice_from_cstr("x509Certificate"));
    saml_put_string(&b, "{\"x509Certificate\":", text->u.str_val);
    (void)femu_sbuf_put_byte(&b, '}');
  }
  (void)femu_sbuf_put_byte(&b, ']');
  uint32_t sign = femu_idp_render_flag(config->sign_request, emulator);
  if (sign == FEMU_IDP_TRUE) (void)femu_sbuf_puts(&b, ",\"signRequest\":true");
  else if (sign == FEMU_IDP_FALSE) (void)femu_sbuf_puts(&b, ",\"signRequest\":false");
  saml_put_string(&b, "},\"spConfig\":{\"spEntityId\":", config->sp_entity);
  saml_put_string(&b, ",\"callbackUri\":", config->callback_uri);
  (void)femu_sbuf_put_byte(&b, '}');
  if (config->display_name.ptr != NULL) saml_put_string(&b, ",\"displayName\":", config->display_name);
  uint32_t enabled = femu_idp_render_flag(config->enabled, emulator);
  if (enabled == FEMU_IDP_TRUE) (void)femu_sbuf_puts(&b, ",\"enabled\":true");
  else if (enabled == FEMU_IDP_FALSE) (void)femu_sbuf_puts(&b, ",\"enabled\":false");
  (void)femu_sbuf_put_byte(&b, '}');
  return femu_sbuf_finish_arena(&b, out);
}

static bool saml_read_row(femu_slice_t id, femu_slice_t stored, saml_row_t *out) {
  size_t start, bytes;
  if (!femu_auth_saml_row_ok(stored.ptr, stored.len) || !femu_idp_document_range(stored.len, true, &start, &bytes)) return false;
  *out = (saml_row_t){id, femu_slice_from_bytes(stored.ptr + start, bytes), femu_tx_unpack_u64_be(stored.ptr)};
  return true;
}

bool auth_saml_config_get_enabled(const femu_services_t *svc, femu_slice_t id, femu_arena_t *arena,
                                  bool *found, bool *enabled, femu_json_val_t *out_doc) {
  *found = false;
  *enabled = false;
  if (!femu_auth_prefixed_id_ok(id.ptr, id.len, (const uint8_t *)"saml.", 5U, SAML_ID_BYTES)) return true;
  uint8_t key[sizeof(kSamlPrefix) - 1U + SAML_ID_BYTES];
  femu_slice_t stored;
  femu_auth_key_text((const uint8_t *)kSamlPrefix, SAML_KEY_PREFIX_BYTES, id.ptr, id.len, key, sizeof(key));
  if (!femu_btree_get(&svc->auth_store, femu_slice_from_bytes(key, SAML_KEY_PREFIX_BYTES + id.len), &stored)) return true;
  saml_row_t row;
  femu_json_val_t document;
  if (!saml_read_row(id, stored, &row) || femu_json_parse(row.document, arena, &document) != FEMU_JSON_OK ||
      document.kind != FEMU_JSON_OBJECT || !saml_bool(femu_json_object_get(&document, femu_slice_from_cstr("enabled")), false, enabled)) return false;
  if (out_doc) *out_doc = document;
  *found = true;
  return true;
}

static void saml_put_row(const femu_services_t *svc, femu_sbuf_t *b, femu_slice_t project, const saml_row_t *row) {
  (void)femu_sbuf_put_byte(b, '{');
  auth_idp_put_name(svc, b, project, AUTH_IDP_SAML, row->id);
  (void)femu_sbuf_put_byte(b, ',');
  (void)femu_sbuf_put(b, row->document.ptr + 1U, row->document.len - 1U);
}

typedef struct {
  saml_row_t *items;
  size_t count;
  size_t capacity;
  bool invalid;
} saml_list_t;

static bool saml_collect(femu_slice_t key, femu_slice_t value, void *ctx) {
  saml_list_t *list = ctx;
  const size_t prefix = sizeof(kSamlPrefix) - 1U;
  size_t bytes = femu_saml_collect_bytes(key.len, prefix, list->count, list->capacity);
  if (bytes == 0U || !saml_read_row(femu_slice_from_bytes(key.ptr + prefix, bytes), value, &list->items[list->count])) {
    list->invalid = true;
    return false;
  }
  list->count++;
  return true;
}

static int saml_compare_sequence(const void *left, const void *right) {
  uint64_t a = ((const saml_row_t *)left)->sequence;
  uint64_t b = ((const saml_row_t *)right)->sequence;
  return femu_auth_serial_order(a, b);
}

static bool saml_list(const femu_services_t *svc, femu_slice_t project, const femu_qparams_t *qp, femu_arena_t *arena,
                      uint16_t *out_status, const char **out_reason, const char **out_content_type, femu_slice_t *out_body) {
  size_t count = femu_btree_range_scan(&svc->auth_store, kSamlStart, kSamlStop, false, 0U, SAML_MAX_CONFIGS + 1U, NULL, NULL);
  if (count > SAML_MAX_CONFIGS) return auth_reply_oom(arena, AUTH_OUT);
  saml_list_t list = {.capacity = count};
  if (count > 0U) {
    list.items = femu_arena_calloc(arena, count, sizeof(*list.items));
    if (list.items == NULL) return auth_reply_oom(arena, AUTH_OUT);
    (void)femu_btree_range_scan(&svc->auth_store, kSamlStart, kSamlStop, false, 0U, count, saml_collect, &list);
    if (list.invalid || list.count != count) return auth_reply_oom(arena, AUTH_OUT);
    qsort(list.items, count, sizeof(*list.items), saml_compare_sequence);
  }
  size_t start = 0U;
  femu_slice_t token;
  if (femu_svc_get_qparam(qp, "pageToken", &token)) {
    while (start < count && !femu_slice_eq(list.items[start].id, token)) start++;
    start = femu_idp_page_start(start, count);
    if (start == 0U) {
      *out_body = femu_slice_from_cstr("{\"error\":\"INVALID_ARGUMENT\"}");
      return femu_auth_management_bad_request(out_status, out_reason, out_content_type);
    }
  }
  size_t page = auth_idp_page_size(qp), shown;
  uint32_t window = femu_idp_window(count, start, page, svc->profile.kind == FEMU_PROFILE_EMULATOR, &shown);
  if (window == FEMU_IDP_PAGE_OMIT) {
    *out_body = femu_slice_from_cstr("{}");
    return femu_auth_management_ok(out_status, out_reason, out_content_type);
  }
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 256U);
  (void)femu_sbuf_puts(&b, "{\"inboundSamlConfigs\":[");
  for (size_t i = 0U; i < shown; i++) {
    if (i > 0U) (void)femu_sbuf_put_byte(&b, ',');
    saml_put_row(svc, &b, project, &list.items[start + i]);
  }
  (void)femu_sbuf_put_byte(&b, ']');
  size_t cursor;
  if (femu_idp_page_cursor(count, start, shown, &cursor)) saml_put_string(&b, ",\"nextPageToken\":", list.items[cursor].id);
  (void)femu_sbuf_put_byte(&b, '}');
  if (!femu_sbuf_finish_arena(&b, out_body)) return auth_reply_oom(arena, AUTH_OUT);
  return femu_auth_management_ok(out_status, out_reason, out_content_type);
}

static bool saml_response(const femu_services_t *svc, femu_slice_t project, const saml_row_t *row, femu_arena_t *arena,
                          femu_slice_t *out) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 256U);
  saml_put_row(svc, &b, project, row);
  return femu_sbuf_finish_arena(&b, out);
}

bool auth_saml_config_handle(femu_services_t *svc, const femu_http1_req_t *req, femu_slice_t project, bool has_id,
                             femu_slice_t id, femu_arena_t *arena, uint16_t *out_status,
                             const char **out_reason, const char **out_content_type, femu_slice_t *out_body) {
  const char *invalid = "INVALID_ARGUMENT";
  const femu_slice_t absent = femu_slice_from_bytes(NULL, 0U);
  bool get = femu_auth_text_is(req->method.ptr, req->method.len, (const uint8_t *)"GET", sizeof("GET") - 1U);
  if (!has_id) {
    femu_qparams_t params;
    if (!saml_query_params(req->query_raw, false, arena, &params)) return auth_reply_oom(arena, AUTH_OUT);
    if (get) return saml_list(svc, project, &params, arena, AUTH_OUT);
    (void)femu_svc_get_qparam(&params, "inboundSamlConfigId", &id);
  }
  if (!femu_auth_prefixed_id_ok(id.ptr, id.len, (const uint8_t *)"saml.", 5U, SAML_ID_BYTES)) return auth_idp_reply_error(svc, arena, 400U, invalid, AUTH_OUT);

  uint8_t key_buf[sizeof(kSamlPrefix) - 1U + SAML_ID_BYTES];
  femu_auth_key_text((const uint8_t *)kSamlPrefix, SAML_KEY_PREFIX_BYTES, id.ptr, id.len, key_buf, sizeof(key_buf));
  femu_slice_t key = femu_slice_from_bytes(key_buf, SAML_KEY_PREFIX_BYTES + id.len);
  femu_slice_t current;
  bool found = femu_btree_get(&svc->auth_store, key, &current);
  bool deleting = femu_auth_text_is(req->method.ptr, req->method.len, (const uint8_t *)"DELETE", sizeof("DELETE") - 1U);
  uint32_t operation = femu_saml_operation(has_id, get, deleting, found);
  if (operation == FEMU_SAML_MISSING) return auth_idp_reply_error(svc, arena, 404U, "CONFIGURATION_NOT_FOUND", AUTH_OUT);
  if (operation == FEMU_SAML_REMOVE) {
    if (!saml_commit(&svc->auth_store, key, absent, false, 0U)) return auth_reply_oom(arena, AUTH_OUT);
    *out_body = femu_slice_from_cstr("{}");
    return femu_auth_management_ok(out_status, out_reason, out_content_type);
  }

  /* Only updates reuse the sequence, and they require a successful lookup above. */
  saml_row_t row = {0};
  if (found && !saml_read_row(id, current, &row)) return auth_reply_oom(arena, AUTH_OUT);
  if (operation == FEMU_SAML_FETCH) {
    if (!saml_response(svc, project, &row, arena, out_body)) return auth_reply_oom(arena, AUTH_OUT);
    return femu_auth_management_ok(out_status, out_reason, out_content_type);
  }

  femu_json_val_t body;
  femu_json_err_t parse = femu_json_parse(req->body, arena, &body);
  uint32_t result = femu_saml_parse_result(parse == FEMU_JSON_ERR_OOM, parse == FEMU_JSON_OK,
                                           parse == FEMU_JSON_OK && body.kind == FEMU_JSON_OBJECT);
  if (result == FEMU_SAML_PARSE_OOM) return auth_reply_oom(arena, AUTH_OUT);
  if (result == FEMU_SAML_PARSE_INVALID) {
    return auth_idp_reply_error(svc, arena, 400U, invalid, AUTH_OUT);
  }
  saml_config_t config;
  uint64_t sequence;
  bool creating = operation == FEMU_SAML_CREATE;
  if (creating) {
    bool valid = saml_read_config(&body, &config);
    size_t count = valid && !found ? femu_btree_range_scan(&svc->auth_store, kSamlStart, kSamlStop, false, 0U, SAML_MAX_CONFIGS, NULL, NULL) : 0U;
    uint32_t issue = femu_saml_create_check(valid, found, count, SAML_MAX_CONFIGS);
    if (issue == FEMU_SAML_CREATE_INVALID) return auth_idp_reply_error(svc, arena, 400U, invalid, AUTH_OUT);
    if (issue == FEMU_SAML_CREATE_DUPLICATE) return auth_idp_reply_error(svc, arena, 409U, "ALREADY_EXISTS", AUTH_OUT);
    if (issue == FEMU_SAML_CREATE_LIMIT) {
      return auth_idp_reply_error(svc, arena, 400U, "QUOTA_EXCEEDED : too many provider configurations", AUTH_OUT);
    }
    uint64_t previous = 0U;
    femu_slice_t stamp;
    if (femu_btree_get(&svc->auth_store, femu_slice_from_cstr(kSamlSequence), &stamp)) {
      if (stamp.len != 8U) return auth_reply_oom(arena, AUTH_OUT);
      previous = femu_tx_unpack_u64_be(stamp.ptr);
    }
    if (!femu_checked_add_u64(previous, 1U, UINT64_MAX, &sequence)) return auth_reply_oom(arena, AUTH_OUT);
  } else {
    femu_json_val_t doc;
    if (femu_json_parse(row.document, arena, &doc) != FEMU_JSON_OK || !saml_read_config(&doc, &config)) {
      return auth_reply_oom(arena, AUTH_OUT);
    }
    femu_qparams_t params;
    femu_slice_t mask = absent;
    if (!saml_query_params(req->query_raw, true, arena, &params)) {
      if (arena->allocation_failed) return auth_reply_oom(arena, AUTH_OUT);
      return auth_idp_reply_error(svc, arena, 400U, invalid, AUTH_OUT);
    }
    (void)femu_svc_get_qparam(&params, "updateMask", &mask);
    if (!saml_patch(&config, &body, mask)) return auth_idp_reply_error(svc, arena, 400U, invalid, AUTH_OUT);
    sequence = row.sequence;
  }
  femu_slice_t next;
  if (!saml_write_config(svc->profile.kind == FEMU_PROFILE_EMULATOR, &config, sequence, arena, &next) || !saml_read_row(id, next, &row) ||
      !saml_response(svc, project, &row, arena, out_body) || !saml_commit(&svc->auth_store, key, next, creating, sequence)) {
    return auth_reply_oom(arena, AUTH_OUT);
  }
  return femu_auth_management_ok(out_status, out_reason, out_content_type);
}
#endif
