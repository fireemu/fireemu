#include "femu_auth_internal.h"
#include "femu_auth_provider_seeds.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* OIDC provider configurations of Identity Platform (Admin v2); the route also hands the
 * `defaultSupportedIdpConfigs` collection to `femu_auth_default_idps.c` (reference
 * identity_toolkit.rs `provider_config_management` 7783-7960, `strict_oidc_create_refusal` 8040-8110,
 * `valid_provider_id` 8288, `parse_oidc` 8359, `patch_oidc` 8527, `oidc_json` 8692, and production's reading of the
 * answers, `management_answer` 3277-3380):
 *
 *   POST   v2/projects/{p}[/tenants/{t}]/oauthIdpConfigs?oauthIdpConfigId={id}   create
 *   GET    v2/projects/{p}[/tenants/{t}]/oauthIdpConfigs[?pageSize&pageToken]    list, in creation order
 *   GET    v2/projects/{p}[/tenants/{t}]/oauthIdpConfigs/{id}                     read
 *   PATCH  v2/projects/{p}[/tenants/{t}]/oauthIdpConfigs/{id}?updateMask=...      update the masked members
 *   DELETE v2/projects/{p}[/tenants/{t}]/oauthIdpConfigs/{id}                     delete
 *
 * A tenant's path runs in the tenant's store (`auth_tenant_enter` installs it), so each scope sees only its own.
 * A configuration is the store's key `oidc/<id>`, whose value is `<20-digit creation number> <document>`; `oidcseq`
 * numbers them. Only the owner's credential reaches them. This build adds bounds the reference does
 * not have: at most AUTH_IDP_MAX_CONFIGS per scope, members of at most AUTH_IDP_MAX_TEXT bytes, and no control
 * character in any member. */

#define AUTH_IDP_MAX_CONFIGS 1000U
#define AUTH_IDP_ID_MAX 128U
#define AUTH_IDP_PAGE_DEFAULT 20U
#define AUTH_IDP_PAGE_MAX 1000U

static const char kKeyPrefix[] = "oidc/";
static const char kKeyEnd[] = "oidc0";
static const char kSeqKey[] = "oidcseq";

static const char kInvalidConfigId[] =
    "INVALID_CONFIG_ID : Oauth_idp_config_id must start with 'oidc.' and can only have alphanumeric characters, hyphens, "
    "underscores or periods. The part after 'oidc.' must also start with a lowercase letter, end with an alphanumeric "
    "character, and have at least 2 characters.";

typedef struct {
  femu_slice_t id;
  bool has_display_name;
  femu_slice_t display_name;
  bool enabled;
  femu_slice_t client_id;
  femu_slice_t issuer;
  bool has_client_secret;
  femu_slice_t client_secret;
  bool id_token;
  bool code;
  bool token;
} idp_oidc_t;


/* `{"error":{"code":<c>,"message":<m>,"status":<s>}}`: production's v2 refusal (`v2_error` 4330). */
bool auth_idp_reply_v2(femu_arena_t *arena,
                       uint16_t code,
                       const char *message,
                       uint16_t *out_status,
                       const char **out_reason,
                       const char **out_content_type,
                       femu_slice_t *out_body) {
  const char *status = code == 404U ? "NOT_FOUND" : code == 409U ? "ALREADY_EXISTS" : "INVALID_ARGUMENT";
  const char *reason = code == 404U ? "Not Found" : code == 409U ? "Conflict" : "Bad Request";
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 128U + strlen(message));
  char head[48];
  int n = snprintf(head, sizeof(head), "{\"error\":{\"code\":%u,\"message\":", (unsigned)code);
  (void)femu_sbuf_put(&b, head, (size_t)n);
  (void)femu_sbuf_put_json_str(&b, femu_slice_from_cstr(message));
  (void)femu_sbuf_puts(&b, ",\"status\":\"");
  (void)femu_sbuf_puts(&b, status);
  (void)femu_sbuf_puts(&b, "\"}}");
  if (!femu_sbuf_finish_arena(&b, out_body)) return auth_reply_oom(arena, AUTH_OUT);
  *out_status = code;
  *out_reason = reason;
  *out_content_type = "application/json";
  return true;
}

bool auth_idp_reply_error(const femu_services_t *svc, femu_arena_t *arena,
                       uint16_t code,
                       const char *message,
                       uint16_t *out_status,
                       const char **out_reason,
                       const char **out_content_type,
                       femu_slice_t *out_body) {
  if (svc->profile.kind != FEMU_PROFILE_EMULATOR) return auth_idp_reply_v2(arena, code, message, AUTH_OUT);
  const char *reason = code == 404U ? "Not Found" : code == 409U ? "Conflict" : "Bad Request";
  return auth_reply_identity_error(arena, code, reason, code == 404U ? "NOT_FOUND" : message, AUTH_OUT);
}

static bool idp_reply_invalid(const femu_services_t *svc, femu_arena_t *arena,
                              uint16_t *out_status,
                              const char **out_reason,
                              const char **out_content_type,
                              femu_slice_t *out_body) {
  return auth_idp_reply_error(svc, arena, 400U, "INVALID_ARGUMENT", AUTH_OUT);
}

/* The route's parts: the collection, the project, the configuration's ID when the path names one. The `admin/`
 * prefix of the Admin SDK's paths is the same route (`admin_path` of the reference). */
static bool idp_route(const femu_rest_path_t *rp,
                      auth_idp_collection_t *out_collection,
                      femu_slice_t *out_project,
                      femu_slice_t *out_id,
                      bool *out_has_id,
                      bool *out_raw_tenant) {
  const femu_slice_t *s = rp->segments;
  size_t n = rp->segment_count;
  if (rp->custom_method.len > 0U) return false;
  size_t a = n > 0U && femu_auth_text_is(s[0].ptr, s[0].len, (const uint8_t *)"identitytoolkit.googleapis.com", sizeof("identitytoolkit.googleapis.com") - 1U) ? 1U : 0U;
  if (a < n && femu_auth_text_is(s[a].ptr, s[a].len, (const uint8_t *)"admin", sizeof("admin") - 1U)) a++;
  size_t k = a + 3U;
  /* A tenant owner reaches the normalized path. The full SAML path also reaches the owner refusal. */
  *out_raw_tenant = n >= a + 6U && femu_auth_text_is(s[k].ptr, s[k].len, (const uint8_t *)"tenants", sizeof("tenants") - 1U) && femu_auth_text_is((s[k + 2U]).ptr, (s[k + 2U]).len, (const uint8_t *)"inboundSamlConfigs", sizeof("inboundSamlConfigs") - 1U);
  if (*out_raw_tenant) k += 2U;
  if (n != k + 1U && n != k + 2U) return false;
  if (!femu_auth_text_is(s[a].ptr, s[a].len, (const uint8_t *)"v2", sizeof("v2") - 1U) || !femu_auth_text_is((s[a + 1U]).ptr, (s[a + 1U]).len, (const uint8_t *)"projects", sizeof("projects") - 1U) || s[a + 2U].len == 0U) return false;
  if (femu_auth_text_is(s[k].ptr, s[k].len, (const uint8_t *)"oauthIdpConfigs", sizeof("oauthIdpConfigs") - 1U)) {
    *out_collection = AUTH_IDP_OIDC;
  } else if (femu_auth_text_is(s[k].ptr, s[k].len, (const uint8_t *)"defaultSupportedIdpConfigs", sizeof("defaultSupportedIdpConfigs") - 1U)) {
    *out_collection = AUTH_IDP_DEFAULT;
  } else if (femu_auth_text_is(s[k].ptr, s[k].len, (const uint8_t *)"inboundSamlConfigs", sizeof("inboundSamlConfigs") - 1U)) {
    *out_collection = AUTH_IDP_SAML;
  } else {
    return false;
  }
  *out_project = s[a + 2U];
  *out_has_id = n == k + 2U;
  *out_id = *out_has_id ? s[k + 1U] : femu_slice_from_bytes(NULL, 0U);
  return true;
}


/* `valid_url` (8372-8381): `http` or `https`, `://`, and a host part with no white space or control character. */
bool auth_idp_valid_url(femu_slice_t url, bool https_only) {
  static const char kHttp[] = "http://";
  static const char kHttps[] = "https://";
  size_t skip = 0U;
  if (url.len >= sizeof(kHttps) - 1U && memcmp(url.ptr, kHttps, sizeof(kHttps) - 1U) == 0) {
    skip = sizeof(kHttps) - 1U;
  } else if (!https_only && url.len >= sizeof(kHttp) - 1U && memcmp(url.ptr, kHttp, sizeof(kHttp) - 1U) == 0) {
    skip = sizeof(kHttp) - 1U;
  } else {
    return false;
  }
  if (url.len == skip) return false;
  for (size_t i = skip; i < url.len; i++) {
    uint8_t c = url.ptr[i];
    if (c <= 0x20U || c == 0x7FU) return false;
  }
  return true;
}


/* `optional_string` (8309-8315): absent or null is none; a string is kept; anything else is refused. */
static bool idp_optional_string(const femu_json_val_t *body, const char *name, bool *out_has, femu_slice_t *out) {
  const femu_json_val_t *v = femu_json_object_get(body, femu_slice_from_cstr(name));
  *out_has = false;
  *out = femu_slice_from_bytes(NULL, 0U);
  if (v == NULL || v->kind == FEMU_JSON_NULL) return true;
  if (v->kind != FEMU_JSON_STRING || !femu_auth_plain_text_ok(v->u.str_val.ptr, v->u.str_val.len, AUTH_IDP_MAX_TEXT)) return false;
  *out_has = true;
  *out = v->u.str_val;
  return true;
}

/* `required_string` (8301-8307): a string that is not empty. */
static bool idp_required_string(const femu_json_val_t *body, const char *name, femu_slice_t *out) {
  const femu_json_val_t *v = femu_json_object_get(body, femu_slice_from_cstr(name));
  if (v == NULL || v->kind != FEMU_JSON_STRING || v->u.str_val.len == 0U || !femu_auth_plain_text_ok(v->u.str_val.ptr, v->u.str_val.len, AUTH_IDP_MAX_TEXT)) return false;
  *out = v->u.str_val;
  return true;
}

/* `optional_bool` (8317-8323). */
static bool idp_optional_bool(const femu_json_val_t *body, const char *name, bool def, bool *out) {
  const femu_json_val_t *v = femu_json_object_get(body, femu_slice_from_cstr(name));
  if (v == NULL) {
    *out = def;
    return true;
  }
  if (v->kind != FEMU_JSON_BOOL) return false;
  *out = v->u.bool_val;
  return true;
}

/* `parse_response_type` (8325-8347): absent is the ID-token flow; an object's members are booleans, absent false. */
static bool idp_parse_response_type(const femu_json_val_t *v, idp_oidc_t *c) {
  if (v == NULL) {
    c->id_token = true;
    c->code = false;
    c->token = false;
    return true;
  }
  if (v->kind != FEMU_JSON_OBJECT) return false;
  bool *fields[3] = {&c->id_token, &c->code, &c->token};
  static const char *const kNames[3] = {"idToken", "code", "token"};
  for (size_t i = 0U; i < 3U; i++) {
    if (!idp_optional_bool(v, kNames[i], false, fields[i])) return false;
  }
  return true;
}

/* `validate_response_type` (8349-8357) and `validate_oidc` (8383-8390). */
static bool idp_valid_config(const idp_oidc_t *c) {
  if (c->token || (!c->id_token && !c->code) || (c->id_token && c->code)) return false;
  if (!auth_idp_valid_url(c->issuer, false)) return false;
  return !(c->code && (!c->has_client_secret || c->client_secret.len == 0U));
}

/* The stored document (every member, the false ones included). */
static bool idp_write_stored(const idp_oidc_t *c, uint64_t seq, femu_arena_t *arena, femu_slice_t *out) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 256U + c->client_id.len + c->issuer.len + c->display_name.len + c->client_secret.len);
  char head[32];
  int n = snprintf(head, sizeof(head), "%020" PRIu64 " ", seq);
  (void)femu_sbuf_put(&b, head, (size_t)n);
  (void)femu_sbuf_puts(&b, c->enabled ? "{\"enabled\":true,\"clientId\":" : "{\"enabled\":false,\"clientId\":");
  (void)femu_sbuf_put_json_str(&b, c->client_id);
  (void)femu_sbuf_puts(&b, ",\"issuer\":");
  (void)femu_sbuf_put_json_str(&b, c->issuer);
  (void)femu_sbuf_puts(&b, c->id_token ? ",\"idToken\":true" : ",\"idToken\":false");
  (void)femu_sbuf_puts(&b, c->code ? ",\"code\":true" : ",\"code\":false");
  (void)femu_sbuf_puts(&b, c->token ? ",\"token\":true" : ",\"token\":false");
  if (c->has_display_name) {
    (void)femu_sbuf_puts(&b, ",\"displayName\":");
    (void)femu_sbuf_put_json_str(&b, c->display_name);
  }
  if (c->has_client_secret) {
    (void)femu_sbuf_puts(&b, ",\"clientSecret\":");
    (void)femu_sbuf_put_json_str(&b, c->client_secret);
  }
  (void)femu_sbuf_put_byte(&b, '}');
  return femu_sbuf_finish_arena(&b, out);
}

/* Reads a stored value back; `false` when it is not one this file wrote. */
static bool idp_read_stored(femu_slice_t id, femu_slice_t value, femu_arena_t *arena, uint64_t *out_seq, idp_oidc_t *out) {
  memset(out, 0, sizeof(*out));
  if (value.len < 22U || value.ptr[20] != (uint8_t)' ') return false;
  uint64_t seq = 0U;
  for (size_t i = 0U; i < 20U; i++) {
    if (value.ptr[i] < '0' || value.ptr[i] > '9') return false;
    seq = seq * 10U + (uint64_t)(value.ptr[i] - '0');
  }
  femu_json_val_t doc;
  if (femu_json_parse(femu_slice_from_bytes(value.ptr + 21U, value.len - 21U), arena, &doc) != FEMU_JSON_OK ||
      doc.kind != FEMU_JSON_OBJECT) {
    return false;
  }
  out->id = id;
  bool ok = idp_optional_bool(&doc, "enabled", false, &out->enabled) && idp_required_string(&doc, "clientId", &out->client_id) &&
            idp_required_string(&doc, "issuer", &out->issuer) && idp_optional_bool(&doc, "idToken", false, &out->id_token) &&
            idp_optional_bool(&doc, "code", false, &out->code) && idp_optional_bool(&doc, "token", false, &out->token) &&
            idp_optional_string(&doc, "displayName", &out->has_display_name, &out->display_name) &&
            idp_optional_string(&doc, "clientSecret", &out->has_client_secret, &out->client_secret);
  *out_seq = seq;
  return ok;
}

static femu_slice_t idp_key(femu_arena_t *arena, femu_slice_t id) {
  size_t p = sizeof(kKeyPrefix) - 1U;
  uint8_t *k = (uint8_t *)femu_arena_alloc(arena, p + id.len);
  if (k == NULL) return femu_slice_from_bytes(NULL, 0U);
  memcpy(k, kKeyPrefix, p);
  if (id.len > 0U) memcpy(k + p, id.ptr, id.len);
  return femu_slice_from_bytes(k, p + id.len);
}

/* The configuration's resource name: `projects/{number or ID}/[tenants/{t}/]<collection>/{id}` (the project by
 * number where `daemon.authProjectNumbers` gives one, as `management_answer` renames it). */
void auth_idp_put_name(const femu_services_t *svc, femu_sbuf_t *b, femu_slice_t project, auth_idp_collection_t collection, femu_slice_t id) {
  char number[24];
  femu_slice_t shown = project;
  for (size_t i = 0U; svc->profile.kind == FEMU_PROFILE_STRICT && i < svc->profile.auth_project_number_count; i++) {
    if (!femu_slice_eq(svc->profile.auth_project_numbers[i].project, project)) continue;
    int n = snprintf(number, sizeof(number), "%" PRIu64, svc->profile.auth_project_numbers[i].number);
    shown = femu_slice_from_bytes((const uint8_t *)number, (size_t)n);
    break;
  }
  femu_slice_t tenant = collection == AUTH_IDP_SAML ? auth_tenant_saml_path_id() : auth_tenant_current();
  /* The parts are checked names (the project of the path, a tenant ID, a configuration ID): no escaping is
   * needed, but the whole is still written as one JSON string. */
  uint8_t text[512];
  size_t n = 0U;
  const char *collection_path = collection == AUTH_IDP_OIDC ? "/oauthIdpConfigs/"
                              : collection == AUTH_IDP_SAML ? "/inboundSamlConfigs/" : "/defaultSupportedIdpConfigs/";
  const femu_slice_t parts[6] = {femu_slice_from_cstr("projects/"), shown,
                                 femu_slice_from_cstr(tenant.len > 0U ? "/tenants/" : ""), tenant,
                                 femu_slice_from_cstr(collection_path), id};
  for (size_t i = 0U; i < 6U; i++) {
    size_t take = parts[i].len <= sizeof(text) - n ? parts[i].len : sizeof(text) - n;
    if (take > 0U) memcpy(text + n, parts[i].ptr, take);
    n += take;
  }
  (void)femu_sbuf_puts(b, "\"name\":");
  (void)femu_sbuf_put_json_str(b, femu_slice_from_bytes(text, n));
}

/* Strict omits false flags. Emulator returns every boolean in `oidc_json`. */
static void idp_put_config(const femu_services_t *svc, femu_sbuf_t *b, femu_slice_t project, const idp_oidc_t *c) {
  (void)femu_sbuf_put_byte(b, '{');
  auth_idp_put_name(svc, b, project, AUTH_IDP_OIDC, c->id);
  bool emulator = svc->profile.kind == FEMU_PROFILE_EMULATOR;
  if (c->enabled || emulator) (void)femu_sbuf_puts(b, c->enabled ? ",\"enabled\":true" : ",\"enabled\":false");
  (void)femu_sbuf_puts(b, ",\"clientId\":");
  (void)femu_sbuf_put_json_str(b, c->client_id);
  (void)femu_sbuf_puts(b, ",\"issuer\":");
  (void)femu_sbuf_put_json_str(b, c->issuer);
  (void)femu_sbuf_puts(b, ",\"responseType\":{");
  if (c->id_token || emulator) (void)femu_sbuf_puts(b, c->id_token ? "\"idToken\":true" : "\"idToken\":false");
  if (c->code || emulator) {
    if (c->id_token || emulator) (void)femu_sbuf_put_byte(b, ',');
    (void)femu_sbuf_puts(b, c->code ? "\"code\":true" : "\"code\":false");
  }
  if (c->token || emulator) {
    if (c->id_token || c->code || emulator) (void)femu_sbuf_put_byte(b, ',');
    (void)femu_sbuf_puts(b, c->token ? "\"token\":true" : "\"token\":false");
  }
  (void)femu_sbuf_put_byte(b, '}');
  if (c->has_display_name) {
    (void)femu_sbuf_puts(b, ",\"displayName\":");
    (void)femu_sbuf_put_json_str(b, c->display_name);
  }
  if (c->has_client_secret) {
    (void)femu_sbuf_puts(b, ",\"clientSecret\":");
    (void)femu_sbuf_put_json_str(b, c->client_secret);
  }
  (void)femu_sbuf_put_byte(b, '}');
}

static bool idp_reply_config(const femu_services_t *svc,
                             femu_slice_t project,
                             const idp_oidc_t *c,
                             femu_arena_t *arena,
                             uint16_t *out_status,
                             const char **out_reason,
                             const char **out_content_type,
                             femu_slice_t *out_body) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 512U);
  idp_put_config(svc, &b, project, c);
  if (!femu_sbuf_finish_arena(&b, out_body)) return auth_reply_oom(arena, AUTH_OUT);
  *out_status = 200U;
  *out_reason = "OK";
  *out_content_type = "application/json";
  return true;
}

/* Every configuration of the running scope, in creation order. */
typedef struct {
  femu_arena_t *arena;
  idp_oidc_t *items;
  uint64_t *seqs;
  size_t count;
  size_t cap;
  bool failed;
} idp_list_t;

static bool idp_list_cb(femu_slice_t key, femu_slice_t val, void *ctx) {
  idp_list_t *l = (idp_list_t *)ctx;
  if (l->count == l->cap) {
    size_t cap = l->cap == 0U ? 16U : l->cap * 2U;
    idp_oidc_t *items = (idp_oidc_t *)femu_arena_alloc(l->arena, cap * sizeof(idp_oidc_t));
    uint64_t *seqs = (uint64_t *)femu_arena_alloc(l->arena, cap * sizeof(uint64_t));
    if (items == NULL || seqs == NULL) {
      l->failed = true;
      return false;
    }
    if (l->count > 0U) {
      memcpy(items, l->items, l->count * sizeof(idp_oidc_t));
      memcpy(seqs, l->seqs, l->count * sizeof(uint64_t));
    }
    l->items = items;
    l->seqs = seqs;
    l->cap = cap;
  }
  size_t p = sizeof(kKeyPrefix) - 1U;
  femu_slice_t id = femu_svc_arena_dup(l->arena, femu_slice_from_bytes(key.ptr + p, key.len - p));
  femu_slice_t copy = femu_svc_arena_dup(l->arena, val);
  if (id.ptr == NULL || copy.ptr == NULL) {
    l->failed = true;
    return false;
  }
  /* A value this file did not write is skipped, never shown. */
  if (idp_read_stored(id, copy, l->arena, &l->seqs[l->count], &l->items[l->count])) l->count++;
  return true;
}

static bool idp_list_all(const femu_services_t *svc, femu_arena_t *arena, idp_list_t *out) {
  memset(out, 0, sizeof(*out));
  out->arena = arena;
  femu_range_bound_t from = {FEMU_BOUND_INCLUDED, femu_slice_from_cstr(kKeyPrefix)};
  femu_range_bound_t to = {FEMU_BOUND_EXCLUDED, femu_slice_from_cstr(kKeyEnd)};
  (void)femu_btree_range_scan(&svc->auth_store, from, to, false, 0U, 0U, idp_list_cb, out);
  if (out->failed) return false;
  /* Insertion sort by creation number: the scope holds at most AUTH_IDP_MAX_CONFIGS. */
  for (size_t i = 1U; i < out->count; i++) {
    for (size_t j = i; j > 0U && out->seqs[j - 1U] > out->seqs[j]; j--) {
      uint64_t s = out->seqs[j];
      out->seqs[j] = out->seqs[j - 1U];
      out->seqs[j - 1U] = s;
      idp_oidc_t c = out->items[j];
      out->items[j] = out->items[j - 1U];
      out->items[j - 1U] = c;
    }
  }
  return true;
}

/* `pageSize` as the reference reads it (`paged_provider_list`). */
size_t auth_idp_page_size(const femu_qparams_t *qp) {
  femu_slice_t v;
  if (!femu_svc_get_qparam(qp, "pageSize", &v) || v.len == 0U || v.len > 19U) return AUTH_IDP_PAGE_DEFAULT;
  uint64_t n = 0U;
  for (size_t i = 0U; i < v.len; i++) {
    if (v.ptr[i] < '0' || v.ptr[i] > '9') return AUTH_IDP_PAGE_DEFAULT;
    n = n * 10U + (uint64_t)(v.ptr[i] - '0');
  }
  if (n < 1U) return 1U;
  return n > AUTH_IDP_PAGE_MAX ? AUTH_IDP_PAGE_MAX : (size_t)n;
}

static bool idp_list(const femu_services_t *svc,
                     femu_slice_t project,
                     const femu_qparams_t *qp,
                     femu_arena_t *arena,
                     uint16_t *out_status,
                     const char **out_reason,
                     const char **out_content_type,
                     femu_slice_t *out_body) {
  idp_list_t l;
  if (!idp_list_all(svc, arena, &l)) return auth_reply_oom(arena, AUTH_OUT);
  size_t start = 0U;
  femu_slice_t token;
  if (femu_svc_get_qparam(qp, "pageToken", &token)) {
    size_t at = l.count;
    for (size_t i = 0U; i < l.count; i++) {
      if (femu_slice_eq(l.items[i].id, token)) {
        at = i;
        break;
      }
    }
    if (at == l.count) {
      /* The reference's answer to a token that names no configuration (7878-7884). */
      *out_status = 400U;
      *out_reason = "Bad Request";
      *out_content_type = "application/json";
      *out_body = femu_slice_from_cstr("{\"error\":\"INVALID_ARGUMENT\"}");
      return true;
    }
    start = at + 1U;
  }
  size_t page = auth_idp_page_size(qp);
  size_t remaining = l.count - start;
  size_t shown = remaining > page ? page : remaining;
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 256U + shown * 256U);
  (void)femu_sbuf_put_byte(&b, '{');
  /* An empty list is `{}` (`management_answer`). */
  if (shown > 0U || svc->profile.kind == FEMU_PROFILE_EMULATOR) {
    (void)femu_sbuf_puts(&b, "\"oauthIdpConfigs\":[");
    for (size_t i = 0U; i < shown; i++) {
      if (i > 0U) (void)femu_sbuf_put_byte(&b, ',');
      idp_put_config(svc, &b, project, &l.items[start + i]);
    }
    (void)femu_sbuf_put_byte(&b, ']');
  }
  if (remaining > page) {
    (void)femu_sbuf_puts(&b, ",\"nextPageToken\":");
    (void)femu_sbuf_put_json_str(&b, l.items[start + page - 1U].id);
  }
  (void)femu_sbuf_put_byte(&b, '}');
  if (!femu_sbuf_finish_arena(&b, out_body)) return auth_reply_oom(arena, AUTH_OUT);
  *out_status = 200U;
  *out_reason = "OK";
  *out_content_type = "application/json";
  return true;
}

/* Loads configuration `id` of the running scope; `*out_found` says whether there is one. */
static bool idp_load(const femu_services_t *svc, femu_slice_t id, femu_arena_t *arena, bool *out_found, uint64_t *out_seq, idp_oidc_t *out) {
  *out_found = false;
  femu_slice_t key = idp_key(arena, id);
  if (key.ptr == NULL) return false;
  femu_slice_t raw;
  if (!femu_btree_get(&svc->auth_store, key, &raw)) return true;
  femu_slice_t copy = femu_svc_arena_dup(arena, raw);
  if (copy.ptr == NULL) return false;
  *out_found = idp_read_stored(id, copy, arena, out_seq, out);
  return true;
}

bool auth_oidc_config_get(const femu_services_t *svc, femu_slice_t id, femu_arena_t *arena, bool *out_found,
                          auth_oidc_config_t *out) {
  memset(out, 0, sizeof(*out));
  idp_oidc_t c;
  uint64_t seq = 0U;
  if (!idp_load(svc, id, arena, out_found, &seq, &c)) return false;
  if (*out_found) {
    out->enabled = c.enabled;
    out->client_id = c.client_id;
    out->issuer = c.issuer;
    out->id_token = c.id_token;
    out->code = c.code;
  }
  return true;
}

static bool idp_store(femu_services_t *svc, const idp_oidc_t *c, uint64_t seq, bool bump_seq, femu_arena_t *arena) {
  femu_slice_t key = idp_key(arena, c->id), value;
  if (key.ptr == NULL || !idp_write_stored(c, seq, arena, &value)) return false;
  femu_cow_btree_t staged;
  femu_btree_fork_view(&svc->auth_store, &staged);
  bool ok = femu_btree_upsert(&staged, key, value, NULL) == FEMU_STORE_OK;
  if (ok && bump_seq) {
    char text[24];
    int n = snprintf(text, sizeof(text), "%" PRIu64, seq + 1U);
    femu_slice_t sv = femu_svc_arena_dup(arena, femu_slice_from_bytes((const uint8_t *)text, (size_t)n));
    ok = sv.ptr != NULL && femu_btree_upsert(&staged, femu_slice_from_cstr(kSeqKey), sv, NULL) == FEMU_STORE_OK;
  }
  if (!ok) {
    femu_btree_destroy(&staged);
    return false;
  }
  femu_btree_adopt_fork(&svc->auth_store, &staged);
  return true;
}

static uint64_t idp_next_seq(const femu_services_t *svc) {
  femu_slice_t v;
  if (!femu_btree_get(&svc->auth_store, femu_slice_from_cstr(kSeqKey), &v) || v.len == 0U || v.len > 19U) return 1U;
  uint64_t n = 0U;
  for (size_t i = 0U; i < v.len; i++) {
    if (v.ptr[i] < '0' || v.ptr[i] > '9') return 1U;
    n = n * 10U + (uint64_t)(v.ptr[i] - '0');
  }
  return n;
}

/* `ProviderCreate`: production's refusals first (`strict_oidc_create_refusal`), then the reference's parse. */
static bool idp_create_ex(femu_services_t *svc,
                          femu_slice_t project,
                          const femu_http1_req_t *req,
                          const femu_qparams_t *qp,
                          bool strict,
                          femu_arena_t *arena,
                          uint16_t *out_status,
                          const char **out_reason,
                          const char **out_content_type,
                          femu_slice_t *out_body) {
  femu_json_val_t body;
  bool object = femu_json_parse(req->body, arena, &body) == FEMU_JSON_OK && body.kind == FEMU_JSON_OBJECT;
  femu_slice_t id;
  if (!femu_svc_get_qparam(qp, "oauthIdpConfigId", &id) || !femu_auth_prefixed_id_ok(id.ptr, id.len, (const uint8_t *)"oidc.", 5U, AUTH_IDP_ID_MAX)) {
    return strict ? auth_idp_reply_error(svc, arena, 400U, kInvalidConfigId, AUTH_OUT) : idp_reply_invalid(svc, arena, AUTH_OUT);
  }
  if (!object) return idp_reply_invalid(svc, arena, AUTH_OUT);
  idp_oidc_t c;
  bool found = false;
  uint64_t seq = 0U;
  if (!idp_load(svc, id, arena, &found, &seq, &c)) return auth_reply_oom(arena, AUTH_OUT);
  if (strict && found) {
    femu_sbuf_t b;
    femu_sbuf_init(&b, arena, 128U + id.len);
    (void)femu_sbuf_puts(&b, "CONFIGURATION_EXISTS : The OAuthIdpConfig already exists with config_id: ");
    (void)femu_sbuf_put(&b, id.ptr, id.len);
    (void)femu_sbuf_put_byte(&b, '\0');
    femu_slice_t message;
    if (!femu_sbuf_finish_arena(&b, &message)) return auth_reply_oom(arena, AUTH_OUT);
    return auth_idp_reply_error(svc, arena, 409U, (const char *)message.ptr, AUTH_OUT);
  }
  const femu_json_val_t *jtypes = femu_json_object_get(&body, femu_slice_from_cstr("responseType"));
  if (strict) {
    const femu_json_val_t *jclient = femu_json_object_get(&body, femu_slice_from_cstr("clientId"));
    if (jclient == NULL || jclient->kind != FEMU_JSON_STRING || jclient->u.str_val.len == 0U) {
      return auth_idp_reply_error(svc, arena, 400U, "MISSING_OAUTH_CLIENT_ID : Client_id in OAuthIdpConfig cannot be empty.", AUTH_OUT);
    }
    const femu_json_val_t *jissuer = femu_json_object_get(&body, femu_slice_from_cstr("issuer"));
    if (jissuer != NULL && jissuer->kind == FEMU_JSON_STRING && !auth_idp_valid_url(jissuer->u.str_val, true)) {
      return auth_idp_reply_error(svc, arena, 400U, "INVALID_ISSUER : Issuer in OAuthIdpConfig should be a valid URL.", AUTH_OUT);
    }
    const femu_json_val_t *jid = jtypes != NULL && jtypes->kind == FEMU_JSON_OBJECT ? femu_json_object_get(jtypes, femu_slice_from_cstr("idToken")) : NULL;
    const femu_json_val_t *jcode = jtypes != NULL && jtypes->kind == FEMU_JSON_OBJECT ? femu_json_object_get(jtypes, femu_slice_from_cstr("code")) : NULL;
    bool wants_id = jid != NULL && jid->kind == FEMU_JSON_BOOL && jid->u.bool_val;
    bool wants_code = jcode != NULL && jcode->kind == FEMU_JSON_BOOL && jcode->u.bool_val;
    if (wants_id && wants_code) {
      return auth_idp_reply_error(svc, arena, 400U,
                          "INVALID_CONFIG : response_type should have exactly one of 'idToken' and 'code' being true. Setting both "
                          "types to be true ('{code: true, idToken: true}') is not yet supported.",
                          AUTH_OUT);
    }
    if (wants_code) {
      const femu_json_val_t *jsecret = femu_json_object_get(&body, femu_slice_from_cstr("clientSecret"));
      if (jsecret == NULL || jsecret->kind != FEMU_JSON_STRING || jsecret->u.str_val.len == 0U) {
        return auth_idp_reply_error(svc, arena, 400U, "INVALID_CONFIG : client_secret cannot be empty for code flow.", AUTH_OUT);
      }
    }
  }
  /* `parse_oidc` (8359-8370). */
  memset(&c, 0, sizeof(c));
  c.id = id;
  if (!idp_optional_string(&body, "displayName", &c.has_display_name, &c.display_name) ||
      !idp_optional_bool(&body, "enabled", false, &c.enabled) || !idp_required_string(&body, "clientId", &c.client_id) ||
      !idp_required_string(&body, "issuer", &c.issuer) ||
      !idp_optional_string(&body, "clientSecret", &c.has_client_secret, &c.client_secret) ||
      !idp_parse_response_type(jtypes, &c) || !idp_valid_config(&c)) {
    return idp_reply_invalid(svc, arena, AUTH_OUT);
  }
  if (!strict && found) return auth_idp_reply_error(svc, arena, 409U, "ALREADY_EXISTS", AUTH_OUT);
  idp_list_t l;
  if (!idp_list_all(svc, arena, &l)) return auth_reply_oom(arena, AUTH_OUT);
  if (l.count >= AUTH_IDP_MAX_CONFIGS) return auth_idp_reply_error(svc, arena, 400U, "QUOTA_EXCEEDED : too many provider configurations", AUTH_OUT);
  uint64_t next = idp_next_seq(svc);
  if (!idp_store(svc, &c, next, true, arena)) return auth_reply_oom(arena, AUTH_OUT);
  return idp_reply_config(svc, project, &c, arena, AUTH_OUT);
}

static bool idp_create(femu_services_t *svc,
                       femu_slice_t project,
                       const femu_http1_req_t *req,
                       const femu_qparams_t *qp,
                       femu_arena_t *arena,
                       uint16_t *out_status,
                       const char **out_reason,
                       const char **out_content_type,
                       femu_slice_t *out_body) {
  return idp_create_ex(svc, project, req, qp, svc->profile.kind == FEMU_PROFILE_STRICT, arena, AUTH_OUT);
}

/* A nested boolean the mask names (`nested_bool` 8560-8566): it must be there. */
static bool idp_nested_bool(const femu_json_val_t *body, const char *member, bool *out) {
  const femu_json_val_t *types = femu_json_object_get(body, femu_slice_from_cstr("responseType"));
  const femu_json_val_t *v = types != NULL && types->kind == FEMU_JSON_OBJECT ? femu_json_object_get(types, femu_slice_from_cstr(member)) : NULL;
  if (v == NULL || v->kind != FEMU_JSON_BOOL) return false;
  *out = v->u.bool_val;
  return true;
}

/* `patch_oidc` (8527-8558): each path of `updateMask` (comma-separated) replaces its member; an unknown path is
 * refused; the result is judged as a creation's is. */
static bool idp_patch(const femu_json_val_t *body, femu_slice_t mask, idp_oidc_t *c) {
  size_t i = 0U;
  while (i < mask.len) {
    size_t j = i;
    while (j < mask.len && mask.ptr[j] != (uint8_t)',') j++;
    femu_slice_t f = femu_slice_from_bytes(mask.ptr + i, j - i);
    bool ok;
    if (femu_auth_text_is(f.ptr, f.len, (const uint8_t *)"displayName", sizeof("displayName") - 1U)) {
      ok = idp_optional_string(body, "displayName", &c->has_display_name, &c->display_name);
    } else if (femu_auth_text_is(f.ptr, f.len, (const uint8_t *)"enabled", sizeof("enabled") - 1U)) {
      ok = idp_optional_bool(body, "enabled", false, &c->enabled);
    } else if (femu_auth_text_is(f.ptr, f.len, (const uint8_t *)"clientId", sizeof("clientId") - 1U)) {
      ok = idp_required_string(body, "clientId", &c->client_id);
    } else if (femu_auth_text_is(f.ptr, f.len, (const uint8_t *)"issuer", sizeof("issuer") - 1U)) {
      ok = idp_required_string(body, "issuer", &c->issuer);
    } else if (femu_auth_text_is(f.ptr, f.len, (const uint8_t *)"clientSecret", sizeof("clientSecret") - 1U)) {
      ok = idp_optional_string(body, "clientSecret", &c->has_client_secret, &c->client_secret);
    } else if (femu_auth_text_is(f.ptr, f.len, (const uint8_t *)"responseType", sizeof("responseType") - 1U)) {
      ok = idp_parse_response_type(femu_json_object_get(body, femu_slice_from_cstr("responseType")), c);
    } else if (femu_auth_text_is(f.ptr, f.len, (const uint8_t *)"responseType.idToken", sizeof("responseType.idToken") - 1U)) {
      ok = idp_nested_bool(body, "idToken", &c->id_token);
    } else if (femu_auth_text_is(f.ptr, f.len, (const uint8_t *)"responseType.code", sizeof("responseType.code") - 1U)) {
      ok = idp_nested_bool(body, "code", &c->code);
    } else if (femu_auth_text_is(f.ptr, f.len, (const uint8_t *)"responseType.token", sizeof("responseType.token") - 1U)) {
      ok = idp_nested_bool(body, "token", &c->token);
    } else {
      ok = femu_auth_text_is(f.ptr, f.len, (const uint8_t *)"name", sizeof("name") - 1U);
    }
    if (!ok) return false;
    i = j + 1U;
  }
  return idp_valid_config(c);
}

/* `[identitytoolkit.googleapis.com/]admin/v2/defaultSupportedIdps` (`SUPPORTED_IDPS_PATH`). */
static bool idp_supported_list_route(const femu_rest_path_t *rp) {
  const femu_slice_t *s = rp->segments;
  size_t n = rp->segment_count;
  size_t a = n > 0U && femu_auth_text_is(s[0].ptr, s[0].len, (const uint8_t *)"identitytoolkit.googleapis.com", sizeof("identitytoolkit.googleapis.com") - 1U) ? 1U : 0U;
  return rp->custom_method.len == 0U && n == a + 3U && femu_auth_text_is(s[a].ptr, s[a].len, (const uint8_t *)"admin", sizeof("admin") - 1U) && femu_auth_text_is((s[a + 1U]).ptr, (s[a + 1U]).len, (const uint8_t *)"v2", sizeof("v2") - 1U) &&
         femu_auth_text_is((s[a + 2U]).ptr, (s[a + 2U]).len, (const uint8_t *)"defaultSupportedIdps", sizeof("defaultSupportedIdps") - 1U);
}

bool femu_auth_providers_route(femu_services_t *svc,
                               const femu_http1_req_t *req,
                               const femu_rest_path_t *rp,
                               const femu_qparams_t *qp,
                               femu_slice_t default_project_id,
                               bool admin_bypass,
                               femu_i128_t now,
                               femu_arena_t *arena,
                               uint16_t *out_status,
                               const char **out_reason,
                               const char **out_content_type,
                               femu_slice_t *out_body) {
  (void)now;
  if (svc->profile.kind != FEMU_PROFILE_STRICT && svc->profile.kind != FEMU_PROFILE_EMULATOR) return false;
  femu_slice_t project, id;
  bool has_id = false, raw_tenant = false;
  auth_idp_collection_t collection = AUTH_IDP_OIDC;
  if (svc->profile.kind == FEMU_PROFILE_STRICT && idp_supported_list_route(rp)) {
    if (!femu_auth_text_is(req->method.ptr, req->method.len, (const uint8_t *)"GET", sizeof("GET") - 1U)) return false;
    if (!admin_bypass) return auth_config_reply_admin_refusal(req, qp, arena, AUTH_OUT);
    return auth_default_idp_reply_supported(arena, AUTH_OUT);
  }
  if (!idp_route(rp, &collection, &project, &id, &has_id, &raw_tenant)) return false;
  bool post = femu_auth_text_is(req->method.ptr, req->method.len, (const uint8_t *)"POST", sizeof("POST") - 1U), get = femu_auth_text_is(req->method.ptr, req->method.len, (const uint8_t *)"GET", sizeof("GET") - 1U), patch = femu_auth_text_is(req->method.ptr, req->method.len, (const uint8_t *)"PATCH", sizeof("PATCH") - 1U),
       del = femu_auth_text_is(req->method.ptr, req->method.len, (const uint8_t *)"DELETE", sizeof("DELETE") - 1U);
  if (has_id ? !(get || patch || del) : !(post || get)) return false;
  if (!admin_bypass) return auth_config_reply_admin_refusal(req, qp, arena, AUTH_OUT);
  if (raw_tenant) return auth_idp_reply_error(svc, arena, 404U, "CONFIGURATION_NOT_FOUND", AUTH_OUT);
  if (collection == AUTH_IDP_DEFAULT) return auth_default_idp_handle(svc, req, project, has_id, id, qp, arena, AUTH_OUT);
  if (collection == AUTH_IDP_SAML) {
    /* Auth dispatch passes the installed project's ID. An unregistered path still has the daemon's ID there. */
    if (!femu_slice_eq(project, default_project_id)) {
      return auth_config_reply_invalid_project(arena, default_project_id, true, AUTH_OUT);
    }
    return auth_saml_config_handle(svc, req, project, has_id, id, arena, AUTH_OUT);
  }
  if (!has_id) {
    return post ? idp_create(svc, project, req, qp, arena, AUTH_OUT) : idp_list(svc, project, qp, arena, AUTH_OUT);
  }
  if (!femu_auth_prefixed_id_ok(id.ptr, id.len, (const uint8_t *)"oidc.", 5U, AUTH_IDP_ID_MAX)) return idp_reply_invalid(svc, arena, AUTH_OUT);
  idp_oidc_t c;
  bool found = false;
  uint64_t seq = 0U;
  if (!idp_load(svc, id, arena, &found, &seq, &c)) return auth_reply_oom(arena, AUTH_OUT);
  /* Missing from the addressed scope (`management_answer`: a 404 is CONFIGURATION_NOT_FOUND). */
  if (!found) return auth_idp_reply_error(svc, arena, 404U, "CONFIGURATION_NOT_FOUND", AUTH_OUT);
  if (get) return idp_reply_config(svc, project, &c, arena, AUTH_OUT);
  if (del) {
    femu_slice_t key = idp_key(arena, id);
    if (key.ptr == NULL) return auth_reply_oom(arena, AUTH_OUT);
    femu_cow_btree_t staged;
    femu_btree_fork_view(&svc->auth_store, &staged);
    if (femu_btree_remove(&staged, key, NULL) != FEMU_STORE_OK) {
      femu_btree_destroy(&staged);
      return auth_reply_oom(arena, AUTH_OUT);
    }
    femu_btree_adopt_fork(&svc->auth_store, &staged);
    *out_status = 200U;
    *out_reason = "OK";
    *out_content_type = "application/json";
    *out_body = femu_slice_from_cstr("{}");
    return true;
  }
  femu_json_val_t body;
  if (femu_json_parse(req->body, arena, &body) != FEMU_JSON_OK || body.kind != FEMU_JSON_OBJECT) return idp_reply_invalid(svc, arena, AUTH_OUT);
  femu_slice_t mask = femu_slice_from_bytes(NULL, 0U);
  (void)femu_svc_get_qparam(qp, "updateMask", &mask);
  if (!idp_patch(&body, mask, &c)) return idp_reply_invalid(svc, arena, AUTH_OUT);
  if (!idp_store(svc, &c, seq, false, arena)) return auth_reply_oom(arena, AUTH_OUT);
  return idp_reply_config(svc, project, &c, arena, AUTH_OUT);
}

static bool idp_seed_extract_error(femu_slice_t resp_body, femu_arena_t *arena, femu_slice_t *out_msg) {
  *out_msg = femu_slice_from_cstr("INVALID_ARGUMENT");
  femu_json_val_t parsed;
  if (resp_body.len > 0U && femu_json_parse(resp_body, arena, &parsed) == FEMU_JSON_OK && parsed.kind == FEMU_JSON_OBJECT) {
    const femu_json_val_t *e = femu_json_object_get(&parsed, femu_slice_from_cstr("error"));
    if (e != NULL && e->kind == FEMU_JSON_OBJECT) {
      const femu_json_val_t *m = femu_json_object_get(e, femu_slice_from_cstr("message"));
      if (m != NULL && m->kind == FEMU_JSON_STRING && m->u.str_val.len > 0U) {
        *out_msg = m->u.str_val;
        return true;
      }
    }
  }
  return false;
}

static bool idp_format_oidc_show(const idp_oidc_t *c, femu_arena_t *arena, femu_slice_t *out) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 256U);
  (void)femu_sbuf_puts(&b, "{\"clientId\":");
  (void)femu_sbuf_put_json_str(&b, c->client_id);
  (void)femu_sbuf_puts(&b, ",\"clientSecret\":");
  if (c->has_client_secret) (void)femu_sbuf_puts(&b, "\"[redacted]\"");
  else (void)femu_sbuf_puts(&b, "null");
  (void)femu_sbuf_puts(&b, ",\"displayName\":");
  if (c->has_display_name) (void)femu_sbuf_put_json_str(&b, c->display_name);
  else (void)femu_sbuf_puts(&b, "null");
  (void)femu_sbuf_puts(&b, ",\"enabled\":");
  (void)femu_sbuf_puts(&b, c->enabled ? "true" : "false");
  (void)femu_sbuf_puts(&b, ",\"issuer\":");
  (void)femu_sbuf_put_json_str(&b, c->issuer);
  (void)femu_sbuf_puts(&b, ",\"name\":");
  (void)femu_sbuf_put_json_str(&b, c->id);
  (void)femu_sbuf_puts(&b, ",\"responseType\":{\"code\":");
  (void)femu_sbuf_puts(&b, c->code ? "true" : "false");
  (void)femu_sbuf_puts(&b, ",\"idToken\":");
  (void)femu_sbuf_puts(&b, c->id_token ? "true" : "false");
  (void)femu_sbuf_puts(&b, ",\"token\":");
  (void)femu_sbuf_puts(&b, c->token ? "true}}": "false}}");
  return femu_sbuf_finish_arena(&b, out);
}

static bool idp_format_saml_show(femu_slice_t id, femu_slice_t resp_body, femu_arena_t *arena, femu_slice_t *out) {
  femu_json_val_t doc;
  if (femu_json_parse(resp_body, arena, &doc) != FEMU_JSON_OK || doc.kind != FEMU_JSON_OBJECT) return false;
  const femu_json_val_t *dn = femu_json_object_get(&doc, femu_slice_from_cstr("displayName"));
  const femu_json_val_t *en = femu_json_object_get(&doc, femu_slice_from_cstr("enabled"));
  const femu_json_val_t *idp = femu_json_object_get(&doc, femu_slice_from_cstr("idpConfig"));
  const femu_json_val_t *sp = femu_json_object_get(&doc, femu_slice_from_cstr("spConfig"));
  if (idp == NULL || idp->kind != FEMU_JSON_OBJECT || sp == NULL || sp->kind != FEMU_JSON_OBJECT) return false;
  const femu_json_val_t *certs = femu_json_object_get(idp, femu_slice_from_cstr("idpCertificates"));
  const femu_json_val_t *idp_ent = femu_json_object_get(idp, femu_slice_from_cstr("idpEntityId"));
  const femu_json_val_t *sign_req = femu_json_object_get(idp, femu_slice_from_cstr("signRequest"));
  const femu_json_val_t *sso = femu_json_object_get(idp, femu_slice_from_cstr("ssoUrl"));
  const femu_json_val_t *cb = femu_json_object_get(sp, femu_slice_from_cstr("callbackUri"));
  const femu_json_val_t *sp_ent = femu_json_object_get(sp, femu_slice_from_cstr("spEntityId"));
  if (certs == NULL || certs->kind != FEMU_JSON_ARRAY ||
      idp_ent == NULL || idp_ent->kind != FEMU_JSON_STRING ||
      sso == NULL || sso->kind != FEMU_JSON_STRING ||
      cb == NULL || cb->kind != FEMU_JSON_STRING ||
      sp_ent == NULL || sp_ent->kind != FEMU_JSON_STRING) {
    return false;
  }
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, 512U);
  (void)femu_sbuf_puts(&b, "{\"displayName\":");
  if (dn != NULL && dn->kind == FEMU_JSON_STRING) (void)femu_sbuf_put_json_str(&b, dn->u.str_val);
  else (void)femu_sbuf_puts(&b, "null");
  (void)femu_sbuf_puts(&b, ",\"enabled\":");
  (void)femu_sbuf_puts(&b, (en != NULL && en->kind == FEMU_JSON_BOOL && en->u.bool_val) ? "true" : "false");
  (void)femu_sbuf_puts(&b, ",\"idpConfig\":{\"idpCertificates\":[");
  for (size_t i = 0U; i < certs->u.array_val.count; i++) {
    if (i > 0U) (void)femu_sbuf_put_byte(&b, ',');
    const femu_json_val_t *ci = &certs->u.array_val.items[i];
    const femu_json_val_t *x509 = ci->kind == FEMU_JSON_OBJECT ? femu_json_object_get(ci, femu_slice_from_cstr("x509Certificate")) : NULL;
    if (x509 == NULL || x509->kind != FEMU_JSON_STRING) return false;
    (void)femu_sbuf_puts(&b, "{\"x509Certificate\":");
    (void)femu_sbuf_put_json_str(&b, x509->u.str_val);
    (void)femu_sbuf_put_byte(&b, '}');
  }
  (void)femu_sbuf_puts(&b, "],\"idpEntityId\":");
  (void)femu_sbuf_put_json_str(&b, idp_ent->u.str_val);
  (void)femu_sbuf_puts(&b, ",\"signRequest\":");
  (void)femu_sbuf_puts(&b, (sign_req != NULL && sign_req->kind == FEMU_JSON_BOOL && sign_req->u.bool_val) ? "true" : "false");
  (void)femu_sbuf_puts(&b, ",\"ssoUrl\":");
  (void)femu_sbuf_put_json_str(&b, sso->u.str_val);
  (void)femu_sbuf_puts(&b, "},\"name\":");
  (void)femu_sbuf_put_json_str(&b, id);
  (void)femu_sbuf_puts(&b, ",\"spConfig\":{\"callbackUri\":");
  (void)femu_sbuf_put_json_str(&b, cb->u.str_val);
  (void)femu_sbuf_puts(&b, ",\"spEntityId\":");
  (void)femu_sbuf_put_json_str(&b, sp_ent->u.str_val);
  (void)femu_sbuf_puts(&b, "}}");
  return femu_sbuf_finish_arena(&b, out);
}

static bool idp_seed_percent_encode(femu_slice_t s, femu_arena_t *arena, femu_slice_t *out) {
  static const char kHex[] = "0123456789ABCDEF";
  femu_sbuf_t b;
  femu_sbuf_init(&b, arena, s.len * 3U + 16U);
  for (size_t i = 0U; i < s.len; i++) {
    uint8_t ch = s.ptr[i];
    if ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') ||
        ch == '-' || ch == '_' || ch == '.' || ch == '~') {
      (void)femu_sbuf_put_byte(&b, ch);
    } else {
      char enc[3] = {'%', kHex[ch >> 4], kHex[ch & 0x0FU]};
      (void)femu_sbuf_put(&b, enc, 3U);
    }
  }
  return femu_sbuf_finish_arena(&b, out);
}

static bool idp_seed_apply_one(femu_services_t *svc,
                               uint8_t kind,
                               femu_slice_t id,
                               femu_slice_t body_json,
                               bool strict,
                               femu_arena_t *arena,
                               uint16_t *out_status,
                               femu_slice_t *out_body) {
  if (!femu_auth_provider_seed_kind_ok(kind)) return false;
  femu_slice_t enc_id;
  if (!idp_seed_percent_encode(id, arena, &enc_id)) return false;
  femu_sbuf_t qb;
  femu_sbuf_init(&qb, arena, enc_id.len + 32U);
  (void)femu_sbuf_puts(&qb, kind == 0U ? "oauthIdpConfigId=" : "inboundSamlConfigId=");
  (void)femu_sbuf_put(&qb, enc_id.ptr, enc_id.len);
  femu_slice_t query_raw;
  if (!femu_sbuf_finish_arena(&qb, &query_raw)) return false;
  femu_http1_req_t fake_req;
  memset(&fake_req, 0, sizeof(fake_req));
  fake_req.method = femu_slice_from_cstr("POST");
  fake_req.query_raw = query_raw;
  fake_req.body = body_json;
  const char *reason = NULL;
  const char *ct = NULL;
  femu_slice_t project = femu_slice_from_cstr("config-validation");
  if (kind == 0U) {
    femu_qparams_t qp;
    memset(&qp, 0, sizeof(qp));
    qp.count = 1U;
    qp.keys[0] = femu_slice_from_cstr("oauthIdpConfigId");
    qp.vals[0] = id;
    return idp_create_ex(svc, project, &fake_req, &qp, strict, arena, out_status, &reason, &ct, out_body);
  }
  return auth_saml_config_handle(svc, &fake_req, project, false, femu_slice_from_bytes(NULL, 0U), arena, out_status,
                                 &reason, &ct, out_body);
}

bool femu_auth_parse_provider_seeds(const femu_json_val_t *value,
                                    bool strict,
                                    femu_arena_t *out_arena,
                                    femu_arena_t *scratch,
                                    femu_profile_t *profile,
                                    char *err,
                                    size_t err_cap) {
  profile->auth_provider_oidc_present = false;
  profile->auth_provider_oidc_seeds = NULL;
  profile->auth_provider_oidc_count = 0U;
  profile->auth_provider_saml_present = false;
  profile->auth_provider_saml_seeds = NULL;
  profile->auth_provider_saml_count = 0U;
  if (value == NULL || value->kind == FEMU_JSON_NULL) return true;
  if (value->kind != FEMU_JSON_OBJECT) {
    (void)snprintf(err, err_cap, "auth.providers must be an object");
    return false;
  }
  for (size_t i = 0U; i < value->u.object_val.count; i++) {
    femu_slice_t k = value->u.object_val.members[i].key;
    if (!femu_auth_text_is(k.ptr, k.len, (const uint8_t *)"oidc", sizeof("oidc") - 1U) && !femu_auth_text_is(k.ptr, k.len, (const uint8_t *)"saml", sizeof("saml") - 1U)) {
      char *quoted = femu_services_debug_string(k);
      size_t qlen = quoted != NULL ? strlen(quoted) : 0U;
      if (quoted != NULL && qlen >= 2U && quoted[0] == '"' && quoted[qlen - 1U] == '"') {
        quoted[qlen - 1U] = '\0';
        (void)snprintf(err, err_cap,
                       "unknown config key auth.providers.%s; accepts only oidc and saml. "
                       "anonymous/emailPassword/googleSignIn are firebase.json deployment settings; use auth.signIn for Fireemu sign-in methods",
                       quoted + 1);
      } else {
        (void)snprintf(err, err_cap,
                       "unknown config key auth.providers.%.*s; accepts only oidc and saml. "
                       "anonymous/emailPassword/googleSignIn are firebase.json deployment settings; use auth.signIn for Fireemu sign-in methods",
                       (int)k.len, (const char *)k.ptr);
      }
      free(quoted);
      return false;
    }
  }
  femu_services_t *tmp_svc = (femu_services_t *)calloc(1U, sizeof(*tmp_svc));
  if (tmp_svc == NULL) {
    (void)snprintf(err, err_cap, "out of memory");
    return false;
  }
  femu_btree_init(&tmp_svc->auth_store);
  tmp_svc->profile.kind = strict ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR;
  static const char *const k_names[2] = {"oidc", "saml"};
  bool ok = true;
  for (uint8_t kind = 0U; ok && kind < 2U; kind++) {
    const femu_json_val_t *arr = femu_json_object_get(value, femu_slice_from_cstr(k_names[kind]));
    if (arr == NULL || arr->kind == FEMU_JSON_NULL) continue;
    if (arr->kind != FEMU_JSON_ARRAY) {
      (void)snprintf(err, err_cap, "auth.providers.%s must be an array", k_names[kind]);
      ok = false;
      break;
    }
    size_t count = arr->u.array_val.count;
    femu_auth_provider_seed_t *rows = NULL;
    if (count > 0U) {
      rows = (femu_auth_provider_seed_t *)femu_arena_alloc(out_arena, count * sizeof(*rows));
      if (rows == NULL) {
        (void)snprintf(err, err_cap, "out of memory");
        ok = false;
        break;
      }
    }
    for (size_t i = 0U; i < count; i++) {
      const femu_json_val_t *entry = &arr->u.array_val.items[i];
      const femu_json_val_t *jname =
          entry->kind == FEMU_JSON_OBJECT ? femu_json_object_get(entry, femu_slice_from_cstr("name")) : NULL;
      if (jname == NULL || jname->kind != FEMU_JSON_STRING) {
        (void)snprintf(err, err_cap, "auth.providers.%s[%zu].name must use the provider id form (%s.<id>)",
                       k_names[kind], i, k_names[kind]);
        ok = false;
        break;
      }
      femu_slice_t name = jname->u.str_val;
      for (size_t bi = 0U; bi < name.len; bi++) {
        if (!femu_auth_provider_name_byte_ok(name.ptr[bi])) {
          (void)snprintf(err, err_cap,
                         "auth.providers.%s[%zu].name must use the provider id form (%s.<id>), not a full resource name",
                         k_names[kind], i, k_names[kind]);
          ok = false;
          break;
        }
      }
      if (!ok) break;
      femu_slice_t body_json;
      if (femu_json_write(entry, scratch, &body_json) != FEMU_JSON_OK) {
        (void)snprintf(err, err_cap, "out of memory");
        ok = false;
        break;
      }
      uint16_t status = 0U;
      femu_slice_t resp_body = femu_slice_from_bytes(NULL, 0U);
      if (!idp_seed_apply_one(tmp_svc, kind, name, body_json, strict, scratch, &status, &resp_body) || status != 200U ||
          scratch->allocation_failed) {
        femu_slice_t msg;
        (void)idp_seed_extract_error(resp_body, scratch, &msg);
        (void)snprintf(err, err_cap, "auth.providers.%s[%zu]: %.*s", k_names[kind], i, (int)msg.len,
                       (const char *)msg.ptr);
        ok = false;
        break;
      }
      femu_slice_t show_json = femu_slice_from_bytes(NULL, 0U);
      if (kind == 0U) {
        idp_oidc_t c;
        bool found = false;
        uint64_t seq = 0U;
        if (!idp_load(tmp_svc, name, scratch, &found, &seq, &c) || !found ||
            !idp_format_oidc_show(&c, scratch, &show_json)) {
          (void)snprintf(err, err_cap, "out of memory");
          ok = false;
          break;
        }
      } else {
        if (!idp_format_saml_show(name, resp_body, scratch, &show_json)) {
          (void)snprintf(err, err_cap, "out of memory");
          ok = false;
          break;
        }
      }
      rows[i].id = femu_svc_arena_dup(out_arena, name);
      rows[i].body_json = femu_svc_arena_dup(out_arena, body_json);
      rows[i].show_json = femu_svc_arena_dup(out_arena, show_json);
      if ((name.len > 0U && rows[i].id.ptr == NULL) ||
          (body_json.len > 0U && rows[i].body_json.ptr == NULL) ||
          (show_json.len > 0U && rows[i].show_json.ptr == NULL)) {
        (void)snprintf(err, err_cap, "out of memory");
        ok = false;
        break;
      }
    }
    if (!ok) break;
    if (kind == 0U) {
      profile->auth_provider_oidc_present = true;
      profile->auth_provider_oidc_seeds = rows;
      profile->auth_provider_oidc_count = count;
    } else {
      profile->auth_provider_saml_present = true;
      profile->auth_provider_saml_seeds = rows;
      profile->auth_provider_saml_count = count;
    }
  }
  femu_btree_destroy(&tmp_svc->auth_store);
  free(tmp_svc);
  return ok;
}

typedef struct {
  femu_arena_t *arena;
  femu_slice_t *keys;
  size_t count;
  size_t cap;
  bool oom;
} idp_clear_keys_t;

static bool idp_clear_collect_cb(femu_slice_t key, femu_slice_t val, void *ctx) {
  (void)val;
  idp_clear_keys_t *c = (idp_clear_keys_t *)ctx;
  if (c->count == c->cap) {
    size_t cap = c->cap == 0U ? 16U : c->cap * 2U;
    femu_slice_t *next = (femu_slice_t *)femu_arena_alloc(c->arena, cap * sizeof(femu_slice_t));
    if (next == NULL) {
      c->oom = true;
      return false;
    }
    if (c->count > 0U) memcpy(next, c->keys, c->count * sizeof(femu_slice_t));
    c->keys = next;
    c->cap = cap;
  }
  femu_slice_t dup = femu_svc_arena_dup(c->arena, key);
  if (key.len > 0U && dup.ptr == NULL) {
    c->oom = true;
    return false;
  }
  c->keys[c->count++] = dup;
  return true;
}

static bool idp_clear_prefix(femu_cow_btree_t *tree, const char *lo_s, const char *hi_s, const char *seq_s,
                             femu_arena_t *arena) {
  idp_clear_keys_t col;
  memset(&col, 0, sizeof(col));
  col.arena = arena;
  femu_range_bound_t lo = {FEMU_BOUND_INCLUDED, femu_slice_from_cstr(lo_s)};
  femu_range_bound_t hi = {FEMU_BOUND_EXCLUDED, femu_slice_from_cstr(hi_s)};
  (void)femu_btree_range_scan(tree, lo, hi, false, 0U, 0U, idp_clear_collect_cb, &col);
  if (col.oom || arena->allocation_failed) return false;
  for (size_t i = 0U; i < col.count; i++) {
    if (femu_btree_remove(tree, col.keys[i], NULL) != FEMU_STORE_OK) return false;
  }
  femu_slice_t seq_key = femu_slice_from_cstr(seq_s);
  femu_slice_t existing;
  if (femu_btree_get(tree, seq_key, &existing) && femu_btree_remove(tree, seq_key, NULL) != FEMU_STORE_OK) {
    return false;
  }
  return true;
}

bool femu_auth_seed_providers(const femu_services_t *svc, femu_cow_btree_t *store, femu_arena_t *arena) {
  if (svc == NULL || store == NULL || arena == NULL) return false;
  if (!femu_auth_provider_seed_present(svc->profile.auth_provider_oidc_present, svc->profile.auth_provider_saml_present)) {
    return true;
  }
  femu_services_t *tmp_svc = (femu_services_t *)calloc(1U, sizeof(*tmp_svc));
  if (tmp_svc == NULL) return false;
  tmp_svc->profile = svc->profile;
  femu_btree_fork_view(store, &tmp_svc->auth_store);
  bool strict = svc->profile.kind == FEMU_PROFILE_STRICT;
  bool ok = true;
  if (svc->profile.auth_provider_oidc_present) {
    ok = idp_clear_prefix(&tmp_svc->auth_store, kKeyPrefix, kKeyEnd, kSeqKey, arena);
    for (size_t i = 0U; ok && i < svc->profile.auth_provider_oidc_count; i++) {
      const femu_auth_provider_seed_t *s = &svc->profile.auth_provider_oidc_seeds[i];
      uint16_t status = 0U;
      femu_slice_t resp_body = femu_slice_from_bytes(NULL, 0U);
      if (!idp_seed_apply_one(tmp_svc, 0U, s->id, s->body_json, strict, arena, &status, &resp_body) || status != 200U ||
          arena->allocation_failed) {
        ok = false;
      }
    }
  }
  if (ok && svc->profile.auth_provider_saml_present) {
    ok = idp_clear_prefix(&tmp_svc->auth_store, "saml/", "saml0", "samlseq", arena);
    for (size_t i = 0U; ok && i < svc->profile.auth_provider_saml_count; i++) {
      const femu_auth_provider_seed_t *s = &svc->profile.auth_provider_saml_seeds[i];
      uint16_t status = 0U;
      femu_slice_t resp_body = femu_slice_from_bytes(NULL, 0U);
      if (!idp_seed_apply_one(tmp_svc, 1U, s->id, s->body_json, strict, arena, &status, &resp_body) || status != 200U ||
          arena->allocation_failed) {
        ok = false;
      }
    }
  }
  if (ok && !arena->allocation_failed) {
    femu_btree_adopt_fork(store, &tmp_svc->auth_store);
  } else {
    femu_btree_destroy(&tmp_svc->auth_store);
    ok = false;
  }
  free(tmp_svc);
  return ok;
}

typedef struct {
  femu_cow_btree_t *staged;
  bool ok;
} idp_copy_ctx_t;

static bool idp_copy_row_cb(femu_slice_t key, femu_slice_t val, void *ctx) {
  idp_copy_ctx_t *c = (idp_copy_ctx_t *)ctx;
  c->ok = femu_btree_upsert(c->staged, key, val, NULL) == FEMU_STORE_OK;
  return c->ok;
}

static bool idp_copy_prefix_and_seq(const femu_cow_btree_t *src, femu_cow_btree_t *dst,
                                    const char *lo_s, const char *hi_s, const char *seq_s) {
  idp_copy_ctx_t ctx = {dst, true};
  femu_range_bound_t lo = {FEMU_BOUND_INCLUDED, femu_slice_from_cstr(lo_s)};
  femu_range_bound_t hi = {FEMU_BOUND_EXCLUDED, femu_slice_from_cstr(hi_s)};
  (void)femu_btree_range_scan(src, lo, hi, false, 0U, 0U, idp_copy_row_cb, &ctx);
  if (!ctx.ok) return false;
  femu_slice_t seq_val;
  if (femu_btree_get(src, femu_slice_from_cstr(seq_s), &seq_val) &&
      femu_btree_upsert(dst, femu_slice_from_cstr(seq_s), seq_val, NULL) != FEMU_STORE_OK) {
    return false;
  }
  return true;
}

bool auth_oidc_and_didp_config_drop(femu_cow_btree_t *staged) {
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 2048U)) return false;
  bool ok = idp_clear_prefix(staged, kKeyPrefix, kKeyEnd, kSeqKey, &arena) &&
            idp_clear_prefix(staged, "didp/", "didp0", "didpseq", &arena);
  femu_arena_destroy(&arena);
  return ok;
}

bool auth_oidc_and_didp_config_copy(const femu_cow_btree_t *source, femu_cow_btree_t *staged) {
  return idp_copy_prefix_and_seq(source, staged, kKeyPrefix, kKeyEnd, kSeqKey) &&
         idp_copy_prefix_and_seq(source, staged, "didp/", "didp0", "didpseq");
}
