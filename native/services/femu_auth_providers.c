#include "femu_auth_internal.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* OIDC provider configurations of Identity Platform (Admin v2), under the strict profile; the route also hands the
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
 * numbers them. The emulator profile does not serve these routes (the official emulator answers a stub), so its
 * answers stay what they were. Only the owner's credential reaches them. This build adds bounds the reference does
 * not have: at most AUTH_IDP_MAX_CONFIGS per scope, members of at most AUTH_IDP_MAX_TEXT bytes, and no control
 * character in any member. */

#define AUTH_IDP_MAX_CONFIGS 1000U
#define AUTH_IDP_MAX_TEXT 4096U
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

static bool idp_is(femu_slice_t s, const char *text) {
  return femu_slice_eq(s, femu_slice_from_cstr(text));
}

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

static bool idp_reply_invalid(femu_arena_t *arena,
                              uint16_t *out_status,
                              const char **out_reason,
                              const char **out_content_type,
                              femu_slice_t *out_body) {
  return auth_idp_reply_v2(arena, 400U, "INVALID_ARGUMENT", AUTH_OUT);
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
  size_t a = n > 0U && idp_is(s[0], "identitytoolkit.googleapis.com") ? 1U : 0U;
  if (a < n && idp_is(s[a], "admin")) a++;
  size_t k = a + 3U;
  /* A tenant owner reaches the normalized path. The full SAML path also reaches the owner refusal. */
  *out_raw_tenant = n >= a + 6U && idp_is(s[k], "tenants") && idp_is(s[k + 2U], "inboundSamlConfigs");
  if (*out_raw_tenant) k += 2U;
  if (n != k + 1U && n != k + 2U) return false;
  if (!idp_is(s[a], "v2") || !idp_is(s[a + 1U], "projects") || s[a + 2U].len == 0U) return false;
  if (idp_is(s[k], "oauthIdpConfigs")) {
    *out_collection = AUTH_IDP_OIDC;
  } else if (idp_is(s[k], "defaultSupportedIdpConfigs")) {
    *out_collection = AUTH_IDP_DEFAULT;
  } else if (idp_is(s[k], "inboundSamlConfigs")) {
    *out_collection = AUTH_IDP_SAML;
  } else {
    return false;
  }
  *out_project = s[a + 2U];
  *out_has_id = n == k + 2U;
  *out_id = *out_has_id ? s[k + 1U] : femu_slice_from_bytes(NULL, 0U);
  return true;
}

/* `valid_provider_id` (8288-8299): `oidc.` and 1 to 123 letters, digits, periods, hyphens and underscores. */
static bool idp_valid_id(femu_slice_t id) {
  static const char kPrefix[] = "oidc.";
  size_t p = sizeof(kPrefix) - 1U;
  if (id.len < p + 1U || id.len > AUTH_IDP_ID_MAX || memcmp(id.ptr, kPrefix, p) != 0) return false;
  for (size_t i = p; i < id.len; i++) {
    uint8_t c = id.ptr[i];
    bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_';
    if (!ok) return false;
  }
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

bool auth_idp_text_ok(femu_slice_t s) {
  if (s.len > AUTH_IDP_MAX_TEXT) return false;
  for (size_t i = 0U; i < s.len; i++) {
    if (s.ptr[i] < 0x20U || s.ptr[i] == 0x7FU) return false;
  }
  return true;
}

/* `optional_string` (8309-8315): absent or null is none; a string is kept; anything else is refused. */
static bool idp_optional_string(const femu_json_val_t *body, const char *name, bool *out_has, femu_slice_t *out) {
  const femu_json_val_t *v = femu_json_object_get(body, femu_slice_from_cstr(name));
  *out_has = false;
  *out = femu_slice_from_bytes(NULL, 0U);
  if (v == NULL || v->kind == FEMU_JSON_NULL) return true;
  if (v->kind != FEMU_JSON_STRING || !auth_idp_text_ok(v->u.str_val)) return false;
  *out_has = true;
  *out = v->u.str_val;
  return true;
}

/* `required_string` (8301-8307): a string that is not empty. */
static bool idp_required_string(const femu_json_val_t *body, const char *name, femu_slice_t *out) {
  const femu_json_val_t *v = femu_json_object_get(body, femu_slice_from_cstr(name));
  if (v == NULL || v->kind != FEMU_JSON_STRING || v->u.str_val.len == 0U || !auth_idp_text_ok(v->u.str_val)) return false;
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
  for (size_t i = 0U; i < svc->profile.auth_project_number_count; i++) {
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

/* `oidc_json` as production answers it: a false `enabled` and the false response types left out. */
static void idp_put_config(const femu_services_t *svc, femu_sbuf_t *b, femu_slice_t project, const idp_oidc_t *c) {
  (void)femu_sbuf_put_byte(b, '{');
  auth_idp_put_name(svc, b, project, AUTH_IDP_OIDC, c->id);
  if (c->enabled) (void)femu_sbuf_puts(b, ",\"enabled\":true");
  (void)femu_sbuf_puts(b, ",\"clientId\":");
  (void)femu_sbuf_put_json_str(b, c->client_id);
  (void)femu_sbuf_puts(b, ",\"issuer\":");
  (void)femu_sbuf_put_json_str(b, c->issuer);
  (void)femu_sbuf_puts(b, ",\"responseType\":{");
  bool first = true;
  if (c->id_token) {
    (void)femu_sbuf_puts(b, "\"idToken\":true");
    first = false;
  }
  if (c->code) {
    (void)femu_sbuf_puts(b, first ? "\"code\":true" : ",\"code\":true");
    first = false;
  }
  if (c->token) (void)femu_sbuf_puts(b, first ? "\"token\":true" : ",\"token\":true");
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
  if (shown > 0U) {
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
static bool idp_create(femu_services_t *svc,
                       femu_slice_t project,
                       const femu_http1_req_t *req,
                       const femu_qparams_t *qp,
                       femu_arena_t *arena,
                       uint16_t *out_status,
                       const char **out_reason,
                       const char **out_content_type,
                       femu_slice_t *out_body) {
  femu_json_val_t body;
  bool object = femu_json_parse(req->body, arena, &body) == FEMU_JSON_OK && body.kind == FEMU_JSON_OBJECT;
  femu_slice_t id;
  if (!femu_svc_get_qparam(qp, "oauthIdpConfigId", &id) || !idp_valid_id(id)) {
    return auth_idp_reply_v2(arena, 400U, kInvalidConfigId, AUTH_OUT);
  }
  if (!object) return idp_reply_invalid(arena, AUTH_OUT);
  idp_oidc_t c;
  bool found = false;
  uint64_t seq = 0U;
  if (!idp_load(svc, id, arena, &found, &seq, &c)) return auth_reply_oom(arena, AUTH_OUT);
  if (found) {
    femu_sbuf_t b;
    femu_sbuf_init(&b, arena, 128U + id.len);
    (void)femu_sbuf_puts(&b, "CONFIGURATION_EXISTS : The OAuthIdpConfig already exists with config_id: ");
    (void)femu_sbuf_put(&b, id.ptr, id.len);
    (void)femu_sbuf_put_byte(&b, '\0');
    femu_slice_t message;
    if (!femu_sbuf_finish_arena(&b, &message)) return auth_reply_oom(arena, AUTH_OUT);
    return auth_idp_reply_v2(arena, 409U, (const char *)message.ptr, AUTH_OUT);
  }
  const femu_json_val_t *jclient = femu_json_object_get(&body, femu_slice_from_cstr("clientId"));
  if (jclient == NULL || jclient->kind != FEMU_JSON_STRING || jclient->u.str_val.len == 0U) {
    return auth_idp_reply_v2(arena, 400U, "MISSING_OAUTH_CLIENT_ID : Client_id in OAuthIdpConfig cannot be empty.", AUTH_OUT);
  }
  const femu_json_val_t *jissuer = femu_json_object_get(&body, femu_slice_from_cstr("issuer"));
  if (jissuer != NULL && jissuer->kind == FEMU_JSON_STRING && !auth_idp_valid_url(jissuer->u.str_val, true)) {
    return auth_idp_reply_v2(arena, 400U, "INVALID_ISSUER : Issuer in OAuthIdpConfig should be a valid URL.", AUTH_OUT);
  }
  const femu_json_val_t *jtypes = femu_json_object_get(&body, femu_slice_from_cstr("responseType"));
  const femu_json_val_t *jid = jtypes != NULL && jtypes->kind == FEMU_JSON_OBJECT ? femu_json_object_get(jtypes, femu_slice_from_cstr("idToken")) : NULL;
  const femu_json_val_t *jcode = jtypes != NULL && jtypes->kind == FEMU_JSON_OBJECT ? femu_json_object_get(jtypes, femu_slice_from_cstr("code")) : NULL;
  bool wants_id = jid != NULL && jid->kind == FEMU_JSON_BOOL && jid->u.bool_val;
  bool wants_code = jcode != NULL && jcode->kind == FEMU_JSON_BOOL && jcode->u.bool_val;
  if (wants_id && wants_code) {
    return auth_idp_reply_v2(arena, 400U,
                        "INVALID_CONFIG : response_type should have exactly one of 'idToken' and 'code' being true. Setting both "
                        "types to be true ('{code: true, idToken: true}') is not yet supported.",
                        AUTH_OUT);
  }
  if (wants_code) {
    const femu_json_val_t *jsecret = femu_json_object_get(&body, femu_slice_from_cstr("clientSecret"));
    if (jsecret == NULL || jsecret->kind != FEMU_JSON_STRING || jsecret->u.str_val.len == 0U) {
      return auth_idp_reply_v2(arena, 400U, "INVALID_CONFIG : client_secret cannot be empty for code flow.", AUTH_OUT);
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
    return idp_reply_invalid(arena, AUTH_OUT);
  }
  idp_list_t l;
  if (!idp_list_all(svc, arena, &l)) return auth_reply_oom(arena, AUTH_OUT);
  if (l.count >= AUTH_IDP_MAX_CONFIGS) return auth_idp_reply_v2(arena, 400U, "QUOTA_EXCEEDED : too many provider configurations", AUTH_OUT);
  uint64_t next = idp_next_seq(svc);
  if (!idp_store(svc, &c, next, true, arena)) return auth_reply_oom(arena, AUTH_OUT);
  return idp_reply_config(svc, project, &c, arena, AUTH_OUT);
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
    if (idp_is(f, "displayName")) {
      ok = idp_optional_string(body, "displayName", &c->has_display_name, &c->display_name);
    } else if (idp_is(f, "enabled")) {
      ok = idp_optional_bool(body, "enabled", false, &c->enabled);
    } else if (idp_is(f, "clientId")) {
      ok = idp_required_string(body, "clientId", &c->client_id);
    } else if (idp_is(f, "issuer")) {
      ok = idp_required_string(body, "issuer", &c->issuer);
    } else if (idp_is(f, "clientSecret")) {
      ok = idp_optional_string(body, "clientSecret", &c->has_client_secret, &c->client_secret);
    } else if (idp_is(f, "responseType")) {
      ok = idp_parse_response_type(femu_json_object_get(body, femu_slice_from_cstr("responseType")), c);
    } else if (idp_is(f, "responseType.idToken")) {
      ok = idp_nested_bool(body, "idToken", &c->id_token);
    } else if (idp_is(f, "responseType.code")) {
      ok = idp_nested_bool(body, "code", &c->code);
    } else if (idp_is(f, "responseType.token")) {
      ok = idp_nested_bool(body, "token", &c->token);
    } else {
      ok = idp_is(f, "name");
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
  size_t a = n > 0U && idp_is(s[0], "identitytoolkit.googleapis.com") ? 1U : 0U;
  return rp->custom_method.len == 0U && n == a + 3U && idp_is(s[a], "admin") && idp_is(s[a + 1U], "v2") &&
         idp_is(s[a + 2U], "defaultSupportedIdps");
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
  if (svc->profile.kind != FEMU_PROFILE_STRICT) return false;
  femu_slice_t project, id;
  bool has_id = false, raw_tenant = false;
  auth_idp_collection_t collection = AUTH_IDP_OIDC;
  if (idp_supported_list_route(rp)) {
    if (!idp_is(req->method, "GET")) return false;
    if (!admin_bypass) return auth_config_reply_admin_refusal(req, qp, arena, AUTH_OUT);
    return auth_default_idp_reply_supported(arena, AUTH_OUT);
  }
  if (!idp_route(rp, &collection, &project, &id, &has_id, &raw_tenant)) return false;
  bool post = idp_is(req->method, "POST"), get = idp_is(req->method, "GET"), patch = idp_is(req->method, "PATCH"),
       del = idp_is(req->method, "DELETE");
  if (has_id ? !(get || patch || del) : !(post || get)) return false;
  if (!admin_bypass) return auth_config_reply_admin_refusal(req, qp, arena, AUTH_OUT);
  if (raw_tenant) return auth_idp_reply_v2(arena, 404U, "CONFIGURATION_NOT_FOUND", AUTH_OUT);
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
  if (!idp_valid_id(id)) return idp_reply_invalid(arena, AUTH_OUT);
  idp_oidc_t c;
  bool found = false;
  uint64_t seq = 0U;
  if (!idp_load(svc, id, arena, &found, &seq, &c)) return auth_reply_oom(arena, AUTH_OUT);
  /* Missing from the addressed scope (`management_answer`: a 404 is CONFIGURATION_NOT_FOUND). */
  if (!found) return auth_idp_reply_v2(arena, 404U, "CONFIGURATION_NOT_FOUND", AUTH_OUT);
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
  if (femu_json_parse(req->body, arena, &body) != FEMU_JSON_OK || body.kind != FEMU_JSON_OBJECT) return idp_reply_invalid(arena, AUTH_OUT);
  femu_slice_t mask = femu_slice_from_bytes(NULL, 0U);
  (void)femu_svc_get_qparam(qp, "updateMask", &mask);
  if (!idp_patch(&body, mask, &c)) return idp_reply_invalid(arena, AUTH_OUT);
  if (!idp_store(svc, &c, seq, false, arena)) return auth_reply_oom(arena, AUTH_OUT);
  return idp_reply_config(svc, project, &c, arena, AUTH_OUT);
}
