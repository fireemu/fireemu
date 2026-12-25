#include "femu_auth_internal.h"
#include "femu_auth_saml_xml.h"
#include "femu_auth_saml_verify_rules.h"
#include "femu_crypto.h"
#include <stdlib.h>
#include <string.h>

#define DS "http://www.w3.org/2000/09/xmldsig#"
#define MORE "http://www.w3.org/2001/04/xmldsig-more#"
#define ENC "http://www.w3.org/2001/04/xmlenc#"
#define EXC "http://www.w3.org/2001/10/xml-exc-c14n#"
#define ASSERTION "urn:oasis:names:tc:SAML:2.0:assertion"
#define PROTOCOL "urn:oasis:names:tc:SAML:2.0:protocol"
#define S femu_slice_from_cstr

extern size_t saml_conditions(sx *, sx *, const char *, const char *, const char *, const char *,
                              int64_t, uint32_t, uint8_t *, size_t);

typedef struct {
  uint8_t scope[32], session[32];
  uint64_t generation;
  int64_t expiry;
  char id[34];
} saml_entry;

#define SAML_REQUESTS 10000U
/* The requests one service sent and awaits the answers to: made at the first request, freed with the service. A test
 * world has a table of its own, so it never correlates an answer with a request of another world. */
struct femu_saml_requests {
  saml_entry entries[SAML_REQUESTS];
};

void femu_saml_requests_free(struct femu_saml_requests *table) { free(table); }

/* The found identifier is copied into the caller's buffer, so no pointer into the table leaves this function. */
static void saml_session(struct femu_saml_requests *table, const uint8_t *scope, uint64_t generation, femu_slice_t session,
                         int64_t now, const uint8_t *insert, char *result) {
  if (session.len != 32U || table == NULL) return;
  saml_entry *slot = table->entries;
  for (size_t i = 0; i < SAML_REQUESTS; ++i) {
    saml_entry *r = table->entries + i;
    if (!saml_live(r->expiry, now, r->id[0] != 0)) {
      if (insert) {
        r->id[0] = 0;
        slot = r;
      }
      continue;
    }
    if (r->generation == generation && !memcmp(scope, r->scope, 32) && !memcmp(session.ptr, r->session, 32)) {
      slot = r;
      if (result) memcpy(result, r->id, sizeof r->id);
      break;
    }
    if (slot->id[0] && r->expiry < slot->expiry) slot = r;
  }
  if (insert) {
    memcpy(slot->scope, scope, 32);
    memcpy(slot->session, session.ptr, 32);
    slot->generation = generation;
    slot->expiry = saml_expiry(now);
    slot->id[0] = '_';
    memcpy(slot->id + 1, insert, 32);
  }
}

bool femu_saml_remember(struct femu_saml_requests **table, const uint8_t scope[32], uint64_t generation, femu_slice_t session,
                        femu_slice_t request, int64_t now) {
  if (session.len != 32U || request.len != 32U) return false;
  if (*table == NULL && (*table = calloc(1U, sizeof(**table))) == NULL) return false;
  saml_session(*table, scope, generation, session, now, request.ptr, NULL);
  return true;
}

static const char *saml_string(femu_arena_t *a, const femu_json_val_t *obj, const char *name) {
  if (!obj || obj->kind != FEMU_JSON_OBJECT) return NULL;
  const femu_json_val_t *v = femu_json_object_get(obj, S(name));
  if (!v || v->kind != FEMU_JSON_STRING) return NULL;
  femu_slice_t s = v->u.str_val;
  if (!s.ptr || !saml_config_text(s.ptr, s.len)) return NULL;
  char *copy = femu_arena_alloc(a, s.len + 1);
  if (!copy) return NULL;
  memcpy(copy, s.ptr, s.len);
  copy[s.len] = 0;
  return copy;
}

static bool saml_decode(femu_arena_t *a, femu_slice_t input, femu_slice_t *out) {
  uint8_t *p = femu_arena_alloc(a, input.len + 3U);
  if (!p) return false;
  size_t n = 0;
  for (size_t i = 0; i < input.len; ++i)
    if (!saml_space(input.ptr[i])) p[n++] = input.ptr[i];
  while (n && p[n-1] == '=') --n;
  if (!n || memchr(p, '=', n)) return false;
  while (n % 4U) p[n++] = '=';
  return femu_base64_std_decode(femu_slice_from_bytes(p, n), a, out) == FEMU_CRYPTO_OK;
}

static unsigned saml_algorithm(sx *method, bool signature) {
  const char *uri = sx_attr(method, "Algorithm");
  if (!uri) return 0;
  return saml_bits(!strcmp(uri, signature ? DS "rsa-sha1" : DS "sha1"),
                   !strcmp(uri, signature ? MORE "rsa-sha256" : ENC "sha256"),
                   !strcmp(uri, signature ? MORE "rsa-sha384" : MORE "sha384"),
                   !strcmp(uri, signature ? MORE "rsa-sha512" : ENC "sha512"));
}

static char *saml_canonical(sx *node, sx *omit, sx *method) {
  const char *uri = sx_attr(method, "Algorithm");
  if (!uri || (strcmp(uri, EXC) && strcmp(uri, EXC "WithComments"))) return NULL;
  const char *list = sx_attr(sx_child(method, EXC, "InclusiveNamespaces"), "PrefixList");
  return sx_c14n(node, omit, list ? list : "", strcmp(uri, EXC) != 0);
}

typedef enum { VALID, INVALID, BAD_SIGNATURE, UNSIGNED_XML } saml_result;
typedef struct {
  femu_arena_t *arena;
  femu_slice_t *keys;
  size_t count;
} saml_context;

/* 参照の解決先は署名の直接の親だけに限定する。 */
static saml_result saml_enveloped(saml_context *ctx, sx *parent, sx *sig) {
  sx *info = sx_child(sig, DS, "SignedInfo");
  sx *ref = sx_child(info, DS, "Reference");
  const char *id = sx_attr(parent, "ID"), *uri = sx_attr(ref, "URI");
  if (!ref || !id || sx_next(ref, DS, "Reference")) return INVALID;
  if (!uri || *uri != '#' || strcmp(uri + 1, id)) return BAD_SIGNATURE;
  sx *transforms = sx_child(ref, DS, "Transforms"), *canonical = NULL;
  bool enveloped = false;
  for (sx *t = sx_child(transforms, DS, "Transform"); t; t = sx_next(t, DS, "Transform")) {
    const char *alg = sx_attr(t, "Algorithm");
    if (!alg) return INVALID;
    if (!strcmp(alg, DS "enveloped-signature")) enveloped = true;
    else if (!strcmp(alg, EXC) || !strcmp(alg, EXC "WithComments")) canonical = t;
    else return INVALID;
  }
  unsigned hash = saml_algorithm(sx_child(ref, DS, "DigestMethod"), false);
  unsigned rsa = saml_algorithm(sx_child(info, DS, "SignatureMethod"), true);
  const char *d = sx_text(sx_child(ref, DS, "DigestValue"));
  const char *v = sx_text(sx_child(sig, DS, "SignatureValue"));
  femu_slice_t digest, value;
  if (!saml_methods(enveloped, canonical != NULL, hash, rsa) || !d || !v ||
      !saml_decode(ctx->arena, S(d), &digest) || !saml_decode(ctx->arena, S(v), &value)) return INVALID;
  char *signed_info = saml_canonical(info, NULL, sx_child(info, DS, "CanonicalizationMethod"));
  if (!signed_info) return INVALID;
  bool ok = false;
  for (size_t i = 0; !ok && i < ctx->count; ++i)
    ok = femu_saml_rsa(ctx->keys[i], S(signed_info), value, rsa);
  free(signed_info);
  if (!ok) return BAD_SIGNATURE;
  char *body = saml_canonical(parent, sig, canonical);
  if (!body) return INVALID;
  uint8_t actual[64];
  femu_saml_hash(S(body), hash, actual);
  free(body);
  return digest.len == hash / 8 && !memcmp(digest.ptr, actual, digest.len) ? VALID : BAD_SIGNATURE;
}

static saml_result saml_select(saml_context *ctx, sx *root, sx **selected) {
  if (!sx_is(root, PROTOCOL, "Response")) return INVALID;
  sx *first = sx_child(root, ASSERTION, "Assertion");
  if (!first && sx_child(root, ASSERTION, "EncryptedAssertion")) return INVALID;
  sx *sig = sx_child(root, DS, "Signature");
  if (sig) {
    saml_result r = saml_enveloped(ctx, root, sig);
    if (r != VALID) return r;
  }
  for (sx *node = first; node; node = sx_next(node, ASSERTION, "Assertion")) {
    sx *inner = sx_child(node, DS, "Signature");
    if (!inner) continue;
    saml_result r = saml_enveloped(ctx, node, inner);
    if (r != VALID) return r;
    if (!*selected) *selected = node;
  }
  switch (saml_selection(sig != NULL, *selected != NULL, sx_contains(root, DS, "Signature"))) {
    case 1: return VALID;
    case 2: *selected = first; return first ? VALID : INVALID;
    case 3: return BAD_SIGNATURE;
    default: return UNSIGNED_XML;
  }
}

size_t femu_saml_verify(struct femu_saml_requests *table, const uint8_t scope[32], uint64_t generation, femu_slice_t session,
                        const femu_json_val_t *config, femu_slice_t payload, int64_t seconds,
                        uint32_t nanos, uint8_t *output, size_t capacity) {
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 4096)) return 0;
  const femu_json_val_t *idp = femu_json_object_get(config, S("idpConfig"));
  const femu_json_val_t *sp = femu_json_object_get(config, S("spConfig"));
  const femu_json_val_t *certs = idp && idp->kind == FEMU_JSON_OBJECT ?
      femu_json_object_get(idp, S("idpCertificates")) : NULL;
  saml_result status = INVALID;
  size_t len = 0;
  sx *root = NULL, *selected = NULL;
  femu_slice_t xml;
  if (!certs || certs->kind != FEMU_JSON_ARRAY || payload.len > 349528U ||
      !saml_decode(&arena, payload, &xml) || !saml_size_ok(payload.len, xml.len) ||
      memchr(xml.ptr, 0, xml.len) || !femu_utf8_validate(xml.ptr, xml.len)) goto done;
  saml_context ctx = {&arena, femu_arena_alloc(&arena, sizeof(femu_slice_t) * certs->u.array_val.count), 0};
  if (!ctx.keys) goto done;
  for (size_t i = 0; i < certs->u.array_val.count; ++i) {
    const char *pem = saml_string(&arena, &certs->u.array_val.items[i], "x509Certificate");
    if (pem && femu_saml_cert_ok(S(pem))) ctx.keys[ctx.count++] = S(pem);
  }
  char *text = femu_arena_alloc(&arena, xml.len + 1);
  if (!text || !ctx.count) goto done;
  memcpy(text, xml.ptr, xml.len);
  text[xml.len] = 0;
  root = sx_parse(text);
  if (!root) goto done;
  status = saml_select(&ctx, root, &selected);
  if (status == VALID) {
    char request[34] = {0};
    saml_session(table, scope, generation, session, seconds, NULL, request);
    const char *url = saml_string(&arena, sp, "callbackUri");
    const char *issuer = saml_string(&arena, idp, "idpEntityId");
    const char *entity = saml_string(&arena, sp, "spEntityId");
    if (url && issuer && entity)
      len = saml_conditions(root, selected, url, issuer, entity, *request ? request : NULL, seconds, nanos, output, capacity);
    else status = INVALID;
  }
done:
  sx_free(root);
  femu_arena_destroy(&arena);
  if (status == VALID) return len;
  const char *error = status == UNSIGNED_XML ?
      "{\"error\":\"INVALID_IDP_RESPONSE : Missing signature in Assertion and Response enclosing it (if present).\"}" :
      status == BAD_SIGNATURE ? "{\"error\":\"INVALID_IDP_RESPONSE : Failed to verify the signature in SAMLResponse\"}" :
      "{\"error\":\"INVALID_IDP_RESPONSE\"}";
  len = strlen(error);
  if (capacity < len) return 0;
  memcpy(output, error, len);
  return len;
}
