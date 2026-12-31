/* Auth strict 8: the strict profile verifies a signed OIDC ID token in `accounts:signInWithIdp` with the issuer keys
   given at startup (`auth.idpSigners`, AUTH-FEDERATION owner decision O4), and never accepts the unsigned fixture IdP.

   Reference: adapter-http tests/auth_strict_idp_signers.rs (the tables below are its own), oidc.rs
   `LocalOidcTrust::check`/`verify`/`verified_claims`, identity_toolkit.rs `strict_idp_trust` 15397-15459, `jws_kid`,
   `used_credential_key`; idp_signers.rs `IdpSignerTrust`; config.rs `parse_idp_assertions` 5333-5372. Production's
   refusals are AUTH-FEDERATION record-oidc (run 39209e).

   test/test_main.c includes this file after test_strict_auth_7.inc, whose helpers (and theirs) it shares; each suite
   is listed in FEMU_TEST_SUITES_STRICT_AUTH_8 and in test/suites/69-strict-auth-8.suite. */

#include "femu_auth_dispatch_rules.h"

#define FEMU_TEST_SUITES_STRICT_AUTH_8(X)         \
  X(test_strict_auth_8_signed_sign_in)            \
  X(test_strict_auth_8_token_refusals)            \
  X(test_strict_auth_8_time_bounds)               \
  X(test_strict_auth_8_key_selection)             \
  X(test_strict_auth_8_provider_refusals)         \
  X(test_strict_auth_8_accepts)                   \
  X(test_strict_auth_8_nonce)                     \
  X(test_strict_auth_8_nonce_release)             \
  X(test_strict_auth_8_tenant_scope)              \
  X(test_strict_auth_8_hostile_input)             \
  X(test_strict_auth_8_fixture_profiles)          \
  X(test_strict_auth_8_config)                    \
  X(test_strict_auth_8_used_set)                  \
  X(test_strict_auth_8_answer_shape)              \
  X(test_strict_auth_8_create_auth_uri)           \
  X(test_strict_auth_8_sign_in_attributes)       \
  X(test_strict_auth_8_mfa_attributes)           \
  X(test_strict_auth_8_mfa_pict)                 \
  X(test_strict_auth_8_continuation_generation)  \
  X(test_strict_auth_8_prune_retired_pending) \
  X(test_strict_auth_8_hook_configuration) \
  X(test_strict_auth_8_saml_provider_admission) \
  X(test_strict_auth_8_profile_text)

#define A8_ISSUER "https://issuer.example.test/oidc/run"
#define A8_PROVIDER "oidc.strict"
#define A8_CLIENT "strict-client"
#define A8_NOW 1700004000LL

static const char kA8Signature[] = "INVALID_IDP_RESPONSE : Unable to verify the ID Token signature.";
static const char kA8Unparsable[] = "INVALID_IDP_RESPONSE : Unable to parse the ID Token.";
static const char kA8NotFound[] = "OPERATION_NOT_ALLOWED : The identity provider configuration is not found.";
static const char kA8Disabled[] = "OPERATION_NOT_ALLOWED : The identity provider configuration is disabled.";
static const char kA8Unreachable[] = "INVALID_IDP_RESPONSE : Error connecting to the given credential's issuer.";
static const char kA8NonceMissing[] = "MISSING_OR_INVALID_NONCE : Nonce is missing in the request.";
static const char kA8Duplicate[] =
    "MISSING_OR_INVALID_NONCE : Duplicate credential received. Please try again with a new credential.";
static const char kA8Unobserved[] = "INVALID_IDP_RESPONSE";

/* A strict environment (tenants allowed) whose `auth.idpSigners` lists A8_ISSUER with kSa2TestSigner under `k1`,
   and project p1's enabled provider oidc.strict for that issuer and A8_CLIENT. */
typedef struct {
  sac_env_t e;
  femu_profile_idp_issuer_t issuers[2];
  femu_profile_idp_key_t keys[3];
} a8_env_t;

static void a8_key(femu_profile_idp_key_t *k, const char *issuer, const char *kid, const femu_rsa2048_key_t *key) {
  k->issuer = femu_slice_from_cstr(issuer);
  k->kid = femu_slice_from_cstr(kid);
  k->n_be = sa2_modulus(key);
  k->e_be = femu_slice_from_bytes((const uint8_t *)"\x01\x00\x01", 3U);
}

static void a8_set_signers(a8_env_t *x, size_t issuers, size_t keys) {
  x->e.svc.profile.auth_idp_issuers = x->issuers;
  x->e.svc.profile.auth_idp_issuer_count = issuers;
  x->e.svc.profile.auth_idp_keys = x->keys;
  x->e.svc.profile.auth_idp_key_count = keys;
}

static uint16_t a8_provider(a8_env_t *x, const char *tenant, const char *id, const char *issuer, bool enabled) {
  const char *path = sa5_fmt(&x->e, "/identitytoolkit.googleapis.com/v2/projects/p1%s%s/oauthIdpConfigs",
                             tenant != NULL ? "/tenants/" : "", tenant != NULL ? tenant : "");
  return sac_owner(&x->e, "POST", path, sa5_fmt(&x->e, "oauthIdpConfigId=%s", id),
                   sa5_fmt(&x->e, "{\"clientId\":\"" A8_CLIENT "\",\"issuer\":\"%s\",\"enabled\":%s,"
                                  "\"responseType\":{\"idToken\":true}}",
                           issuer, enabled ? "true" : "false"));
}

static uint16_t a8_patch_enabled(a8_env_t *x, bool enabled) {
  return sac_owner(&x->e, "PATCH", "/identitytoolkit.googleapis.com/v2/projects/p1/oauthIdpConfigs/" A8_PROVIDER,
                   "updateMask=enabled", enabled ? "{\"enabled\":true}" : "{\"enabled\":false}");
}

static void a8_open(a8_env_t *x, sac_profile_t profile) {
  memset(x, 0, sizeof(*x));
  sat_open(&x->e, profile);
  x->issuers[0].issuer = femu_slice_from_cstr(A8_ISSUER);
  a8_key(&x->keys[0], A8_ISSUER, "k1", &kSa2TestSigner);
  a8_set_signers(x, 1U, 1U);
  x->e.svc.profile.auth_idp_assertions_signed = true;
  if (profile != SAC_EMULATOR) CHECK(a8_provider(x, NULL, A8_PROVIDER, A8_ISSUER, true) == 200U);
}

static const char *a8_b64(a8_env_t *x, femu_slice_t raw) {
  femu_slice_t out;
  CHECK(femu_base64url_encode(raw, &x->e.arena, &out) == FEMU_CRYPTO_OK);
  return sa5_fmt(&x->e, "%.*s", (int)out.len, (const char *)out.ptr);
}

/* `header.claims.signature`, signed with `key` (`NULL`: an empty signature). */
static const char *a8_jws(a8_env_t *x, const femu_rsa2048_key_t *key, const char *header, const char *claims) {
  const char *input = sa5_fmt(&x->e, "%s.%s", a8_b64(x, femu_slice_from_cstr(header)), a8_b64(x, femu_slice_from_cstr(claims)));
  if (key == NULL) return sa5_fmt(&x->e, "%s.", input);
  uint8_t sig[FEMU_RSA2048_BYTES];
  CHECK(femu_rsa2048_sign_pkcs1_sha256(key, femu_slice_from_cstr(input), sig));
  return sa5_fmt(&x->e, "%s.%s", input, a8_b64(x, femu_slice_from_bytes(sig, sizeof(sig))));
}

static const char kA8Header[] = "{\"alg\":\"RS256\",\"typ\":\"JWT\",\"kid\":\"k1\"}";

/* The default claims (`claims()`): sub, iss, aud, iat now, exp a minute later, then `extra` members. */
static const char *a8_claims(a8_env_t *x, const char *extra) {
  return sa5_fmt(&x->e, "{\"sub\":\"strict-subject\",\"iss\":\"" A8_ISSUER "\",\"aud\":\"" A8_CLIENT "\",\"iat\":%lld,\"exp\":%lld%s}",
                 A8_NOW, A8_NOW + 60LL, extra);
}

static const char *a8_token(a8_env_t *x, const char *claims) {
  return a8_jws(x, &kSa2TestSigner, kA8Header, claims);
}

/* A sign-in body for `provider` with `token`, `form` appended to the post body and `extra` members to the body. */
static const char *a8_body(a8_env_t *x, const char *provider, const char *token, const char *form, const char *extra) {
  return sa5_fmt(&x->e, "{\"requestUri\":\"http://localhost\",\"postBody\":\"providerId=%s&id_token=%s%s\","
                        "\"returnSecureToken\":true%s}",
                 provider, token, form, extra);
}

static uint16_t a8_sign_in(a8_env_t *x, const char *body) {
  return sac_client(&x->e, "signInWithIdp", body);
}

/* The number of accounts of project p1 (the owner's `accounts:query`). */
static long a8_users(a8_env_t *x) {
  CHECK(sac_owner_post(&x->e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:query", "{\"returnUserInfo\":false}") == 200U);
  const char *hit = strstr((const char *)x->e.c.body.ptr, "\"recordsCount\":\"");
  CHECK(hit != NULL);
  return strtol(hit + 16, NULL, 10);
}

/* The answer is 400 with exactly `message` (JSON-escaped as the answer writes it). */
static bool a8_is_refusal(a8_env_t *x, uint16_t st, const char *message) {
  femu_json_val_t v;
  memset(&v, 0, sizeof(v));
  v.kind = FEMU_JSON_STRING;
  v.u.str_val = femu_slice_from_cstr(message);
  femu_slice_t quoted;
  CHECK(femu_json_write(&v, &x->e.arena, &quoted) == FEMU_JSON_OK);
  const char *want = sa5_fmt(&x->e, "{\"error\":{\"code\":400,\"message\":%.*s,", (int)quoted.len, (const char *)quoted.ptr);
  if (st == 400U && x->e.c.body.len >= strlen(want) && memcmp(x->e.c.body.ptr, want, strlen(want)) == 0) return true;
  fprintf(stderr, "want 400 %s, got %u %.*s\n", message, (unsigned)st, (int)x->e.c.body.len, (const char *)x->e.c.body.ptr);
  return false;
}

/* A refusal that changes nothing: no account is made or changed in number, no token is minted. */
static bool a8_refused(a8_env_t *x, const char *body, const char *message) {
  long before = a8_users(x);
  uint16_t st = a8_sign_in(x, body);
  bool ok = a8_is_refusal(x, st, message) && !sac_has(&x->e, "idToken");
  return ok && a8_users(x) == before;
}

static bool a8_signed_in(a8_env_t *x, const char *body) {
  uint16_t st = a8_sign_in(x, body);
  if (st == 200U && sac_has(&x->e, "\"idToken\":")) return true;
  fprintf(stderr, "want a sign-in, got %u %.*s\n", (unsigned)st, (int)x->e.c.body.len, (const char *)x->e.c.body.ptr);
  return false;
}

static const char *a8_hashed(a8_env_t *x, const char *raw) {
  uint8_t d[32];
  femu_sha256(femu_slice_from_cstr(raw), d);
  char *hex = (char *)femu_arena_alloc(&x->e.arena, 65U);
  CHECK(hex != NULL);
  for (size_t i = 0U; i < 32U; i++) snprintf(hex + 2U * i, 3U, "%02x", d[i]);
  return hex;
}

/* A token the configured key verifies signs in; the same identity again is the same account
   (`strict_signs_in_with_a_token_the_configured_issuer_key_verifies`). */
static FEMU_TEST_NOINLINE void test_strict_auth_8_signed_sign_in(void) {
  for (int profile = SAC_STRICT; profile <= SAC_EXACT; profile++) {
    a8_env_t x;
    a8_open(&x, (sac_profile_t)profile);
    const char *body = a8_body(&x, A8_PROVIDER, a8_token(&x, a8_claims(&x, "")), "", "");
    CHECK(a8_signed_in(&x, body));
    CHECK(sac_has(&x.e, "\"providerId\":\"" A8_PROVIDER "\""));
    const char *uid = sa2_member(&x.e, "localId");
    CHECK(a8_signed_in(&x, body));
    CHECK(strcmp(sa2_member(&x.e, "localId"), uid) == 0);
    CHECK(a8_users(&x) == 1L);

    const char *token = a8_token(&x, a8_claims(&x, ""));
    const char *callbacks[] = {"https://localhost/callback", "HTTPS://localhost/callback", "com.example.app:/callback",
                               "/callback", "1protocol:/callback", ""};
    for (size_t i = 0U; i < sizeof(callbacks) / sizeof(callbacks[0]); i++) {
      const char *callback = sa5_fmt(&x.e, "{\"requestUri\":\"%s\",\"postBody\":\"providerId=" A8_PROVIDER
                                          "&id_token=%s\",\"returnSecureToken\":true}", callbacks[i], token);
      if (i < 3U) {
        CHECK(a8_signed_in(&x, callback));
        CHECK(strcmp(sa2_member(&x.e, "localId"), uid) == 0);
      } else {
        CHECK(a8_refused(&x, callback, "INVALID_REQUEST_URI"));
      }
    }
    CHECK(a8_refused(&x, "{}", "MISSING_REQUEST_URI"));
    /* Linking an identity already owned by a different account returns a credential only when requested. */
    const char *other = sa5_fmt(&x.e, "{\"sub\":\"second-subject\",\"iss\":\"" A8_ISSUER "\",\"aud\":\"" A8_CLIENT "\",\"iat\":%lld,\"exp\":%lld}",
                               A8_NOW, A8_NOW + 60LL);
    CHECK(a8_signed_in(&x, a8_body(&x, A8_PROVIDER, a8_token(&x, other), "", "")));
    const char *second_token = sa2_member(&x.e, "idToken");
    const char *link = sa5_fmt(&x.e, ",\"idToken\":\"%s\"", second_token);
    const char *with_credential = sa5_fmt(&x.e, "%s,\"returnIdpCredential\":true", link);
    CHECK(a8_refused(&x, a8_body(&x, A8_PROVIDER, token, "", link), "FEDERATED_USER_ID_ALREADY_LINKED"));
    CHECK(a8_sign_in(&x, a8_body(&x, A8_PROVIDER, token, "", with_credential)) == 200U);
    CHECK(sac_has(&x.e, "\"errorMessage\":\"FEDERATED_USER_ID_ALREADY_LINKED\""));
    CHECK(sac_has(&x.e, "\"providerId\":\"" A8_PROVIDER "\"") && !sac_has(&x.e, "\"refreshToken\":"));
    CHECK(a8_users(&x) == 2L);
    sac_close(&x.e);
  }
}

/* What the configured keys do not verify, and the request shapes strict refuses
   (`strict_refuses_tokens_the_configured_keys_do_not_verify`, `strict_refuses_the_unsigned_fixture_idp`). */
static FEMU_TEST_NOINLINE void test_strict_auth_8_token_refusals(void) {
  a8_env_t x;
  a8_open(&x, SAC_STRICT);
  const char *good = a8_token(&x, a8_claims(&x, ""));
  /* One signature byte changed. */
  char *bad_sig = (char *)sa5_fmt(&x.e, "%s", good);
  char *last = strrchr(bad_sig, '.') + 1;
  *last = *last == 'A' ? 'B' : 'A';
  /* The signature of one token on another's header and claims. */
  const char *other_claims = a8_token(&x, a8_claims(&x, ",\"email\":\"x@example.com\""));
  const char *spliced = sa5_fmt(&x.e, "%.*s%s", (int)(strrchr(other_claims, '.') - other_claims), other_claims, strrchr(good, '.'));
  const char *json_credential = "{\\\"sub\\\":\\\"strict-subject\\\",\\\"email\\\":\\\"fixture@example.test\\\"}";
  const struct {
    const char *name;
    const char *body;
    const char *message;
  } cases[] = {
      {"other key", a8_body(&x, A8_PROVIDER, a8_jws(&x, w1_other_key(), kA8Header, a8_claims(&x, "")), "", ""), kA8Signature},
      {"bad signature", a8_body(&x, A8_PROVIDER, bad_sig, "", ""), kA8Signature},
      {"spliced signature", a8_body(&x, A8_PROVIDER, spliced, "", ""), kA8Signature},
      {"unsigned JWT", a8_body(&x, A8_PROVIDER, a8_jws(&x, NULL, kA8Header, a8_claims(&x, "")), "", ""), kA8Signature},
      {"alg none", a8_body(&x, A8_PROVIDER, a8_jws(&x, NULL, "{\"alg\":\"none\",\"kid\":\"k1\"}", a8_claims(&x, "")), "", ""),
       kA8Signature},
      {"alg none signed", a8_body(&x, A8_PROVIDER, a8_jws(&x, &kSa2TestSigner, "{\"alg\":\"none\",\"kid\":\"k1\"}", a8_claims(&x, "")), "", ""),
       kA8Signature},
      {"HS256", a8_body(&x, A8_PROVIDER, a8_jws(&x, &kSa2TestSigner, "{\"alg\":\"HS256\",\"kid\":\"k1\"}", a8_claims(&x, "")), "", ""),
       kA8Signature},
      {"crit", a8_body(&x, A8_PROVIDER, a8_jws(&x, &kSa2TestSigner, "{\"alg\":\"RS256\",\"kid\":\"k1\",\"crit\":[\"x\"]}", a8_claims(&x, "")), "", ""),
       kA8Signature},
      {"b64", a8_body(&x, A8_PROVIDER, a8_jws(&x, &kSa2TestSigner, "{\"alg\":\"RS256\",\"kid\":\"k1\",\"b64\":false}", a8_claims(&x, "")), "", ""),
       kA8Signature},
      {"no kid", a8_body(&x, A8_PROVIDER, a8_jws(&x, &kSa2TestSigner, "{\"alg\":\"RS256\"}", a8_claims(&x, "")), "", ""), kA8Signature},
      {"kid not a string", a8_body(&x, A8_PROVIDER, a8_jws(&x, &kSa2TestSigner, "{\"alg\":\"RS256\",\"kid\":1}", a8_claims(&x, "")), "", ""),
       kA8Signature},
      {"header not an object", a8_body(&x, A8_PROVIDER, a8_jws(&x, &kSa2TestSigner, "[1]", a8_claims(&x, "")), "", ""), kA8Signature},
      {"header not JSON", a8_body(&x, A8_PROVIDER, a8_jws(&x, &kSa2TestSigner, "{alg", a8_claims(&x, "")), "", ""), kA8Unparsable},
      {"claims not an object", a8_body(&x, A8_PROVIDER, a8_token(&x, "[\"sub\"]"), "", ""), kA8Unparsable},
      {"claims not JSON", a8_body(&x, A8_PROVIDER, a8_token(&x, "{sub"), "", ""), kA8Unparsable},
      {"garbage", a8_body(&x, A8_PROVIDER, "fireemu-garbage", "", ""), kA8Unparsable},
      {"two segments", a8_body(&x, A8_PROVIDER, "a.b", "", ""), kA8Unparsable},
      {"four segments", a8_body(&x, A8_PROVIDER, sa5_fmt(&x.e, "%s.x", good), "", ""), kA8Unparsable},
      {"empty token", a8_body(&x, A8_PROVIDER, "", "", ""), kA8Unparsable},
      {"JSON credential", a8_body(&x, A8_PROVIDER, json_credential, "", ""), kA8Unparsable},
      {"wrong iss", a8_body(&x, A8_PROVIDER, a8_token(&x, sa5_fmt(&x.e, "{\"sub\":\"s\",\"iss\":\"https://other.example.test/oidc/run\","
                                                                       "\"aud\":\"" A8_CLIENT "\",\"iat\":%lld,\"exp\":%lld}", A8_NOW, A8_NOW + 60LL)), "", ""),
       "INVALID_IDP_RESPONSE : The issuer in ID Token https://other.example.test/oidc/run does not match the expected one "
       "in config: " A8_ISSUER "."},
      {"no iss", a8_body(&x, A8_PROVIDER, a8_token(&x, sa5_fmt(&x.e, "{\"sub\":\"s\",\"aud\":\"" A8_CLIENT "\",\"iat\":%lld,\"exp\":%lld}", A8_NOW, A8_NOW + 60LL)), "", ""),
       "INVALID_IDP_RESPONSE : The issuer in ID Token  does not match the expected one in config: " A8_ISSUER "."},
      {"wrong aud", a8_body(&x, A8_PROVIDER, a8_token(&x, sa5_fmt(&x.e, "{\"sub\":\"s\",\"iss\":\"" A8_ISSUER "\",\"aud\":\"other-client\","
                                                                       "\"iat\":%lld,\"exp\":%lld}", A8_NOW, A8_NOW + 60LL)), "", ""),
       "INVALID_IDP_RESPONSE : The audience in ID Token [other-client] does not match the expected audience " A8_CLIENT "."},
      {"audiences without the client", a8_body(&x, A8_PROVIDER, a8_token(&x, sa5_fmt(&x.e, "{\"sub\":\"s\",\"iss\":\"" A8_ISSUER "\","
                                                                       "\"aud\":[\"a\",7,\"b\"],\"iat\":%lld,\"exp\":%lld}", A8_NOW, A8_NOW + 60LL)), "", ""),
       "INVALID_IDP_RESPONSE : The audience in ID Token [a, b] does not match the expected audience " A8_CLIENT "."},
      {"aud a number", a8_body(&x, A8_PROVIDER, a8_token(&x, sa5_fmt(&x.e, "{\"sub\":\"s\",\"iss\":\"" A8_ISSUER "\",\"aud\":7,"
                                                                       "\"iat\":%lld,\"exp\":%lld}", A8_NOW, A8_NOW + 60LL)), "", ""),
       "INVALID_IDP_RESPONSE : The audience in ID Token [] does not match the expected audience " A8_CLIENT "."},
      {"empty sub", a8_body(&x, A8_PROVIDER, a8_token(&x, sa5_fmt(&x.e, "{\"sub\":\"\",\"iss\":\"" A8_ISSUER "\",\"aud\":\"" A8_CLIENT "\","
                                                                       "\"iat\":%lld,\"exp\":%lld}", A8_NOW, A8_NOW + 60LL)), "", ""),
       sa5_fmt(&x.e, "INVALID_IDP_RESPONSE : ID Token does not contain user's identity in 'sub' claim: "
                     "{\"aud\":\"" A8_CLIENT "\",\"exp\":%lld,\"iat\":%lld,\"iss\":\"" A8_ISSUER "\",\"sub\":\"\"}", A8_NOW + 60LL, A8_NOW)},
      {"no sub", a8_body(&x, A8_PROVIDER, a8_token(&x, sa5_fmt(&x.e, "{\"iss\":\"" A8_ISSUER "\",\"aud\":\"" A8_CLIENT "\",\"exp\":%lld,"
                                                                       "\"iat\":%lld,\"z\":{\"b\":1,\"a\":2}}", A8_NOW + 60LL, A8_NOW)), "", ""),
       sa5_fmt(&x.e, "INVALID_IDP_RESPONSE : ID Token does not contain user's identity in 'sub' claim: "
                     "{\"aud\":\"" A8_CLIENT "\",\"exp\":%lld,\"iat\":%lld,\"iss\":\"" A8_ISSUER "\",\"z\":{\"a\":2,\"b\":1}}", A8_NOW + 60LL, A8_NOW)},
      {"sub a number", a8_body(&x, A8_PROVIDER, a8_token(&x, sa5_fmt(&x.e, "{\"sub\":5,\"iss\":\"" A8_ISSUER "\",\"aud\":\"" A8_CLIENT "\"}")), "", ""),
       "INVALID_IDP_RESPONSE : ID Token does not contain user's identity in 'sub' claim: {\"aud\":\"" A8_CLIENT "\",\"iss\":\"" A8_ISSUER "\",\"sub\":5}"},
      {"no iat", a8_body(&x, A8_PROVIDER, a8_token(&x, sa5_fmt(&x.e, "{\"sub\":\"s\",\"iss\":\"" A8_ISSUER "\",\"aud\":\"" A8_CLIENT "\",\"exp\":%lld}", A8_NOW + 60LL)), "", ""),
       kA8Unobserved},
      {"iat a fraction", a8_body(&x, A8_PROVIDER, a8_token(&x, sa5_fmt(&x.e, "{\"sub\":\"s\",\"iss\":\"" A8_ISSUER "\",\"aud\":\"" A8_CLIENT "\",\"iat\":%lld.5,\"exp\":%lld}", A8_NOW - 1LL, A8_NOW + 60LL)), "", ""),
       kA8Unobserved},
      {"exp a string", a8_body(&x, A8_PROVIDER, a8_token(&x, sa5_fmt(&x.e, "{\"sub\":\"s\",\"iss\":\"" A8_ISSUER "\",\"aud\":\"" A8_CLIENT "\",\"iat\":%lld,\"exp\":\"%lld\"}", A8_NOW, A8_NOW + 60LL)), "", ""),
       kA8Unobserved},
      {"nonce a number", a8_body(&x, A8_PROVIDER, a8_token(&x, a8_claims(&x, ",\"nonce\":7")), "&nonce=n", ""), kA8Unobserved},
      {"access token alongside", a8_body(&x, A8_PROVIDER, good, "&access_token=at", ""), kA8Unobserved},
      {"refresh token alongside", a8_body(&x, A8_PROVIDER, good, "&refresh_token=rt", ""), kA8Unobserved},
      {"access token only", "{\"requestUri\":\"http://localhost\",\"postBody\":\"providerId=" A8_PROVIDER "&access_token=at\",\"returnSecureToken\":true}",
       "INVALID_CREDENTIAL_OR_PROVIDER_ID : Invalid IdP response/credential: http://localhost?providerId=" A8_PROVIDER "&access_token=at"},
      {"no token", "{\"requestUri\":\"http://localhost\",\"postBody\":\"providerId=" A8_PROVIDER "\",\"returnSecureToken\":true}",
       "INVALID_CREDENTIAL_OR_PROVIDER_ID : Invalid IdP response/credential: http://localhost?providerId=" A8_PROVIDER},
      {"no provider", sa5_fmt(&x.e, "{\"requestUri\":\"http://localhost\",\"postBody\":\"id_token=%s\",\"returnSecureToken\":true}", good),
       "INVALID_CREDENTIAL_OR_PROVIDER_ID : Invalid IdP response/credential: http://localhost"},
      {"empty provider", a8_body(&x, "", good, "", ""), "INVALID_CREDENTIAL_OR_PROVIDER_ID : Invalid IdP response/credential: http://localhost"},
      {"mixed-case provider", a8_body(&x, "oidc.Strict", good, "", ""), kA8NotFound},
      /* A later layer replaces an earlier one, an empty value included: the verified token is the fragment's. */
      {"fragment replaces the post body", sa5_fmt(&x.e, "{\"requestUri\":\"http://localhost#id_token=\",\"postBody\":\"providerId=" A8_PROVIDER "&id_token=%s\",\"returnSecureToken\":true}", good),
       kA8Unparsable},
      {"fragment forges the provider", sa5_fmt(&x.e, "{\"requestUri\":\"http://localhost#providerId=oidc.unknown\",\"postBody\":\"providerId=" A8_PROVIDER "&id_token=%s\",\"returnSecureToken\":true}", good),
       kA8NotFound},
  };
  for (size_t i = 0U; i < sizeof(cases) / sizeof(cases[0]); i++) {
    if (!a8_refused(&x, cases[i].body, cases[i].message)) fprintf(stderr, "case: %s\n", cases[i].name);
    uint64_t refused_before = x.e.svc.strict_divergences.auth_idp_assertion;
    CHECK(a8_refused(&x, cases[i].body, cases[i].message));
    if (!strcmp(cases[i].message, kA8Signature)) CHECK(x.e.svc.strict_divergences.auth_idp_assertion == refused_before + 1U);
  }
  /* An unverified token in another member never replaces the verified one: the query's id_token is the verified
     token's, and `oauthIdToken` (an old fixture member) names another identity. */
  const char *forged = a8_jws(&x, NULL, kA8Header, sa5_fmt(&x.e, "{\"sub\":\"forged\",\"iss\":\"" A8_ISSUER "\",\"aud\":\"" A8_CLIENT "\"}"));
  CHECK(a8_signed_in(&x, sa5_fmt(&x.e, "{\"requestUri\":\"http://localhost#oauthIdToken=%s\",\"postBody\":\"providerId=" A8_PROVIDER
                                      "&id_token=%s\",\"returnSecureToken\":true}", forged, good)));
  CHECK(sac_has(&x.e, "strict-subject") && !sac_has(&x.e, "forged"));
  sac_close(&x.e);
}

/* `iat > now`, `exp <= now` and `exp <= iat` are stale, each at its boundary; the instant's fraction does not move
   them (whole seconds against the instant). */
static FEMU_TEST_NOINLINE void test_strict_auth_8_time_bounds(void) {
  a8_env_t x;
  a8_open(&x, SAC_STRICT);
  const struct {
    long long iat, exp;
    bool ok;
  } rows[] = {
      {A8_NOW, A8_NOW + 1LL, true},         /* issued now, expiring a second later */
      {A8_NOW + 1LL, A8_NOW + 61LL, false}, /* issued a second in the future */
      {A8_NOW - 60LL, A8_NOW, false},       /* expiring now */
      {A8_NOW - 60LL, A8_NOW - 1LL, false}, /* expired */
      {A8_NOW - 7200LL, A8_NOW - 3600LL, false},
      {A8_NOW + 3600LL, A8_NOW + 7200LL, false},
      {A8_NOW - 1LL, A8_NOW + 1LL, true},
      {-5LL, A8_NOW + 1LL, true},           /* a negative issue time is a time */
      {A8_NOW, INT64_MAX, true},
      {INT64_MIN, A8_NOW + 1LL, true},
  };
  for (int frac = 0; frac < 2; frac++) {
    x.e.c.now = femu_i128_from_sec_nanos(A8_NOW, frac == 0 ? 0U : 999999999U);
    for (size_t i = 0U; i < sizeof(rows) / sizeof(rows[0]); i++) {
      const char *claims = sa5_fmt(&x.e, "{\"sub\":\"s%zu\",\"iss\":\"" A8_ISSUER "\",\"aud\":\"" A8_CLIENT "\",\"iat\":%lld,\"exp\":%lld}", i,
                                   rows[i].iat, rows[i].exp);
      const char *body = a8_body(&x, A8_PROVIDER, a8_token(&x, claims), "", "");
      if (rows[i].ok) {
        CHECK(a8_signed_in(&x, body));
      } else {
        CHECK(a8_refused(&x, body, sa5_fmt(&x.e, "INVALID_IDP_RESPONSE : ID Token issued at %lld is stale to sign-in.", rows[i].iat)));
      }
    }
  }
  /* `exp <= iat` while both bracket now cannot happen; an `exp` equal to `iat` in the future is refused as issued
     in the future too. */
  CHECK(a8_refused(&x, a8_body(&x, A8_PROVIDER, a8_token(&x, sa5_fmt(&x.e, "{\"sub\":\"t\",\"iss\":\"" A8_ISSUER "\",\"aud\":\"" A8_CLIENT
                                                                         "\",\"iat\":%lld,\"exp\":%lld}", A8_NOW + 5LL, A8_NOW + 5LL)), "", ""),
                   sa5_fmt(&x.e, "INVALID_IDP_RESPONSE : ID Token issued at %lld is stale to sign-in.", A8_NOW + 5LL)));
  sac_close(&x.e);
}

/* The kid picks the key: a key relabelled with the token's kid does not verify it, a kid the issuer does not list is
   refused, and with both keys listed the kid picks the verifying one
   (`strict_selects_the_key_by_kid_and_refuses_a_key_under_the_wrong_kid`). A key of another issuer never verifies. */
static FEMU_TEST_NOINLINE void test_strict_auth_8_key_selection(void) {
  a8_env_t x;
  a8_open(&x, SAC_STRICT);
  const char *body = a8_body(&x, A8_PROVIDER, a8_token(&x, a8_claims(&x, "")), "", "");
  a8_key(&x.keys[0], A8_ISSUER, "k1", w1_other_key());
  CHECK(a8_refused(&x, body, kA8Signature));
  a8_key(&x.keys[0], A8_ISSUER, "k2", &kSa2TestSigner);
  CHECK(a8_refused(&x, body, kA8Signature));
  /* The right key and kid, but listed under another issuer. */
  x.issuers[1].issuer = femu_slice_from_cstr("https://other.example.test");
  a8_key(&x.keys[0], "https://other.example.test", "k1", &kSa2TestSigner);
  a8_key(&x.keys[1], A8_ISSUER, "k2", w1_other_key());
  a8_set_signers(&x, 2U, 2U);
  CHECK(a8_refused(&x, body, kA8Signature));
  a8_key(&x.keys[0], A8_ISSUER, "k2", w1_other_key());
  a8_key(&x.keys[1], A8_ISSUER, "k1", &kSa2TestSigner);
  CHECK(a8_signed_in(&x, body));
  sac_close(&x.e);
}

/* A provider that is unconfigured, disabled or of an issuer without keys, the built-in providers and SAML, and a
   daemon without signers (`strict_refuses_a_provider_that_is_unconfigured_disabled_or_of_another_issuer`,
   `strict_refuses_providers_it_cannot_verify_without_a_network_fetch`, `strict_without_signers_refuses_every_idp_sign_in`,
   `strict_refuses_a_configured_google_provider_it_cannot_verify_as_production_does`). */
static FEMU_TEST_NOINLINE void test_strict_auth_8_provider_refusals(void) {
  a8_env_t x;
  a8_open(&x, SAC_STRICT);
  const char *good = a8_token(&x, a8_claims(&x, ""));
  CHECK(a8_patch_enabled(&x, false) == 200U);
  CHECK(a8_refused(&x, a8_body(&x, A8_PROVIDER, good, "", ""), kA8Disabled));
  CHECK(a8_refused(&x, a8_body(&x, A8_PROVIDER, "fireemu-garbage", "", ""), kA8Disabled));
  CHECK(!(x.e.svc.strict_divergences.noted & FEMU_NOTE_IDP));
  CHECK(!femu_auth_idp_note(false, true, FEMU_NOTE_IDP));
  CHECK(!femu_auth_idp_note(true, false, FEMU_NOTE_IDP));
  CHECK(femu_auth_idp_note(true, true, FEMU_NOTE_IDP) == FEMU_NOTE_IDP);
  CHECK(a8_patch_enabled(&x, true) == 200U);
  CHECK(a8_provider(&x, NULL, "oidc.unlisted", "https://unlisted.example.test", true) == 200U);
  CHECK(a8_refused(&x, a8_body(&x, "oidc.unlisted", a8_token(&x, "{\"sub\":\"s\",\"iss\":\"https://unlisted.example.test\"}"), "", ""),
                   kA8Unreachable));
  CHECK(a8_refused(&x, a8_body(&x, "oidc.unconfigured", good, "", ""), kA8NotFound));
  const char *unsigned_jwt = a8_jws(&x, NULL, "{\"alg\":\"none\"}", a8_claims(&x, ""));
  static const char *const kBuiltIn[] = {"google.com", "facebook.com", "saml.strict", "apple.com"};
  for (size_t i = 0U; i < sizeof(kBuiltIn) / sizeof(kBuiltIn[0]); i++) {
    CHECK(a8_refused(&x, a8_body(&x, kBuiltIn[i], good, "", ""), kA8NotFound));
    CHECK(a8_refused(&x, a8_body(&x, kBuiltIn[i], unsigned_jwt, "", ""), kA8NotFound));
    CHECK(a8_refused(&x, a8_body(&x, kBuiltIn[i], "fireemu-garbage", "", ""), kA8NotFound));
  }
  CHECK(a8_refused(&x, "{\"requestUri\":\"http://localhost\",\"postBody\":\"providerId=facebook.com&access_token=fireemu-garbage\",\"returnSecureToken\":true}",
                   kA8NotFound));
  /* A configured google.com: a token that does not parse is quoted, any other is unobserved. */
  CHECK(sac_owner(&x.e, "POST", "/identitytoolkit.googleapis.com/v2/projects/p1/defaultSupportedIdpConfigs", "idpId=google.com",
                  "{\"enabled\":true,\"clientId\":\"g\",\"clientSecret\":\"s\"}") == 200U);
  CHECK(a8_refused(&x, a8_body(&x, "google.com", "fireemu-garbage", "", ""),
                   "INVALID_IDP_RESPONSE : Unable to parse Google id_token: fireemu-garbage"));
  CHECK(a8_refused(&x, a8_body(&x, "google.com", good, "", ""), kA8Unobserved));
  CHECK(a8_refused(&x, a8_body(&x, "facebook.com", good, "", ""), kA8NotFound));
  /* Without any signer, every IdP sign-in is refused, the unsigned fixture forms included. */
  a8_set_signers(&x, 0U, 0U);
  CHECK(a8_refused(&x, a8_body(&x, A8_PROVIDER, good, "", ""), kA8Unreachable));
  CHECK(a8_refused(&x, a8_body(&x, A8_PROVIDER, unsigned_jwt, "", ""), kA8Unreachable));
  CHECK(a8_refused(&x, a8_body(&x, A8_PROVIDER, "{\\\"sub\\\":\\\"s\\\"}", "", ""), kA8Unreachable));
  CHECK(a8_users(&x) == 0L);
  sac_close(&x.e);
}

/* Several audiences without `azp`, a future `nbf`, and an `azp` of another party are accepted
   (`strict_accepts_what_production_accepts`); so are unknown header members and a padded-free signature. */
static FEMU_TEST_NOINLINE void test_strict_auth_8_accepts(void) {
  a8_env_t x;
  a8_open(&x, SAC_STRICT);
  static const char *const kExtras[] = {
      ",\"aud\":[\"" A8_CLIENT "\",\"other-client\"]",
      ",\"nbf\":1700007600",
      ",\"azp\":\"other-client\"",
  };
  for (size_t i = 0U; i < sizeof(kExtras) / sizeof(kExtras[0]); i++) {
    /* `aud` appears twice in the first: the last member wins, as for serde_json. */
    const char *claims = sa5_fmt(&x.e, "{\"sub\":\"s%zu\",\"iss\":\"" A8_ISSUER "\",\"aud\":\"" A8_CLIENT "\",\"iat\":%lld,\"exp\":%lld%s}", i,
                                 A8_NOW, A8_NOW + 60LL, kExtras[i]);
    CHECK(a8_signed_in(&x, a8_body(&x, A8_PROVIDER, a8_token(&x, claims), "", "")));
  }
  CHECK(a8_signed_in(&x, a8_body(&x, A8_PROVIDER, a8_jws(&x, &kSa2TestSigner, "{\"alg\":\"RS256\",\"kid\":\"k1\",\"x5u\":\"https://e\"}",
                                                         a8_claims(&x, "")), "", "")));
  /* A duplicate `aud` whose last value is another client is refused. */
  CHECK(a8_refused(&x, a8_body(&x, A8_PROVIDER, a8_token(&x, a8_claims(&x, ",\"aud\":\"other-client\"")), "", ""),
                   "INVALID_IDP_RESPONSE : The audience in ID Token [other-client] does not match the expected audience " A8_CLIENT "."));
  sac_close(&x.e);
}

/* The nonce as production checks it (`strict_checks_the_nonce_as_production_does`): a token's nonce needs one in the
   request; a request nonce without one in the token is accepted; a matching credential signs in once, and again is
   a duplicate before the nonce is even compared; another subject is another credential; a mismatch quotes both. */
static FEMU_TEST_NOINLINE void test_strict_auth_8_nonce(void) {
  a8_env_t x;
  a8_open(&x, SAC_STRICT);
  const char *claimed = a8_claims(&x, sa5_fmt(&x.e, ",\"nonce\":\"%s\"", a8_hashed(&x, "nonce-a")));
  const char *nonce_token = a8_token(&x, claimed);
  CHECK(a8_refused(&x, a8_body(&x, A8_PROVIDER, nonce_token, "", ""), kA8NonceMissing));
  CHECK(a8_refused(&x, a8_body(&x, A8_PROVIDER, nonce_token, "&nonce=", ""), kA8NonceMissing));
  CHECK(a8_signed_in(&x, a8_body(&x, A8_PROVIDER, a8_token(&x, a8_claims(&x, "")), "&nonce=nonce-a", "")));
  CHECK(a8_signed_in(&x, a8_body(&x, A8_PROVIDER, nonce_token, "&nonce=nonce-a", "")));
  CHECK(a8_refused(&x, a8_body(&x, A8_PROVIDER, nonce_token, "&nonce=nonce-a", ""), kA8Duplicate));
  CHECK(a8_refused(&x, a8_body(&x, A8_PROVIDER, nonce_token, "&nonce=nonce-b", ""), kA8Duplicate));
  CHECK(!(x.e.svc.strict_divergences.noted & FEMU_NOTE_IDP));
  /* A new token with the same nonce for the same subject is the same credential. */
  const char *reissued = a8_token(&x, sa5_fmt(&x.e, "{\"sub\":\"strict-subject\",\"iss\":\"" A8_ISSUER "\",\"aud\":\"" A8_CLIENT
                                                   "\",\"iat\":%lld,\"exp\":%lld,\"nonce\":\"%s\"}", A8_NOW - 1LL, A8_NOW + 30LL,
                                              a8_hashed(&x, "nonce-a")));
  CHECK(a8_refused(&x, a8_body(&x, A8_PROVIDER, reissued, "&nonce=nonce-a", ""), kA8Duplicate));
  /* Another subject's token with the same nonce is another credential. */
  const char *other = a8_token(&x, sa5_fmt(&x.e, "{\"sub\":\"other-subject\",\"iss\":\"" A8_ISSUER "\",\"aud\":\"" A8_CLIENT
                                                "\",\"iat\":%lld,\"exp\":%lld,\"nonce\":\"%s\"}", A8_NOW, A8_NOW + 60LL,
                                           a8_hashed(&x, "nonce-a")));
  CHECK(a8_signed_in(&x, a8_body(&x, A8_PROVIDER, other, "&nonce=nonce-a", "")));
  const char *fresh = a8_token(&x, sa5_fmt(&x.e, "{\"sub\":\"fresh\",\"iss\":\"" A8_ISSUER "\",\"aud\":\"" A8_CLIENT
                                                "\",\"iat\":%lld,\"exp\":%lld,\"nonce\":\"%s\"}", A8_NOW, A8_NOW + 60LL,
                                           a8_hashed(&x, "nonce-c")));
  CHECK(a8_refused(&x, a8_body(&x, A8_PROVIDER, fresh, "&nonce=nonce-d", ""),
                   sa5_fmt(&x.e, "MISSING_OR_INVALID_NONCE : The nonce in ID Token \"%s\" does not match the SHA256 hash of the "
                                 "raw nonce \"nonce-d\" in the request.", a8_hashed(&x, "nonce-c"))));
  /* The nonce hash compares exactly: the uppercase hex of the right hash does not match. */
  const char *upper = a8_hashed(&x, "nonce-u");
  char *up = (char *)sa5_fmt(&x.e, "%s", upper);
  for (char *c = up; *c != '\0'; c++) {
    if (*c >= 'a' && *c <= 'f') *c = (char)(*c - 32);
  }
  const char *upper_token = a8_token(&x, a8_claims(&x, sa5_fmt(&x.e, ",\"nonce\":\"%s\"", up)));
  CHECK(a8_sign_in(&x, a8_body(&x, A8_PROVIDER, upper_token, "&nonce=nonce-u", "")) == 400U && sac_has(&x.e, "does not match"));
  /* Without a nonce the same token signs in again (production's replay rows). */
  const char *plain = a8_body(&x, A8_PROVIDER, a8_token(&x, a8_claims(&x, "")), "", "");
  CHECK(a8_signed_in(&x, plain));
  CHECK(a8_signed_in(&x, plain));
  /* Once the token expires its credential is forgotten, and the token itself is stale. */
  x.e.c.now = femu_i128_from_sec_nanos(A8_NOW + 60LL, 0U);
  CHECK(a8_refused(&x, a8_body(&x, A8_PROVIDER, nonce_token, "&nonce=nonce-a", ""),
                   sa5_fmt(&x.e, "INVALID_IDP_RESPONSE : ID Token issued at %lld is stale to sign-in.", A8_NOW)));
  sac_close(&x.e);
}

/* A refused sign-in uses no nonce, and the project's wipe and reset forget the used credentials
   (`a_refused_or_reset_sign_in_uses_no_nonce`). A credential used in one namespace stays usable in another. */
static FEMU_TEST_NOINLINE void test_strict_auth_8_nonce_release(void) {
  a8_env_t x;
  a8_open(&x, SAC_STRICT);
  const char *claimed = a8_claims(&x, sa5_fmt(&x.e, ",\"nonce\":\"%s\"", a8_hashed(&x, "nonce-a")));
  const char *body = a8_body(&x, A8_PROVIDER, a8_token(&x, claimed), "&nonce=nonce-a", "");
  CHECK(a8_patch_enabled(&x, false) == 200U);
  CHECK(a8_refused(&x, body, kA8Disabled));
  CHECK(a8_patch_enabled(&x, true) == 200U);
  /* A sign-in refused after the check (the account is disabled) releases its reservation. */
  CHECK(a8_signed_in(&x, a8_body(&x, A8_PROVIDER, a8_token(&x, a8_claims(&x, "")), "", "")));
  const char *uid = sa2_member(&x.e, "localId");
  CHECK(sac_owner_post(&x.e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:update",
                       sa5_fmt(&x.e, "{\"localId\":\"%s\",\"disableUser\":true}", uid)) == 200U);
  CHECK(a8_is_refusal(&x, a8_sign_in(&x, body), "USER_DISABLED"));
  CHECK(femu_oidc_used_count(x.e.svc.oidc_used) == 0U);
  CHECK(sac_owner_post(&x.e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:update",
                       sa5_fmt(&x.e, "{\"localId\":\"%s\",\"disableUser\":false}", uid)) == 200U);
  CHECK(a8_signed_in(&x, body));
  CHECK(femu_oidc_used_count(x.e.svc.oidc_used) == 1U);
  CHECK(a8_refused(&x, body, kA8Duplicate));
  /* The emulator's wipe of the project's accounts forgets the credentials used there. */
  CHECK(sac_owner(&x.e, "DELETE", "/emulator/v1/projects/p1/accounts", "", "") == 200U);
  CHECK(a8_provider(&x, NULL, A8_PROVIDER, A8_ISSUER, true) == 200U || a8_patch_enabled(&x, true) == 200U);
  CHECK(a8_signed_in(&x, body));
  CHECK(a8_refused(&x, body, kA8Duplicate));
  /* The daemon's reset does too. */
  CHECK(femu_services_reset_all(&x.e.svc));
  if (a8_provider(&x, NULL, A8_PROVIDER, A8_ISSUER, true) != 200U) CHECK(a8_patch_enabled(&x, true) == 200U);
  CHECK(a8_signed_in(&x, body));
  CHECK(a8_refused(&x, body, kA8Duplicate));
  /* The same credential in a tenant is another one: the tenant's provider for the same issuer and client. */
  const char *t = sat_create(&x.e, "{\"displayName\":\"tenant-a\"}");
  CHECK(a8_provider(&x, t, A8_PROVIDER, A8_ISSUER, true) == 200U);
  const char *in_tenant = a8_body(&x, A8_PROVIDER, a8_token(&x, claimed), "&nonce=nonce-a", sa5_fmt(&x.e, ",\"tenantId\":\"%s\"", t));
  CHECK(a8_signed_in(&x, in_tenant));
  CHECK(a8_is_refusal(&x, a8_sign_in(&x, in_tenant), kA8Duplicate));
  sac_close(&x.e);
}

/* A tenant's sign-in is verified with that tenant's provider, never the project's: the same provider ID naming
   another issuer is refused there, and accepted once it names the configured one; the project gets no account
   (`strict_verifies_on_the_selected_tenant_with_that_tenants_provider`). A tenant without the provider is refused even
   though the project has it, and a disabled tenant provider refuses. */
static FEMU_TEST_NOINLINE void test_strict_auth_8_tenant_scope(void) {
  a8_env_t x;
  a8_open(&x, SAC_STRICT);
  const char *t = sat_create(&x.e, "{\"displayName\":\"tenant-a\"}");
  const char *u = sat_create(&x.e, "{\"displayName\":\"tenant-b\"}");
  const char *token = a8_token(&x, a8_claims(&x, ""));
  const char *in_t = a8_body(&x, A8_PROVIDER, token, "", sa5_fmt(&x.e, ",\"tenantId\":\"%s\"", t));
  const char *in_u = a8_body(&x, A8_PROVIDER, token, "", sa5_fmt(&x.e, ",\"tenantId\":\"%s\"", u));
  CHECK(a8_is_refusal(&x, a8_sign_in(&x, in_u), kA8NotFound));
  CHECK(a8_provider(&x, t, A8_PROVIDER, "https://tenant.example.test", true) == 200U);
  CHECK(a8_is_refusal(&x, a8_sign_in(&x, in_t), kA8Unreachable));
  const char *path = sa5_fmt(&x.e, "/identitytoolkit.googleapis.com/v2/projects/p1/tenants/%s/oauthIdpConfigs/" A8_PROVIDER, t);
  CHECK(sac_owner(&x.e, "PATCH", path, "updateMask=issuer", "{\"issuer\":\"" A8_ISSUER "\"}") == 200U);
  CHECK(sac_owner(&x.e, "PATCH", path, "updateMask=enabled", "{\"enabled\":false}") == 200U);
  CHECK(a8_is_refusal(&x, a8_sign_in(&x, in_t), kA8Disabled));
  CHECK(sac_owner(&x.e, "PATCH", path, "updateMask=enabled", "{\"enabled\":true}") == 200U);
  uint16_t st = a8_sign_in(&x, in_t);
  if (st != 200U) fprintf(stderr, "tenant sign-in: %u %.*s\n", (unsigned)st, (int)x.e.c.body.len, (const char *)x.e.c.body.ptr);
  CHECK(st == 200U && sac_has(&x.e, "\"idToken\":"));
  CHECK(!strcmp(sa2_member(&x.e, "tenantId"), t));
  CHECK(a8_users(&x) == 0L);
  /* The project's own provider still verifies the project's sign-ins. */
  CHECK(a8_signed_in(&x, a8_body(&x, A8_PROVIDER, token, "", "")));
  CHECK(a8_users(&x) == 1L);
  sac_close(&x.e);
}

/* NUL and control characters, long and odd input: each refused as production would, never an account, and the
   message carries the input JSON-escaped. */
static FEMU_TEST_NOINLINE void test_strict_auth_8_hostile_input(void) {
  a8_env_t x;
  a8_open(&x, SAC_STRICT);
  const char *good = a8_token(&x, a8_claims(&x, ""));
  CHECK(a8_refused(&x, a8_body(&x, "oidc.strict%00", good, "", ""), kA8NotFound));
  CHECK(a8_refused(&x, a8_body(&x, "oidc.str%0Aict", good, "", ""), kA8NotFound));
  CHECK(a8_refused(&x, a8_body(&x, A8_PROVIDER, sa5_fmt(&x.e, "%s%%00", good), "", ""), kA8Signature));
  /* A nonce with a NUL and a quote is quoted back escaped. */
  const char *nonce_token = a8_token(&x, a8_claims(&x, sa5_fmt(&x.e, ",\"nonce\":\"%s\"", a8_hashed(&x, "n"))));
  CHECK(a8_sign_in(&x, a8_body(&x, A8_PROVIDER, nonce_token, "&nonce=a%00%22b", "")) == 400U);
  CHECK(sac_has(&x.e, "raw nonce \\\"a\\u0000\\\"b\\\" in the request."));
  /* Claims with control characters: the issuer is quoted escaped. */
  CHECK(a8_sign_in(&x, a8_body(&x, A8_PROVIDER, a8_token(&x, "{\"sub\":\"s\",\"iss\":\"a\\u0000\\n\"}"), "", "")) == 400U);
  CHECK(sac_has(&x.e, "The issuer in ID Token a\\u0000\\n does not match"));
  /* A token one byte over 64 KiB is unparsable before anything is decoded; one of exactly 64 KiB gets as far as
     its signature. */
  size_t big = 65537U;
  char *huge = (char *)femu_arena_alloc(&x.e.arena, big + 1U);
  CHECK(huge != NULL);
  const char *head = a8_b64(&x, femu_slice_from_cstr(kA8Header));
  size_t hl = strlen(head);
  memcpy(huge, head, hl);
  huge[hl] = '.';
  memset(huge + hl + 1U, 'A', big - hl - 3U);
  huge[big - 2U] = '.';
  huge[big - 1U] = 'A';
  huge[big] = '\0';
  CHECK(a8_refused(&x, a8_body(&x, A8_PROVIDER, huge, "", ""), kA8Unparsable));
  huge[big - 1U] = '\0';
  CHECK(a8_refused(&x, a8_body(&x, A8_PROVIDER, huge, "", ""), kA8Signature));
  /* A nested header far past the JSON depth bound does not parse. */
  char deep[300];
  memset(deep, '[', 200U);
  deep[200] = '\0';
  CHECK(a8_refused(&x, a8_body(&x, A8_PROVIDER, a8_jws(&x, &kSa2TestSigner, deep, a8_claims(&x, "")), "", ""), kA8Unparsable));
  /* A body that is not an object member set of strings still answers the shape errors. */
  CHECK(sac_client(&x.e, "signInWithIdp", "{\"requestUri\":7,\"postBody\":\"providerId=" A8_PROVIDER "\"}") == 400U);
  CHECK(sac_client(&x.e, "signInWithIdp", sa5_fmt(&x.e, "{\"requestUri\":\"http://localhost\",\"postBody\":7}")) == 400U);
  CHECK(a8_users(&x) == 0L);
  sac_close(&x.e);
}

/* The emulator profile keeps the fixture IdP whatever the signers say, and strict with fixture assertions makes only
   the configuration checks production makes first (`strict_fixture_provider_configuration`). */
static FEMU_TEST_NOINLINE void test_strict_auth_8_fixture_profiles(void) {
  a8_env_t x;
  /* Compare the typed attributes at sign-in and refresh in both profiles. */
  for (unsigned mode = 0U; mode < 2U; mode++) {
    /* OIDC, SAML with a token, SAMLResponse alone, and inline SAML attributes. */
    for (unsigned variant = 0U; variant < 7U; variant++) {
      bool saml = variant != 0U;
      a8_open(&x, mode ? SAC_EMULATOR : SAC_STRICT);
      x.e.svc.profile.auth_idp_assertions_signed = false;
      if (saml && !mode) {
        CHECK(sac_owner(&x.e, "POST", "/identitytoolkit.googleapis.com/v2/projects/p1/inboundSamlConfigs",
                        "inboundSamlConfigId=saml.fixture",
                        "{\"idpConfig\":{\"idpEntityId\":\"idp\",\"ssoUrl\":\"https://idp.example.test/login\","
                        "\"idpCertificates\":[{\"x509Certificate\":\"test-config\"}]},"
                        "\"spConfig\":{\"spEntityId\":\"sp\",\"callbackUri\":\"https://app.example.test/return\"},\"enabled\":true}") == 200U);
      }
      const char *attrs = "{\"department\":\"fireemu\",\"groups\":[\"reader\",\"writer\"]}";
      const char *claims = a8_claims(&x, variant == 5U ? ",\"email\":\"token@example.test\",\"email_verified\":true" : variant == 3U || variant == 6U ? sa5_fmt(&x.e, ",\"attributes\":%s", attrs) : saml ? "" : ",\"department\":\"fireemu\",\"groups\":[\"reader\",\"writer\"]");
      const char *form = variant == 1U || variant == 2U ? "&SAMLResponse={%22assertion%22:{%22subject%22:{%22nameId%22:%22name@example.test%22},"
                                "%22attributeStatements%22:{%22department%22:%22fireemu%22,%22groups%22:[%22reader%22,%22writer%22]}}}" : "";
      if (variant == 4U || variant == 5U)
        form = "&SAMLResponse={%22assertion%22:{%22subject%22:{%22nameId%22:%22persistent-1%22},%22attributeStatements%22:{%22department%22:%22fireemu%22,%22groups%22:[%22reader%22,%22writer%22]}}}";
      if (variant == 6U) form = "&SAMLResponse=";
      const char *token = a8_jws(&x, NULL, "{\"alg\":\"none\"}", claims);
      const char *body = variant == 2U || variant == 4U
          ? sa5_fmt(&x.e, "{\"requestUri\":\"http://localhost\",\"postBody\":\"providerId=saml.fixture%s\",\"returnSecureToken\":true}", form)
          : a8_body(&x, saml ? "saml.fixture" : A8_PROVIDER, token, form, "");
      CHECK(a8_sign_in(&x, body) == 200U);
      if (variant == 4U || variant == 5U) {
        femu_json_val_t answer;
        CHECK(femu_json_parse(x.e.c.body, &x.e.arena, &answer) == FEMU_JSON_OK);
        const femu_json_val_t *email = femu_json_object_get(&answer, femu_slice_from_cstr("email"));
        const femu_json_val_t *verified = femu_json_object_get(&answer, femu_slice_from_cstr("emailVerified"));
        CHECK(variant == 4U ? !email : email && email->kind == FEMU_JSON_STRING && femu_slice_eq(email->u.str_val, femu_slice_from_cstr("token@example.test")));
        CHECK(!verified || (verified->kind == FEMU_JSON_BOOL && verified->u.bool_val == (variant == 5U)));
        femu_slice_t stored;
        const char *key = sa5_fmt(&x.e, "uid/%s", sa2_member(&x.e, "localId"));
        CHECK(femu_btree_get(&x.e.svc.auth_store, femu_slice_from_cstr(key), &stored));
        CHECK(fsc_has(stored, variant == 5U ? "\"emailVerified\":true" : "\"emailVerified\":false"));
      }
      femu_json_val_t raw, expected_raw, expected;
      CHECK(femu_json_parse(femu_slice_from_cstr(sa2_member(&x.e, "rawUserInfo")), &x.e.arena, &raw) == FEMU_JSON_OK);
      CHECK(femu_json_parse(femu_slice_from_cstr(saml ? attrs : claims), &x.e.arena, &expected_raw) == FEMU_JSON_OK);
      CHECK(femu_json_value_eq(&raw, &expected_raw));
      CHECK(femu_json_parse(femu_slice_from_cstr(attrs), &x.e.arena, &expected) == FEMU_JSON_OK);
      for (unsigned renewed = 0U; renewed < 2U; renewed++) {
        if (renewed) {
          const char *refresh = sa2_member(&x.e, "refreshToken");
          CHECK(sac_req(&x.e, "POST", "/securetoken.googleapis.com/v1/token", "key=fake-api-key", NULL,
                        sa2_refresh_body(&x.e, refresh)) == 200U);
        }
        const char *id = sa2_member(&x.e, renewed ? "id_token" : "idToken");
        femu_json_val_t payload;
        CHECK(femu_json_parse(femu_slice_from_cstr(sa2_jwt(&x.e.arena, id).claims), &x.e.arena, &payload) == FEMU_JSON_OK);
        const femu_json_val_t *firebase = femu_json_object_get(&payload, femu_slice_from_cstr("firebase"));
        const femu_json_val_t *actual = femu_json_object_get(firebase, femu_slice_from_cstr("sign_in_attributes"));
        CHECK(actual && femu_json_value_eq(actual, &expected));
      }
      sac_close(&x.e);
    }
  }
  a8_open(&x, SAC_EMULATOR);
  CHECK(a8_signed_in(&x, a8_body(&x, A8_PROVIDER, a8_jws(&x, NULL, "{\"alg\":\"none\"}", a8_claims(&x, "")), "", "")));
  sac_close(&x.e);
  a8_open(&x, SAC_STRICT);
  x.e.svc.profile.auth_idp_assertions_signed = false;
  /* An unsigned token of a configured, enabled provider signs in. */
  CHECK(a8_signed_in(&x, a8_body(&x, A8_PROVIDER, a8_jws(&x, NULL, "{\"alg\":\"none\"}", a8_claims(&x, "")), "", "")));
  CHECK(a8_refused(&x, a8_body(&x, "oidc.unconfigured", a8_token(&x, a8_claims(&x, "")), "", ""), kA8NotFound));
  CHECK(a8_refused(&x, a8_body(&x, "oidc.Strict", a8_token(&x, a8_claims(&x, "")), "", ""), kA8NotFound));
  CHECK(a8_refused(&x, a8_body(&x, "saml.unconfigured", a8_token(&x, a8_claims(&x, "")), "", ""), kA8NotFound));
  CHECK(a8_patch_enabled(&x, false) == 200U);
  CHECK(a8_refused(&x, a8_body(&x, A8_PROVIDER, a8_token(&x, a8_claims(&x, "")), "", ""), kA8Disabled));
  CHECK(a8_patch_enabled(&x, true) == 200U);
  CHECK(a8_provider(&x, NULL, "oidc.other", A8_ISSUER, true) == 200U);
  const char *token = a8_jws(&x, NULL, "{\"alg\":\"none\"}", a8_claims(&x, ""));
  const char *const cases[] = {
      "{\"requestUri\":\"https://localhost?providerId=" A8_PROVIDER "&providerId=oidc.other\","
      "\"postBody\":\"id_token=%s\",\"returnSecureToken\":true}",
      "{\"requestUri\":\"https://localhost\",\"postBody\":\"providerId=" A8_PROVIDER
      "&providerId=oidc.other&id_token=%s\",\"returnSecureToken\":true}",
      "{\"requestUri\":\"https://localhost#providerId=" A8_PROVIDER "&providerId=oidc.other\","
      "\"postBody\":\"id_token=%s\",\"returnSecureToken\":true}",
      "{\"requestUri\":\"https://localhost?providerId=" A8_PROVIDER "#providerId=oidc.other\","
      "\"postBody\":\"providerId=" A8_PROVIDER "&id_token=%s\",\"returnSecureToken\":true}",
  };
  for (size_t i = 0U; i < sizeof(cases) / sizeof(cases[0]); i++) {
    CHECK(a8_signed_in(&x, sa5_fmt(&x.e, cases[i], token)));
    CHECK(strcmp(sa2_member(&x.e, "providerId"), "oidc.other") == 0);
  }
  const char *empty_provider = sa5_fmt(&x.e, "{\"requestUri\":\"https://localhost?providerId=" A8_PROVIDER "#providerId=\","
                                             "\"postBody\":\"id_token=%s\",\"returnSecureToken\":true}", token);
  const char *empty_message = "INVALID_CREDENTIAL_OR_PROVIDER_ID : Invalid IdP response/credential: "
                              "https://localhost?providerId=" A8_PROVIDER "#providerId=";
  CHECK(a8_refused(&x, empty_provider, empty_message));
  /* A built-in provider is not checked. */
  CHECK(a8_signed_in(&x, a8_body(&x, "google.com", a8_jws(&x, NULL, "{\"alg\":\"none\"}", a8_claims(&x, "")), "", "")));
  sac_close(&x.e);
}

/* A string from a format, in `arena`. */
static const char *a8_fmt_arena(femu_arena_t *arena, const char *fmt, ...) {
  va_list ap, ap2;
  va_start(ap, fmt);
  va_copy(ap2, ap);
  int n = vsnprintf(NULL, 0U, fmt, ap);
  va_end(ap);
  CHECK(n >= 0);
  char *out = (char *)femu_arena_alloc(arena, (size_t)n + 1U);
  CHECK(out != NULL);
  vsnprintf(out, (size_t)n + 1U, fmt, ap2);
  va_end(ap2);
  return out;
}

static const char *a8_signers_doc(femu_arena_t *arena, const char *issuer, const char *keys, const char *more) {
  size_t cap = strlen(issuer) + strlen(keys) + strlen(more) + 128U;
  char *out = (char *)femu_arena_alloc(arena, cap);
  CHECK(out != NULL);
  snprintf(out, cap, "{\"schemaVersion\":1,\"profile\":\"strict\",\"auth\":{\"idpSigners\":{\"%s\":{\"keys\":[%s]%s}}}}", issuer, keys, more);
  return out;
}

/* One JWK of kSa2TestSigner with `members` in place of `"kid":"k1"`. */
static const char *a8_jwk(femu_arena_t *arena, const char *members, const char *n, const char *e) {
  uint8_t n_be[FEMU_RSA2048_BYTES];
  femu_rsa2048_public_modulus(&kSa2TestSigner, n_be);
  femu_slice_t n64;
  CHECK(femu_base64url_encode(femu_slice_from_bytes(n_be, sizeof(n_be)), arena, &n64) == FEMU_CRYPTO_OK);
  size_t cap = n64.len + (n != NULL ? strlen(n) : 0U) + strlen(members) + strlen(e) + 256U;
  char *out = (char *)femu_arena_alloc(arena, cap);
  CHECK(out != NULL);
  snprintf(out, cap, "{%s\"n\":\"%.*s\",\"e\":\"%s\"}", members, n != NULL ? (int)strlen(n) : (int)n64.len,
           n != NULL ? n : (const char *)n64.ptr, e);
  return out;
}

static FEMU_TEST_NOINLINE void test_general_rsa(void) {
  static const struct { const char *n, *e, *signature, *scenario; } vectors[] = {
#include "rsa_verify_vectors.inc"
  };
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 4096U));
  for (size_t i = 0; i < sizeof(vectors) / sizeof(vectors[0]); i++) {
    femu_slice_t n, e, sig;
    CHECK(femu_base64url_decode_ex(femu_slice_from_cstr(vectors[i].n), false, &arena, &n) == FEMU_CRYPTO_OK);
    CHECK(femu_base64url_decode_ex(femu_slice_from_cstr(vectors[i].e), false, &arena, &e) == FEMU_CRYPTO_OK);
    CHECK(femu_base64url_decode_ex(femu_slice_from_cstr(vectors[i].signature), false, &arena, &sig) == FEMU_CRYPTO_OK);
    const char *scenario = vectors[i].scenario;
    femu_slice_t msg = femu_slice_from_cstr("RS256");
    if (strcmp(scenario, "short") == 0) sig.len--;
    if (strcmp(scenario, "altered") == 0) msg = femu_slice_from_cstr("RS257");
    if (n.len > 512U || e.len > 5U) {
      CHECK(strcmp(scenario, "valid") == 0);
      CHECK(femu_rsa_verify_pkcs1_sha256(n, e, msg, sig));
      continue;
    }
    const char *jwk = a8_jwk(&arena, "\"kty\":\"RSA\",\"alg\":\"RS256\",\"use\":\"sig\",\"kid\":\"k\",", vectors[i].n, vectors[i].e);
    const char *doc = a8_fmt_arena(&arena, "{\"schemaVersion\":1,\"auth\":{\"customTokenSigners\":{\"s@p.iam.gserviceaccount.com\":{\"keys\":[%s]}},\"idpSigners\":{\"https://idp.example\":{\"keys\":[%s]}}}}", jwk, jwk);
    femu_config_t cfg;
    char err[512];
    CHECK(sa2_parse(doc, &cfg, err, sizeof(err), NULL));
    CHECK(cfg.profile.auth_custom_token_signer_count == 1U && cfg.profile.auth_idp_key_count == 1U);
    const femu_profile_signer_key_t *custom = cfg.profile.auth_custom_token_signers;
    const femu_profile_idp_key_t *idp = cfg.profile.auth_idp_keys;
    CHECK(femu_slice_eq(custom->n_be, n) && femu_slice_eq(custom->e_be, e));
    CHECK(femu_slice_eq(idp->n_be, n) && femu_slice_eq(idp->e_be, e));
    CHECK(femu_rsa_verify_pkcs1_sha256(custom->n_be, custom->e_be, msg, sig) == (strcmp(scenario, "valid") == 0));
    femu_config_destroy(&cfg);
    CHECK(!femu_rsa_verify_pkcs1_sha256(n, e, msg, n));
    CHECK(!femu_rsa_verify_pkcs1_sha256(n, femu_slice_from_cstr("\x02"), msg, sig));
  }
  uint8_t bytes[FEMU_RSA_MAX_BYTES + 1U] = {0x80U};
  bytes[255] = 1U;
  bytes[FEMU_RSA_MAX_BYTES] = 1U;
  femu_slice_t n = femu_slice_from_bytes(bytes, 256U);
  femu_slice_t e = femu_slice_from_cstr("\x03");
  CHECK(femu_rsa_public_key_valid(n, e));
  CHECK(!femu_rsa_public_key_valid(n, femu_slice_from_bytes(e.ptr, 0U)));
  CHECK(!femu_rsa_public_key_valid(n, femu_slice_from_cstr("\x02")));
  CHECK(femu_rsa_public_key_valid(n, femu_slice_from_cstr("\x01\x01")));
  CHECK(!femu_rsa_public_key_valid(n, femu_slice_from_cstr("\x04")));
  CHECK(!femu_rsa_public_key_valid(n, n));
  uint8_t wide[256] = {0x80U};
  CHECK(!femu_rsa_public_key_valid(n, femu_slice_from_cstr("\x01")));
  wide[0] = 0x81U;
  wide[254] = 1U;
  CHECK(femu_rsa_public_key_valid(n, femu_slice_from_bytes(wide, 255U)));
  wide[254] = 0U;
  wide[255] = 1U;
  CHECK(femu_rsa_public_key_valid(femu_slice_from_bytes(wide, sizeof(wide)), n));
  wide[0] = 0x80U;
  wide[255] = 3U;
  CHECK(!femu_rsa_public_key_valid(n, femu_slice_from_bytes(wide, sizeof(wide))));
  CHECK(femu_rsa_public_key_valid(femu_slice_from_bytes(wide, sizeof(wide)), n));
  bytes[254] = 1U;
  CHECK(!femu_rsa_public_key_valid(femu_slice_from_bytes(bytes, 255U), e));
  bytes[0] = 0x7fU;
  CHECK(!femu_rsa_public_key_valid(n, e));
  bytes[0] = 1U;
  bytes[256] = 1U;
  CHECK(femu_rsa_public_key_valid(femu_slice_from_bytes(bytes, 257U), e));
  bytes[0] = 0x80U;
  CHECK(!femu_rsa_public_key_valid(femu_slice_from_bytes(bytes, sizeof(bytes)), e));
  CHECK(!femu_rsa_public_key_valid(n, femu_slice_from_bytes(bytes, 257U)));
  CHECK(!femu_rsa_public_key_valid(n, femu_slice_from_bytes(NULL, 0U)));
  CHECK(!femu_rsa_verify_pkcs1_sha256(n, e, n, femu_slice_from_bytes(NULL, 256U)));
  uint8_t sig_bytes[FEMU_RSA2048_BYTES];
  femu_slice_t empty = femu_slice_from_bytes(NULL, 0U);
  CHECK(femu_rsa2048_sign_pkcs1_sha256(&kSa2TestSigner, empty, sig_bytes));
  femu_slice_t signature = femu_slice_from_bytes(sig_bytes, sizeof(sig_bytes));
  femu_slice_t modulus = sa2_modulus(&kSa2TestSigner);
  femu_slice_t exponent = femu_slice_from_bytes((const uint8_t *)"\x01\x00\x01", 3U);
  CHECK(femu_rsa_verify_pkcs1_sha256(modulus, exponent, empty, signature));
  CHECK(!femu_rsa_verify_pkcs1_sha256(modulus, exponent, femu_slice_from_bytes(NULL, 1U), signature));
  femu_arena_destroy(&arena);
}

/* `auth.idpSigners` and `auth.idpAssertions` as the reference reads them (idp_signers.rs `from_jwks` and its tests,
   config.rs `parse_idp_assertions` and `record_development_defaults`). */
static FEMU_TEST_NOINLINE void test_strict_auth_8_config(void) {
  test_general_rsa();
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 1U << 20U));
  static const struct { size_t bits; const char *e; bool accepted; } limits[] = {
      {4096U, "AQAB", true}, {4097U, "AQAB", false}, {4096U, "BA", false},
      {4096U, "Af____8", true}, {4096U, "AgAAAAE", false}, {4096U, "AAAAAQAB", true},
      {4096U, "AQAAAAAB", false},
  };
  for (size_t i = 0; i < sizeof(limits) / sizeof(limits[0]); i++) {
    uint8_t modulus[513] = {0};
    size_t len = (limits[i].bits + 7U) / 8U;
    modulus[0] = len == 512U ? 0x80U : 1U;
    modulus[len - 1U] = 1U;
    const char *custom = sa2_signer_doc(&arena, "s@p.iam.gserviceaccount.com", modulus, len, limits[i].e);
    femu_slice_t encoded;
    CHECK(femu_base64url_encode(femu_slice_from_bytes(modulus, len), &arena, &encoded) == FEMU_CRYPTO_OK);
    const char *n64 = a8_fmt_arena(&arena, "%.*s", (int)encoded.len, (const char *)encoded.ptr);
    const char *key = a8_jwk(&arena, "\"kty\":\"RSA\",\"alg\":\"RS256\",\"use\":\"sig\",\"kid\":\"k\",", n64, limits[i].e);
    const char *docs[] = {custom, a8_signers_doc(&arena, "https://idp.example", key, "")};
    for (size_t j = 0; j < 2U; j++) {
      femu_config_t parsed;
      char error[512];
      CHECK(sa2_parse(docs[j], &parsed, error, sizeof(error), NULL) == limits[i].accepted);
      if (limits[i].accepted) femu_config_destroy(&parsed);
      else CHECK(strstr(error, "an RSA public key is not valid") != NULL);
    }
  }
  const char *std = "\"kty\":\"RSA\",\"alg\":\"RS256\",\"use\":\"sig\",";
  const char *ok_key = a8_jwk(&arena, "\"kty\":\"RSA\",\"alg\":\"RS256\",\"use\":\"sig\",\"kid\":\"k1\",", NULL, "AQAB");
  const char *long_n = (const char *)femu_arena_alloc(&arena, 1400U);
  memset((char *)long_n, 'A', 1367U);
  ((char *)long_n)[1367] = '\0';
  const struct {
    const char *doc;
    const char *error;
  } refusals[] = {
      {"{\"schemaVersion\":1,\"auth\":{\"idpSigners\":[]}}", "auth.idpSigners must be an object"},
      {a8_signers_doc(&arena, "https://idp.example", a8_jwk(&arena, "\"kty\":\"RSA\",\"alg\":\"RS256\",\"use\":\"sig\",\"kid\":\"k\",", NULL, "AQABAQABAQAB"), ""),
       "auth.idpSigners: https://idp.example: a key's modulus or exponent is too long"},
      {a8_signers_doc(&arena, "https://idp.example", a8_jwk(&arena, "\"kty\":\"RSA\",\"alg\":\"RS256\",\"use\":\"sig\",\"kid\":\"k\",", NULL, "AAAAAQABA"), ""),
       "auth.idpSigners: https://idp.example: a key's modulus or exponent is too long"},
      {a8_signers_doc(&arena, "http://idp.example", ok_key, ""),
       "auth.idpSigners: \"http://idp.example\" is not an https issuer URL without a query or fragment"},
      {a8_signers_doc(&arena, "https://idp.example?x=1", ok_key, ""),
       "auth.idpSigners: \"https://idp.example?x=1\" is not an https issuer URL without a query or fragment"},
      {a8_signers_doc(&arena, "https://idp.example#f", ok_key, ""),
       "auth.idpSigners: \"https://idp.example#f\" is not an https issuer URL without a query or fragment"},
      {a8_signers_doc(&arena, "https://", ok_key, ""), "auth.idpSigners: \"https://\" is not an https issuer URL without a query or fragment"},
      {a8_signers_doc(&arena, "https:///path", ok_key, ""),
       "auth.idpSigners: \"https:///path\" is not an https issuer URL without a query or fragment"},
      {a8_signers_doc(&arena, "https://idp example", ok_key, ""),
       "auth.idpSigners: \"https://idp example\" is not an https issuer URL without a query or fragment"},
      {a8_signers_doc(&arena, "https://idp.example", "", ""), "auth.idpSigners: https://idp.example: expected a JWK set with at least one key"},
      {"{\"schemaVersion\":1,\"profile\":\"strict\",\"auth\":{\"idpSigners\":{\"https://idp.example\":{}}}}",
       "auth.idpSigners: https://idp.example: expected a JWK set with at least one key"},
      {a8_signers_doc(&arena, "https://idp.example", a8_jwk(&arena, "\"kty\":\"RSA\",\"alg\":\"RS256\",\"use\":\"sig\",\"kid\":\"k\",\"d\":\"AQAB\",", NULL, "AQAB"), ""),
       "auth.idpSigners: https://idp.example: a key carries private members"},
      {a8_signers_doc(&arena, "https://idp.example", a8_jwk(&arena, "\"kty\":\"RSA\",\"alg\":\"RS256\",\"use\":\"sig\",\"kid\":\"k\",\"oth\":[],", NULL, "AQAB"), ""),
       "auth.idpSigners: https://idp.example: a key carries private members"},
      {a8_signers_doc(&arena, "https://idp.example", "{\"kty\":\"EC\",\"kid\":\"e\"}", ""), "auth.idpSigners: https://idp.example: every key must have kty RSA"},
      {a8_signers_doc(&arena, "https://idp.example", "7", ""), "auth.idpSigners: https://idp.example: every key must have kty RSA"},
      {a8_signers_doc(&arena, "https://idp.example", a8_jwk(&arena, "\"kty\":\"RSA\",\"use\":\"sig\",\"kid\":\"k\",", NULL, "AQAB"), ""),
       "auth.idpSigners: https://idp.example: every key must have alg RS256"},
      {a8_signers_doc(&arena, "https://idp.example", a8_jwk(&arena, "\"kty\":\"RSA\",\"alg\":\"RS256\",\"kid\":\"k\",", NULL, "AQAB"), ""),
       "auth.idpSigners: https://idp.example: every key must have use sig"},
      {a8_signers_doc(&arena, "https://idp.example", a8_jwk(&arena, "\"kty\":\"RSA\",\"alg\":\"RS256\",\"use\":\"enc\",\"kid\":\"k\",", NULL, "AQAB"), ""),
       "auth.idpSigners: https://idp.example: every key must have use sig"},
      {a8_signers_doc(&arena, "https://idp.example", a8_jwk(&arena, "\"kty\":\"RSA\",\"alg\":\"RS256\",\"use\":\"sig\",\"kid\":\"k\",", long_n, "AQAB"), ""),
       "auth.idpSigners: https://idp.example: a key's modulus or exponent is too long"},
      {a8_signers_doc(&arena, "https://idp.example", a8_jwk(&arena, "\"kty\":\"RSA\",\"alg\":\"RS256\",\"use\":\"sig\",\"kid\":\"k\",", "AQAB", "AQAB"), ""),
       "auth.idpSigners: https://idp.example: every RSA key must be at least 2048 bits"},
      {a8_signers_doc(&arena, "https://idp.example", a8_jwk(&arena, "\"kty\":\"RSA\",\"alg\":\"RS256\",\"use\":\"sig\",\"kid\":\"k\",", "!", "AQAB"), ""),
       "auth.idpSigners: https://idp.example: every key needs a base64url n"},
      {a8_signers_doc(&arena, "https://idp.example", a8_jwk(&arena, "\"kty\":\"RSA\",\"alg\":\"RS256\",\"use\":\"sig\",", NULL, "AQAB"), ""),
       "auth.idpSigners: https://idp.example: every key needs a kid"},
      {a8_signers_doc(&arena, "https://idp.example", a8_jwk(&arena, "\"kty\":\"RSA\",\"alg\":\"RS256\",\"use\":\"sig\",\"kid\":\"\",", NULL, "AQAB"), ""),
       "auth.idpSigners: https://idp.example: every key needs a kid"},
      {a8_signers_doc(&arena, "https://idp.example", a8_fmt_arena(&arena, "%s,%s", ok_key, ok_key), ""),
       "auth.idpSigners: https://idp.example: the kid k1 is repeated"},
      {a8_signers_doc(&arena, "https://idp.example", ok_key, ",\"authorization_endpoint\":\"http://idp.example/authorize\""),
       "auth.idpSigners: https://idp.example: authorization_endpoint must be an https URL without a query or fragment"},
      {a8_signers_doc(&arena, "https://idp.example", ok_key, ",\"authorization_endpoint\":7"),
       "auth.idpSigners: https://idp.example: authorization_endpoint must be an https URL without a query or fragment"},
      {a8_signers_doc(&arena, "https://idp.example", ok_key, ",\"scopes_supported\":[]"),
       "auth.idpSigners: https://idp.example: scopes_supported must list 1 to 32 scopes of 1 to 128 letters, digits and ._:/-"},
      {a8_signers_doc(&arena, "https://idp.example", ok_key, ",\"scopes_supported\":[\"open id\"]"),
       "auth.idpSigners: https://idp.example: scopes_supported must list 1 to 32 scopes of 1 to 128 letters, digits and ._:/-"},
      {a8_signers_doc(&arena, "https://idp.example", ok_key, ",\"scopes_supported\":\"openid\""),
       "auth.idpSigners: https://idp.example: scopes_supported must list 1 to 32 scopes of 1 to 128 letters, digits and ._:/-"},
      {"{\"schemaVersion\":1,\"profile\":\"strict\",\"auth\":{\"idpAssertions\":\"maybe\"}}", "auth.idpAssertions must be \"fixture\" or \"signed\""},
      {"{\"schemaVersion\":1,\"profile\":\"strict\",\"auth\":{\"idpAssertions\":true}}", "auth.idpAssertions must be \"fixture\" or \"signed\""},
      {"{\"schemaVersion\":1,\"profile\":\"emulator\",\"auth\":{\"idpAssertions\":\"signed\"}}", "auth.idpAssertions \"signed\" requires the strict profile"},
      {"{\"schemaVersion\":1,\"profile\":\"strict\",\"auth\":{\"idpSigners\":{},\"idpAssertions\":\"fixture\"}}",
       "auth.idpSigners requires auth.idpAssertions \"signed\""},
  };
  (void)std;
  for (size_t i = 0U; i < sizeof(refusals) / sizeof(refusals[0]); i++) {
    femu_config_t cfg;
    char err[512];
    bool ok = sa2_parse(refusals[i].doc, &cfg, err, sizeof(err), NULL);
    if (ok || strcmp(err, refusals[i].error) != 0) fprintf(stderr, "refusal %zu: %s\n", i, ok ? "(accepted)" : err);
    CHECK(!ok && strcmp(err, refusals[i].error) == 0);
  }
  /* What is accepted, and the profile's switches with their sources. */
  struct {
    const char *doc;
    bool signed_assertions;
    size_t issuers, keys;
    const char *source;
  } accepted[] = {
      {a8_signers_doc(&arena, "https://idp.example/oidc/run", ok_key,
                      ",\"authorization_endpoint\":\"https://idp.example/authorize\",\"scopes_supported\":[\"openid\",\"email\",\"a.b_c:d/e-f\"]"),
       true, 1U, 1U, "derived from auth.idpSigners"},
      {a8_signers_doc(&arena, "https://idp.example", a8_jwk(&arena, "\"kty\":\"RSA\",\"alg\":\"RS256\",\"use\":\"sig\",\"kid\":\"k\",", NULL, "Aw"), ""),
       true, 1U, 1U, "derived from auth.idpSigners"},
      {"{\"schemaVersion\":1,\"profile\":\"strict\",\"auth\":{\"idpSigners\":{}}}", true, 0U, 0U, "derived from auth.idpSigners"},
      {"{\"schemaVersion\":1,\"profile\":\"strict\",\"productionExact\":true,\"auth\":{\"idpSigners\":{}}}", true, 0U, 0U,
       "derived from auth.idpSigners"},
      {"{\"schemaVersion\":1,\"profile\":\"strict\",\"auth\":{\"idpSigners\":{},\"idpAssertions\":\"signed\"}}", true, 0U, 0U, "explicit"},
      {"{\"schemaVersion\":1,\"profile\":\"strict\",\"auth\":{\"idpAssertions\":\"signed\"}}", true, 0U, 0U, "explicit"},
      {"{\"schemaVersion\":1,\"profile\":\"strict\",\"productionExact\":true,\"auth\":{\"idpAssertions\":\"fixture\"}}", false, 0U, 0U,
       "explicit"},
      {"{\"schemaVersion\":1,\"profile\":\"strict\",\"productionExact\":true}", true, 0U, 0U, "productionExact"},
      {"{\"schemaVersion\":1,\"profile\":\"strict\"}", false, 0U, 0U, "default"},
      {"{\"schemaVersion\":1,\"auth\":{\"idpAssertions\":\"signed\"}}", true, 0U, 0U, "explicit"},
      {"{\"schemaVersion\":1,\"auth\":{\"idpSigners\":{}}}", true, 0U, 0U, "derived from auth.idpSigners"},
      /* The emulator profile reads the keys and keeps the fixture. */
      {"{\"schemaVersion\":1,\"profile\":\"emulator\",\"auth\":{\"idpSigners\":{}}}", false, 0U, 0U, "default"},
  };
  for (size_t i = 0U; i < sizeof(accepted) / sizeof(accepted[0]); i++) {
    femu_config_t cfg;
    char err[512];
    char notes[2048];
    bool ok = sa2_parse(accepted[i].doc, &cfg, err, sizeof(err), notes);
    if (!ok) fprintf(stderr, "accepted %zu: %s\n", i, err);
    CHECK(ok);
    CHECK(strstr(notes, "idpSigners") == NULL && strstr(notes, "idpAssertions") == NULL);
    CHECK(cfg.profile.auth_idp_assertions_signed == accepted[i].signed_assertions);
    CHECK(cfg.profile.auth_idp_issuer_count == accepted[i].issuers && cfg.profile.auth_idp_key_count == accepted[i].keys);
    femu_slice_t defaults;
    CHECK(femu_profile_development_defaults_json(&cfg.profile, &arena, &defaults));
    const char *want = a8_fmt_arena(&arena, "{\"key\":\"auth.idpAssertions\",\"source\":\"%s\",\"value\":\"%s\"}", accepted[i].source,
                                     accepted[i].signed_assertions ? "signed" : "fixture");
    if (strstr((const char *)defaults.ptr, want) == NULL) fprintf(stderr, "accepted %zu: %.*s\n", i, (int)defaults.len, (const char *)defaults.ptr);
    CHECK(strstr((const char *)defaults.ptr, want) != NULL);
    if (i == 0U) {
      const femu_profile_idp_issuer_t *is = &cfg.profile.auth_idp_issuers[0];
      CHECK(femu_slice_eq(is->issuer, femu_slice_from_cstr("https://idp.example/oidc/run")));
      CHECK(femu_slice_eq(is->authorization_endpoint, femu_slice_from_cstr("https://idp.example/authorize")));
      CHECK(is->has_scopes && is->scope_count == 3U && femu_slice_eq(is->scopes[2], femu_slice_from_cstr("a.b_c:d/e-f")));
      CHECK(femu_slice_eq(cfg.profile.auth_idp_keys[0].kid, femu_slice_from_cstr("k1")));
      uint8_t n_be[FEMU_RSA2048_BYTES];
      femu_rsa2048_public_modulus(&kSa2TestSigner, n_be);
      CHECK(memcmp(cfg.profile.auth_idp_keys[0].n_be.ptr, n_be, sizeof(n_be)) == 0);
    }
    femu_config_destroy(&cfg);
  }
  /* Two issuers, the same kid in each, and 32 scopes of 128 characters. */
  char scopes[32U * 131U + 64U];
  size_t w = 0U;
  for (size_t i = 0U; i < 32U; i++) {
    w += (size_t)snprintf(scopes + w, sizeof(scopes) - w, "%s\"%0128zu\"", i == 0U ? "" : ",", i);
  }
  const char *two = a8_fmt_arena(&arena, "{\"schemaVersion\":1,\"profile\":\"strict\",\"auth\":{\"idpSigners\":{\"https://a.example\":{\"keys\":[%s],"
                                          "\"scopes_supported\":[%s]},\"https://b.example\":{\"keys\":[%s]}}}}", ok_key, scopes, ok_key);
  femu_config_t cfg;
  char err[512];
  CHECK(sa2_parse(two, &cfg, err, sizeof(err), NULL));
  CHECK(cfg.profile.auth_idp_issuer_count == 2U && cfg.profile.auth_idp_key_count == 2U && cfg.profile.auth_idp_issuers[0].scope_count == 32U);
  femu_config_destroy(&cfg);
  /* 33 scopes, or one of 129 characters, are refused. */
  const char *too_many = a8_fmt_arena(&arena, "{\"schemaVersion\":1,\"profile\":\"strict\",\"auth\":{\"idpSigners\":{\"https://a.example\":{\"keys\":[%s],"
                                               "\"scopes_supported\":[%s,\"x\"]}}}}", ok_key, scopes);
  CHECK(!sa2_parse(too_many, &cfg, err, sizeof(err), NULL) && strstr(err, "scopes_supported") != NULL);
  const char *too_long = a8_fmt_arena(&arena, "{\"schemaVersion\":1,\"profile\":\"strict\",\"auth\":{\"idpSigners\":{\"https://a.example\":{\"keys\":[%s],"
                                               "\"scopes_supported\":[\"%0129d\"]}}}}", ok_key, 0);
  CHECK(!sa2_parse(too_long, &cfg, err, sizeof(err), NULL) && strstr(err, "scopes_supported") != NULL);
  femu_arena_destroy(&arena);
}

/* The used-credential set alone (idp_signers.rs `used_credentials_tests`): reserved once and released on failure,
   remembered until its token expires, an expired one never kept, the capacity forgetting the one expiring first,
   namespaces apart, and the daemon's forgotten at its reset while a named session's stay. */
static FEMU_TEST_NOINLINE void test_strict_auth_8_used_set(void) {
  femu_oidc_used_t *u = NULL;
  uint8_t ns[32] = {1}, ns2[32] = {2}, k[32] = {9}, k2[32] = {8};
  uint64_t ticket = 0U, later = 0U;
  CHECK(!femu_oidc_used_contains(u, ns, k, 0));
  CHECK(femu_oidc_used_reserve(&u, ns, k, true, 100, 10, &ticket) == FEMU_OIDC_USED_RESERVED);
  CHECK(femu_oidc_used_reserve(&u, ns, k, true, 100, 11, NULL) == FEMU_OIDC_USED_TAKEN);
  CHECK(femu_oidc_used_reserve(&u, ns2, k, false, 100, 11, NULL) == FEMU_OIDC_USED_RESERVED);
  CHECK(femu_oidc_used_contains(u, ns, k, 99) && !femu_oidc_used_contains(u, ns, k2, 99));
  femu_oidc_used_release(u, ticket);
  CHECK(!femu_oidc_used_contains(u, ns, k, 12) && femu_oidc_used_contains(u, ns2, k, 12));
  femu_oidc_used_release(u, ticket); /* releasing an absent one changes nothing */
  CHECK(femu_oidc_used_count(u) == 1U);
  CHECK(femu_oidc_used_reserve(&u, ns, k, true, 100, 13, NULL) == FEMU_OIDC_USED_RESERVED);
  CHECK(!femu_oidc_used_contains(u, ns, k, 100)); /* expired at its exp */
  CHECK(femu_oidc_used_count(u) == 0U);
  CHECK(femu_oidc_used_reserve(&u, ns, k, true, 50, 50, &later) == FEMU_OIDC_USED_RESERVED); /* already expired: not kept */
  CHECK(later == 0U && femu_oidc_used_count(u) == 0U);
  CHECK(femu_oidc_used_reserve(&u, ns, k, true, 51, 50, NULL) == FEMU_OIDC_USED_RESERVED);
  CHECK(femu_oidc_used_count(u) == 1U);
  CHECK(femu_oidc_used_reserve(&u, ns2, k2, false, 500, 50, NULL) == FEMU_OIDC_USED_RESERVED);
  femu_oidc_used_forget_daemon(u);
  CHECK(!femu_oidc_used_contains(u, ns, k, 50) && femu_oidc_used_contains(u, ns2, k2, 50));
  femu_oidc_used_forget_namespace(u, ns2);
  CHECK(femu_oidc_used_count(u) == 0U);
  CHECK(femu_oidc_used_reserve(&u, ns, k, true, 60, 50, &ticket) == FEMU_OIDC_USED_RESERVED && ticket != 0U);
  femu_oidc_used_forget_namespace(u, ns);
  CHECK(femu_oidc_used_reserve(&u, ns, k, true, 60, 51, &later) == FEMU_OIDC_USED_RESERVED && later != ticket);
  femu_oidc_used_release(u, ticket);
  CHECK(femu_oidc_used_contains(u, ns, k, 51));
  CHECK(femu_oidc_used_reserve(&u, ns, k, true, 100, 60, &ticket) == FEMU_OIDC_USED_RESERVED && later != ticket);
  femu_oidc_used_release(u, later);
  CHECK(femu_oidc_used_contains(u, ns, k, 60));
  femu_oidc_used_release(u, ticket);
  CHECK(!femu_oidc_used_contains(u, ns, k, 60));
  /* The capacity: 10000 kept, the next forgets the one expiring first. */
  for (uint32_t i = 0U; i < 10000U; i++) {
    uint8_t key[32] = {0};
    memcpy(key, &i, sizeof(i));
    CHECK(femu_oidc_used_reserve(&u, ns, key, true, 1000 + (int64_t)(i == 4321U ? 0 : 1) + (int64_t)i % 7, 0, NULL) == FEMU_OIDC_USED_RESERVED);
  }
  CHECK(femu_oidc_used_count(u) == 10000U);
  uint8_t first[32] = {0};
  uint32_t n4321 = 4321U;
  memcpy(first, &n4321, sizeof(n4321));
  /* Key 4321 expires at 1000 + 0 + 4321 % 7 = 1002, keys with i % 7 == 0 at 1001: the earliest is one of those. */
  uint8_t key0[32] = {0};
  CHECK(femu_oidc_used_contains(u, ns, key0, 0));
  uint8_t late[32] = {0};
  late[31] = 1U; /* no key of the loop above has a last byte */
  CHECK(femu_oidc_used_reserve(&u, ns, late, true, 5000, 0, NULL) == FEMU_OIDC_USED_RESERVED);
  CHECK(femu_oidc_used_count(u) == 10000U);
  CHECK(femu_oidc_used_contains(u, ns, late, 0) && femu_oidc_used_contains(u, ns, first, 0));
  size_t at_1001 = 0U;
  for (uint32_t i = 0U; i < 10000U; i += 7U) {
    uint8_t key[32] = {0};
    memcpy(key, &i, sizeof(i));
    if (femu_oidc_used_contains(u, ns, key, 0)) at_1001++;
  }
  CHECK(at_1001 == (10000U + 6U) / 7U - 1U);
  femu_oidc_used_destroy(u);
}

static void a8_begin_ordinary_continuation(sac_env_t *e, femu_slice_t project, auth_oidc_request_t *ctx) {
  femu_json_val_t doc;
  femu_slice_t message;
  femu_slice_t request = femu_slice_from_cstr("{\"requestUri\":\"http://localhost/return\",\"postBody\":\"providerId=oidc.example\"}");
  CHECK(femu_json_parse(request, &e->arena, &doc) == FEMU_JSON_OK);
  memset(ctx, 0, sizeof(*ctx));
  CHECK(auth_oidc_continuation_begin(&e->svc, project, FEMU_OIDC_AUTHORITY_FIXTURE, &doc, e->c.now,
                                    &e->arena, ctx, &message) == AUTH_OIDC_NOT_MINE);
}

static femu_slice_t a8_finish_ordinary_continuation(sac_env_t *e, const auth_oidc_request_t *ctx, bool current) {
  femu_slice_t answer = femu_slice_from_cstr("{\"providerId\":\"oidc.example\",\"needConfirmation\":true}");
  CHECK(auth_oidc_continuation_finish(&e->svc, ctx, e->c.now, &e->arena, &answer) == current);
  femu_json_val_t parsed;
  CHECK(femu_json_parse(answer, &e->arena, &parsed) == FEMU_JSON_OK);
  const femu_json_val_t *token = femu_json_object_get(&parsed, femu_slice_from_cstr("pendingToken"));
  CHECK((token != NULL) == current);
  CHECK(token == NULL || token->kind == FEMU_JSON_STRING);
  if (token != NULL) {
    /* A live continuation must restore the exact saved request and keep unrelated incoming fields. */
    CHECK(token->u.str_val.len == 49U);
    const char *request = sa5_fmt(e, "{\"extra\":true,\"pendingToken\":\"%.*s\",\"requestUri\":\"http://localhost/return\"}",
                                 (int)token->u.str_val.len, (const char *)token->u.str_val.ptr);
    femu_json_val_t resumed;
    CHECK(femu_json_parse(femu_slice_from_cstr(request), &e->arena, &resumed) == FEMU_JSON_OK);
    auth_oidc_request_t next = {0};
    femu_slice_t refusal;
    CHECK(auth_oidc_continuation_begin(&e->svc, ctx->project, FEMU_OIDC_AUTHORITY_FIXTURE, &resumed, e->c.now,
                                      &e->arena, &next, &refusal) == AUTH_OIDC_VERIFIED);
    CHECK(femu_slice_eq(next.incoming, token->u.str_val));
    CHECK(femu_slice_eq(next.request_json, ctx->request_json));
    CHECK(femu_json_object_get(&resumed, femu_slice_from_cstr("pendingToken")) == NULL);
    const femu_json_val_t *extra = femu_json_object_get(&resumed, femu_slice_from_cstr("extra"));
    CHECK(extra != NULL && extra->kind == FEMU_JSON_BOOL && extra->u.bool_val);
    const femu_json_val_t *post = femu_json_object_get(&resumed, femu_slice_from_cstr("postBody"));
    CHECK(post != NULL && post->kind == FEMU_JSON_STRING && femu_slice_eq(post->u.str_val, femu_slice_from_cstr("providerId=oidc.example")));
  }
  return token != NULL ? token->u.str_val : femu_slice_from_bytes(NULL, 0U);
}

static void a8_continuation_generation_row(bool named, const char *transition, bool same) {
  a7_env_t a;
  a7_open(&a, true, false, named);
  sac_env_t *e = &a.x.e;
  const char *other = named ? A7_Q : A7_P;
  const char *project = named ? A7_P : "p1";
  const char *target = same ? project : other;
  bool target_daemon = strcmp(target, "p1") == 0;
  femu_slice_t project_id = femu_slice_from_cstr(project), target_id = femu_slice_from_cstr(target);
  femu_slice_t snap = femu_slice_from_cstr("oidc-generation");
  auth_oidc_request_t old_request, other_request, new_request;
  a8_begin_ordinary_continuation(e, project_id, &old_request);
  a8_begin_ordinary_continuation(e, femu_slice_from_cstr(other), &other_request);
  old_request.outer = &other_request;
  e->svc.oidc_request = &old_request;
  bool stay = strcmp(transition, "stay") == 0;
  bool remove = strcmp(transition, "remove") == 0;
  if (strcmp(transition, "wipe") == 0) {
    CHECK(femu_oidc_pending_count(e->svc.oidc_used) == 0U);
    CHECK(sac_owner(e, "DELETE", sa5_fmt(e, "/emulator/v1/projects/%s/accounts", target), "", "") == 200U);
  } else if (strcmp(transition, "reset") == 0) {
    if (target_daemon) CHECK(femu_services_reset_all(&e->svc));
    else CHECK(femu_session_scope_reset(&e->svc, a.reg, target_id) == 200U);
  } else if (strcmp(transition, "restore") == 0) {
    if (target_daemon) {
      CHECK(femu_services_checkpoint(&e->svc, snap) == FEMU_STORE_OK);
      CHECK(femu_services_restore(&e->svc, snap, NULL) == FEMU_STORE_OK);
    } else {
      CHECK(femu_session_scope_capture(&e->svc, a.reg, target_id, snap, "c", NULL, NULL) == 200U);
      CHECK(femu_session_scope_restore(&e->svc, a.reg, target_id, snap, NULL) == 200U);
    }
  } else if (remove) {
    CHECK(!target_daemon && femu_session_scope_remove(&e->svc, a.reg, target_id) == 200U);
  } else {
    CHECK(stay);
  }
  CHECK(e->svc.oidc_request == &old_request);
  e->svc.oidc_request = NULL;
  a8_finish_ordinary_continuation(e, &old_request, stay || !same);
  a8_finish_ordinary_continuation(e, &other_request, stay || same);
  if (remove && same) a7_register(a.reg, project, "fresh-key");
  a8_begin_ordinary_continuation(e, project_id, &new_request);
  a8_finish_ordinary_continuation(e, &new_request, true);
  a7_close(&a);
}

static FEMU_TEST_NOINLINE void test_strict_auth_8_continuation_generation(void) {
  FILE *table = fopen("verification/pict/auth-oidc-generation.tsv", "r");
  CHECK(table != NULL);
  char line[96];
  CHECK(fgets(line, sizeof(line), table) != NULL && strcmp(line, "Scope\tTransition\tTarget\n") == 0);
  size_t rows = 0U;
  while (fgets(line, sizeof(line), table) != NULL) {
    char scope[24], transition[24], target[24];
    CHECK(sscanf(line, "%23s %23s %23s", scope, transition, target) == 3);
    bool named = strcmp(scope, "named") == 0, same = strcmp(target, "same") == 0;
    CHECK(named || strcmp(scope, "daemon") == 0);
    CHECK(same || strcmp(target, "other") == 0);
    a8_continuation_generation_row(named, transition, same);
    rows++;
  }
  CHECK(feof(table) && rows >= 9U);
  CHECK(fclose(table) == 0);
}

static bool a8_cached_continuation(sac_env_t *e, const auth_oidc_request_t *ctx, femu_slice_t token) {
  femu_slice_t request;
  int64_t now = femu_services_i128_to_ts(e->c.now).seconds;
  return femu_oidc_pending_get(e->svc.oidc_used, token, ctx->ns, ctx->authority, now, &request);
}

static void a8_prune_pending_row(const char *operation, bool same_issuer, bool present) {
  a7_env_t a;
  a7_open(&a, true, false, true);
  sac_env_t *e = &a.x.e;
  femu_slice_t named = femu_slice_from_cstr(A7_P), other = femu_slice_from_cstr(A7_Q);
  femu_slice_t daemon = femu_slice_from_cstr("p1"), snap = femu_slice_from_cstr("pending-prune");
  auth_oidc_request_t retired, retained, default_request, fresh;
  a8_begin_ordinary_continuation(e, named, &retired);
  femu_slice_t old_token = present ? a8_finish_ordinary_continuation(e, &retired, true) : femu_slice_from_bytes(NULL, 0U);
  a8_begin_ordinary_continuation(e, other, &retained);
  femu_slice_t other_token = a8_finish_ordinary_continuation(e, &retained, true);
  a8_begin_ordinary_continuation(e, daemon, &default_request);
  femu_slice_t daemon_token = a8_finish_ordinary_continuation(e, &default_request, true);
  bool stay = strcmp(operation, "stay") == 0;
  if (strcmp(operation, "reset") == 0) {
    CHECK(femu_session_scope_reset(&e->svc, a.reg, named) == 200U);
  } else if (strcmp(operation, "restore") == 0) {
    CHECK(femu_session_scope_capture(&e->svc, a.reg, named, snap, "c", NULL, NULL) == 200U);
    CHECK(femu_session_scope_restore(&e->svc, a.reg, named, snap, NULL) == 200U);
  } else if (strcmp(operation, "remove") == 0) {
    CHECK(femu_session_scope_remove(&e->svc, a.reg, named) == 200U);
    if (same_issuer) a7_register(a.reg, A7_P, "recreated-key");
  } else {
    CHECK(stay);
  }
  a8_begin_ordinary_continuation(e, same_issuer ? named : daemon, &fresh);
  femu_slice_t new_token = a8_finish_ordinary_continuation(e, &fresh, true);
  CHECK(femu_oidc_pending_count(e->svc.oidc_used) == (present && stay ? 4U : 3U));
  if (present) CHECK(a8_cached_continuation(e, &retired, old_token) == stay);
  CHECK(a8_cached_continuation(e, &retained, other_token));
  CHECK(a8_cached_continuation(e, &default_request, daemon_token));
  CHECK(a8_cached_continuation(e, &fresh, new_token));
  a7_close(&a);
}

static FEMU_TEST_NOINLINE void test_strict_auth_8_prune_retired_pending(void) {
  FILE *table = fopen("verification/pict/auth-oidc-pending-prune.tsv", "r");
  CHECK(table != NULL);
  char line[96];
  CHECK(fgets(line, sizeof(line), table) != NULL && strcmp(line, "Transition\tIssuer\tRetiredPending\n") == 0);
  size_t rows = 0U;
  while (fgets(line, sizeof(line), table) != NULL) {
    char transition[24], issuer[24], pending[24];
    CHECK(sscanf(line, "%23s %23s %23s", transition, issuer, pending) == 3);
    bool same = strcmp(issuer, "affected") == 0, present = strcmp(pending, "present") == 0;
    CHECK(same || strcmp(issuer, "unaffected") == 0);
    CHECK(present || strcmp(pending, "absent") == 0);
    a8_prune_pending_row(transition, same, present);
    rows++;
  }
  CHECK(feof(table) && rows >= 4U);
  CHECK(fclose(table) == 0);
}

/* A first verified sign-in publishes the provider-qualified subject, original assertion, and profile. */
static FEMU_TEST_NOINLINE void test_strict_auth_8_answer_shape(void) {
  a8_env_t x;
  a8_open(&x, SAC_EXACT);
  const char *claims = a8_claims(&x, ",\"email\":\"oidc-user@example.test\",\"email_verified\":true,"
                                    "\"name\":\"OIDC User\",\"screen_name\":\"oidc-user\","
                                    "\"picture\":\"https://example.test/user.png\"");
  const char *token = a8_token(&x, claims);
  CHECK(a8_signed_in(&x, a8_body(&x, A8_PROVIDER, token, "", "")));

  femu_json_val_t answer, raw_claims, expected_claims;
  CHECK(femu_json_parse(x.e.c.body, &x.e.arena, &answer) == FEMU_JSON_OK && answer.kind == FEMU_JSON_OBJECT);
  const struct {
    const char *member;
    const char *value;
  } strings[] = {
      {"kind", "identitytoolkit#VerifyAssertionResponse"},
      {"providerId", A8_PROVIDER},
      {"federatedId", A8_PROVIDER "/strict-subject"},
      {"oauthIdToken", token},
      {"email", "oidc-user@example.test"},
      {"displayName", "OIDC User"},
      {"fullName", "OIDC User"},
      {"screenName", "oidc-user"},
      {"photoUrl", "https://example.test/user.png"},
      {"expiresIn", "3600"},
  };
  for (size_t i = 0U; i < sizeof(strings) / sizeof(strings[0]); i++) {
    const femu_json_val_t *actual = femu_json_object_get(&answer, femu_slice_from_cstr(strings[i].member));
    CHECK(actual != NULL && actual->kind == FEMU_JSON_STRING);
    CHECK(femu_slice_eq(actual->u.str_val, femu_slice_from_cstr(strings[i].value)));
  }
  CHECK(sa2_member(&x.e, "localId")[0] != '\0' && sa2_member(&x.e, "refreshToken")[0] != '\0');
  const femu_json_val_t *verified = femu_json_object_get(&answer, femu_slice_from_cstr("emailVerified"));
  const femu_json_val_t *new_user = femu_json_object_get(&answer, femu_slice_from_cstr("isNewUser"));
  CHECK(verified != NULL && verified->kind == FEMU_JSON_BOOL && verified->u.bool_val);
  CHECK(new_user != NULL && new_user->kind == FEMU_JSON_BOOL && new_user->u.bool_val);
  CHECK(femu_json_object_get(&answer, femu_slice_from_cstr("context")) == NULL);
  CHECK(femu_json_object_get(&answer, femu_slice_from_cstr("rawId")) == NULL);
  CHECK(femu_json_object_get(&answer, femu_slice_from_cstr("oauthAccessToken")) == NULL);
  const femu_json_val_t *profile = femu_json_object_get(&answer, femu_slice_from_cstr("rawUserInfo"));
  CHECK(profile != NULL && profile->kind == FEMU_JSON_STRING);
  CHECK(femu_json_parse(profile->u.str_val, &x.e.arena, &raw_claims) == FEMU_JSON_OK);
  CHECK(femu_json_parse(femu_slice_from_cstr(claims), &x.e.arena, &expected_claims) == FEMU_JSON_OK);
  femu_slice_t raw_json, expected_json;
  CHECK(femu_json_write(&raw_claims, &x.e.arena, &raw_json) == FEMU_JSON_OK);
  CHECK(femu_json_write(&expected_claims, &x.e.arena, &expected_json) == FEMU_JSON_OK);
  CHECK(femu_slice_eq(raw_json, expected_json));
  sac_close(&x.e);
}

static const char kA8Base64url[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
static const char kA8Authorization[] = "https://issuer.example.test/authorize";
static const char kA8Continue[] = "https://app.example.test/__/auth/handler";

static void a8_check_create_uri_answer(a8_env_t *x, bool email, bool profile) {
  CHECK(strcmp(sa2_member(&x->e, "kind"), "identitytoolkit#CreateAuthUriResponse") == 0);
  CHECK(strcmp(sa2_member(&x->e, "providerId"), A8_PROVIDER) == 0);
  const char *session = sa2_member(&x->e, "sessionId");
  CHECK(session[0] != '\0' && strspn(session, kA8Base64url) == strlen(session));
  const char *uri = sa2_member(&x->e, "authUri");
  const char *prefix = sa5_fmt(&x->e, "%s?response_type=id_token&client_id=" A8_CLIENT "&redirect_uri=%s&state=",
                                kA8Authorization, kA8Continue);
  size_t prefix_len = strlen(prefix);
  CHECK(strncmp(uri, prefix, prefix_len) == 0);
  const char *state = uri + prefix_len;
  size_t state_len = strspn(state, kA8Base64url);
  CHECK(state_len > 0U);
  const char *scopes = sa5_fmt(&x->e, "&scope=openid%s%s&nonce=", email ? "+email" : "", profile ? "+profile" : "");
  CHECK(strncmp(state + state_len, scopes, strlen(scopes)) == 0);
  const char *nonce = state + state_len + strlen(scopes);
  CHECK(strlen(nonce) == 64U && strspn(nonce, "0123456789abcdef") == 64U);
}

/* Provider state, continue URI, and issuer scope advertisements from the checked-in pairwise table. */
static FEMU_TEST_NOINLINE void test_strict_auth_8_create_auth_uri(void) {
  FILE *table = fopen("verification/pict/auth-oidc-create-uri.tsv", "r");
  CHECK(table != NULL);
  char line[128];
  CHECK(fgets(line, sizeof(line), table) != NULL && strcmp(line, "Provider\tContinueUri\tScopes\n") == 0);
  size_t rows = 0U;
  while (fgets(line, sizeof(line), table) != NULL) {
    char provider_state[16], uri_state[16], scope_state[16];
    CHECK(sscanf(line, "%15s %15s %15s", provider_state, uri_state, scope_state) == 3);
    bool enabled = strcmp(provider_state, "enabled") == 0;
    bool disabled = strcmp(provider_state, "disabled") == 0;
    CHECK(enabled || disabled || strcmp(provider_state, "absent") == 0);
    bool absolute = strcmp(uri_state, "absolute") == 0;
    bool missing = strcmp(uri_state, "missing") == 0;
    CHECK(absolute || missing || strcmp(uri_state, "relative") == 0);
    bool both = strcmp(scope_state, "both") == 0;
    bool email = both || strcmp(scope_state, "email") == 0;
    bool profile = both || strcmp(scope_state, "profile") == 0;
    CHECK(email || profile || strcmp(scope_state, "none") == 0);

    a8_env_t x;
    a8_open(&x, SAC_EXACT);
    if (disabled) CHECK(a8_patch_enabled(&x, false) == 200U);
    x.issuers[0].authorization_endpoint = femu_slice_from_cstr(kA8Authorization);
    /* Reverse advertised order and include an unrelated scope to check filtering. */
    femu_slice_t listed[3] = {femu_slice_from_cstr("phone")};
    size_t scope_count = 1U;
    if (profile) listed[scope_count++] = femu_slice_from_cstr("profile");
    if (email) listed[scope_count++] = femu_slice_from_cstr("email");
    x.issuers[0].scopes = listed;
    x.issuers[0].scope_count = scope_count;
    x.issuers[0].has_scopes = email || profile;

    const char *provider = enabled || disabled ? A8_PROVIDER : "oidc.absent";
    const char *body = missing ? sa5_fmt(&x.e, "{\"providerId\":\"%s\"}", provider)
                               : sa5_fmt(&x.e, "{\"providerId\":\"%s\",\"continueUri\":\"%s\"}",
                                         provider, absolute ? kA8Continue : "/__/auth/handler");
    uint16_t status = sac_client(&x.e, "createAuthUri", body);
    if (!enabled && !disabled) {
      CHECK(a8_is_refusal(&x, status, kA8NotFound));
    } else if (missing) {
      CHECK(a8_is_refusal(&x, status, "MISSING_CONTINUE_URI"));
    } else if (!absolute) {
      CHECK(a8_is_refusal(&x, status, "INVALID_CONTINUE_URI"));
    } else if (disabled) {
      CHECK(a8_is_refusal(&x, status, kA8Disabled));
    } else {
      CHECK(status == 200U);
      a8_check_create_uri_answer(&x, email, profile);
    }
    sac_close(&x.e);
    rows++;
  }
  CHECK(feof(table));
  CHECK(fclose(table) == 0);
  CHECK(rows >= 8U);
}

/* Verified nonstandard claims survive under firebase.sign_in_attributes, using the same values in a session cookie. */
static FEMU_TEST_NOINLINE void test_strict_auth_8_sign_in_attributes(void) {
  static const char kStandard[] = ",\"name\":\"OIDC User\",\"email\":\"oidc-user@example.test\",\"email_verified\":true,"
                                 "\"given_name\":\"OIDC\",\"phone_number_verified\":false,\"jti\":\"normal-id\"";
  static const char kScalar[] = ",\"department\":\"engineering\",\"screen_name\":\"oidc-user\"";
  static const char kStructured[] = ",\"roles\":[\"reader\",null,true,7,2.5],\"properties\":{\"email\":\"contact\",\"enabled\":false}";
  FILE *table = fopen("verification/pict/auth-oidc-attributes.tsv", "r");
  CHECK(table != NULL);
  char line[96];
  CHECK(fgets(line, sizeof(line), table) != NULL && strcmp(line, "Profile\tClaims\tSurface\n") == 0);
  size_t rows = 0U;
  while (fgets(line, sizeof(line), table) != NULL) {
    char profile[16], claims[16], surface[16];
    CHECK(sscanf(line, "%15s %15s %15s", profile, claims, surface) == 3);
    bool strict = strcmp(profile, "strict") == 0;
    CHECK(strict || strcmp(profile, "exact") == 0);
    bool standard = strcmp(claims, "standard") == 0;
    bool scalar = strcmp(claims, "scalar") == 0;
    CHECK(standard || scalar || strcmp(claims, "structured") == 0);
    bool cookie = strcmp(surface, "cookie") == 0;
    CHECK(cookie || strcmp(surface, "id_token") == 0);

    a8_env_t x;
    a8_open(&x, strict ? SAC_STRICT : SAC_EXACT);
    const char *extra = standard ? "" : scalar ? kScalar : kStructured;
    const char *input = a8_claims(&x, sa5_fmt(&x.e, "%s%s", kStandard, extra));
    CHECK(a8_signed_in(&x, a8_body(&x, A8_PROVIDER, a8_token(&x, input), "", "")));
    const char *token = sa2_member(&x.e, "idToken");
    CHECK(token[0] != '\0');
    if (cookie) {
      const char *body = sa5_fmt(&x.e, "{\"idToken\":\"%s\",\"validDuration\":\"3600\"}", token);
      CHECK(sac_owner_post(&x.e, "/identitytoolkit.googleapis.com/v1/projects/p1:createSessionCookie", body) == 200U);
      token = sa2_member(&x.e, "sessionCookie");
      CHECK(token[0] != '\0');
    }
    femu_json_val_t decoded;
    femu_slice_t payload = femu_slice_from_cstr(sa2_jwt(&x.e.arena, token).claims);
    CHECK(femu_json_parse(payload, &x.e.arena, &decoded) == FEMU_JSON_OK);
    const femu_json_val_t *firebase = femu_json_object_get(&decoded, femu_slice_from_cstr("firebase"));
    CHECK(firebase != NULL && firebase->kind == FEMU_JSON_OBJECT);
    const femu_json_val_t *attributes = femu_json_object_get(firebase, femu_slice_from_cstr("sign_in_attributes"));
    CHECK(femu_json_object_get(&decoded, femu_slice_from_cstr("sign_in_attributes")) == NULL);
    CHECK(femu_json_object_get(&decoded, femu_slice_from_cstr("department")) == NULL);
    if (standard) {
      CHECK(attributes == NULL);
    } else {
      femu_json_val_t expected;
      const char *expected_text = sa5_fmt(&x.e, "{%s}", extra + 1U);
      CHECK(femu_json_parse(femu_slice_from_cstr(expected_text), &x.e.arena, &expected) == FEMU_JSON_OK);
      CHECK(attributes != NULL && femu_json_value_eq(attributes, &expected));
    }
    sac_close(&x.e);
    rows++;
  }
  CHECK(feof(table));
  CHECK(fclose(table) == 0);
  CHECK(rows >= 3U);
}

typedef struct {
  a8_env_t *auth;
  uint8_t hook;
  const char *provider;
  const char *mask;
  const char *body;
  bool called;
} a8_provider_update_t;

static bool a8_provider_update_hook(void *opaque, uint8_t hook, femu_slice_t user, femu_slice_t event,
                                    uint16_t *status, char *error_status, size_t error_status_cap,
                                    char *error_message, size_t error_message_cap, char *overrides, size_t overrides_cap) {
  (void)user;
  (void)event;
  (void)status;
  (void)error_status;
  (void)error_status_cap;
  (void)error_message;
  (void)error_message_cap;
  a8_provider_update_t *change = opaque;
  if (hook == change->hook) {
    CHECK(!change->called);
    change->called = true;
    if (change->mask != NULL) {
      sac_env_t *env = &change->auth->e;
      const char *item = sa5_fmt(env, "/identitytoolkit.googleapis.com/v2/projects/p1/oauthIdpConfigs/%s", change->provider);
      const char *params = sa5_fmt(env, "updateMask=%s", change->mask);
      CHECK(sac_owner(env, "PATCH", item, params, change->body) == 200U);
    }
  }
  CHECK(overrides_cap >= 3U);
  memcpy(overrides, "{}", 3U);
  return true;
}

static FEMU_TEST_NOINLINE void test_strict_auth_8_hook_configuration(void) {
  FILE *rows = fopen("verification/pict/auth-oidc-hook-configuration.tsv", "r");
  CHECK(rows != NULL);
  char line[128];
  CHECK(fgets(line, sizeof(line), rows) != NULL && strcmp(line, "Hook\tUpdate\tProfile\n") == 0);
  size_t seen = 0U;
  while (fgets(line, sizeof(line), rows) != NULL) {
    char hook[24], update[16], profile[12];
    CHECK(sscanf(line, "%23s %15s %11s", hook, update, profile) == 3);
    bool before_sign_in = strcmp(hook, "beforeSignIn") == 0;
    bool exact = strcmp(profile, "exact") == 0;
    CHECK(before_sign_in || strcmp(hook, "beforeCreate") == 0);
    CHECK(exact || strcmp(profile, "strict") == 0);
    a8_env_t x;
    a8_open(&x, exact ? SAC_EXACT : SAC_STRICT);
    a8_provider_update_t change = {.auth = &x, .hook = before_sign_in ? 1U : 0U, .provider = A8_PROVIDER};
    bool accepted = true;
    if (strcmp(update, "disabled") == 0) {
      change.mask = "enabled";
      change.body = "{\"enabled\":false}";
      accepted = false;
    } else if (strcmp(update, "issuer") == 0) {
      change.mask = "issuer";
      change.body = "{\"issuer\":\"https://other.example.test/oidc\"}";
      accepted = false;
    } else if (strcmp(update, "client") == 0) {
      change.mask = "clientId";
      change.body = "{\"clientId\":\"replacement-client\"}";
      accepted = false;
    } else if (strcmp(update, "unrelated") == 0) {
      change.provider = "oidc.other";
      change.mask = "enabled";
      change.body = "{\"enabled\":false}";
      CHECK(a8_provider(&x, NULL, change.provider, A8_ISSUER, true) == 200U);
    } else {
      CHECK(strcmp(update, "unchanged") == 0);
    }
    const char *request = a8_body(&x, A8_PROVIDER, a8_token(&x, a8_claims(&x, "")), "", "");
    if (before_sign_in) CHECK(a8_signed_in(&x, request));
    x.e.svc.trigger_ctx = &change;
    x.e.svc.on_auth_blocking = a8_provider_update_hook;
    CHECK(accepted ? a8_signed_in(&x, request) : a8_refused(&x, request, kA8Unobserved));
    CHECK(change.called);
    x.e.svc.on_auth_blocking = NULL;
    x.e.svc.trigger_ctx = NULL;
    CHECK(a8_users(&x) == (accepted || before_sign_in ? 1L : 0L));
    sac_close(&x.e);
    seen++;
  }
  CHECK(feof(rows) && seen >= 5U);
  CHECK(fclose(rows) == 0);
}

static FEMU_TEST_NOINLINE void test_strict_auth_8_saml_provider_admission(void) {
  FILE *rows = fopen("verification/pict/auth-saml-provider-admission.tsv", "r");
  CHECK(rows != NULL);
  char line[96];
  CHECK(fgets(line, sizeof(line), rows) != NULL && strcmp(line, "Operation\tProvider\tProfile\n") == 0);
  size_t seen = 0U;
  while (fgets(line, sizeof(line), rows) != NULL) {
    char operation[12], provider[24], profile[12];
    CHECK(sscanf(line, "%11s %23s %11s", operation, provider, profile) == 3);
    bool uri = strcmp(operation, "uri") == 0;
    bool enabled = strcmp(provider, "signed_request") == 0;
    bool absent = strcmp(provider, "absent") == 0;
    bool exact = strcmp(profile, "exact") == 0;
    CHECK(uri || strcmp(operation, "fixture") == 0);
    CHECK(enabled || absent || strcmp(provider, "disabled") == 0);
    CHECK(exact || strcmp(profile, "strict") == 0);
    a8_env_t x;
    a8_open(&x, exact ? SAC_EXACT : SAC_STRICT);
    if (!absent) {
      const char *doc = sa5_fmt(&x.e, "{\"idpConfig\":{\"idpEntityId\":\"idp\",\"ssoUrl\":\"https://idp.example.test/login\","
                                     "\"idpCertificates\":[{\"x509Certificate\":\"test-config\"}],\"signRequest\":true},"
                                     "\"spConfig\":{\"spEntityId\":\"sp\",\"callbackUri\":\"https://app.example.test/return\"},"
                                     "\"enabled\":%s}", enabled ? "true" : "false");
      CHECK(sac_owner(&x.e, "POST", "/identitytoolkit.googleapis.com/v2/projects/p1/inboundSamlConfigs",
                      "inboundSamlConfigId=saml.fixture", doc) == 200U);
    }
    if (uri) {
      static const char request[] = "{\"providerId\":\"saml.fixture\",\"continueUri\":\"https://app.example.test/return\"}";
      uint16_t status = sac_client(&x.e, "createAuthUri", request);
      if (enabled) {
        CHECK(status == 501U && sac_has(&x.e, "Sign-in with IDP is not yet supported."));
      } else {
        CHECK(a8_is_refusal(&x, status, absent ? kA8NotFound : kA8Disabled));
      }
      if (!absent) {
        status = sac_client(&x.e, "createAuthUri", "{\"providerId\":\"saml.fixture\"}");
        CHECK(a8_is_refusal(&x, status, "MISSING_CONTINUE_URI"));
        status = sac_client(&x.e, "createAuthUri", "{\"providerId\":\"saml.fixture\",\"continueUri\":\"/return\"}");
        CHECK(a8_is_refusal(&x, status, "INVALID_CONTINUE_URI"));
      }
    } else {
      x.e.svc.profile.auth_idp_assertions_signed = false;
      const char *fixture = a8_jws(&x, NULL, "{\"alg\":\"none\"}", a8_claims(&x, ""));
      const char *body = a8_body(&x, "saml.fixture", fixture, "", "");
      if (enabled) {
        CHECK(a8_signed_in(&x, body));
        CHECK(strcmp(sa2_member(&x.e, "providerId"), "saml.fixture") == 0);
      } else {
        CHECK(a8_refused(&x, body, absent ? kA8NotFound : kA8Disabled));
      }
    }
    CHECK(a8_users(&x) == (!uri && enabled ? 1L : 0L));
    sac_close(&x.e);
    seen++;
  }
  CHECK(feof(rows) && seen >= 5U);
  CHECK(fclose(rows) == 0);
}

static FEMU_TEST_NOINLINE void test_strict_auth_8_profile_text(void) {
  FILE *rows = fopen("verification/pict/auth-oidc-profile-text.tsv", "r");
  CHECK(rows != NULL);
  char line[96];
  CHECK(fgets(line, sizeof(line), rows) != NULL && strcmp(line, "Field\tText\tProfile\n") == 0);
  size_t seen = 0U;
  while (fgets(line, sizeof(line), rows) != NULL) {
    char field[16], text[16], profile[12];
    CHECK(sscanf(line, "%15s %15s %11s", field, text, profile) == 3);
    bool subject = strcmp(field, "subject") == 0;
    bool email = strcmp(field, "email") == 0;
    bool name = strcmp(field, "name") == 0;
    bool unicode = strcmp(text, "unicode") == 0;
    bool c1 = strcmp(text, "c1") == 0;
    bool exact = strcmp(profile, "exact") == 0;
    CHECK(subject || email || name || strcmp(field, "picture") == 0);
    CHECK(unicode || c1 || strcmp(text, "c0") == 0);
    CHECK(exact || strcmp(profile, "strict") == 0);

    a8_env_t x;
    a8_open(&x, exact ? SAC_EXACT : SAC_STRICT);
    const char *value = unicode ? "caf\\u00e9" : c1 ? "a\\u0085b" : "a\\u001fb";
    const char *claims;
    if (subject) {
      claims = sa5_fmt(&x.e, "{\"sub\":\"%s\",\"iss\":\"" A8_ISSUER "\",\"aud\":\"" A8_CLIENT
                              "\",\"iat\":%lld,\"exp\":%lld}", value, A8_NOW, A8_NOW + 60LL);
    } else {
      const char *extra = sa5_fmt(&x.e, ",\"%s\":\"%s%s\"", field, value, email ? "@example.test" : "");
      claims = a8_claims(&x, extra);
    }
    const char *request = a8_body(&x, A8_PROVIDER, a8_token(&x, claims), "", "");
    if (unicode) {
      CHECK(a8_signed_in(&x, request));
    } else {
      const char *target = subject ? "rawId" : email ? "email" : name ? "displayName" : "photoUrl";
      const char *refusal = sa5_fmt(&x.e, "INVALID_ARGUMENT : %s must not contain control characters", target);
      CHECK(a8_refused(&x, request, refusal));
    }
    CHECK(a8_users(&x) == (unicode ? 1L : 0L));
    sac_close(&x.e);
    seen++;
  }
  CHECK(feof(rows) && seen >= 4U);
  CHECK(fclose(rows) == 0);
}

/* Corrupt one internal row, verify refresh refuses it, then restore the exact saved bytes. */
static void a8_bad_mfa_refresh_row(a8_env_t *x, const char *uid, const char *rt, const char *row) {
  uint8_t key[100], digest[32];
  static const char hex[] = "0123456789abcdef";
  femu_sha256(femu_slice_from_cstr(uid), digest);
  memcpy(key, "or/", 3U);
  for (size_t i = 0U; i < 32U; i++) {
    key[3U + i * 2U] = (uint8_t)hex[digest[i] >> 4U];
    key[4U + i * 2U] = (uint8_t)hex[digest[i] & 15U];
  }
  key[67] = '/';
  femu_sha256(femu_slice_from_cstr(rt), key + 68U);
  femu_slice_t k = femu_slice_from_bytes(key, sizeof(key)), saved;
  CHECK(femu_btree_get(&x->e.svc.auth_store, k, &saved));
  saved = femu_svc_arena_dup(&x->e.arena, saved);
  CHECK(saved.ptr != NULL);
  CHECK(femu_btree_upsert(&x->e.svc.auth_store, k, femu_slice_from_cstr(row), NULL) == FEMU_STORE_OK);
  CHECK(sa2_refused_with(&x->e, sa2_token(&x->e, sa2_refresh_body(&x->e, rt)), "INVALID_REFRESH_TOKEN"));
  CHECK(femu_btree_upsert(&x->e.svc.auth_store, k, saved, NULL) == FEMU_STORE_OK);
}

/* Verified OIDC attributes belong to the pending MFA sign-in and its completed ID token. */
static FEMU_TEST_NOINLINE void test_strict_auth_8_mfa_attributes(void) {
#ifdef FEMU_TEST_ALLOC_COUNTERS
  extern void femu_auth_test_oidc_refresh_limits(uint64_t rows, uint64_t bytes, unsigned fail_in);
#endif
  a8_env_t x;
  a8_open(&x, SAC_STRICT);
  sa2_at(&x.e, A8_NOW, 0U);
  CHECK(sac_owner(&x.e, "PATCH", kSacConfig, "updateMask=signIn.phoneNumber",
                  "{\"signIn\":{\"phoneNumber\":{\"enabled\":true,\"testPhoneNumbers\":{\"+16505550100\":\"123456\"}}}}") == 200U);
  CHECK(a8_signed_in(&x, a8_body(&x, A8_PROVIDER, a8_token(&x, a8_claims(&x, ",\"email\":\"mfa@example.test\",\"email_verified\":true")), "", "")));
  const char *id = sa2_member(&x.e, "idToken");
  const char *uid = sa2_member(&x.e, "localId");
  CHECK(sa5_ok(&x.e, sa5_v2(&x.e, kSa5MfaEnrollStart, sa5_fmt(&x.e, "{\"idToken\":\"%s\",\"phoneEnrollmentInfo\":{\"phoneNumber\":\"+16505550100\"}}", id))));
  const char *session = sa5_field(&x.e, "sessionInfo");
  CHECK(sa5_ok(&x.e, sa5_v2(&x.e, kSa5MfaEnrollFinalize, sa5_fmt(&x.e, "{\"idToken\":\"%s\",\"phoneVerificationInfo\":{\"sessionInfo\":\"%s\",\"code\":\"123456\"}}", id, session))));
  const char *claims = sa2_jwt(&x.e.arena, sa2_member(&x.e, "idToken")).claims;
  const char *factor_at = strstr(claims, "\"second_factor_identifier\":\"");
  CHECK(factor_at != NULL);
  const char *factor = sa5_fmt(&x.e, "%.36s", factor_at + strlen("\"second_factor_identifier\":\""));
  const char *phone_factor = factor;
  CHECK(sa5_ok(&x.e, sac_owner_post(&x.e, kSa5Update, sa5_fmt(&x.e, "{\"localId\":\"%s\",\"password\":\"password123\"}", uid))));
  CHECK(sac_client(&x.e, "signInWithIdp", a8_body(&x, A8_PROVIDER, a8_token(&x, a8_claims(&x, ",\"department\":\"engineering\"")), "", "")) == 200U);
  const char *pending = sa2_member(&x.e, "mfaPendingCredential");
  CHECK(pending[0] != '\0');
  CHECK(sac_client(&x.e, "signInWithIdp", a8_body(&x, A8_PROVIDER, a8_token(&x, a8_claims(&x, ",\"department\":\"second\"")), "", "")) == 200U);
  const char *pending2 = sa2_member(&x.e, "mfaPendingCredential");
  CHECK(pending2[0] != '\0' && strcmp(pending, pending2) != 0);
  CHECK(sac_client(&x.e, "signInWithIdp", a8_body(&x, A8_PROVIDER, a8_token(&x, a8_claims(&x, ",\"department\":\"third\"")), "", "")) == 200U);
  const char *pending3 = sa2_member(&x.e, "mfaPendingCredential");
  CHECK(pending3[0] != '\0' && strcmp(pending2, pending3) != 0);
  CHECK(sa5_ok(&x.e, sa5_v2(&x.e, kSa5MfaSignInStart, sa5_fmt(&x.e, "{\"mfaPendingCredential\":\"%s\",\"mfaEnrollmentId\":\"%s\",\"phoneSignInInfo\":{}}", pending, factor))));
  session = sa5_field(&x.e, "sessionInfo");
#ifdef FEMU_TEST_ALLOC_COUNTERS
  uint64_t before_version = x.e.svc.auth_store.commit_version;
  size_t before_count = x.e.svc.auth_store.entry_count;
  femu_auth_test_oidc_refresh_limits(1ULL, 33554432ULL, 0U);
  CHECK(sa5_v2(&x.e, kSa5MfaSignInFinalize, sa5_fmt(&x.e, "{\"mfaPendingCredential\":\"%s\",\"phoneVerificationInfo\":{\"sessionInfo\":\"%s\",\"code\":\"123456\"}}", pending, session)) == 429U);
  CHECK(!sac_has(&x.e, "\"idToken\"") && !sac_has(&x.e, "\"refreshToken\""));
  CHECK(x.e.svc.auth_store.commit_version == before_version && x.e.svc.auth_store.entry_count == before_count);
  femu_auth_test_oidc_refresh_limits(16384ULL, 33554432ULL, 2U);
  CHECK(sa5_v2(&x.e, kSa5MfaSignInFinalize, sa5_fmt(&x.e, "{\"mfaPendingCredential\":\"%s\",\"phoneVerificationInfo\":{\"sessionInfo\":\"%s\",\"code\":\"123456\"}}", pending, session)) == 500U);
  CHECK(!sac_has(&x.e, "\"idToken\"") && !sac_has(&x.e, "\"refreshToken\""));
  CHECK(x.e.svc.auth_store.commit_version == before_version && x.e.svc.auth_store.entry_count == before_count);
  femu_auth_test_oidc_refresh_limits(16384ULL, 33554432ULL, 0U);
#endif
  CHECK(sa5_ok(&x.e, sa5_v2(&x.e, kSa5MfaSignInFinalize, sa5_fmt(&x.e, "{\"mfaPendingCredential\":\"%s\",\"phoneVerificationInfo\":{\"sessionInfo\":\"%s\",\"code\":\"123456\"}}", pending, session))));
  claims = sa2_jwt(&x.e.arena, sa2_member(&x.e, "idToken")).claims;
  CHECK(strstr(claims, "\"sign_in_attributes\":{\"department\":\"engineering\"}") != NULL);
  const char *rt_engineering = sa2_member(&x.e, "refreshToken");
  CHECK(sa5_ok(&x.e, sa2_token(&x.e, sa2_refresh_body(&x.e, rt_engineering))));
  const char *refreshed_engineering = sa2_jwt(&x.e.arena, sa2_member(&x.e, "id_token")).claims;
  CHECK(strstr(refreshed_engineering, "\"sign_in_attributes\":{\"department\":\"engineering\"}") != NULL);
  CHECK(strstr(refreshed_engineering, "\"sign_in_provider\":\"oidc.strict\"") != NULL);
  CHECK(strstr(refreshed_engineering, "\"sign_in_second_factor\":\"phone\"") != NULL);
  CHECK(strstr(refreshed_engineering, sa5_fmt(&x.e, "\"second_factor_identifier\":\"%s\"", factor)) != NULL);
  a8_bad_mfa_refresh_row(&x, uid, rt_engineering, "{\"attributes\":{\"department\":\"engineering\"},\"claims\":{},\"provider\":\"oidc.strict\",\"second_factor\":true,\"second_factor_identifier\":\"id\"}");
  a8_bad_mfa_refresh_row(&x, uid, rt_engineering, "{\"attributes\":{\"department\":\"engineering\"},\"claims\":{},\"provider\":\"oidc.strict\",\"second_factor\":\"phone\",\"second_factor_identifier\":true}");
  CHECK(sa5_ok(&x.e, sa5_v2(&x.e, kSa5MfaSignInStart, sa5_fmt(&x.e, "{\"mfaPendingCredential\":\"%s\",\"mfaEnrollmentId\":\"%s\",\"phoneSignInInfo\":{}}", pending2, factor))));
  session = sa5_field(&x.e, "sessionInfo");
  CHECK(sa5_ok(&x.e, sa5_v2(&x.e, kSa5MfaSignInFinalize, sa5_fmt(&x.e, "{\"mfaPendingCredential\":\"%s\",\"phoneVerificationInfo\":{\"sessionInfo\":\"%s\",\"code\":\"123456\"}}", pending2, session))));
  claims = sa2_jwt(&x.e.arena, sa2_member(&x.e, "idToken")).claims;
  CHECK(strstr(claims, "\"sign_in_attributes\":{\"department\":\"second\"}") != NULL);
  const char *rt_second = sa2_member(&x.e, "refreshToken");
  CHECK(sa5_ok(&x.e, sa2_token(&x.e, sa2_refresh_body(&x.e, rt_second))));
  const char *refreshed_second = sa2_jwt(&x.e.arena, sa2_member(&x.e, "id_token")).claims;
  CHECK(strstr(refreshed_second, "\"sign_in_attributes\":{\"department\":\"second\"}") != NULL);
  CHECK(strstr(refreshed_second, "\"sign_in_provider\":\"oidc.strict\"") != NULL);
  CHECK(strstr(refreshed_second, "\"sign_in_second_factor\":\"phone\"") != NULL);
  CHECK(strstr(refreshed_second, sa5_fmt(&x.e, "\"second_factor_identifier\":\"%s\"", factor)) != NULL);
  CHECK(sa5_ok(&x.e, sa5_v2(&x.e, kSa5MfaSignInStart, sa5_fmt(&x.e, "{\"mfaPendingCredential\":\"%s\",\"mfaEnrollmentId\":\"%s\",\"phoneSignInInfo\":{}}", pending3, factor))));
  session = sa5_field(&x.e, "sessionInfo");
  CHECK(sa5_ok(&x.e, sa5_v2(&x.e, kSa5MfaSignInFinalize, sa5_fmt(&x.e, "{\"mfaPendingCredential\":\"%s\",\"phoneVerificationInfo\":{\"sessionInfo\":\"%s\",\"code\":\"123456\"}}", pending3, session))));
  claims = sa2_jwt(&x.e.arena, sa2_member(&x.e, "idToken")).claims;
  CHECK(strstr(claims, "\"sign_in_attributes\":{\"department\":\"third\"}") != NULL);
  CHECK(strstr(claims, "\"sign_in_provider\":\"oidc.strict\"") != NULL);
  id = sa2_member(&x.e, "idToken");
  CHECK(sac_owner(&x.e, "PATCH", kSacConfig, "updateMask=mfa", "{\"mfa\":{\"state\":\"ENABLED\",\"providerConfigs\":[{\"state\":\"ENABLED\",\"totpProviderConfig\":{\"adjacentIntervals\":1}}]}}") == 200U);
  CHECK(sa5_ok(&x.e, sa5_v2(&x.e, kSa5MfaEnrollStart, sa5_fmt(&x.e, "{\"idToken\":\"%s\",\"totpEnrollmentInfo\":{}}", id))));
  const char *secret = sa5_field(&x.e, "sharedSecretKey");
  session = sa5_field(&x.e, "sessionInfo");
  CHECK(sa5_ok(&x.e, sa5_v2(&x.e, kSa5MfaEnrollFinalize, sa5_fmt(&x.e, "{\"idToken\":\"%s\",\"displayName\":\"Authenticator\",\"totpVerificationInfo\":{\"sessionInfo\":\"%s\",\"verificationCode\":\"%s\"}}", id, session, mf_totp_code(secret, A8_NOW)))));
  claims = sa2_jwt(&x.e.arena, sa2_member(&x.e, "idToken")).claims;
  factor_at = strstr(claims, "\"second_factor_identifier\":\"");
  CHECK(factor_at != NULL);
  factor = sa5_fmt(&x.e, "%.36s", factor_at + strlen("\"second_factor_identifier\":\""));
  sa2_at(&x.e, A8_NOW + 30, 0U);
  CHECK(sac_client(&x.e, "signInWithIdp", a8_body(&x, A8_PROVIDER, a8_token(&x, a8_claims(&x, ",\"department\":\"research\"")), "", "")) == 200U);
  pending = sa2_member(&x.e, "mfaPendingCredential");
  CHECK(pending[0] != '\0');
  CHECK(sa5_ok(&x.e, sa5_v2(&x.e, kSa5MfaSignInFinalize, sa5_fmt(&x.e, "{\"mfaPendingCredential\":\"%s\",\"mfaEnrollmentId\":\"%s\",\"totpVerificationInfo\":{\"verificationCode\":\"%s\"}}", pending, factor, mf_totp_code(secret, A8_NOW + 30)))));
  claims = sa2_jwt(&x.e.arena, sa2_member(&x.e, "idToken")).claims;
  CHECK(strstr(claims, "\"sign_in_attributes\":{\"department\":\"research\"}") != NULL);
  const char *rt_research = sa2_member(&x.e, "refreshToken");
  CHECK(sa5_ok(&x.e, sa2_token(&x.e, sa2_refresh_body(&x.e, rt_research))));
  const char *refreshed_research = sa2_jwt(&x.e.arena, sa2_member(&x.e, "id_token")).claims;
  CHECK(strstr(refreshed_research, "\"sign_in_attributes\":{\"department\":\"research\"}") != NULL);
  CHECK(strstr(refreshed_research, "\"sign_in_provider\":\"oidc.strict\"") != NULL);
  CHECK(strstr(refreshed_research, "\"sign_in_second_factor\":\"totp\"") != NULL);
  CHECK(strstr(refreshed_research, sa5_fmt(&x.e, "\"second_factor_identifier\":\"%s\"", factor)) != NULL);
  /* The account's pending wrapper must not consume the verified assertion's depth budget. */
  char nested[128];
  memset(nested, '[', 63U);
  nested[63] = '1';
  memset(nested + 64U, ']', 63U);
  nested[127] = '\0';
  const char *deep = sa5_fmt(&x.e, ",\"deep\":%s", nested);
  CHECK(sac_client(&x.e, "signInWithIdp", a8_body(&x, A8_PROVIDER, a8_token(&x, a8_claims(&x, deep)), "", "")) == 200U);
  pending = sa2_member(&x.e, "mfaPendingCredential");
  CHECK(pending[0] != '\0');
  CHECK(sa5_ok(&x.e, sa5_v2(&x.e, kSa5MfaSignInStart, sa5_fmt(&x.e, "{\"mfaPendingCredential\":\"%s\",\"mfaEnrollmentId\":\"%s\",\"phoneSignInInfo\":{}}", pending, phone_factor))));
  session = sa5_field(&x.e, "sessionInfo");
  CHECK(sa5_ok(&x.e, sa5_v2(&x.e, kSa5MfaSignInFinalize, sa5_fmt(&x.e, "{\"mfaPendingCredential\":\"%s\",\"phoneVerificationInfo\":{\"sessionInfo\":\"%s\",\"code\":\"123456\"}}", pending, session))));
  const char *deep_claims = sa2_jwt(&x.e.arena, sa2_member(&x.e, "idToken")).claims;
  CHECK(strstr(deep_claims, sa5_fmt(&x.e, "\"deep\":%s", nested)) != NULL);
  const char *deep_rt = sa2_member(&x.e, "refreshToken");
  CHECK(sa5_ok(&x.e, sa2_token(&x.e, sa2_refresh_body(&x.e, deep_rt))));
  deep_claims = sa2_jwt(&x.e.arena, sa2_member(&x.e, "id_token")).claims;
  CHECK(strstr(deep_claims, sa5_fmt(&x.e, "\"deep\":%s", nested)) != NULL);
  /* Completing sequential sign-ins must not consume the pending-session quota. */
  for (unsigned i = 0U; i < 33U; i++) {
    const char *extra = sa5_fmt(&x.e, ",\"sequence\":%u", i);
    CHECK(sac_client(&x.e, "signInWithIdp", a8_body(&x, A8_PROVIDER, a8_token(&x, a8_claims(&x, extra)), "", "")) == 200U);
    const char *next = sa2_member(&x.e, "mfaPendingCredential");
    CHECK(next[0] != '\0');
    CHECK(sa5_ok(&x.e, sa5_v2(&x.e, kSa5MfaSignInStart, sa5_fmt(&x.e, "{\"mfaPendingCredential\":\"%s\",\"mfaEnrollmentId\":\"%s\",\"phoneSignInInfo\":{}}", next, phone_factor))));
    const char *next_session = sa5_field(&x.e, "sessionInfo");
    CHECK(sa5_ok(&x.e, sa5_v2(&x.e, kSa5MfaSignInFinalize, sa5_fmt(&x.e, "{\"mfaPendingCredential\":\"%s\",\"phoneVerificationInfo\":{\"sessionInfo\":\"%s\",\"code\":\"123456\"}}", next, next_session))));
  }
  /* The quota is exact for simultaneously live credentials. */
  for (unsigned i = 0U; i < 33U; i++) {
    const char *extra = sa5_fmt(&x.e, ",\"pendingQuota\":%u", i);
    uint16_t status_code = sac_client(&x.e, "signInWithIdp", a8_body(&x, A8_PROVIDER, a8_token(&x, a8_claims(&x, extra)), "", ""));
    if (i < 32U) CHECK(status_code == 200U && sac_has(&x.e, "\"mfaPendingCredential\""));
    else CHECK(sa2_refused_with(&x.e, status_code, "QUOTA_EXCEEDED : too many pending second-factor sessions for this user"));
  }
  sac_close(&x.e);
}

/* The PICT table chooses real MFA paths, claim shapes and credential lifetimes. */
static FEMU_TEST_NOINLINE void test_strict_auth_8_mfa_pict(void) {
  FILE *table = fopen("verification/pict/auth-oidc-mfa.tsv", "r");
  CHECK(table != NULL);
  char line[128];
  CHECK(fgets(line, sizeof(line), table) != NULL && strcmp(line, "Attributes\tFactor\tLifecycle\n") == 0);
  size_t rows = 0U;
  while (fgets(line, sizeof(line), table) != NULL) {
    char attrs[16], kind[16], life[16];
    CHECK(sscanf(line, "%15s %15s %15s", attrs, kind, life) == 3);
    bool phone = strcmp(kind, "phone") == 0, empty = strcmp(attrs, "empty") == 0;
    bool scalar = strcmp(attrs, "scalar") == 0, expired = strcmp(life, "expired") == 0;
    bool consumed = strcmp(life, "consumed") == 0;
    CHECK(phone || strcmp(kind, "totp") == 0);
    CHECK(empty || scalar || strcmp(attrs, "nested") == 0);
    CHECK(expired || consumed || strcmp(life, "valid") == 0);
    a8_env_t x;
    a8_open(&x, SAC_STRICT);
    sa2_at(&x.e, A8_NOW, 0U);
    CHECK(sac_owner(&x.e, "PATCH", kSacConfig, "updateMask=signIn.phoneNumber", "{\"signIn\":{\"phoneNumber\":{\"enabled\":true,\"testPhoneNumbers\":{\"+16505550100\":\"123456\"}}}}") == 200U);
    if (!phone) CHECK(sac_owner(&x.e, "PATCH", kSacConfig, "updateMask=mfa", "{\"mfa\":{\"state\":\"ENABLED\",\"providerConfigs\":[{\"state\":\"ENABLED\",\"totpProviderConfig\":{\"adjacentIntervals\":1}}]}}") == 200U);
    CHECK(a8_signed_in(&x, a8_body(&x, A8_PROVIDER, a8_token(&x, a8_claims(&x, ",\"email\":\"mfa@example.test\",\"email_verified\":true")), "", "")));
    const char *id = sa2_member(&x.e, "idToken"), *secret = NULL, *session;
    if (phone) {
      CHECK(sa5_ok(&x.e, sa5_v2(&x.e, kSa5MfaEnrollStart, sa5_fmt(&x.e, "{\"idToken\":\"%s\",\"phoneEnrollmentInfo\":{\"phoneNumber\":\"+16505550100\"}}", id))));
      session = sa5_field(&x.e, "sessionInfo");
      CHECK(sa5_ok(&x.e, sa5_v2(&x.e, kSa5MfaEnrollFinalize, sa5_fmt(&x.e, "{\"idToken\":\"%s\",\"phoneVerificationInfo\":{\"sessionInfo\":\"%s\",\"code\":\"123456\"}}", id, session))));
    } else {
      CHECK(sa5_ok(&x.e, sa5_v2(&x.e, kSa5MfaEnrollStart, sa5_fmt(&x.e, "{\"idToken\":\"%s\",\"totpEnrollmentInfo\":{}}", id))));
      secret = sa5_field(&x.e, "sharedSecretKey");
      session = sa5_field(&x.e, "sessionInfo");
      CHECK(sa5_ok(&x.e, sa5_v2(&x.e, kSa5MfaEnrollFinalize, sa5_fmt(&x.e, "{\"idToken\":\"%s\",\"displayName\":\"Authenticator\",\"totpVerificationInfo\":{\"sessionInfo\":\"%s\",\"verificationCode\":\"%s\"}}", id, session, mf_totp_code(secret, A8_NOW)))));
    }
    const char *claims = sa2_jwt(&x.e.arena, sa2_member(&x.e, "idToken")).claims;
    const char *at = strstr(claims, "\"second_factor_identifier\":\"");
    CHECK(at != NULL);
    const char *factor = sa5_fmt(&x.e, "%.36s", at + strlen("\"second_factor_identifier\":\""));
    const char *extra = empty ? "" : scalar ? ",\"department\":\"engineering\"" : ",\"roles\":[\"reader\",null],\"properties\":{\"enabled\":true}";
    CHECK(sac_client(&x.e, "signInWithIdp", a8_body(&x, A8_PROVIDER, a8_token(&x, a8_claims(&x, extra)), "", "")) == 200U);
    const char *pending = sa2_member(&x.e, "mfaPendingCredential");
    CHECK(pending[0] != '\0');
    int64_t now = A8_NOW + (expired ? 3601 : 30);
    sa2_at(&x.e, now, 0U);
    const char *body;
    if (phone) {
      body = sa5_fmt(&x.e, "{\"mfaPendingCredential\":\"%s\",\"mfaEnrollmentId\":\"%s\",\"phoneSignInInfo\":{}}", pending, factor);
      if (expired) {
        CHECK(sa2_refused_with(&x.e, sa5_v2(&x.e, kSa5MfaSignInStart, body), "INVALID_MFA_PENDING_CREDENTIAL"));
        sac_close(&x.e);
        rows++;
        continue;
      }
      CHECK(sa5_ok(&x.e, sa5_v2(&x.e, kSa5MfaSignInStart, body)));
      session = sa5_field(&x.e, "sessionInfo");
      body = sa5_fmt(&x.e, "{\"mfaPendingCredential\":\"%s\",\"phoneVerificationInfo\":{\"sessionInfo\":\"%s\",\"code\":\"123456\"}}", pending, session);
    } else {
      body = sa5_fmt(&x.e, "{\"mfaPendingCredential\":\"%s\",\"mfaEnrollmentId\":\"%s\",\"totpVerificationInfo\":{\"verificationCode\":\"%s\"}}", pending, factor, mf_totp_code(secret, now));
    }
    if (expired) {
      CHECK(sa2_refused_with(&x.e, sa5_v2(&x.e, kSa5MfaSignInFinalize, body), "INVALID_PENDING_TOKEN"));
    } else {
      CHECK(sa5_ok(&x.e, sa5_v2(&x.e, kSa5MfaSignInFinalize, body)));
      const char *tokens[] = {sa2_member(&x.e, "idToken"), NULL};
      const char *rt = sa2_member(&x.e, "refreshToken");
      CHECK(sa5_ok(&x.e, sa2_token(&x.e, sa2_refresh_body(&x.e, rt))));
      tokens[1] = sa2_member(&x.e, "id_token");
      for (size_t i = 0U; i < 2U; i++) {
        femu_json_val_t decoded;
        CHECK(femu_json_parse(femu_slice_from_cstr(sa2_jwt(&x.e.arena, tokens[i]).claims), &x.e.arena, &decoded) == FEMU_JSON_OK);
        const femu_json_val_t *firebase = femu_json_object_get(&decoded, femu_slice_from_cstr("firebase"));
        const femu_json_val_t *actual = femu_json_object_get(firebase, femu_slice_from_cstr("sign_in_attributes"));
        if (empty) CHECK(actual == NULL);
        else {
          femu_json_val_t expected;
          CHECK(femu_json_parse(femu_slice_from_cstr(sa5_fmt(&x.e, "{%s}", extra + 1U)), &x.e.arena, &expected) == FEMU_JSON_OK);
          CHECK(actual != NULL && femu_json_value_eq(actual, &expected));
        }
      }
      if (consumed) {
        if (phone) {
          const char *again = sa5_fmt(&x.e, "{\"mfaPendingCredential\":\"%s\",\"mfaEnrollmentId\":\"%s\",\"phoneSignInInfo\":{}}", pending, factor);
          CHECK(sa5_ok(&x.e, sa5_v2(&x.e, kSa5MfaSignInStart, again)));
        } else {
          sa2_at(&x.e, now + 30, 0U);
          const char *again = sa5_fmt(&x.e, "{\"mfaPendingCredential\":\"%s\",\"mfaEnrollmentId\":\"%s\",\"totpVerificationInfo\":{\"verificationCode\":\"%s\"}}", pending, factor, mf_totp_code(secret, now + 30));
          CHECK(sa5_ok(&x.e, sa5_v2(&x.e, kSa5MfaSignInFinalize, again)));
        }
      }
    }
    sac_close(&x.e);
    rows++;
  }
  CHECK(feof(table) && fclose(table) == 0 && rows == 9U);
}
