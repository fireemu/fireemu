/* Strict-profile compatibility of Auth, second unit: the Auth settings of the configuration
   (`daemon.authProjectNumbers`, `auth.apiKeys`, `auth.idTokenSigning`, `auth.customTokenSigners`) and the strict
   answers of the account, credential and token routes that the production recordings R5 (auth-account) and R6
   (auth-credential) compare. test/test_main.c includes this file after test_strict_auth_config.inc, whose `sac_*`
   helpers it shares; each suite is listed in FEMU_TEST_SUITES_STRICT_AUTH_2 and in test/suites/63-strict-auth-2.suite. */

#define FEMU_TEST_SUITES_STRICT_AUTH_2(X) \
  X(test_strict_auth_2_config)            \
  X(test_strict_auth_2_session_rsa)       \
  X(test_strict_auth_2_refresh)           \
  X(test_strict_auth_2_custom_token)      \
  X(test_strict_auth_2_api_keys)          \
  X(test_strict_auth_2_account_fields)    \
  X(test_strict_auth_2_password_policy)   \
  X(test_strict_auth_2_api_key_pict)      \
  X(test_strict_auth_2_blocking_failure)  \
  X(test_strict_auth_2_policy_edges)      \
  X(test_strict_auth_2_token_shapes)      \
  X(test_strict_auth_2_mutation_edges)    \
  X(test_strict_auth_2_config_edges)      \
  X(test_strict_auth_2_profile_claims)    \
  X(test_strict_auth_2_blocking_499)      \
  X(test_strict_auth_2_caller_routes)     \
  X(test_strict_auth_2_session_key_wiped)

/* A fixed RSA-2048 key (exponent 65537) standing in for a service account that signs custom tokens. It is test
   material only and signs nothing outside these tests. */
static const femu_rsa2048_key_t kSa2TestSigner = {
    {0x5af6df690d550d49ULL, 0xfe8ef7ba77004606ULL, 0xb09e94a46f605133ULL, 0x0325d8e737374688ULL,
     0x931776abd3a5d75fULL, 0x25b924a4ae397983ULL, 0x01ac52e617987769ULL, 0xc243c9c1afaed125ULL,
     0x4256443ee92a0cb0ULL, 0x316de9b330d54982ULL, 0x1ef26a45302b235cULL, 0xe91317900a894865ULL,
     0xd5a7f5b224223407ULL, 0x7369e0ee9ce88bf4ULL, 0xac58df891388b82aULL, 0x63a8aac905818caeULL,
     0x622b9ebdeb3b7baeULL, 0x710572069d659123ULL, 0xcfc2e59f03e9a63cULL, 0x840db48fbbf1796dULL,
     0x057d1a5765581197ULL, 0x62474770d1a4a9f4ULL, 0xbedf6fc78f74788dULL, 0xe53f9661fc512eccULL,
     0x1f627179e234ad8bULL, 0xfa60ea04c1df3346ULL, 0x0ddca98610f562c7ULL, 0x8d20c3bef2679b72ULL,
     0x6e04a34f86dd090dULL, 0xa833fa978ad77f8dULL, 0x36a35c00b79eb87dULL, 0xd0cdd72dfaf54ecbULL},
    {0xdba5222c9461bc19ULL, 0xbe8c266b856e41c7ULL, 0x23ee7d6668263e88ULL, 0xb562d0e7db48d093ULL,
     0x8012f2b4809b4c1aULL, 0xd1a24a0a676b0b2eULL, 0x26a2898602627121ULL, 0x621e9f00ed06e2a8ULL,
     0x3cda2c649f7eac3bULL, 0xb87448b0a02b2022ULL, 0xb8d2f13db1b8917aULL, 0x1b1dd7414f3ede69ULL,
     0x8cc9be615013cc6eULL, 0x38692ee0949c3a95ULL, 0x70a76093c0c20a1dULL, 0xef1efcbeef4cb09fULL,
     0xea6e93d60f83c5d3ULL, 0x1ed5f3edfef8ec09ULL, 0x9cc3356465ba8581ULL, 0x2641e549eb38d9c2ULL,
     0x3e7dc6d29b04b8beULL, 0x6cb92dc1e0087b50ULL, 0x32f831c745df8512ULL, 0x455d99e3091533cbULL,
     0xc1ce590e03a90c10ULL, 0x9d15f8b23ce2a74eULL, 0x147cf8cfe1bf85e7ULL, 0xd4f7395683e77984ULL,
     0x4edf652c7f7c93a1ULL, 0x378926aa1401f6bbULL, 0xb2b04fa0f1cb164fULL, 0xae762e82669b2c58ULL}};

/* The JWK set of the test signer, `{"keys":[{"kty":"RSA","alg":"RS256",["kid":<kid>,]"n":...,"e":"AQAB"}]}`. */
static const char *sa2_signer_jwks(femu_arena_t *arena, const char *kid) {
  uint8_t n_be[FEMU_RSA2048_BYTES];
  femu_rsa2048_public_modulus(&kSa2TestSigner, n_be);
  femu_slice_t n64;
  CHECK(femu_base64url_encode(femu_slice_from_bytes(n_be, sizeof(n_be)), arena, &n64) == FEMU_CRYPTO_OK);
  size_t cap = n64.len + 256U;
  char *out = (char *)femu_arena_alloc(arena, cap);
  CHECK(out != NULL);
  int w = snprintf(out, cap, "{\"keys\":[{\"kty\":\"RSA\",\"alg\":\"RS256\",%s%s%s\"n\":\"%.*s\",\"e\":\"AQAB\"}]}",
                   kid != NULL ? "\"kid\":\"" : "", kid != NULL ? kid : "", kid != NULL ? "\"," : "", (int)n64.len,
                   (const char *)n64.ptr);
  CHECK(w > 0 && (size_t)w < cap);
  return out;
}

/* Parses `doc`; `notes` (when given) collects what the configuration says this build ignores. */
static bool sa2_parse(const char *doc, femu_config_t *cfg, char *err, size_t cap, char *notes) {
  err[0] = '\0';
  if (notes != NULL) notes[0] = '\0';
  return femu_config_parse(femu_slice_from_cstr(doc), false, "t.json", cfg, notes != NULL ? ci_collect_note : NULL,
                           notes, err, cap);
}

/* The reference's refusals of the daemon and auth keys this unit reads (config.rs 5513-5542, 6832-6905,
   custom_token.rs 85-200), each refused with nothing kept; then every key at once. */
static FEMU_TEST_NOINLINE void test_strict_auth_2_config(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 65536U));
  static const struct {
    const char *doc;
    const char *error;
  } k_refusals[] = {
      {"{\"schemaVersion\":1,\"daemon\":{\"authProjectNumbers\":[]}}", "daemon.authProjectNumbers must be an object"},
      {"{\"schemaVersion\":1,\"daemon\":{\"authProjectNumbers\":{\"Demo\":\"1\"}}}",
       "invalid Auth project ID in number mapping"},
      {"{\"schemaVersion\":1,\"daemon\":{\"authProjectNumbers\":{\"\":\"1\"}}}", "invalid Auth project ID in number mapping"},
      {"{\"schemaVersion\":1,\"daemon\":{\"authProjectNumbers\":{\"a_b\":\"1\"}}}",
       "invalid Auth project ID in number mapping"},
      {"{\"schemaVersion\":1,\"daemon\":{\"authProjectNumbers\":{\"p\\u0000\":\"1\"}}}",
       "invalid Auth project ID in number mapping"},
      {"{\"schemaVersion\":1,\"daemon\":{\"authProjectNumbers\":{\"p\":1}}}",
       "Auth project number must be a positive decimal string within u64"},
      {"{\"schemaVersion\":1,\"daemon\":{\"authProjectNumbers\":{\"p\":\"0\"}}}",
       "Auth project number must be a positive decimal string within u64"},
      {"{\"schemaVersion\":1,\"daemon\":{\"authProjectNumbers\":{\"p\":\"012\"}}}",
       "Auth project number must be a positive decimal string within u64"},
      {"{\"schemaVersion\":1,\"daemon\":{\"authProjectNumbers\":{\"p\":\"\"}}}",
       "Auth project number must be a positive decimal string within u64"},
      {"{\"schemaVersion\":1,\"daemon\":{\"authProjectNumbers\":{\"p\":\"12a\"}}}",
       "Auth project number must be a positive decimal string within u64"},
      {"{\"schemaVersion\":1,\"daemon\":{\"authProjectNumbers\":{\"p\":\"18446744073709551616\"}}}",
       "Auth project number must be a positive decimal string within u64"},
      {"{\"schemaVersion\":1,\"auth\":{\"idTokenSigning\":1}}", "auth.idTokenSigning must be a string"},
      {"{\"schemaVersion\":1,\"auth\":{\"idTokenSigning\":\"rsa\"}}", "unknown auth.idTokenSigning \"rsa\""},
      {"{\"schemaVersion\":1,\"auth\":{\"idTokenSigning\":\"\"}}", "unknown auth.idTokenSigning \"\""},
      {"{\"schemaVersion\":1,\"auth\":{\"apiKeys\":[]}}", "auth.apiKeys must be a non-empty array of keys"},
      {"{\"schemaVersion\":1,\"auth\":{\"apiKeys\":\"k\"}}", "auth.apiKeys must be a non-empty array of keys"},
      {"{\"schemaVersion\":1,\"auth\":{\"apiKeys\":[\"\"]}}",
       "auth.apiKeys entries must be non-empty strings of [A-Za-z0-9._-]"},
      {"{\"schemaVersion\":1,\"auth\":{\"apiKeys\":[\"ok\",\"a b\"]}}",
       "auth.apiKeys entries must be non-empty strings of [A-Za-z0-9._-]"},
      {"{\"schemaVersion\":1,\"auth\":{\"apiKeys\":[\"a\\u0000\"]}}",
       "auth.apiKeys entries must be non-empty strings of [A-Za-z0-9._-]"},
      {"{\"schemaVersion\":1,\"auth\":{\"apiKeys\":[7]}}",
       "auth.apiKeys entries must be non-empty strings of [A-Za-z0-9._-]"},
      {"{\"schemaVersion\":1,\"auth\":{\"customTokenSigners\":[]}}", "auth.customTokenSigners must be an object"},
      {"{\"schemaVersion\":1,\"auth\":{\"customTokenSigners\":{\"someone@example.com\":{}}}}",
       "auth.customTokenSigners: \"someone@example.com\" is not a service-account address"},
      {"{\"schemaVersion\":1,\"auth\":{\"customTokenSigners\":{\"no-at-sign\":{}}}}",
       "auth.customTokenSigners: \"no-at-sign\" is not a service-account address"},
      {"{\"schemaVersion\":1,\"auth\":{\"customTokenSigners\":{\"a@.iam.gserviceaccount.com\":{}}}}",
       "auth.customTokenSigners: \"a@.iam.gserviceaccount.com\" is not a service-account address"},
      {"{\"schemaVersion\":1,\"auth\":{\"customTokenSigners\":{\"@appspot.gserviceaccount.com\":{}}}}",
       "auth.customTokenSigners: \"@appspot.gserviceaccount.com\" is not a service-account address"},
      {"{\"schemaVersion\":1,\"auth\":{\"customTokenSigners\":{\"s@p.iam.gserviceaccount.com\":{\"keys\":[]}}}}",
       "auth.customTokenSigners: s@p.iam.gserviceaccount.com: expected a JWK set with at least one key"},
      {"{\"schemaVersion\":1,\"auth\":{\"customTokenSigners\":{\"p@appspot.gserviceaccount.com\":[]}}}",
       "auth.customTokenSigners: p@appspot.gserviceaccount.com: expected a JWK set with at least one key"},
      {"{\"schemaVersion\":1,\"auth\":{\"customTokenSigners\":{\"s@p.iam.gserviceaccount.com\":{\"keys\":[{\"kty\":"
       "\"EC\"}]}}}}",
       "auth.customTokenSigners: s@p.iam.gserviceaccount.com: every key must have kty RSA"},
      {"{\"schemaVersion\":1,\"auth\":{\"customTokenSigners\":{\"s@p.iam.gserviceaccount.com\":{\"keys\":[7]}}}}",
       "auth.customTokenSigners: s@p.iam.gserviceaccount.com: every key must have kty RSA"},
      {"{\"schemaVersion\":1,\"auth\":{\"customTokenSigners\":{\"s@p.iam.gserviceaccount.com\":{\"keys\":[{\"kty\":"
       "\"RSA\",\"alg\":\"RS512\"}]}}}}",
       "auth.customTokenSigners: s@p.iam.gserviceaccount.com: every key must be an RS256 key"},
      {"{\"schemaVersion\":1,\"auth\":{\"customTokenSigners\":{\"s@p.iam.gserviceaccount.com\":{\"keys\":[{\"kty\":"
       "\"RSA\",\"e\":\"AQAB\"}]}}}}",
       "auth.customTokenSigners: s@p.iam.gserviceaccount.com: every key needs a base64url n"},
      {"{\"schemaVersion\":1,\"auth\":{\"customTokenSigners\":{\"s@p.iam.gserviceaccount.com\":{\"keys\":[{\"kty\":"
       "\"RSA\",\"n\":\"AQAB\",\"e\":\"!\"}]}}}}",
       "auth.customTokenSigners: s@p.iam.gserviceaccount.com: every key needs a base64url e"},
      {"{\"schemaVersion\":1,\"auth\":{\"customTokenSigners\":{\"s@p.iam.gserviceaccount.com\":{\"keys\":[{\"kty\":"
       "\"RSA\",\"n\":\"AQAB\",\"e\":\"AQAB\"}]}}}}",
       "auth.customTokenSigners: s@p.iam.gserviceaccount.com: every RSA key must be at least 2048 bits"},
      {"{\"schemaVersion\":1,\"auth\":{\"customTokenSigners\":{\"s@p.iam.gserviceaccount.com\":{\"keys\":[{\"kty\":"
       "\"RSA\",\"n\":\"AQAC\",\"e\":\"AQAB\"}]}}}}",
       "auth.customTokenSigners: s@p.iam.gserviceaccount.com: an RSA public key is not valid"},
      {"{\"schemaVersion\":1,\"auth\":{\"customTokenSigners\":{\"s@p.iam.gserviceaccount.com\":{\"keys\":[{\"kty\":"
       "\"RSA\",\"n\":\"AQAB\",\"e\":\"Ag\"}]}}}}",
       "auth.customTokenSigners: s@p.iam.gserviceaccount.com: an RSA public key is not valid"},
  };
  for (size_t i = 0U; i < sizeof(k_refusals) / sizeof(k_refusals[0]); i++) {
    femu_config_t cfg;
    char err[512];
    bool ok = sa2_parse(k_refusals[i].doc, &cfg, err, sizeof(err), NULL);
    if (ok || strcmp(err, k_refusals[i].error) != 0) {
      fprintf(stderr, "refusal %zu: %s -> %s\n", i, k_refusals[i].doc, ok ? "(accepted)" : err);
    }
    CHECK(!ok && strcmp(err, k_refusals[i].error) == 0);
    CHECK(cfg.auth_arena == NULL);
  }

  /* Every key this unit reads, at once: nothing of it is noted as ignored, and the profile points at its values. */
  const char *jwks = sa2_signer_jwks(&arena, "k1");
  char doc[4096];
  int w = snprintf(doc, sizeof(doc),
                   "{\"schemaVersion\":1,\"profile\":\"strict\",\"productionExact\":true,"
                   "\"daemon\":{\"authProjectNumbers\":{\"demo-a\":\"123456789012\",\"b-2\":\"18446744073709551615\"}},"
                   "\"auth\":{\"idTokenSigning\":\"session-rsa\",\"apiKeys\":[\"fake-api-key\",\"A.b_c-9\"],"
                   "\"customTokenSigners\":{\"signer@demo-a.iam.gserviceaccount.com\":%s,"
                   "\"demo-a@appspot.gserviceaccount.com\":%s}}}",
                   jwks, sa2_signer_jwks(&arena, NULL));
  CHECK(w > 0 && (size_t)w < sizeof(doc));
  femu_config_t cfg;
  char err[512];
  char notes[4096];
  if (!sa2_parse(doc, &cfg, err, sizeof(err), notes)) fprintf(stderr, "%s\n", err);
  CHECK(err[0] == '\0' && notes[0] == '\0');
  const femu_profile_t *p = &cfg.profile;
  CHECK(p->id_token_signing_session_rsa);
  CHECK(p->auth_project_number_count == 2U);
  /* Members come in key order, as the reference's map keeps them. */
  CHECK(femu_slice_eq(p->auth_project_numbers[0].project, femu_slice_from_cstr("b-2")) &&
        p->auth_project_numbers[0].number == UINT64_MAX);
  CHECK(femu_slice_eq(p->auth_project_numbers[1].project, femu_slice_from_cstr("demo-a")) &&
        p->auth_project_numbers[1].number == 123456789012ULL);
  CHECK(p->auth_api_key_count == 2U && femu_slice_eq(p->auth_api_keys[0], femu_slice_from_cstr("fake-api-key")) &&
        femu_slice_eq(p->auth_api_keys[1], femu_slice_from_cstr("A.b_c-9")));
  CHECK(p->auth_custom_token_signer_count == 2U);
  uint8_t n_be[FEMU_RSA2048_BYTES];
  femu_rsa2048_public_modulus(&kSa2TestSigner, n_be);
  CHECK(femu_slice_eq(p->auth_custom_token_signers[1].service_account,
                      femu_slice_from_cstr("signer@demo-a.iam.gserviceaccount.com")));
  CHECK(femu_slice_eq(p->auth_custom_token_signers[1].kid, femu_slice_from_cstr("k1")));
  CHECK(memcmp(p->auth_custom_token_signers[1].n_be.ptr, n_be, sizeof(n_be)) == 0);
  CHECK(femu_slice_eq(p->auth_custom_token_signers[0].service_account,
                      femu_slice_from_cstr("demo-a@appspot.gserviceaccount.com")));
  CHECK(p->auth_custom_token_signers[0].kid.len == 0U);
  CHECK(memcmp(p->auth_custom_token_signers[0].n_be.ptr, n_be, sizeof(n_be)) == 0);
  CHECK(cfg.auth_arena != NULL);
  femu_config_destroy(&cfg);
  CHECK(cfg.auth_arena == NULL);

  /* The other signing mode, and a repeated project (the last number stands, as in the reference's map). */
  CHECK(sa2_parse("{\"schemaVersion\":1,\"daemon\":{\"authProjectNumbers\":{\"p\":\"5\",\"q\":\"6\",\"p\":\"7\"}},"
                  "\"auth\":{\"idTokenSigning\":\"unsigned-emulator\"}}",
                  &cfg, err, sizeof(err), notes));
  CHECK(!cfg.profile.id_token_signing_session_rsa && cfg.profile.auth_project_number_count == 2U);
  CHECK(femu_slice_eq(cfg.profile.auth_project_numbers[0].project, femu_slice_from_cstr("p")) &&
        cfg.profile.auth_project_numbers[0].number == 7U && cfg.profile.auth_project_numbers[1].number == 6U);
  femu_config_destroy(&cfg);
  /* Without these keys nothing is allocated and the profile names nothing. */
  CHECK(sa2_parse("{\"schemaVersion\":1,\"auth\":{}}", &cfg, err, sizeof(err), notes));
  CHECK(cfg.auth_arena == NULL && cfg.profile.auth_api_key_count == 0U && cfg.profile.auth_api_keys == NULL &&
        cfg.profile.auth_custom_token_signer_count == 0U && cfg.profile.auth_project_number_count == 0U &&
        !cfg.profile.id_token_signing_session_rsa);
  femu_config_destroy(&cfg);
  femu_arena_destroy(&arena);
}

/* --- Answers of the account and token routes --- */

/* A NUL-terminated copy of `s` in the arena. */
static const char *sa2_cstr(femu_arena_t *arena, femu_slice_t s) {
  char *out = (char *)femu_arena_alloc(arena, s.len + 1U);
  CHECK(out != NULL);
  if (s.len > 0U) memcpy(out, s.ptr, s.len);
  out[s.len] = '\0';
  return out;
}

/* The string member `name` of the last answer's top-level object, NUL-terminated in the arena ("" when absent). */
static const char *sa2_member(sac_env_t *e, const char *name) {
  femu_json_val_t root;
  femu_slice_t copy = femu_svc_arena_dup(&e->arena, e->c.body);
  if (femu_json_parse(copy, &e->arena, &root) != FEMU_JSON_OK || root.kind != FEMU_JSON_OBJECT) return "";
  const femu_json_val_t *v = femu_json_object_get(&root, femu_slice_from_cstr(name));
  if (v == NULL || v->kind != FEMU_JSON_STRING) return "";
  return (const char *)sa2_cstr(&e->arena, v->u.str_val);
}

/* The segments of a compact JWT: decoded header and claims text, the raw signature and the signed input. */
typedef struct {
  const char *header;
  const char *claims;
  femu_slice_t signature;
  femu_slice_t signing_input;
} sa2_jwt_t;

static sa2_jwt_t sa2_jwt(femu_arena_t *arena, const char *token) {
  sa2_jwt_t out;
  memset(&out, 0, sizeof(out));
  const char *dot1 = strchr(token, '.');
  CHECK(dot1 != NULL);
  const char *dot2 = strchr(dot1 + 1, '.');
  CHECK(dot2 != NULL && strchr(dot2 + 1, '.') == NULL);
  femu_slice_t header, claims;
  CHECK(femu_base64url_decode(femu_slice_from_bytes((const uint8_t *)token, (size_t)(dot1 - token)), arena, &header) ==
        FEMU_CRYPTO_OK);
  CHECK(femu_base64url_decode(femu_slice_from_bytes((const uint8_t *)dot1 + 1, (size_t)(dot2 - dot1 - 1)), arena,
                              &claims) == FEMU_CRYPTO_OK);
  if (dot2[1] != '\0') {
    CHECK(femu_base64url_decode(femu_slice_from_cstr(dot2 + 1), arena, &out.signature) == FEMU_CRYPTO_OK);
  }
  out.header = sa2_cstr(arena, header);
  out.claims = sa2_cstr(arena, claims);
  out.signing_input = femu_slice_from_bytes((const uint8_t *)token, (size_t)(dot2 - token));
  return out;
}

/* A token of a header and claims text, signed with `key` (unsigned when `key` is NULL). */
static const char *sa2_make_jwt(femu_arena_t *arena, const char *header, const char *claims,
                                const femu_rsa2048_key_t *key) {
  femu_slice_t h64, c64;
  CHECK(femu_base64url_encode(femu_slice_from_cstr(header), arena, &h64) == FEMU_CRYPTO_OK);
  CHECK(femu_base64url_encode(femu_slice_from_cstr(claims), arena, &c64) == FEMU_CRYPTO_OK);
  size_t cap = h64.len + c64.len + 400U;
  char *out = (char *)femu_arena_alloc(arena, cap);
  CHECK(out != NULL);
  int n = snprintf(out, cap, "%.*s.%.*s.", (int)h64.len, (const char *)h64.ptr, (int)c64.len, (const char *)c64.ptr);
  CHECK(n > 0);
  if (key != NULL) {
    uint8_t sig[FEMU_RSA2048_BYTES];
    CHECK(femu_rsa2048_sign_pkcs1_sha256(key, femu_slice_from_bytes((const uint8_t *)out, (size_t)n - 1U), sig));
    femu_slice_t s64;
    CHECK(femu_base64url_encode(femu_slice_from_bytes(sig, sizeof(sig)), arena, &s64) == FEMU_CRYPTO_OK);
    CHECK((size_t)n + s64.len < cap);
    memcpy(out + n, s64.ptr, s64.len);
    out[(size_t)n + s64.len] = '\0';
  }
  return out;
}

/* A JSON body with one string member. */
static const char *sa2_body1(femu_arena_t *arena, const char *name, const char *value) {
  size_t cap = strlen(name) + strlen(value) + 16U;
  char *out = (char *)femu_arena_alloc(arena, cap);
  CHECK(out != NULL);
  snprintf(out, cap, "{\"%s\":\"%s\"}", name, value);
  return out;
}

/* The session key's `kid`: the first 8 bytes of SHA-256 of its modulus, in hex (reference signing.rs 60-70). */
static void sa2_session_kid(const sac_env_t *e, char out[17], uint8_t n_be[FEMU_RSA2048_BYTES]) {
  femu_rsa2048_public_modulus(&e->svc.auth_session_key, n_be);
  uint8_t digest[32];
  femu_sha256(femu_slice_from_bytes(n_be, FEMU_RSA2048_BYTES), digest);
  for (size_t i = 0U; i < 8U; i++) snprintf(out + 2U * i, 3U, "%02x", digest[i]);
}

/* ID tokens of the strict profile (reference claims.rs 444-500, store.rs 6063-6120): every token carries
   `firebase.identities`, the account's `name` and `picture`, and `provider_id` for an anonymous account; the emulator
   profile keeps the official emulator's claims. With `auth.idTokenSigning: session-rsa` the token is RS256 under the
   session key, and Identity Toolkit takes only tokens that key signed: an unsigned one, one with a bad signature,
   another `kid`, or another key's signature is INVALID_ID_TOKEN. (The reference's JWKS routes, which publish the key,
   are not served by the C server.) */
static FEMU_TEST_NOINLINE void test_strict_auth_2_session_rsa(void) {
  for (int p = SAC_EMULATOR; p <= SAC_EXACT; p++) {
    for (int signed_mode = 0; signed_mode < 2; signed_mode++) {
      sac_env_t e;
      sac_open(&e, (sac_profile_t)p);
      e.svc.profile.id_token_signing_session_rsa = signed_mode == 1;
      bool strict = p != SAC_EMULATOR;
      CHECK(sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts", "{\"password\":\"123456\"}") == 200U);
      CHECK(sa2_member(&e, "localId")[0] != '\0');
      {
        femu_http_header_t form = {femu_slice_from_cstr("Content-Type"),
                                   femu_slice_from_cstr(signed_mode ? "Application/X-Www-Form-Urlencoded; charset=UTF-8"
                                                                  : "application/x-www-form-urlencoded")};
        static const struct { const char *method, *body; uint16_t status; } forms[] = {
            {"signUp", "email=a%40b.co&password=123456%2B+a&returnSecureToken=true", 200U},
            {"signInWithPassword", "email=a%40b.co&password=123456%2B+a&returnSecureToken=true", 200U},
            {"signInWithPassword", "email=a%40b.co&password=123456++a&returnSecureToken=true", 400U},
            {"signUp", "returnSecureToken=true", 200U},
            {"signUp", "email=%GG", 400U}, {"signUp", "password", 400U}, {"signUp", "returnSecureToken=true&", 400U},
            {"signUp", "{", 400U}};
        for (size_t i = 0U; i < sizeof(forms) / sizeof(forms[0]); i++) {
          char path[128];
          snprintf(path, sizeof(path), "%s/v1/accounts:%s", signed_mode ? "" : "/identitytoolkit.googleapis.com", forms[i].method);
          uint16_t status = m6_dispatch_req(&e.svc, &e.arena, e.c.now, "POST", path, "key=k", &form, 1U,
                                            femu_slice_from_cstr(forms[i].body), e.c.xh, &e.c.xhc, &e.c.body);
          if (status != forms[i].status) fprintf(stderr, "form %zu profile %d: HTTP %u\n", i, p, (unsigned)status);
          CHECK(status == forms[i].status);
          if (status == 200U) {
            CHECK(sa2_member(&e, "idToken")[0] != '\0');
            if (i < 2U) CHECK(strcmp(sa2_member(&e, "email"), "a@b.co") == 0);
          } else CHECK(!sac_has(&e, "\"idToken\""));
        }
        CHECK(sac_client(&e, "signInWithPassword", "{\"email\":\"a@b.co\",\"password\":\"123456+ a\",\"returnSecureToken\":true}") == 200U);
      }
      CHECK(sac_client(&e, "signUp",
                       "{\"email\":\"rich@example.com\",\"password\":\"secret-1\",\"displayName\":\"Rich User\","
                       "\"returnSecureToken\":true}") == 200U);
      const char *id_token = sa2_member(&e, "idToken");
      sa2_jwt_t t = sa2_jwt(&e.arena, id_token);
      if (signed_mode == 1) {
        uint8_t n_be[FEMU_RSA2048_BYTES];
        char kid[17];
        CHECK(e.svc.auth_session_key_ready);
        sa2_session_kid(&e, kid, n_be);
        char want_header[96];
        snprintf(want_header, sizeof(want_header), "{\"alg\":\"RS256\",\"kid\":\"%s\",\"typ\":\"JWT\"}", kid);
        CHECK(strcmp(t.header, want_header) == 0);
        CHECK(femu_rsa2048_verify_pkcs1_sha256(n_be, t.signing_input, t.signature));
      } else {
        CHECK(strcmp(t.header, "{\"alg\":\"none\",\"typ\":\"JWT\"}") == 0 && t.signature.len == 0U);
        CHECK(!e.svc.auth_session_key_ready);
      }
      /* The claims production writes. */
      CHECK(strstr(t.claims, "\"identities\":{\"email\":[\"rich@example.com\"]}") != NULL);
      CHECK(strstr(t.claims, "\"name\":\"Rich User\"") != NULL);
      CHECK(strstr(t.claims, "\"provider_id\"") == NULL);
      CHECK(strstr(t.claims, "\"sign_in_provider\":\"password\"") != NULL);
      /* The token is taken by Identity Toolkit. */
      CHECK(sac_client(&e, "lookup", sa2_body1(&e.arena, "idToken", id_token)) == 200U);
      if (signed_mode == 1) {
        /* Refused: the same claims unsigned, a broken signature, another kid, another key. */
        const char *unsigned_tok = sa2_make_jwt(&e.arena, "{\"alg\":\"none\",\"typ\":\"JWT\"}", t.claims, NULL);
        char *broken = (char *)sa2_cstr(&e.arena, femu_slice_from_cstr(id_token));
        size_t bl = strlen(broken);
        broken[bl - 2U] = broken[bl - 2U] == 'A' ? 'B' : 'A';
        const char *other_kid = sa2_make_jwt(&e.arena, "{\"alg\":\"RS256\",\"kid\":\"0000000000000000\",\"typ\":\"JWT\"}",
                                             t.claims, &e.svc.auth_session_key);
        const char *other_key = sa2_make_jwt(&e.arena, t.header, t.claims, &kSa2TestSigner);
        const char *hs256 = sa2_make_jwt(&e.arena, "{\"alg\":\"HS256\",\"typ\":\"JWT\"}", t.claims, NULL);
        const char *refused[] = {unsigned_tok, broken, other_kid, other_key, hs256};
        for (size_t k = 0U; k < sizeof(refused) / sizeof(refused[0]); k++) {
          CHECK(sac_is(&e, sac_client(&e, "lookup", sa2_body1(&e.arena, "idToken", refused[k])), 400U,
                       "\"message\":\"INVALID_ID_TOKEN\""));
        }
        /* The session key itself signs a token the route takes (the kid and the key are what decide). */
        const char *resigned = sa2_make_jwt(&e.arena, t.header, t.claims, &e.svc.auth_session_key);
        CHECK(sac_client(&e, "lookup", sa2_body1(&e.arena, "idToken", resigned)) == 200U);
      } else {
        /* An unsigned session takes no signed token. */
        const char *signed_tok = sa2_make_jwt(&e.arena, "{\"alg\":\"RS256\",\"kid\":\"0000000000000000\",\"typ\":\"JWT\"}",
                                              t.claims, &kSa2TestSigner);
        CHECK(sac_is(&e, sac_client(&e, "lookup", sa2_body1(&e.arena, "idToken", signed_tok)), 400U,
                     "\"message\":\"INVALID_ID_TOKEN\""));
      }
      /* An anonymous account: `provider_id` and empty identities. */
      CHECK(sac_client(&e, "signUp", "{\"returnSecureToken\":true}") == 200U);
      sa2_jwt_t anon = sa2_jwt(&e.arena, sa2_member(&e, "idToken"));
      CHECK((strstr(anon.claims, "\"provider_id\":\"anonymous\"") != NULL) == strict);
      CHECK(strstr(anon.claims, "\"identities\":{}") != NULL);
      sac_close(&e);
    }
  }
}

/* `p1`'s project number, as `daemon.authProjectNumbers` would give it. */
static const femu_profile_project_number_t kSa2ProjectNumbers[] = {{{(const uint8_t *)"p1", 2U}, 123456789012ULL}};

/* A Secure Token request with a JSON (or form) body. */
static uint16_t sa2_token(sac_env_t *e, const char *body) {
  return sac_req(e, "POST", "/securetoken.googleapis.com/v1/token", "key=fake-api-key", NULL, body);
}

/* `{"grant_type":"refresh_token","refresh_token":"<rt>"}`. */
static const char *sa2_refresh_body(sac_env_t *e, const char *rt) {
  size_t cap = strlen(rt) + 64U;
  char *out = (char *)femu_arena_alloc(&e->arena, cap);
  CHECK(out != NULL);
  snprintf(out, cap, "{\"grant_type\":\"refresh_token\",\"refresh_token\":\"%s\"}", rt);
  return out;
}

static void sa2_at(sac_env_t *e, int64_t sec, uint32_t nanos) {
  e->c.now = femu_i128_from_sec_nanos(sec, nanos);
}

/* A Secure Token refusal as the strict profile answers it (`secure_token_error_shape`, identity_toolkit.rs 962). */
static bool sa2_secure_token_refusal(sac_env_t *e, uint16_t st, const char *message) {
  char want[160];
  snprintf(want, sizeof(want), "{\"error\":{\"code\":400,\"message\":\"%s\",\"status\":\"INVALID_ARGUMENT\"}}", message);
  if (st == 400U && sac_body_is(e, want)) return true;
  fprintf(stderr, "want 400 %s, got %u %.*s\n", want, (unsigned)st, (int)e->c.body.len, (const char *)e->c.body.ptr);
  return false;
}

/* `{"idToken":"<tok>","password":"<pw>"}`. */
static const char *sa2_password_update(sac_env_t *e, const char *id_token, const char *password) {
  size_t cap = strlen(id_token) + strlen(password) + 48U;
  char *out = (char *)femu_arena_alloc(&e->arena, cap);
  CHECK(out != NULL);
  snprintf(out, cap, "{\"idToken\":\"%s\",\"password\":\"%s\"}", id_token, password);
  return out;
}

/* Secure Token refresh (`refresh`, identity_toolkit.rs 13731-13782; `validate_refresh_token`, store.rs 5498-5532).
 * Strict: the grant type is required and must be `refresh_token`, the token must be present, a refusal has a gRPC
 * status and no `errors`, the answer returns the same refresh token, and a refresh token issued in a whole second
 * before the account's `validSince` is TOKEN_EXPIRED (a password change in the same second keeps it; disabling alone
 * does not revoke it). The project number is answered when one is configured. The emulator profile keeps the
 * official emulator's stateless tokens and answers. A token whose account or issue second was altered is not this
 * emulator's (INVALID_REFRESH_TOKEN). */
static FEMU_TEST_NOINLINE void test_strict_auth_2_refresh(void) {
  for (int p = SAC_EMULATOR; p <= SAC_EXACT; p++) {
    for (int numbered = 0; numbered < 2; numbered++) {
      sac_env_t e;
      sac_open(&e, (sac_profile_t)p);
      bool strict = p != SAC_EMULATOR;
      if (numbered == 1) {
        e.svc.profile.auth_project_numbers = kSa2ProjectNumbers;
        e.svc.profile.auth_project_number_count = 1U;
      }
      const int64_t t0 = 1700004000LL;
      sa2_at(&e, t0, 100000000U);
      CHECK(sac_client(&e, "signUp", "{\"email\":\"r@example.com\",\"password\":\"secret-1\",\"returnSecureToken\":true}") ==
            200U);
      const char *rt0 = sa2_member(&e, "refreshToken");
      const char *id0 = sa2_member(&e, "idToken");
      const char *uid = sa2_member(&e, "localId");
      CHECK(sac_client(&e, "signUp",
                       "{\"email\":\"other@example.com\",\"password\":\"secret-2\",\"returnSecureToken\":true}") == 200U);
      const char *other_rt = sa2_member(&e, "refreshToken");

      /* A refresh. */
      CHECK(sa2_token(&e, sa2_refresh_body(&e, rt0)) == 200U);
      CHECK(strcmp(sa2_member(&e, "project_id"), numbered == 1 ? "123456789012" : "p1") == 0);
      CHECK(strcmp(sa2_member(&e, "user_id"), uid) == 0);
      CHECK(strcmp(sa2_member(&e, "expires_in"), "3600") == 0 && strcmp(sa2_member(&e, "token_type"), "Bearer") == 0);
      CHECK(strcmp(sa2_member(&e, "id_token"), sa2_member(&e, "access_token")) == 0);
      CHECK(strcmp(sa2_member(&e, "refresh_token"), rt0) == 0);
      /* The same request as a form. */
      {
        size_t cap = strlen(rt0) + 64U;
        char *form = (char *)femu_arena_alloc(&e.arena, cap);
        CHECK(form != NULL);
        snprintf(form, cap, "grant_type=refresh_token&refresh_token=%s", rt0);
        CHECK(sa2_token(&e, form) == 200U && strcmp(sa2_member(&e, "user_id"), uid) == 0);
      }

      /* The request's own refusals. */
      if (strict) {
        CHECK(sa2_secure_token_refusal(&e, sa2_token(&e, "{}"), "MISSING_GRANT_TYPE"));
        CHECK(sa2_secure_token_refusal(&e, sa2_token(&e, "{\"grant_type\":\"\",\"refresh_token\":\"x\"}"),
                                       "MISSING_GRANT_TYPE"));
        CHECK(sa2_secure_token_refusal(&e, sa2_token(&e, "{\"grant_type\":\"password\",\"refresh_token\":\"x\"}"),
                                       "INVALID_GRANT_TYPE"));
        CHECK(sa2_secure_token_refusal(&e, sa2_token(&e, "{\"grant_type\":\"refresh_token\"}"), "MISSING_REFRESH_TOKEN"));
        CHECK(sa2_secure_token_refusal(&e, sa2_token(&e, "{\"grant_type\":\"refresh_token\",\"refresh_token\":\"\"}"),
                                       "MISSING_REFRESH_TOKEN"));
        CHECK(sa2_secure_token_refusal(&e, sa2_token(&e, "{\"grantType\":\"refresh_token\",\"refreshToken\":\"x\"}"),
                                       "INVALID_REFRESH_TOKEN"));
        CHECK(sa2_secure_token_refusal(&e, sa2_token(&e, sa2_refresh_body(&e, "rt.\\u0000.1.1.AAAA")),
                                       "INVALID_REFRESH_TOKEN"));
      } else {
        CHECK(sac_is(&e, sa2_token(&e, "{\"refresh_token\":\"x\"}"), 400U,
                     "{\"error\":{\"code\":400,\"message\":\"INVALID_REFRESH_TOKEN\",\"errors\":["));
        CHECK(sa2_secure_token_refusal(&e, sa2_token(&e, "{}"), "MISSING_GRANT_TYPE"));
      }

      /* Tampering: another account's identifier under this token's MAC, or another issue second. */
      {
        const char *dot_uid = strchr(rt0 + 3, '.');
        const char *other_dot = strchr(other_rt + 3, '.');
        CHECK(dot_uid != NULL && other_dot != NULL);
        size_t cap = strlen(rt0) + strlen(other_rt) + 8U;
        char *swapped = (char *)femu_arena_alloc(&e.arena, cap);
        CHECK(swapped != NULL);
        snprintf(swapped, cap, "%.*s%s", (int)(other_dot - other_rt), other_rt, dot_uid);
        CHECK(sac_is(&e, sa2_token(&e, sa2_refresh_body(&e, swapped)), 400U, "\"message\":\"INVALID_REFRESH_TOKEN\""));
        char *bumped = (char *)sa2_cstr(&e.arena, femu_slice_from_cstr(rt0));
        char *last_dot = strrchr(bumped, '.');
        CHECK(last_dot != NULL && last_dot > bumped + 1);
        last_dot[-1] = last_dot[-1] == '9' ? '8' : (char)(last_dot[-1] + 1);
        CHECK(sac_is(&e, sa2_token(&e, sa2_refresh_body(&e, bumped)), 400U, "\"message\":\"INVALID_REFRESH_TOKEN\""));
      }

      /* A password change in the token's own second keeps it. */
      sa2_at(&e, t0, 600000000U);
      CHECK(sac_client(&e, "update", sa2_password_update(&e, id0, "secret-3")) == 200U);
      CHECK(sa2_token(&e, sa2_refresh_body(&e, rt0)) == 200U);
      /* A later second's password change ends it, and the session signed in between, under strict. */
      sa2_at(&e, t0 + 1, 200000000U);
      CHECK(sac_client(&e, "signInWithPassword",
                       "{\"email\":\"r@example.com\",\"password\":\"secret-3\",\"returnSecureToken\":true}") == 200U);
      const char *rt1 = sa2_member(&e, "refreshToken");
      const char *id1 = sa2_member(&e, "idToken");
      sa2_at(&e, t0 + 2, 100000000U);
      CHECK(sac_client(&e, "update", sa2_password_update(&e, id1, "secret-4")) == 200U);
      const char *rts[] = {rt0, rt1};
      for (size_t k = 0U; k < 2U; k++) {
        uint16_t st = sa2_token(&e, sa2_refresh_body(&e, rts[k]));
        if (strict) {
          CHECK(sa2_secure_token_refusal(&e, st, "TOKEN_EXPIRED"));
        } else {
          CHECK(st == 200U);
        }
      }
      sa2_at(&e, t0 + 3, 0U);
      CHECK(sac_client(&e, "signInWithPassword",
                       "{\"email\":\"r@example.com\",\"password\":\"secret-4\",\"returnSecureToken\":true}") == 200U);
      const char *rt2 = sa2_member(&e, "refreshToken");
      CHECK(sa2_token(&e, sa2_refresh_body(&e, rt2)) == 200U);

      /* Disabled: refused; enabled again: taken (disabling alone revokes nothing under strict). */
      char upd_admin[160];
      snprintf(upd_admin, sizeof(upd_admin), "{\"localId\":\"%s\",\"disableUser\":true}", uid);
      sa2_at(&e, t0 + 4, 0U);
      CHECK(sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:update", upd_admin) == 200U);
      {
        uint16_t st = sa2_token(&e, sa2_refresh_body(&e, rt2));
        if (strict) {
          CHECK(sa2_secure_token_refusal(&e, st, "USER_DISABLED"));
        } else {
          CHECK(sac_is(&e, st, 400U, "\"message\":\"USER_DISABLED\",\"errors\":["));
        }
      }
      snprintf(upd_admin, sizeof(upd_admin), "{\"localId\":\"%s\",\"disableUser\":false}", uid);
      sa2_at(&e, t0 + 5, 0U);
      CHECK(sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:update", upd_admin) == 200U);
      CHECK(sa2_token(&e, sa2_refresh_body(&e, rt2)) == 200U);

      /* Deleted: USER_NOT_FOUND; another account's token still works. */
      char del[96];
      snprintf(del, sizeof(del), "{\"localId\":\"%s\"}", uid);
      CHECK(sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:delete", del) == 200U);
      {
        uint16_t st = sa2_token(&e, sa2_refresh_body(&e, rt2));
        if (strict) {
          CHECK(sa2_secure_token_refusal(&e, st, "USER_NOT_FOUND"));
        } else {
          CHECK(sac_is(&e, st, 400U, "\"message\":\"USER_NOT_FOUND\",\"errors\":["));
        }
      }
      CHECK(sa2_token(&e, sa2_refresh_body(&e, other_rt)) == 200U);
      sac_close(&e);
    }
  }
}

/* --- Custom tokens --- */

static const char kSa2Aud[] = "https://identitytoolkit.googleapis.com/google.identity.identitytoolkit.v1.IdentityToolkit";
static const char kSa2OwnSigner[] = "firebase-adminsdk-x@p1.iam.gserviceaccount.com";
static const char kSa2OtherSigner[] = "robot@other-project.iam.gserviceaccount.com";

/* The trusted signers of these tests: this project's service account (kid `k1`) and another project's (no kid), both
 * holding kSa2TestSigner's public key. */
static femu_profile_signer_key_t g_sa2_signers[2];

static femu_slice_t sa2_modulus(const femu_rsa2048_key_t *key) {
  static uint8_t moduli[2][FEMU_RSA2048_BYTES];
  uint8_t *bytes = moduli[key == &kSa2TestSigner ? 0 : 1];
  femu_rsa2048_public_modulus(key, bytes);
  return femu_slice_from_bytes(bytes, FEMU_RSA2048_BYTES);
}

static void sa2_trust_signers(sac_env_t *e) {
  memset(g_sa2_signers, 0, sizeof(g_sa2_signers));
  g_sa2_signers[0].service_account = femu_slice_from_cstr(kSa2OwnSigner);
  g_sa2_signers[0].kid = femu_slice_from_cstr("k1");
  g_sa2_signers[0].n_be = sa2_modulus(&kSa2TestSigner);
  g_sa2_signers[0].e_be = femu_slice_from_bytes((const uint8_t *)"\x01\x00\x01", 3U);
  g_sa2_signers[1].service_account = femu_slice_from_cstr(kSa2OtherSigner);
  g_sa2_signers[1].n_be = sa2_modulus(&kSa2TestSigner);
  g_sa2_signers[1].e_be = femu_slice_from_bytes((const uint8_t *)"\x01\x00\x01", 3U);
  e->svc.profile.auth_custom_token_signers = g_sa2_signers;
  e->svc.profile.auth_custom_token_signer_count = 2U;
}

/* The claims of a custom token from `issuer` for `uid_json` (a JSON value, or NULL for none), issued at `iat` for
 * `lifetime` seconds, with `extra` members (`""` or `,"k":v...`). */
static const char *sa2_ct_claims(sac_env_t *e, const char *issuer, const char *uid_json, int64_t iat, int64_t lifetime,
                                 const char *extra) {
  size_t cap = strlen(issuer) * 2U + (uid_json != NULL ? strlen(uid_json) : 0U) + strlen(extra) + 512U;
  char *out = (char *)femu_arena_alloc(&e->arena, cap);
  CHECK(out != NULL);
  snprintf(out, cap, "{\"aud\":\"%s\",\"iss\":\"%s\",\"sub\":\"%s\",\"iat\":%" PRId64 ",\"exp\":%" PRId64 "%s%s%s}",
           kSa2Aud, issuer, issuer, iat, iat + lifetime, uid_json != NULL ? ",\"uid\":" : "",
           uid_json != NULL ? uid_json : "", extra);
  return out;
}

static const char kSa2Rs256[] = "{\"alg\":\"RS256\",\"kid\":\"k1\",\"typ\":\"JWT\"}";

/* Signs in with `token` (a JSON string's content). */
static uint16_t sa2_custom_sign_in(sac_env_t *e, const char *token) {
  size_t cap = strlen(token) + 64U;
  char *body = (char *)femu_arena_alloc(&e->arena, cap);
  CHECK(body != NULL);
  snprintf(body, cap, "{\"token\":\"%s\",\"returnSecureToken\":true}", token);
  return sac_client(e, "signInWithCustomToken", body);
}

static bool sa2_refused_with(sac_env_t *e, uint16_t st, const char *message) {
  char want[256];
  snprintf(want, sizeof(want), "\"message\":\"%s\",", message);
  return sac_is(e, st, 400U, want);
}

/* Signed custom tokens (custom_token.rs `verify`; identity_toolkit.rs `sign_in_with_custom_token` 10283-10470,
 * `custom_token_claims_hold` 10529). With `auth.customTokenSigners`, or under strict, production's rules apply: a
 * token must be an RS256 JWT a trusted key of its `iss` signed (a `kid` picks the key), of this project's service
 * account (CREDENTIAL_MISMATCH otherwise), for the Identity Toolkit audience, with `iss` equal to `sub`, an `iat` and
 * `exp` at most an hour apart that hold against the emulator clock; the uid is 1 to 128 characters, `claims` an
 * object without a reserved name, `tenant_id` absent. Under `productionExact` an unsigned token is refused. The
 * emulator profile without signers keeps the official emulator's fake tokens. */
static FEMU_TEST_NOINLINE void test_strict_auth_2_custom_token(void) {
  for (int p = SAC_EMULATOR; p <= SAC_EXACT; p++) {
    for (int trusted = 0; trusted < 2; trusted++) {
      sac_env_t e;
      sac_open(&e, (sac_profile_t)p);
      if (trusted == 1) sa2_trust_signers(&e);
      bool strict = p != SAC_EMULATOR;
      bool exact = p == SAC_EXACT;
      bool production = strict || trusted == 1;
      const int64_t t0 = 1700004000LL;
      sa2_at(&e, t0, 0U);
      const char *good = sa2_make_jwt(&e.arena, kSa2Rs256,
                                      sa2_ct_claims(&e, kSa2OwnSigner, "\"u-1\"", t0 - 10, 3600,
                                                    ",\"claims\":{\"role\":\"admin\"}"),
                                      &kSa2TestSigner);
      const char *unsigned_good = sa2_make_jwt(&e.arena, "{\"alg\":\"none\",\"typ\":\"JWT\"}",
                                               sa2_ct_claims(&e, kSa2OwnSigner, "\"u-2\"", t0 - 10, 3600, ""), NULL);
      /* A signed token of a trusted signer. */
      uint16_t st = sa2_custom_sign_in(&e, good);
      if (trusted == 1) {
        CHECK(sac_is(&e, st, 200U, "\"isNewUser\":true"));
        sa2_jwt_t t = sa2_jwt(&e.arena, sa2_member(&e, "idToken"));
        CHECK(strstr(t.claims, "\"role\":\"admin\"") != NULL && strstr(t.claims, "\"sub\":\"u-1\"") != NULL);
        CHECK(sac_is(&e, sa2_custom_sign_in(&e, good), 200U, "\"isNewUser\":false"));
      } else {
        CHECK(sa2_refused_with(&e, st, production ? "INVALID_CUSTOM_TOKEN" : "INVALID_CUSTOM_TOKEN : Invalid assertion format"));
      }
      st = sa2_custom_sign_in(&e, unsigned_good);
      if (exact) {
        CHECK(sa2_refused_with(&e, st, "INVALID_CUSTOM_TOKEN"));
      } else {
        CHECK(sac_is(&e, st, 200U, "\"isNewUser\":true"));
      }
      /* The Admin SDK for Java signs with an empty signature against an emulator and still names RS256 in the header.
       * An enabled unsigned-token policy accepts this header even with trusted signers. */
      static const char *const kUnsignedHeaders[] = {"{\"alg\":\"RS256\"}", "{\"alg\":\"RS256\",\"typ\":\"JWT\"}",
                                                     "{\"alg\":\"HS256\"}"};
      for (size_t h = 0U; h < sizeof(kUnsignedHeaders) / sizeof(kUnsignedHeaders[0]); h++) {
        const char *uid_json = h == 0U ? "\"java-0\"" : h == 1U ? "\"java-1\"" : "\"java-2\"";
        const char *claims = sa2_ct_claims(&e, kSa2OwnSigner, uid_json, t0 - 10, 3600, ",\"claims\":{\"role\":\"admin\"}");
        st = sa2_custom_sign_in(&e, sa2_make_jwt(&e.arena, kUnsignedHeaders[h], claims, NULL));
        if (trusted == 1 && (exact || h == 2U)) {
          CHECK(st == 400U && sac_has(&e, "INVALID_CUSTOM_TOKEN"));
        } else if (exact) {
          CHECK(sa2_refused_with(&e, st, "INVALID_CUSTOM_TOKEN"));
        } else {
          CHECK(sac_is(&e, st, 200U, "\"isNewUser\":true"));
          sa2_jwt_t t = sa2_jwt(&e.arena, sa2_member(&e, "idToken"));
          CHECK(strstr(t.claims, "\"role\":\"admin\"") != NULL);
        }
        /* Any signature nobody here can check is refused, whatever its length, and so is one after "none". */
        static const char *const kForged[] = {"A", "AA", "Zm9yZ2Vk", "="};
        for (size_t f = 0U; trusted == 0 && f < sizeof(kForged) / sizeof(kForged[0]); f++) {
          const char *header = f % 2U == 0U ? kUnsignedHeaders[h] : "{\"alg\":\"none\"}";
          const char *bare = sa2_make_jwt(&e.arena, header, claims, NULL);
          size_t cap = strlen(bare) + 16U;
          char *forged = (char *)femu_arena_alloc(&e.arena, cap);
          CHECK(forged != NULL);
          snprintf(forged, cap, "%s%s", bare, kForged[f]);
          st = sa2_custom_sign_in(&e, forged);
          CHECK(st == 400U && sac_has(&e, "INVALID_CUSTOM_TOKEN"));
        }
      }
      /* A header without a string `alg` is no token at all, signed or not. */
      static const char *const kNoAlg[] = {"{\"typ\":\"JWT\"}", "{\"alg\":7}", "{\"alg\":null}", "[]"};
      for (size_t h = 0U; h < sizeof(kNoAlg) / sizeof(kNoAlg[0]); h++) {
        const char *claims = sa2_ct_claims(&e, kSa2OwnSigner, "\"no-alg\"", t0 - 10, 3600, "");
        st = sa2_custom_sign_in(&e, sa2_make_jwt(&e.arena, kNoAlg[h], claims, NULL));
        CHECK(st == 400U && sac_has(&e, "INVALID_CUSTOM_TOKEN"));
      }
      /* Not a JWT at all, or empty. */
      const char *format = "INVALID_CUSTOM_TOKEN : Invalid assertion format. 3 dot separated segments required.";
      st = sa2_custom_sign_in(&e, "garbage");
      CHECK(sa2_refused_with(&e, st,
                             trusted == 1 ? format
                                          : (production ? "INVALID_CUSTOM_TOKEN" : "INVALID_CUSTOM_TOKEN : Invalid assertion format")));
      CHECK(sa2_refused_with(&e, sa2_custom_sign_in(&e, ""), production ? format : "MISSING_CUSTOM_TOKEN"));
      CHECK(sa2_refused_with(&e, sac_client(&e, "signInWithCustomToken", "{\"token\":7}"), "MISSING_CUSTOM_TOKEN"));
      CHECK(sa2_refused_with(&e, sac_client(&e, "update", "{}"), "INVALID_REQ_TYPE : Unsupported request parameters."));
      CHECK(sa2_refused_with(&e, sac_client(&e, "update", "{\"oobCode\":\"\"}"), "INVALID_OOB_CODE"));
      FILE *notes = tmpfile();
      int saved = dup(STDERR_FILENO);
      CHECK(notes != NULL && saved >= 0 && dup2(fileno(notes), STDERR_FILENO) >= 0);
      if (strict) CHECK(sa2_refused_with(&e, sa2_custom_sign_in(&e, "   "), trusted == 1 ? format : "INVALID_CUSTOM_TOKEN"));
      st = sa2_custom_sign_in(&e, "{\\\"uid\\\":\\\"json-user\\\"}");
      if (production) {
        CHECK(sa2_refused_with(&e, st, trusted == 1 ? format : "INVALID_CUSTOM_TOKEN"));
        st = sa2_custom_sign_in(&e, "{\\\"uid\\\":\\\"json-user\\\"}");
      }
      fflush(stderr);
      CHECK(dup2(saved, STDERR_FILENO) >= 0);
      close(saved);
      rewind(notes);
      char line[512];
      if (strict) CHECK(fgets(line, sizeof(line), notes) && strstr(line, "note: auth:") && strstr(line, "--profile emulator"));
      CHECK(fgets(line, sizeof(line), notes) == NULL);
      fclose(notes);
      if (production) {
        CHECK(sa2_refused_with(&e, st, trusted == 1 ? format : "INVALID_CUSTOM_TOKEN"));
      } else {
        CHECK(st == 200U);
      }
      if (!production) {
        sac_close(&e);
        continue;
      }

      if (trusted == 1) {
        /* Another project's service account, verified. */
        const char *other = sa2_make_jwt(&e.arena, "{\"alg\":\"RS256\",\"typ\":\"JWT\"}",
                                         sa2_ct_claims(&e, kSa2OtherSigner, "\"u-3\"", t0, 3600, ""), &kSa2TestSigner);
        CHECK(sa2_refused_with(&e, sa2_custom_sign_in(&e, other), "CREDENTIAL_MISMATCH"));
        /* A damaged signature, a stripped one, another kid, an issuer nobody trusts, another algorithm. */
        char *tampered = (char *)sa2_cstr(&e.arena, femu_slice_from_cstr(good));
        size_t tl = strlen(tampered);
        tampered[tl - 3U] = tampered[tl - 3U] == 'A' ? 'B' : 'A';
        CHECK(sa2_refused_with(&e, sa2_custom_sign_in(&e, tampered), "INVALID_CUSTOM_TOKEN"));
        char *stripped = (char *)sa2_cstr(&e.arena, femu_slice_from_cstr(good));
        strrchr(stripped, '.')[1] = '\0';
        if (!exact) CHECK(sa2_custom_sign_in(&e, stripped) == 200U);
        else CHECK(sa2_refused_with(&e, sa2_custom_sign_in(&e, stripped), "INVALID_CUSTOM_TOKEN : Missing signature."));
        const char *claims = sa2_ct_claims(&e, kSa2OwnSigner, "\"u-4\"", t0, 3600, "");
        CHECK(sa2_refused_with(&e,
                               sa2_custom_sign_in(&e, sa2_make_jwt(&e.arena, "{\"alg\":\"RS256\",\"kid\":\"other\"}", claims,
                                                                   &kSa2TestSigner)),
                               "INVALID_CUSTOM_TOKEN"));
        CHECK(sa2_refused_with(&e,
                               sa2_custom_sign_in(&e, sa2_make_jwt(&e.arena, "{\"alg\":\"RS512\"}", claims, &kSa2TestSigner)),
                               "INVALID_CUSTOM_TOKEN"));
        CHECK(sa2_refused_with(&e,
                               sa2_custom_sign_in(&e, sa2_make_jwt(&e.arena, kSa2Rs256,
                                                                   sa2_ct_claims(&e, "x@nobody.iam.gserviceaccount.com",
                                                                                 "\"u-5\"", t0, 3600, ""),
                                                                   &kSa2TestSigner)),
                               "INVALID_CUSTOM_TOKEN"));
        /* No kid: every key of the issuer is tried. */
        CHECK(sa2_custom_sign_in(&e, sa2_make_jwt(&e.arena, "{\"alg\":\"RS256\"}", claims, &kSa2TestSigner)) == 200U);
      }

      /* Claims that do not hold (each signed when signers are trusted, unsigned otherwise). */
      const femu_rsa2048_key_t *key = trusted == 1 ? &kSa2TestSigner : NULL;
      const char *header = trusted == 1 ? kSa2Rs256 : "{\"alg\":\"none\",\"typ\":\"JWT\"}";
      if (!exact) {
        static const struct {
          const char *uid;
          int64_t iat_offset;
          int64_t lifetime;
          const char *extra;
          const char *message;
        } kRows[] = {
            {NULL, 0, 3600, "", "MISSING_IDENTIFIER"},
            {"\"\"", 0, 3600, "", "INVALID_IDENTIFIER : Invalid user ID length. Expect to have length between 1 and 128."},
            {"\"a\"", 0, 3600, ",\"claims\":\"x\"", "INVALID_CLAIMS"},
            {"\"a\"", 0, 3600, ",\"claims\":[1]", "INVALID_CLAIMS"},
            {"\"a\"", 0, 3600, ",\"claims\":{\"acr\":1,\"ok\":2}", "FORBIDDEN_CLAIM : acr"},
            {"\"a\"", 0, 3600, ",\"claims\":{\"sub\":\"x\"}", "FORBIDDEN_CLAIM : sub"},
            {"\"a\"", 0, 3600, ",\"claims\":{\"\":1}", "FORBIDDEN_CLAIM : "},
            {"\"a\"", 0, 3600, ",\"tenant_id\":\"t1\"",
             "TENANT_ID_MISMATCH : Specified tenant ID does not match the custom token."},
            {"\"a\"", 0, 3600, ",\"tenant_id\":5", "INVALID_CUSTOM_TOKEN : tenant_id must be a string"},
            {"\"a\\u0000b\"", 0, 3600, "", "INVALID_LOCAL_ID"},
        };
        for (size_t i = 0U; i < sizeof(kRows) / sizeof(kRows[0]); i++) {
          const char *tok = sa2_make_jwt(
              &e.arena, header, sa2_ct_claims(&e, kSa2OwnSigner, kRows[i].uid, t0 + kRows[i].iat_offset, kRows[i].lifetime,
                                              kRows[i].extra),
              key);
          CHECK(sa2_refused_with(&e, sa2_custom_sign_in(&e, tok), kRows[i].message));
        }
      }
      /* uid bounds: 128 characters are taken, 129 are not; a number is a uid. */
      {
        char uid128[131], uid129[132];
        uid128[0] = '"';
        memset(uid128 + 1, 'u', 128U);
        uid128[129] = '"';
        uid128[130] = '\0';
        uid129[0] = '"';
        memset(uid129 + 1, 'u', 129U);
        uid129[130] = '"';
        uid129[131] = '\0';
        const char *ok_claims = sa2_ct_claims(&e, kSa2OwnSigner, uid128, t0, 3600, "");
        const char *long_claims = sa2_ct_claims(&e, kSa2OwnSigner, uid129, t0, 3600, "");
        const char *num_claims = sa2_ct_claims(&e, kSa2OwnSigner, "42", t0, 3600, "");
        if (!exact) {
          CHECK(sa2_custom_sign_in(&e, sa2_make_jwt(&e.arena, header, ok_claims, key)) == 200U);
          CHECK(sa2_refused_with(&e, sa2_custom_sign_in(&e, sa2_make_jwt(&e.arena, header, long_claims, key)),
                                 "INVALID_IDENTIFIER : Invalid user ID length. Expect to have length between 1 and 128."));
          CHECK(sa2_custom_sign_in(&e, sa2_make_jwt(&e.arena, header, num_claims, key)) == 200U);
          sa2_jwt_t t = sa2_jwt(&e.arena, sa2_member(&e, "idToken"));
          CHECK(strstr(t.claims, "\"sub\":\"42\"") != NULL);
        }
      }
      /* Developer claims past 1000 bytes are taken under production's rules. */
      if (!exact) {
        char big[1200];
        memset(big, 'x', sizeof(big));
        memcpy(big, ",\"claims\":{\"k\":\"", 16U);
        memcpy(big + sizeof(big) - 4U, "\"}", 3U);
        CHECK(sa2_custom_sign_in(&e, sa2_make_jwt(&e.arena, header, sa2_ct_claims(&e, kSa2OwnSigner, "\"big\"", t0, 3600, big),
                                                  key)) == 200U);
      }
      /* Times: an hour apart at most, `iat` no more than 300 seconds ahead, `exp` no more than 300 behind. */
      if (trusted == 1 || !exact) {
        static const struct {
          int64_t iat_offset;
          int64_t lifetime;
          bool holds;
          bool bare; /* no clock would take it: the message names none */
        } kTimes[] = {{300, 3600, true, false},          {301, 3600, false, false}, {-3600 - 299, 3600, true, false},
                      {-3600 - 300, 3600, false, false}, {0, 3601, false, true},    {0, 3600, true, false}};
        for (size_t i = 0U; i < sizeof(kTimes) / sizeof(kTimes[0]); i++) {
          char uid_json[32];
          snprintf(uid_json, sizeof(uid_json), "\"t-%zu\"", i);
          const char *tok = sa2_make_jwt(
              &e.arena, header,
              sa2_ct_claims(&e, kSa2OwnSigner, uid_json, t0 + kTimes[i].iat_offset, kTimes[i].lifetime, ""), key);
          st = sa2_custom_sign_in(&e, tok);
          if (kTimes[i].holds) {
            CHECK(st == 200U);
          } else if (exact || kTimes[i].bare) {
            CHECK(sa2_refused_with(&e, st, "INVALID_CUSTOM_TOKEN"));
          } else {
            /* `clockOrWall`: the refusal names both clocks (wall time is not checked here). */
            CHECK(sac_is(&e, st, 400U,
                         "\"message\":\"INVALID_CUSTOM_TOKEN : the token's iat and exp hold neither against the emulator "
                         "clock (2023-11-14T23:20:00Z) nor against wall time ("));
          }
        }
        /* Wrong audience, or `iss` other than `sub`: no clock would take it, so the message is bare. */
        char wrong_aud[512];
        snprintf(wrong_aud, sizeof(wrong_aud),
                 "{\"aud\":\"x\",\"iss\":\"%s\",\"sub\":\"%s\",\"uid\":\"w\",\"iat\":%" PRId64 ",\"exp\":%" PRId64 "}",
                 kSa2OwnSigner, kSa2OwnSigner, t0, t0 + 60);
        CHECK(sa2_refused_with(&e, sa2_custom_sign_in(&e, sa2_make_jwt(&e.arena, header, wrong_aud, key)),
                               "INVALID_CUSTOM_TOKEN"));
        char iss_not_sub[512];
        snprintf(iss_not_sub, sizeof(iss_not_sub),
                 "{\"aud\":\"%s\",\"iss\":\"%s\",\"sub\":\"other\",\"uid\":\"w\",\"iat\":%" PRId64 ",\"exp\":%" PRId64 "}",
                 kSa2Aud, kSa2OwnSigner, t0, t0 + 60);
        CHECK(sa2_refused_with(&e, sa2_custom_sign_in(&e, sa2_make_jwt(&e.arena, header, iss_not_sub, key)),
                               "INVALID_CUSTOM_TOKEN"));
      }
      /* A disabled account. */
      if (trusted == 1) {
        CHECK(sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:update",
                             "{\"localId\":\"u-1\",\"disableUser\":true}") == 200U);
        CHECK(sa2_refused_with(&e, sa2_custom_sign_in(&e, good), "USER_DISABLED"));
      }
      sac_close(&e);
    }
  }
}

/* --- API keys --- */

static const char kSa2Unregistered[] =
    "Method doesn't allow unregistered callers (callers without established identity). Please use API Key or other "
    "form of API consumer identity to call this API.";

/* `invalid_api_key` (identity_toolkit.rs 1626-1660), keys in serde_json's order. */
static const char *sa2_invalid_key_body(char *buf, size_t cap, const char *service, bool with_errors) {
  static const char kMsg[] = "API key not valid. Please pass a valid API key.";
  char errors[160] = "";
  if (with_errors) snprintf(errors, sizeof(errors), "\"errors\":[{\"domain\":\"global\",\"message\":\"%s\",\"reason\":\"badRequest\"}],", kMsg);
  snprintf(buf, cap,
           "{\"error\":{\"code\":400,\"details\":[{\"@type\":\"type.googleapis.com/google.rpc.ErrorInfo\",\"domain\":"
           "\"googleapis.com\",\"metadata\":{\"service\":\"%s\"},\"reason\":\"API_KEY_INVALID\"},{\"@type\":"
           "\"type.googleapis.com/google.rpc.LocalizedMessage\",\"locale\":\"en-US\",\"message\":\"%s\"}],%s"
           "\"message\":\"%s\",\"status\":\"INVALID_ARGUMENT\"}}",
           service, kMsg, errors, kMsg);
  return buf;
}

static const femu_slice_t kSa2ApiKeys[] = {{(const uint8_t *)"fake-api-key", 12U}, {(const uint8_t *)"second.key_2", 12U}};

/* The caller's identity (`caller_identity_check` 5418-5470, `declared_api_key_check` 1703): under strict an end-user
 * route (Identity Toolkit's `v1/accounts:*`, `v1/projects`, `v2/passwordPolicy`, the second-factor routes, Secure
 * Token's `v1/token`) refuses a caller with neither a credential nor an API key (403; Secure Token without
 * `errors`), and with `auth.apiKeys` declared, any profile refuses a key not declared (400 API_KEY_INVALID; Identity
 * Toolkit adds `errors`). A declared key, or a credential, passes; nothing changes in the emulator profile without
 * declared keys. */
static FEMU_TEST_NOINLINE void test_strict_auth_2_api_keys(void) {
  for (int p = SAC_EMULATOR; p <= SAC_EXACT; p++) {
    for (int declared = 0; declared < 2; declared++) {
      sac_env_t e;
      sac_open(&e, (sac_profile_t)p);
      bool strict = p != SAC_EMULATOR;
      if (declared == 1) {
        e.svc.profile.auth_api_keys = kSa2ApiKeys;
        e.svc.profile.auth_api_key_count = 2U;
      }
      static const char kSignUp[] = "/identitytoolkit.googleapis.com/v1/accounts:signUp";
      static const char kToken[] = "/securetoken.googleapis.com/v1/token";
      static const char kBody[] = "{\"email\":\"k@example.com\",\"password\":\"secret-1\",\"returnSecureToken\":true}";
      /* No key, no credential. */
      uint16_t st = sac_req(&e, "POST", kSignUp, "", NULL, kBody);
      if (strict) {
        char want[512];
        snprintf(want, sizeof(want),
                 "{\"error\":{\"code\":403,\"message\":\"%s\",\"errors\":[{\"message\":\"%s\",\"domain\":\"global\","
                 "\"reason\":\"forbidden\"}],\"status\":\"PERMISSION_DENIED\"}}",
                 kSa2Unregistered, kSa2Unregistered);
        CHECK(st == 403U && sac_body_is(&e, want));
        CHECK(sac_req(&e, "POST", kToken, "", NULL, "{\"grant_type\":\"refresh_token\",\"refresh_token\":\"x\"}") == 403U);
        snprintf(want, sizeof(want), "{\"error\":{\"code\":403,\"message\":\"%s\",\"status\":\"PERMISSION_DENIED\"}}",
                 kSa2Unregistered);
        CHECK(sac_body_is(&e, want));
        CHECK(sac_req(&e, "GET", "/identitytoolkit.googleapis.com/v2/passwordPolicy", "", NULL, "") == 403U);
        CHECK(sac_req(&e, "POST", "/identitytoolkit.googleapis.com/v1/accounts:lookup", "key=", NULL, "{}") == 403U);
        /* A key, or any credential, is an identity. */
        CHECK(sac_req(&e, "POST", kSignUp, "", "Bearer owner", "{\"email\":\"o@example.com\",\"password\":\"secret-1\"}") ==
              200U);
      } else {
        CHECK(st == 200U);
      }
      CHECK(sac_req(&e, "POST", kSignUp, "key=fake-api-key", NULL,
                    "{\"email\":\"k2@example.com\",\"password\":\"secret-1\"}") == 200U);
      CHECK(sac_req(&e, "POST", kSignUp, "key=second.key_2", NULL,
                    "{\"email\":\"k3@example.com\",\"password\":\"secret-1\"}") == 200U);
      /* An undeclared key. */
      static const char *const kBadKeys[] = {"key=other", "key=fake-api-key2", "key=FAKE-API-KEY", "key=%00"};
      for (size_t k = 0U; k < sizeof(kBadKeys) / sizeof(kBadKeys[0]); k++) {
        char want[1024];
        st = sac_req(&e, "POST", kSignUp, kBadKeys[k], NULL, "{\"email\":\"bad@example.com\",\"password\":\"secret-1\"}");
        if (declared == 1) {
          CHECK(st == 400U && sac_body_is(&e, sa2_invalid_key_body(want, sizeof(want), "identitytoolkit.googleapis.com", true)));
          st = sac_req(&e, "POST", kToken, kBadKeys[k], NULL, "{\"grant_type\":\"refresh_token\",\"refresh_token\":\"x\"}");
          CHECK(st == 400U && sac_body_is(&e, sa2_invalid_key_body(want, sizeof(want), "securetoken.googleapis.com", false)));
          /* With a credential too: the key is still refused. */
          CHECK(sac_req(&e, "POST", "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:lookup", kBadKeys[k],
                        "Bearer owner", "{\"localId\":[\"x\"]}") == 400U);
        } else {
          CHECK(st == 200U || st == 400U);
          CHECK(!sac_has(&e, "API_KEY_INVALID"));
        }
      }
      /* Nothing was created by a refused request. */
      CHECK(sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:lookup",
                           "{\"email\":[\"bad@example.com\"]}") == 200U);
      CHECK(sac_has(&e, "bad@example.com") == (declared == 0));
      sac_close(&e);
    }
  }
}

/* --- What an account's answer reports --- */

/* An imported account reports `disabled` and `validSince` in both profiles (`import_user_record` and
 * `user_json`), and so does `validSince` once an administrator set it. Strict also reports them for direct
 * administrator creation. */
static FEMU_TEST_NOINLINE void test_strict_auth_2_account_fields(void) {
  /* The wall clock crossed a second boundary after the request timestamp was sampled. */
  CHECK(femu_auth_revoke_now(101, 101, 100, true) == 101);
  CHECK(femu_auth_revoke_now(101, 101, 100, false) == 100);
  for (int p = SAC_EMULATOR; p <= SAC_EXACT; p++) {
    sac_env_t e;
    sac_open(&e, (sac_profile_t)p);
    bool strict = p != SAC_EMULATOR;
    static const char kLookup[] = "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:lookup";
    /* Created by the administrator without a password. */
    CHECK(sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts",
                         "{\"localId\":\"admin-made\",\"email\":\"made@example.com\"}") == 200U);
    CHECK(sac_owner_post(&e, kLookup, "{\"localId\":[\"admin-made\"]}") == 200U);
    CHECK(sac_has(&e, "\"disabled\":false") == strict);
    CHECK(sac_has(&e, "\"validSince\":") == strict);
    /* Disabled: reported in both profiles. */
    CHECK(sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts",
                         "{\"localId\":\"admin-off\",\"disabled\":true}") == 200U);
    CHECK(sac_owner_post(&e, kLookup, "{\"localId\":[\"admin-off\"]}") == 200U);
    CHECK(sac_has(&e, "\"disabled\":true") && !sac_has(&e, "\"disabled\":false"));
    /* Imported. */
    CHECK(sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:batchCreate",
                         "{\"users\":[{\"localId\":\"imported\",\"email\":\"imp@example.com\"}]}") == 200U);
    CHECK(sac_owner_post(&e, kLookup, "{\"localId\":[\"imported\"]}") == 200U);
    CHECK(sac_has(&e, "\"disabled\":false"));
    CHECK(sac_has(&e, "\"validSince\":"));
    /* An anonymous account: neither, until the administrator revokes its sessions. */
    CHECK(sac_req(&e, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp", "key=k", NULL,
                  "{\"returnSecureToken\":true}") == 200U);
    const char *uid = sa2_member(&e, "localId");
    CHECK(uid != NULL);
    char req[256];
    snprintf(req, sizeof(req), "{\"localId\":[\"%s\"]}", uid);
    CHECK(sac_owner_post(&e, kLookup, req) == 200U);
    CHECK(!sac_has(&e, "\"disabled\":") && !sac_has(&e, "\"validSince\":"));
    snprintf(req, sizeof(req), "{\"localId\":\"%s\",\"validSince\":\"%" PRId64 "\"}", uid, (int64_t)time(NULL));
    CHECK(sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:update", req) == 200U);
    snprintf(req, sizeof(req), "{\"localId\":[\"%s\"]}", uid);
    CHECK(sac_owner_post(&e, kLookup, req) == 200U);
    snprintf(req, sizeof(req), "\"validSince\":\"%" PRId64 "\"", femu_services_i128_to_ts(e.c.now).seconds);
    CHECK(sac_has(&e, req));
    snprintf(req, sizeof(req), "{\"localId\":\"%s\",\"validSince\":\"100\"}", uid);
    CHECK(sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:update", req) == 200U);
    snprintf(req, sizeof(req), "{\"localId\":[\"%s\"]}", uid);
    CHECK(sac_owner_post(&e, kLookup, req) == 200U);
    CHECK(sac_has(&e, "\"validSince\":\"100\""));
    CHECK(!sac_has(&e, "\"disabled\":"));
    /* The string "0" is a value like any other; the number 0 takes the emulator profile's away again. */
    static const char *const kZero[] = {"\"0\"", "0"};
    for (size_t i = 0U; i < 2U; i++) {
      snprintf(req, sizeof(req), "{\"localId\":\"%s\",\"validSince\":%s}", uid, kZero[i]);
      CHECK(sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:update", req) == 200U);
      snprintf(req, sizeof(req), "{\"localId\":[\"%s\"]}", uid);
      CHECK(sac_owner_post(&e, kLookup, req) == 200U);
      CHECK(sac_has(&e, "\"validSince\":\"0\"") == (strict || i == 0U));
    }
    /* An administrator's update of something else, or a session's own `validSince`, reports nothing in the emulator
     * profile. */
    CHECK(sac_req(&e, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp", "key=k", NULL,
                  "{\"returnSecureToken\":true}") == 200U);
    const char *other = sa2_member(&e, "localId");
    CHECK(other != NULL);
    snprintf(req, sizeof(req), "{\"localId\":\"%s\",\"displayName\":\"Ann\"}", other);
    CHECK(sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:update", req) == 200U);
    snprintf(req, sizeof(req), "{\"localId\":[\"%s\"]}", other);
    CHECK(sac_owner_post(&e, kLookup, req) == 200U);
    CHECK(sac_has(&e, "\"displayName\":\"Ann\"") && !sac_has(&e, "\"validSince\":"));
    /* An Admin lookup naming nothing is refused as lacking a token, one matching nothing has no `users`
     * (`lookup` 11107-11153). */
    static const char *const kNothing[] = {"{}", "{\"localId\":[],\"email\":[]}", "{\"federatedUserId\":[]}"};
    for (size_t i = 0U; i < sizeof(kNothing) / sizeof(kNothing[0]); i++) {
      uint16_t st = sac_owner_post(&e, kLookup, kNothing[i]);
      CHECK(st == 400U && sac_has(&e, "\"MISSING_ID_TOKEN\""));
    }
    CHECK(sac_owner_post(&e, kLookup, "{\"localId\":[\"nobody\"],\"email\":[\"none@example.com\"]}") == 200U);
    CHECK(sac_body_is(&e, "{\"kind\":\"identitytoolkit#GetAccountInfoResponse\"}"));
    /* An identifier is enough even when it matches nothing. */
    CHECK(sac_owner_post(&e, kLookup, "{\"initialEmail\":[\"x@example.com\"]}") == 200U);
    /* Both profiles store the lowercase address. Admin creation alone echoes the request spelling. */
    const char *want_case = "\"email\":\"mixed.case@example.com\"";
    CHECK(sac_req(&e, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp", "key=k", NULL,
                  "{\"email\":\"Mixed.Case@Example.COM\",\"password\":\"secret-1\",\"returnSecureToken\":true}") == 200U);
    CHECK(sac_has(&e, want_case));
    CHECK(sac_req(&e, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signInWithPassword", "key=k", NULL,
                  "{\"email\":\"MIXED.case@example.com\",\"password\":\"secret-1\",\"returnSecureToken\":true}") == 200U);
    CHECK(sac_has(&e, want_case));
    CHECK(sac_owner_post(&e, kLookup, "{\"email\":[\"mixed.CASE@example.com\"]}") == 200U);
    CHECK(sac_has(&e, want_case));
    CHECK(sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts",
                         "{\"localId\":\"admin-case\",\"email\":\"Admin.Case@Example.com\"}") == 200U);
    CHECK(sac_has(&e, "\"email\":\"Admin.Case@Example.com\""));
    CHECK(sac_owner_post(&e, kLookup, "{\"localId\":[\"admin-case\"]}") == 200U);
    CHECK(sac_has(&e, "\"email\":\"admin.case@example.com\""));
    /* The same address in another case is still the same account. */
    CHECK(sac_req(&e, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp", "key=k", NULL,
                  "{\"email\":\"mixed.case@EXAMPLE.com\",\"password\":\"secret-1\"}") == 400U);
    CHECK(sac_has(&e, "EMAIL_EXISTS"));
    sac_close(&e);
  }
}

/* --- The project's password policy --- */

static const char kSa2PolicyPatch[] =
    "{\"passwordPolicyConfig\":{\"passwordPolicyEnforcementState\":\"ENFORCE\",\"forceUpgradeOnSignin\":%s,"
    "\"passwordPolicyVersions\":[{\"customStrengthOptions\":{\"minPasswordLength\":8,\"maxPasswordLength\":12,"
    "\"containsUppercaseCharacter\":true,\"containsLowercaseCharacter\":true,\"containsNumericCharacter\":true,"
    "\"containsNonAlphanumericCharacter\":true}}]}}";

static void sa2_set_policy(sac_env_t *e, bool force_upgrade) {
  char body[512];
  snprintf(body, sizeof(body), kSa2PolicyPatch, force_upgrade ? "true" : "false");
  CHECK(sac_owner(e, "PATCH", "/identitytoolkit.googleapis.com/admin/v2/projects/p1/config",
                  "updateMask=passwordPolicyConfig", body) == 200U);
}

/* `validate_password_for` (store.rs 4952-4980) with `password_requirements_message` (identity_toolkit.rs 1183-1222):
 * an enforced policy refuses a sign-up, an administrator's creation and a change (client or administrator) whose
 * password misses any requirement, every unmet one listed in the policy's order; a password under 6 units stays
 * WEAK_PASSWORD. A sign-in is refused only when the policy forces an upgrade, after the password was found right.
 * Nothing is stored by a refusal. Applies across emulator, strict, and exact profiles. */
static FEMU_TEST_NOINLINE void test_strict_auth_2_password_policy(void) {
  static const char kMsg[] = "PASSWORD_DOES_NOT_MEET_REQUIREMENTS : Missing password requirements: [";
  static const char kSignUp[] = "/identitytoolkit.googleapis.com/v1/accounts:signUp";
  static const char kSignIn[] = "/identitytoolkit.googleapis.com/v1/accounts:signInWithPassword";
  for (int p = SAC_EMULATOR; p <= SAC_EXACT; p++) {
    sac_env_t e;
    sac_open(&e, (sac_profile_t)p);
    /* Before a policy: a weak password is accepted. */
    CHECK(sac_req(&e, "POST", kSignUp, "key=k", NULL, "{\"email\":\"before@example.com\",\"password\":\"weakpw\"}") == 200U);
    sa2_set_policy(&e, false);
    uint16_t st = sac_req(&e, "POST", kSignUp, "key=k", NULL, "{\"email\":\"weak@example.com\",\"password\":\"weakpw\"}");
    char want[512];
    snprintf(want, sizeof(want),
             "%sPassword must contain at least 8 characters, Password must contain an upper case character, Password "
             "must contain a numeric character, Password must contain a non-alphanumeric character]",
             kMsg);
    CHECK(st == 400U && sac_has(&e, want));
    CHECK(sac_req(&e, "POST", kSignUp, "key=k", NULL,
                  "{\"email\":\"long@example.com\",\"password\":\"Aa1!Aa1!Aa1!x\"}") == 400U);
    snprintf(want, sizeof(want), "%sPassword may contain at most 12 characters]", kMsg);
    CHECK(sac_has(&e, want));
    CHECK(sac_req(&e, "POST", kSignUp, "key=k", NULL, "{\"email\":\"up@example.com\",\"password\":\"AAAA1!AA\"}") == 400U);
    snprintf(want, sizeof(want), "%sPassword must contain a lower case character]", kMsg);
    CHECK(sac_has(&e, want));
    /* `+` and `=` are not among the non-alphanumeric characters. */
    CHECK(sac_req(&e, "POST", kSignUp, "key=k", NULL, "{\"email\":\"pl@example.com\",\"password\":\"Aa1+Aa1=\"}") == 400U);
    snprintf(want, sizeof(want), "%sPassword must contain a non-alphanumeric character]", kMsg);
    CHECK(sac_has(&e, want));
    /* Under 6 units: the hard minimum's refusal. */
    CHECK(sac_req(&e, "POST", kSignUp, "key=k", NULL, "{\"email\":\"tiny@example.com\",\"password\":\"Aa1!\"}") == 400U);
    CHECK(sac_has(&e, "WEAK_PASSWORD"));
    /* The administrator's creation and an account's change. */
    CHECK(sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts",
                         "{\"localId\":\"aw\",\"email\":\"aw@example.com\",\"password\":\"weakpass\"}") == 400U);
    CHECK(sac_has(&e, kMsg));
    CHECK(sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:lookup",
                         "{\"localId\":[\"aw\"]}") == 200U);
    CHECK(!sac_has(&e, "\"users\""));
    /* A password meeting every requirement. */
    CHECK(sac_req(&e, "POST", kSignUp, "key=k", NULL,
                  "{\"email\":\"strong@example.com\",\"password\":\"Strong1!x\",\"returnSecureToken\":true}") == 200U);
    const char *id_token = sa2_member(&e, "idToken");
    const char *strong_uid = sa2_member(&e, "localId");
    CHECK(id_token != NULL && strong_uid != NULL);
    char body[4096];
    snprintf(body, sizeof(body), "{\"localId\":\"%s\",\"password\":\"weakweak\"}", strong_uid);
    st = sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:update", body);
    CHECK(st == 400U && sac_has(&e, kMsg));
    snprintf(body, sizeof(body), "{\"idToken\":\"%s\",\"password\":\"weakweak\"}", id_token);
    st = sac_req(&e, "POST", "/identitytoolkit.googleapis.com/v1/accounts:update", "key=k", NULL, body);
    CHECK(st == 400U && sac_has(&e, kMsg));
    /* A weak password set before the policy still signs in, until the policy forces an upgrade. */
    CHECK(sac_req(&e, "POST", kSignIn, "key=k", NULL, "{\"email\":\"before@example.com\",\"password\":\"weakpw\"}") == 200U);
    sa2_set_policy(&e, true);
    st = sac_req(&e, "POST", kSignIn, "key=k", NULL, "{\"email\":\"before@example.com\",\"password\":\"weakpw\"}");
    CHECK(st == 400U && sac_has(&e, kMsg));
    /* The wrong password is still the wrong password. */
    CHECK(sac_req(&e, "POST", kSignIn, "key=k", NULL, "{\"email\":\"before@example.com\",\"password\":\"other\"}") == 400U);
    CHECK(!sac_has(&e, kMsg));
    /* The refused change left the strong password in place. */
    CHECK(sac_req(&e, "POST", kSignIn, "key=k", NULL,
                  "{\"email\":\"strong@example.com\",\"password\":\"Strong1!x\"}") == 200U);
    sac_close(&e);
  }
}

/* --- The caller's identity over the PICT table (apikey.pict: profile x declared keys x key x credential x route) --- */

typedef enum { SA2_KEY_ABSENT, SA2_KEY_DECLARED, SA2_KEY_UNDECLARED, SA2_KEY_EMPTY, SA2_KEY_DUPLICATED } sa2_key_t;
typedef enum { SA2_ROUTE_ITK_END_USER, SA2_ROUTE_SECURETOKEN, SA2_ROUTE_ITK_ADMIN, SA2_ROUTE_ITK_V2_END_USER } sa2_route_t;

typedef struct {
  sac_profile_t profile;
  bool declared;
  sa2_key_t key;
  bool bearer;
  sa2_route_t route;
} sa2_key_row_t;

/* Generated from apikey.pict (pict /e:apikey.seed.tsv; pict-check: every required case present). */
static const sa2_key_row_t kSa2KeyRows[] = {
    {SAC_EMULATOR, false, SA2_KEY_ABSENT, false, SA2_ROUTE_ITK_END_USER},
    {SAC_STRICT, false, SA2_KEY_ABSENT, false, SA2_ROUTE_ITK_END_USER},
    {SAC_STRICT, false, SA2_KEY_ABSENT, false, SA2_ROUTE_SECURETOKEN},
    {SAC_STRICT, false, SA2_KEY_ABSENT, true, SA2_ROUTE_ITK_END_USER},
    {SAC_STRICT, true, SA2_KEY_UNDECLARED, false, SA2_ROUTE_ITK_END_USER},
    {SAC_STRICT, true, SA2_KEY_UNDECLARED, false, SA2_ROUTE_SECURETOKEN},
    {SAC_EXACT, true, SA2_KEY_UNDECLARED, true, SA2_ROUTE_ITK_ADMIN},
    {SAC_EXACT, true, SA2_KEY_DECLARED, false, SA2_ROUTE_ITK_END_USER},
    {SAC_EXACT, false, SA2_KEY_EMPTY, true, SA2_ROUTE_ITK_END_USER},
    {SAC_EMULATOR, true, SA2_KEY_EMPTY, false, SA2_ROUTE_ITK_V2_END_USER},
    {SAC_EMULATOR, false, SA2_KEY_ABSENT, false, SA2_ROUTE_ITK_ADMIN},
    {SAC_EMULATOR, true, SA2_KEY_DUPLICATED, true, SA2_ROUTE_ITK_END_USER},
    {SAC_EXACT, true, SA2_KEY_EMPTY, true, SA2_ROUTE_SECURETOKEN},
    {SAC_STRICT, false, SA2_KEY_UNDECLARED, true, SA2_ROUTE_ITK_V2_END_USER},
    {SAC_EMULATOR, false, SA2_KEY_DECLARED, true, SA2_ROUTE_SECURETOKEN},
    {SAC_STRICT, false, SA2_KEY_EMPTY, false, SA2_ROUTE_ITK_ADMIN},
    {SAC_STRICT, false, SA2_KEY_DECLARED, false, SA2_ROUTE_ITK_ADMIN},
    {SAC_EXACT, false, SA2_KEY_DUPLICATED, false, SA2_ROUTE_ITK_ADMIN},
    {SAC_EXACT, true, SA2_KEY_DECLARED, true, SA2_ROUTE_ITK_V2_END_USER},
    {SAC_EMULATOR, true, SA2_KEY_UNDECLARED, true, SA2_ROUTE_ITK_ADMIN},
    {SAC_STRICT, true, SA2_KEY_DUPLICATED, true, SA2_ROUTE_SECURETOKEN},
    {SAC_EXACT, true, SA2_KEY_ABSENT, false, SA2_ROUTE_ITK_V2_END_USER},
    {SAC_EMULATOR, true, SA2_KEY_DUPLICATED, false, SA2_ROUTE_ITK_V2_END_USER},
};

/* Every row against the reference's order (`handle` 4370-4388): a strict end-user route with neither key nor
 * credential is unregistered (403), then a key the configuration did not declare is invalid (400). An empty or
 * repeated `key` names no key (`query_selectors_reading`). Anything else passes the check (whatever the route then
 * answers). */
static FEMU_TEST_NOINLINE void test_strict_auth_2_api_key_pict(void) {
  static const char *const kQuery[] = {"", "key=fake-api-key", "key=wrong-key", "key=", "key=fake-api-key&key=wrong-key"};
  for (size_t i = 0U; i < sizeof(kSa2KeyRows) / sizeof(kSa2KeyRows[0]); i++) {
    const sa2_key_row_t *r = &kSa2KeyRows[i];
    sac_env_t e;
    sac_open(&e, r->profile);
    if (r->declared) {
      e.svc.profile.auth_api_keys = kSa2ApiKeys;
      e.svc.profile.auth_api_key_count = 2U;
    }
    const char *auth = r->bearer ? "Bearer owner" : NULL;
    uint16_t st = 0U;
    switch (r->route) {
      case SA2_ROUTE_ITK_END_USER:
        st = sac_req(&e, "POST", "/identitytoolkit.googleapis.com/v1/accounts:lookup", kQuery[r->key], auth, "{}");
        break;
      case SA2_ROUTE_SECURETOKEN:
        st = sac_req(&e, "POST", "/securetoken.googleapis.com/v1/token", kQuery[r->key], auth,
                     "{\"grant_type\":\"refresh_token\",\"refresh_token\":\"x\"}");
        break;
      case SA2_ROUTE_ITK_ADMIN:
        st = sac_req(&e, "POST", "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:lookup", kQuery[r->key], auth,
                     "{\"localId\":[\"x\"]}");
        break;
      case SA2_ROUTE_ITK_V2_END_USER:
        st = sac_req(&e, "GET", "/identitytoolkit.googleapis.com/v2/passwordPolicy", kQuery[r->key], auth, "");
        break;
    }
    bool strict = r->profile != SAC_EMULATOR;
    bool has_key = r->key == SA2_KEY_DECLARED || r->key == SA2_KEY_UNDECLARED;
    bool end_user = r->route != SA2_ROUTE_ITK_ADMIN;
    bool unregistered = strict && !has_key && !r->bearer && end_user;
    bool invalid = !unregistered && r->declared && r->key == SA2_KEY_UNDECLARED;
    if (unregistered) {
      CHECK(st == 403U && sac_has(&e, "unregistered callers"));
      CHECK(sac_has(&e, "\"errors\"") == (r->route != SA2_ROUTE_SECURETOKEN));
    } else if (invalid) {
      CHECK(st == 400U && sac_has(&e, "API_KEY_INVALID"));
      CHECK(sac_has(&e, "\"reason\":\"badRequest\"") == (r->route != SA2_ROUTE_SECURETOKEN));
    } else {
      CHECK(!sac_has(&e, "API_KEY_INVALID"));
      if (end_user) CHECK(!sac_has(&e, "unregistered callers"));
    }
    sac_close(&e);
  }
}

/* --- A Blocking function's failure --- */

typedef struct {
  uint16_t http;
  const char *status;
  const char *message;
} sa2_blocking_failure_t;

static bool sa2_blocking_refuse(void *ctx,
                                uint8_t blocking_kind,
                                femu_slice_t user_record_json,
                                femu_slice_t event_context_json,
                                uint16_t *out_http_status,
                                char *out_err_status,
                                size_t err_status_cap,
                                char *out_err_msg,
                                size_t err_msg_cap,
                                char *out_overrides_json,
                                size_t overrides_cap) {
  (void)blocking_kind;
  (void)user_record_json;
  (void)event_context_json;
  (void)out_overrides_json;
  (void)overrides_cap;
  const sa2_blocking_failure_t *f = (const sa2_blocking_failure_t *)ctx;
  *out_http_status = f->http;
  snprintf(out_err_status, err_status_cap, "%s", f->status);
  snprintf(out_err_msg, err_msg_cap, "%s", f->message);
  return false;
}

/* `BlockingFunctionFailure::response` (identity_toolkit.rs 300-375) under strict: the seven-second deadline is a 400
 * naming it, the function's own timeout (504) and any 429 or 5xx are an opaque 503 (`Error code: 47`,
 * `backendError`), any other refusal a 400 embedding the function's error body. The refused sign-up creates
 * nothing. The emulator profile keeps the official emulator's wording. */
static FEMU_TEST_NOINLINE void test_strict_auth_2_blocking_failure(void) {
  static const char kMasked[] =
      "{\"error\":{\"code\":503,\"message\":\"Error code: 47\",\"errors\":[{\"message\":\"Error code: 47\",\"domain\":"
      "\"global\",\"reason\":\"backendError\"}]}}";
  static const sa2_blocking_failure_t kCases[] = {
      {400U, "DEADLINE_EXCEEDED", "Cloud function deadline exceeded."},
      {504U, "DEADLINE_EXCEEDED", "Function timeout exceeded."},
      {429U, "RESOURCE_EXHAUSTED", "slow down"},
      {500U, "INTERNAL", "boom"},
      {403U, "PERMISSION_DENIED", "Not \"allowed\""},
      {400U, "DEADLINE_EXCEEDED", "The function's own deadline error"},
  };
  for (int p = SAC_EMULATOR; p <= SAC_STRICT; p++) {
    for (size_t c = 0U; c < sizeof(kCases) / sizeof(kCases[0]); c++) {
      sac_env_t e;
      sac_open(&e, (sac_profile_t)p);
      e.svc.trigger_ctx = (void *)&kCases[c];
      e.svc.on_auth_blocking = sa2_blocking_refuse;
      uint16_t st = sac_req(&e, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp", "key=k", NULL,
                            "{\"email\":\"b@example.com\",\"password\":\"secret-1\"}");
      if (p == SAC_EMULATOR) {
        CHECK(st >= 400U && sac_has(&e, "HTTPCloudFunction returned an error"));
      } else if (c == 0U) {
        CHECK(st == 400U && sac_has(&e, "\"message\":\"BLOCKING_FUNCTION_ERROR_RESPONSE : Cloud function deadline exceeded.\""));
      } else if (c <= 3U) {
        CHECK(st == 503U && sac_body_is(&e, kMasked));
      } else if (c == 4U) {
        CHECK(st == 400U);
        CHECK(sac_has(&e, "BLOCKING_FUNCTION_ERROR_RESPONSE : HTTP Cloud Function returned an error: "
                          "{\\\"error\\\":{\\\"message\\\":\\\"Not \\\\\\\"allowed\\\\\\\"\\\",\\\"status\\\":"
                          "\\\"PERMISSION_DENIED\\\"}}"));
      } else {
        /* A function's own 400 is its refusal, not the deadline. */
        CHECK(st == 400U && sac_has(&e, "HTTP Cloud Function returned an error") && !sac_has(&e, "\"message\":\"BLOCKING_FUNCTION_ERROR_RESPONSE : Cloud function deadline exceeded.\""));
      }
      e.svc.on_auth_blocking = NULL;
      CHECK(sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:lookup",
                           "{\"email\":[\"b@example.com\"]}") == 200U);
      CHECK(!sac_has(&e, "b@example.com"));
      sac_close(&e);
    }
  }
}

/* --- Boundaries the mutation run asked for --- */

/* The policy's character classes at their edges (`violations`: ASCII `a`-`z`, `A`-`Z`, `0`-`9`), its lengths at
 * the configured minimum and maximum, the hard minimum of 6, and UTF-16 units (a 4-byte sequence is 2 units, a
 * 3-byte one 1). */
static FEMU_TEST_NOINLINE void test_strict_auth_2_policy_edges(void) {
  static const struct {
    const char *password;
    const char *refusal; /* NULL: accepted */
  } kCases[] = {
      {"Aa1!Aa1!", NULL},
      {"Aa1!Aa1!Aa1!", NULL},
      {"AAA1!AAa", NULL},
      {"AAA1!AAz", NULL},
      {"AAA1!AA`", "Password must contain a lower case character"},
      {"AAA1!AA{", "Password must contain a lower case character"},
      {"aaa1!aaA", NULL},
      {"aaa1!aaZ", NULL},
      {"aaa1!aa@", "Password must contain an upper case character"},
      {"aaa1!aa[", "Password must contain an upper case character"},
      {"aaA0!aaa", NULL},
      {"aaA9!aaa", NULL},
      {"aaA/!aaa", "Password must contain a numeric character"},
      {"aaA:!aaa", "Password must contain a numeric character"},
      {"Aa1!x", "WEAK_PASSWORD"},
      {"Aa1!xy", "Password must contain at least 8 characters"},
      {"Aa1!Aa1!Aa1!x", "Password may contain at most 12 characters"},
      {"Aa1!\xF0\x9F\x98\x80\xF0\x9F\x98\x80\xF0\x9F\x98\x80\xF0\x9F\x98\x80", NULL},
      {"Aa1!\xF0\x9F\x98\x80\xF0\x9F\x98\x80\xF0\x9F\x98\x80\xF0\x9F\x98\x80\xF0\x9F\x98\x80",
       "Password may contain at most 12 characters"},
      {"Aa1!\xEF\xBC\x81\xEF\xBC\x81\xEF\xBC\x81\xEF\xBC\x81\xEF\xBC\x81\xEF\xBC\x81\xEF\xBC\x81\xEF\xBC\x81", NULL},
  };
  sac_env_t e;
  sac_open(&e, SAC_STRICT);
  sa2_set_policy(&e, false);
  for (size_t i = 0U; i < sizeof(kCases) / sizeof(kCases[0]); i++) {
    char body[256];
    snprintf(body, sizeof(body), "{\"email\":\"edge%zu@example.com\",\"password\":\"%s\"}", i, kCases[i].password);
    uint16_t st = sac_req(&e, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp", "key=k", NULL, body);
    if (kCases[i].refusal == NULL) {
      CHECK(st == 200U);
    } else {
      CHECK(st == 400U && sac_has(&e, kCases[i].refusal));
    }
  }
  sac_close(&e);
}

/* Malformed session tokens under session-rsa (`decode_token`: exactly three segments), the key's 16-digit kid, and
 * signed custom tokens: a key without `kid` is tried for any token, a trusted signer anywhere in the list, the App
 * Engine default service account, and segment counts. */
static FEMU_TEST_NOINLINE void test_strict_auth_2_token_shapes(void) {
  sac_env_t e;
  sac_open(&e, SAC_STRICT);
  e.svc.profile.id_token_signing_session_rsa = true;
  CHECK(sac_req(&e, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp", "key=k", NULL,
                "{\"returnSecureToken\":true}") == 200U);
  CHECK(strlen(e.svc.auth_session_kid) == 16U);
  const char *good = sa2_member(&e, "idToken");
  CHECK(good != NULL);
  static const char *const kBad[] = {"abc", "abc.def", "a.b.c.d", ".", ".."};
  for (size_t i = 0U; i < sizeof(kBad) / sizeof(kBad[0]); i++) {
    CHECK(sac_req(&e, "POST", "/identitytoolkit.googleapis.com/v1/accounts:lookup", "key=k", NULL,
                  sa2_body1(&e.arena, "idToken", kBad[i])) == 400U);
    CHECK(sac_has(&e, "INVALID_ID_TOKEN"));
  }
  CHECK(sac_req(&e, "POST", "/identitytoolkit.googleapis.com/v1/accounts:lookup", "key=k", NULL,
                sa2_body1(&e.arena, "idToken", good)) == 200U);
  sac_close(&e);

  static const char kAppspot[] = "p1@appspot.gserviceaccount.com";
  for (int variant = 0; variant < 3; variant++) {
    sac_open(&e, SAC_STRICT);
    const int64_t t0 = 1700004000LL;
    sa2_at(&e, t0, 0U);
    memset(g_sa2_signers, 0, sizeof(g_sa2_signers));
    /* An untrusted-for-this-token signer first, the token's own second, without a kid. */
    g_sa2_signers[0].service_account = femu_slice_from_cstr(kSa2OtherSigner);
    g_sa2_signers[0].n_be = sa2_modulus(&kSa2TestSigner);
    g_sa2_signers[0].e_be = femu_slice_from_bytes((const uint8_t *)"\x01\x00\x01", 3U);
    g_sa2_signers[1].service_account = femu_slice_from_cstr(variant == 1 ? kAppspot : kSa2OwnSigner);
    g_sa2_signers[1].n_be = sa2_modulus(&kSa2TestSigner);
    g_sa2_signers[1].e_be = femu_slice_from_bytes((const uint8_t *)"\x01\x00\x01", 3U);
    e.svc.profile.auth_custom_token_signers = g_sa2_signers;
    e.svc.profile.auth_custom_token_signer_count = 2U;
    const char *issuer = variant == 1 ? kAppspot : kSa2OwnSigner;
    const char *token = sa2_make_jwt(&e.arena, variant == 2 ? "{\"alg\":\"RS256\",\"typ\":\"JWT\"}" : kSa2Rs256,
                                     sa2_ct_claims(&e, issuer, "\"shape-1\"", t0 - 10, 3600, ""), &kSa2TestSigner);
    CHECK(sa2_custom_sign_in(&e, token) == 200U);
    /* Require signatures even outside productionExact. */
    e.svc.profile.auth_allow_unsigned_custom_tokens = false;
    const char *unsigned_token = sa2_make_jwt(&e.arena, kSa2Rs256, sa2_ct_claims(&e, issuer, "\"shape-2\"", t0 - 10, 3600, ""), NULL);
    uint64_t before = e.svc.strict_divergences.auth_unsigned_custom_token;
    CHECK(sa2_refused_with(&e, sa2_custom_sign_in(&e, unsigned_token), "INVALID_CUSTOM_TOKEN : Missing signature."));
    CHECK(e.svc.strict_divergences.auth_unsigned_custom_token == before + 1U);
    static const char *const kShapes[] = {"abc", "abc.def", "a.b.c.d"};
    for (size_t i = 0U; i < sizeof(kShapes) / sizeof(kShapes[0]); i++) {
      CHECK(sa2_refused_with(&e, sa2_custom_sign_in(&e, kShapes[i]),
                             "INVALID_CUSTOM_TOKEN : Invalid assertion format. 3 dot separated segments required."));
    }
    sac_close(&e);
  }
}

/* The policy's minimum one unit short, its WEAK_PASSWORD below 6 for the administrator (who may otherwise set a short
 * password), and a one-character `kid` on a trusted key. */
static FEMU_TEST_NOINLINE void test_strict_auth_2_mutation_edges(void) {
  sac_env_t e;
  sac_open(&e, SAC_STRICT);
  CHECK(sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts",
                       "{\"localId\":\"short-pw\",\"email\":\"short@example.com\",\"password\":\"Aa1!Aa1!\"}") == 200U);
  sa2_set_policy(&e, false);
  CHECK(sac_req(&e, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp", "key=k", NULL,
                "{\"email\":\"seven@example.com\",\"password\":\"Aa1!Aa1\"}") == 400U);
  CHECK(sac_has(&e, "Password must contain at least 8 characters"));
  CHECK(sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:update",
                       "{\"localId\":\"short-pw\",\"password\":\"Aa1!x\"}") == 400U);
  CHECK(sac_has(&e, "WEAK_PASSWORD") && !sac_has(&e, "PASSWORD_DOES_NOT_MEET_REQUIREMENTS"));
  CHECK(sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:update",
                       "{\"localId\":\"short-pw\",\"password\":\"Aa1!xy\"}") == 400U);
  CHECK(sac_has(&e, "Password must contain at least 8 characters"));
  sac_close(&e);

  sac_open(&e, SAC_STRICT);
  const int64_t t0 = 1700004000LL;
  sa2_at(&e, t0, 0U);
  memset(g_sa2_signers, 0, sizeof(g_sa2_signers));
  g_sa2_signers[0].service_account = femu_slice_from_cstr(kSa2OwnSigner);
  g_sa2_signers[0].kid = femu_slice_from_cstr("k");
  g_sa2_signers[0].n_be = sa2_modulus(&kSa2TestSigner);
  g_sa2_signers[0].e_be = femu_slice_from_bytes((const uint8_t *)"\x01\x00\x01", 3U);
  e.svc.profile.auth_custom_token_signers = g_sa2_signers;
  e.svc.profile.auth_custom_token_signer_count = 1U;
  const char *claims = sa2_ct_claims(&e, kSa2OwnSigner, "\"kid-1\"", t0 - 10, 3600, "");
  CHECK(sa2_custom_sign_in(&e, sa2_make_jwt(&e.arena, "{\"alg\":\"RS256\",\"kid\":\"k\"}", claims, &kSa2TestSigner)) ==
        200U);
  CHECK(sa2_refused_with(&e, sa2_custom_sign_in(&e, sa2_make_jwt(&e.arena, "{\"alg\":\"RS256\",\"kid\":\"z\"}", claims,
                                                                    &kSa2TestSigner)),
                         "INVALID_CUSTOM_TOKEN"));
  sac_close(&e);
}

/* A signer document for `account` with one key of modulus `n` (`n_len` bytes) and exponent text `e64`. */
static const char *sa2_signer_doc(femu_arena_t *arena, const char *account, const uint8_t *n, size_t n_len, const char *e64) {
  femu_slice_t n64;
  CHECK(femu_base64url_encode(femu_slice_from_bytes(n, n_len), arena, &n64) == FEMU_CRYPTO_OK);
  size_t cap = n64.len + strlen(account) + 256U;
  char *out = (char *)femu_arena_alloc(arena, cap);
  CHECK(out != NULL);
  int w = snprintf(out, cap,
                   "{\"schemaVersion\":1,\"auth\":{\"customTokenSigners\":{\"%s\":{\"keys\":[{\"kty\":\"RSA\",\"n\":\"%.*s\","
                   "\"e\":\"%s\"}]}}}}",
                   account, (int)n64.len, (const char *)n64.ptr, e64);
  CHECK(w > 0 && (size_t)w < cap);
  return out;
}

/* The configuration's character classes at their edges (project IDs `[a-z0-9-]`, numbers `[0-9]`, API keys
 * `[A-Za-z0-9._-]`), a one-character key, and the signer key's limits: a modulus of exactly 2048 bits (a leading
 * 0x80 byte) or one bit short (0x7F, or 255 bytes), the exponent 3 (valid, but not supported here), an exponent of
 * only zero bytes, and a 119-character address named in a refusal whole. */
static FEMU_TEST_NOINLINE void test_strict_auth_2_config_edges(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 1U << 20));
  char err[512];
  femu_config_t cfg;
  static const char *const kAccepted[] = {
      "{\"schemaVersion\":1,\"daemon\":{\"authProjectNumbers\":{\"az09-\":\"190\"}}}",
      "{\"schemaVersion\":1,\"auth\":{\"apiKeys\":[\"azAZ09._-\",\"k\"]}}",
  };
  for (size_t i = 0U; i < sizeof(kAccepted) / sizeof(kAccepted[0]); i++) {
    CHECK(sa2_parse(kAccepted[i], &cfg, err, sizeof(err), NULL));
    femu_config_destroy(&cfg);
  }
  CHECK(sa2_parse(kAccepted[0], &cfg, err, sizeof(err), NULL) && cfg.profile.auth_project_number_count == 1U &&
        cfg.profile.auth_project_numbers[0].number == 190ULL);
  femu_config_destroy(&cfg);
  static const char *const kBadProject[] = {"a`", "a{", "a/", "a:"};
  for (size_t i = 0U; i < sizeof(kBadProject) / sizeof(kBadProject[0]); i++) {
    char doc[128];
    snprintf(doc, sizeof(doc), "{\"schemaVersion\":1,\"daemon\":{\"authProjectNumbers\":{\"%s\":\"1\"}}}", kBadProject[i]);
    CHECK(!sa2_parse(doc, &cfg, err, sizeof(err), NULL) && strstr(err, "invalid Auth project ID") != NULL);
  }
  static const char *const kBadNumber[] = {"1/", "1:"};
  for (size_t i = 0U; i < sizeof(kBadNumber) / sizeof(kBadNumber[0]); i++) {
    char doc[128];
    snprintf(doc, sizeof(doc), "{\"schemaVersion\":1,\"daemon\":{\"authProjectNumbers\":{\"p\":\"%s\"}}}", kBadNumber[i]);
    CHECK(!sa2_parse(doc, &cfg, err, sizeof(err), NULL) && strstr(err, "positive decimal string") != NULL);
  }
  static const char *const kBadKey[] = {"a`", "a{", "a@", "a[", "a/", "a:"};
  for (size_t i = 0U; i < sizeof(kBadKey) / sizeof(kBadKey[0]); i++) {
    char doc[128];
    snprintf(doc, sizeof(doc), "{\"schemaVersion\":1,\"auth\":{\"apiKeys\":[\"%s\"]}}", kBadKey[i]);
    CHECK(!sa2_parse(doc, &cfg, err, sizeof(err), NULL) && strstr(err, "auth.apiKeys entries") != NULL);
  }

  static const char kAccount[] = "s@p.iam.gserviceaccount.com";
  uint8_t n[256];
  memset(n, 0, sizeof(n));
  n[0] = 0x80U;
  n[255] = 0x01U;
  CHECK(sa2_parse(sa2_signer_doc(&arena, kAccount, n, 256U, "AQAB"), &cfg, err, sizeof(err), NULL));
  femu_config_destroy(&cfg);
  n[0] = 0x7FU;
  CHECK(!sa2_parse(sa2_signer_doc(&arena, kAccount, n, 256U, "AQAB"), &cfg, err, sizeof(err), NULL) &&
        strstr(err, "at least 2048 bits") != NULL);
  n[0] = 0xFFU;
  n[1] = 0xFFU;
  CHECK(!sa2_parse(sa2_signer_doc(&arena, kAccount, n + 1, 255U, "AQAB"), &cfg, err, sizeof(err), NULL) &&
        strstr(err, "at least 2048 bits") != NULL);
  CHECK(sa2_parse(sa2_signer_doc(&arena, kAccount, n, 256U, "Aw"), &cfg, err, sizeof(err), NULL));
  CHECK(femu_slice_eq(cfg.profile.auth_custom_token_signers[0].e_be, femu_slice_from_cstr("\x03")));
  femu_config_destroy(&cfg);
  CHECK(!sa2_parse(sa2_signer_doc(&arena, kAccount, n, 256U, "AA"), &cfg, err, sizeof(err), NULL) &&
        strstr(err, "an RSA public key is not valid") != NULL);

  /* A 119-character address: `s` + 94 `x` + `@p.iam.gserviceaccount.com` (2 + 24). */
  char account[128];
  memset(account, 'x', sizeof(account));
  account[0] = 's';
  memcpy(account + 93, "@p.iam.gserviceaccount.com", 26U);
  account[119] = '\0';
  CHECK(strlen(account) == 119U);
  char doc[512], want[256];
  snprintf(doc, sizeof(doc), "{\"schemaVersion\":1,\"auth\":{\"customTokenSigners\":{\"%s\":{\"keys\":[]}}}}", account);
  snprintf(want, sizeof(want), "auth.customTokenSigners: %s: expected a JWK set", account);
  CHECK(!sa2_parse(doc, &cfg, err, sizeof(err), NULL) && strstr(err, want) != NULL);
  femu_arena_destroy(&arena);
}

/* An ID token's `name` and `picture` under strict (`canonical_json`): written from a one-character profile, and
 * taking the place of a developer claim of the same name only when the account has that value; a stored address
 * keeps its letters lowered at the alphabet's ends. */
static FEMU_TEST_NOINLINE void test_strict_auth_2_profile_claims(void) {
  sac_env_t e;
  sac_open(&e, SAC_STRICT);
  CHECK(sac_req(&e, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp", "key=k", NULL,
                "{\"email\":\"AZaz@example.com\",\"password\":\"secret-1\",\"returnSecureToken\":true}") == 200U);
  CHECK(sac_has(&e, "\"email\":\"azaz@example.com\""));
  const char *uid = sa2_member(&e, "localId");
  CHECK(uid != NULL);
  char body[512];
  snprintf(body, sizeof(body),
           "{\"localId\":\"%s\",\"customAttributes\":\"{\\\"name\\\":\\\"dev-name\\\",\\\"picture\\\":\\\"dev-pic\\\"}\"}", uid);
  CHECK(sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:update", body) == 200U);
  static const char kSignIn[] = "{\"email\":\"azaz@example.com\",\"password\":\"secret-1\",\"returnSecureToken\":true}";
  CHECK(sac_req(&e, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signInWithPassword", "key=k", NULL, kSignIn) ==
        200U);
  sa2_jwt_t t = sa2_jwt(&e.arena, sa2_member(&e, "idToken"));
  CHECK(strstr(t.claims, "\"name\":\"dev-name\"") != NULL && strstr(t.claims, "\"picture\":\"dev-pic\"") != NULL);
  snprintf(body, sizeof(body), "{\"localId\":\"%s\",\"displayName\":\"N\",\"photoUrl\":\"p\"}", uid);
  CHECK(sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:update", body) == 200U);
  CHECK(sac_req(&e, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signInWithPassword", "key=k", NULL, kSignIn) ==
        200U);
  t = sa2_jwt(&e.arena, sa2_member(&e, "idToken"));
  CHECK(strstr(t.claims, "\"name\":\"N\"") != NULL && strstr(t.claims, "\"picture\":\"p\"") != NULL);
  CHECK(strstr(t.claims, "dev-name") == NULL && strstr(t.claims, "dev-pic") == NULL);
  sac_close(&e);
}

/* A function's 499 is its own refusal, not a masked failure (only 429 and 5xx are). */
static FEMU_TEST_NOINLINE void test_strict_auth_2_blocking_499(void) {
  static const sa2_blocking_failure_t k499 = {499U, "CANCELLED", "gone"};
  sac_env_t e;
  sac_open(&e, SAC_STRICT);
  e.svc.trigger_ctx = (void *)&k499;
  e.svc.on_auth_blocking = sa2_blocking_refuse;
  CHECK(sac_req(&e, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp", "key=k", NULL,
                "{\"email\":\"c@example.com\",\"password\":\"secret-1\"}") == 400U);
  CHECK(sac_has(&e, "HTTP Cloud Function returned an error") && !sac_has(&e, "Error code: 47"));
  e.svc.on_auth_blocking = NULL;
  sac_close(&e);
}

/* One request with the given headers. */
static uint16_t sa2_req_headers(sac_env_t *e, const char *method, const char *path, const char *query,
                                const femu_http_header_t *h, size_t n, const char *body) {
  return m6_dispatch_req(&e->svc, &e->arena, e->c.now, method, path, query, h, n, femu_slice_from_cstr(body), e->c.xh,
                         &e->c.xhc, &e->c.body);
}

/* The caller's identity on the routes and headers the first tests left out: the v3 relying-party routes and the
 * second-factor enrollment routes are end-user routes; a header other than `Authorization` is no credential, and
 * the header's name is matched in any case. An anonymous account's upgrade meets the password policy too. */
static FEMU_TEST_NOINLINE void test_strict_auth_2_caller_routes(void) {
  sac_env_t e;
  sac_open(&e, SAC_STRICT);
  static const char *const kEndUser[] = {
      "/www.googleapis.com/identitytoolkit/v3/relyingparty/getAccountInfo",
      "/www.googleapis.com/identitytoolkit/v3/relyingparty/verifyPassword",
      "/identitytoolkit.googleapis.com/v2/accounts/mfaEnrollment:start",
      "/identitytoolkit.googleapis.com/v2/accounts/mfaSignIn:start",
  };
  for (size_t i = 0U; i < sizeof(kEndUser) / sizeof(kEndUser[0]); i++) {
    CHECK(sac_req(&e, "POST", kEndUser[i], "", NULL, "{}") == 403U && sac_has(&e, "unregistered callers"));
    /* (This build serves no v3 route: only the refusal is asked of them.) */
    if (i < 2U) continue;
    (void)sac_req(&e, "POST", kEndUser[i], "key=k", NULL, "{}");
    CHECK(!sac_has(&e, "unregistered callers"));
  }
  static const femu_http_header_t kOther[] = {{{(const uint8_t *)"X-Other", 7U}, {(const uint8_t *)"Bearer owner", 12U}}};
  CHECK(sa2_req_headers(&e, "POST", "/identitytoolkit.googleapis.com/v1/accounts:lookup", "", kOther, 1U, "{}") == 403U);
  CHECK(sac_has(&e, "unregistered callers"));
  static const femu_http_header_t kAuthz[] = {{{(const uint8_t *)"Authorizatiom", 13U}, {(const uint8_t *)"Bearer owner", 12U}}};
  CHECK(sa2_req_headers(&e, "POST", "/identitytoolkit.googleapis.com/v1/accounts:lookup", "", kAuthz, 1U, "{}") == 403U);
  static const femu_http_header_t kShort[] = {{{(const uint8_t *)"Authorizatio", 12U}, {(const uint8_t *)"Bearer owner", 12U}}};
  CHECK(sa2_req_headers(&e, "POST", "/identitytoolkit.googleapis.com/v1/accounts:lookup", "", kShort, 1U, "{}") == 403U);
  static const femu_http_header_t kUpper[] = {{{(const uint8_t *)"AUTHORIZATION", 13U}, {(const uint8_t *)"Bearer owner", 12U}}};
  /* On an end-user route the header's name in capitals is still a credential (no unregistered refusal). */
  (void)sa2_req_headers(&e, "POST", "/identitytoolkit.googleapis.com/v1/accounts:lookup", "", kUpper, 1U, "{}");
  CHECK(!sac_has(&e, "unregistered callers"));
  CHECK(sa2_req_headers(&e, "POST", "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:lookup", "", kUpper, 1U,
                        "{\"localId\":[\"x\"]}") == 200U);
  static const femu_http_header_t kLower[] = {{{(const uint8_t *)"authorization", 13U}, {(const uint8_t *)"Bearer owner", 12U}}};
  CHECK(sa2_req_headers(&e, "POST", "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:lookup", "", kLower, 1U,
                        "{\"localId\":[\"x\"]}") == 200U);

  /* An anonymous account's upgrade with a password the policy refuses. */
  CHECK(sac_req(&e, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp", "key=k", NULL,
                "{\"returnSecureToken\":true}") == 200U);
  const char *anon = sa2_member(&e, "idToken");
  CHECK(anon != NULL);
  sa2_set_policy(&e, false);
  char body[4096];
  snprintf(body, sizeof(body), "{\"idToken\":\"%s\",\"email\":\"up@example.com\",\"password\":\"weakweak\"}", anon);
  CHECK(sac_req(&e, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp", "key=k", NULL, body) == 400U);
  CHECK(sac_has(&e, "PASSWORD_DOES_NOT_MEET_REQUIREMENTS"));
  snprintf(body, sizeof(body), "{\"idToken\":\"%s\",\"email\":\"up@example.com\",\"password\":\"Strong1!x\"}", anon);
  CHECK(sac_req(&e, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp", "key=k", NULL, body) == 200U);
  sac_close(&e);
}

/* The session signing key (`auth.idTokenSigning: session-rsa`) does not outlive the services: destroying them clears
 * every byte of the private key and marks it absent, so a later dump of the freed state holds no key material. */
static FEMU_TEST_NOINLINE void test_strict_auth_2_session_key_wiped(void) {
  sac_env_t e;
  sac_open(&e, SAC_STRICT);
  e.svc.profile.id_token_signing_session_rsa = true;
  CHECK(sac_req(&e, "POST", "/identitytoolkit.googleapis.com/v1/accounts:signUp", "key=k", NULL,
                "{\"returnSecureToken\":true}") == 200U);
  CHECK(e.svc.auth_session_key_ready);
  static const femu_rsa2048_key_t kZero;
  CHECK(memcmp(&e.svc.auth_session_key, &kZero, sizeof(kZero)) != 0);
  sac_close(&e);
  CHECK(!e.svc.auth_session_key_ready);
  CHECK(memcmp(&e.svc.auth_session_key, &kZero, sizeof(kZero)) == 0);
  CHECK(e.svc.auth_session_kid[0] == '\0');
}
