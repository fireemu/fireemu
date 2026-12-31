/* Compatibility regressions for Auth project configuration (Admin v2 config) under the strict and emulator profiles.
   test/test_main.c includes this file; each suite here is listed in FEMU_TEST_SUITES_STRICT_AUTH_CONFIG and in
   test/suites/62-strict-auth-config.suite, so the main table and the shared files need no edit to add one.

   The golden tables (test_strict_auth_config_golden.inc) are the reference implementation's own answers: the
   requests of test/strict_auth_config_probe/gen.py were sent to `fireemu exec` (the reference binary) under each
   profile, and gen_golden.py wrote each answer's status and the SHA-256 of its canonical form. */

#define FEMU_TEST_SUITES_STRICT_AUTH_CONFIG(X)  \
  X(test_strict_auth_config_golden_emulator)    \
  X(test_strict_auth_config_golden_strict)      \
  X(test_strict_auth_config_golden_exact)       \
  X(test_strict_auth_config_golden_pict)        \
  X(test_strict_auth_config_golden_edges)       \
  X(test_strict_auth_config_admin_only)         \
  X(test_strict_auth_config_hostile_input)      \
  X(test_strict_auth_config_sign_in_effects)    \
  X(test_strict_auth_config_client_permissions) \
  X(test_strict_auth_config_continue_url)       \
  X(test_strict_auth_config_mfa_seed)           \
  X(test_strict_auth_config_signin_and_domains)

typedef struct {
  const char *method;
  const char *path;
  const char *query;
  const char *body;
  bool owner;
  uint16_t status;
  const char *sha256_hex;
} sac_golden_t;

#include "test_strict_auth_config_golden.inc"
#include "test_strict_auth_config_pict.inc"

typedef enum { SAC_EMULATOR, SAC_STRICT, SAC_EXACT } sac_profile_t;

typedef struct {
  femu_arena_t arena;
  femu_cow_btree_t fs_store;
  femu_services_t svc;
  al_ctx_t c;
} sac_env_t;

static void sac_open(sac_env_t *e, sac_profile_t profile) {
  memset(e, 0, sizeof(*e));
  CHECK(femu_arena_init(&e->arena, 64U * 1024U * 1024U));
  femu_btree_init(&e->fs_store);
  CHECK(femu_services_init(&e->svc, &e->fs_store));
  if (profile != SAC_EMULATOR) {
    femu_profile_set(&e->svc.profile, FEMU_PROFILE_STRICT);
    femu_profile_set_production_exact(&e->svc.profile, profile == SAC_EXACT);
  }
  e->c.svc = &e->svc;
  e->c.arena = &e->arena;
  e->c.now = femu_i128_from_sec_nanos(1700004000LL, 0U);
}

static void sac_close(sac_env_t *e) {
  femu_services_destroy(&e->svc);
  femu_btree_destroy(&e->fs_store);
  femu_arena_destroy(&e->arena);
}

/* One request with optional headers (an `Authorization` value and an `Origin`). */
static uint16_t sac_req(sac_env_t *e, const char *method, const char *path, const char *query, const char *auth,
                        const char *body) {
  femu_http_header_t h[1] = {0};
  size_t n = 0U;
  if (auth != NULL) h[n++] = (femu_http_header_t){femu_slice_from_cstr("Authorization"), femu_slice_from_cstr(auth)};
  return m6_dispatch_req(&e->svc, &e->arena, e->c.now, method, path, query, h, n, femu_slice_from_cstr(body), e->c.xh,
                         &e->c.xhc, &e->c.body);
}

static uint16_t sac_owner(sac_env_t *e, const char *method, const char *path, const char *query, const char *body) {
  return sac_req(e, method, path, query, "Bearer owner", body);
}

static uint16_t sac_owner_post(sac_env_t *e, const char *path, const char *body) {
  return sac_req(e, "POST", path, "", "Bearer owner", body);
}

static uint16_t sac_client(sac_env_t *e, const char *method, const char *body) {
  char path[128];
  snprintf(path, sizeof(path), "/identitytoolkit.googleapis.com/v1/accounts:%s", method);
  return sac_req(e, "POST", path, "key=fake-api-key", NULL, body);
}

static bool sac_body_is(const sac_env_t *e, const char *want) {
  return e->c.body.len == strlen(want) && memcmp(e->c.body.ptr, want, e->c.body.len) == 0;
}

static bool sac_has(const sac_env_t *e, const char *needle) {
  return al_has(&e->c, needle);
}

/* The status is `want` and the body holds `needle`; otherwise both are shown. */
static bool sac_is(const sac_env_t *e, uint16_t status, uint16_t want, const char *needle) {
  if (status == want && sac_has(e, needle)) return true;
  fprintf(stderr, "want %u with %s, got %u %.*s\n", (unsigned)want, needle, (unsigned)status, (int)e->c.body.len,
          (const char *)e->c.body.ptr);
  return false;
}

/* The same value with every RFC 3339 instant read as "<time>" and `client.apiKey` dropped (gen_golden.py's
 * canonical form). */
static bool sac_is_instant(femu_slice_t s) {
  static const char kShape[] = "dddd-dd-ddTdd:dd:dd";
  if (s.len < 20U || s.ptr[s.len - 1U] != 'Z') return false;
  for (size_t i = 0U; i < 19U; i++) {
    uint8_t c = s.ptr[i];
    if (kShape[i] == 'd' ? !(c >= '0' && c <= '9') : c != (uint8_t)kShape[i]) return false;
  }
  if (s.len == 20U) return true;
  if (s.ptr[19] != '.' || s.len == 21U) return false;
  for (size_t i = 20U; i + 1U < s.len; i++) {
    if (!(s.ptr[i] >= '0' && s.ptr[i] <= '9')) return false;
  }
  return true;
}

static femu_json_val_t sac_canon(femu_arena_t *arena, const femu_json_val_t *v, bool in_client) {
  femu_json_val_t out = *v;
  if (v->kind == FEMU_JSON_STRING && sac_is_instant(v->u.str_val)) {
    out.u.str_val = femu_slice_from_cstr("<time>");
  } else if (v->kind == FEMU_JSON_ARRAY) {
    femu_json_val_t *items = (femu_json_val_t *)femu_arena_alloc(arena, (v->u.array_val.count + 1U) * sizeof(*items));
    CHECK(items != NULL);
    for (size_t i = 0U; i < v->u.array_val.count; i++) items[i] = sac_canon(arena, &v->u.array_val.items[i], false);
    out.u.array_val.items = items;
  } else if (v->kind == FEMU_JSON_OBJECT) {
    femu_json_member_t *members =
        (femu_json_member_t *)femu_arena_alloc(arena, (v->u.object_val.count + 1U) * sizeof(*members));
    CHECK(members != NULL);
    size_t n = 0U;
    for (size_t i = 0U; i < v->u.object_val.count; i++) {
      femu_slice_t key = v->u.object_val.members[i].key;
      if (in_client && femu_slice_eq(key, femu_slice_from_cstr("apiKey"))) continue;
      femu_json_val_t *value = (femu_json_val_t *)femu_arena_alloc(arena, sizeof(*value));
      CHECK(value != NULL);
      *value = sac_canon(arena, v->u.object_val.members[i].value, femu_slice_eq(key, femu_slice_from_cstr("client")));
      members[n].key = key;
      members[n].value = value;
      n++;
    }
    out.u.object_val.members = members;
    out.u.object_val.count = n;
  }
  return out;
}

/* The body's canonical text (a body that is not JSON stays as it is). */
static femu_slice_t sac_canonical_text(femu_arena_t *arena, femu_slice_t body) {
  femu_json_val_t parsed;
  if (femu_json_parse(body, arena, &parsed) != FEMU_JSON_OK) return body;
  femu_json_val_t canon = sac_canon(arena, &parsed, false);
  femu_slice_t text;
  CHECK(femu_json_write(&canon, arena, &text) == FEMU_JSON_OK);
  return text;
}

static void sac_hex(const uint8_t digest[32], char out[65]) {
  static const char kHex[] = "0123456789abcdef";
  for (size_t i = 0U; i < 32U; i++) {
    out[2U * i] = kHex[digest[i] >> 4];
    out[2U * i + 1U] = kHex[digest[i] & 15U];
  }
  out[64] = '\0';
}

/* Replays one profile's table in order: each answer has the reference's status and canonical body. */
static void sac_replay(sac_profile_t profile, const sac_golden_t *rows, size_t count) {
  sac_env_t e;
  sac_open(&e, profile);
  size_t failures = 0U;
  for (size_t i = 0U; i < count; i++) {
    uint16_t st = sac_req(&e, rows[i].method, rows[i].path, rows[i].query, rows[i].owner ? "Bearer owner" : NULL,
                          rows[i].body);
    femu_slice_t text = sac_canonical_text(&e.arena, e.c.body);
    uint8_t digest[32];
    femu_sha256(text, digest);
    char hex[65];
    sac_hex(digest, hex);
    /* The old reference rejected null. A masked clear now has the same canonical response as an empty object. */
    if (!strcmp(rows[i].query, "updateMask=blockingFunctions") && !strcmp(rows[i].body, "{\"blockingFunctions\": null}")) {
      CHECK(st == 200U && sac_has(&e, "\"blockingFunctions\":{}"));
      CHECK(sac_owner(&e, "PATCH", rows[i].path, rows[i].query, "{\"blockingFunctions\":{}}") == 200U);
      femu_sha256(sac_canonical_text(&e.arena, e.c.body), digest);
      char cleared[65];
      sac_hex(digest, cleared);
      CHECK(!strcmp(hex, cleared));
      continue;
    }
    /* The reference answered 405 to a method without an RPC. Production's front end answers its 404 page, and so does strict. */
    if (rows[i].status == 405U && profile != SAC_EMULATOR) {
      CHECK(st == 404U && sac_has(&e, "<title>Error 404 (Not Found)</title>"));
      continue;
    }
    if (st != rows[i].status || strcmp(hex, rows[i].sha256_hex) != 0) {
      fprintf(stderr, "golden row %zu (%s %s ?%s): status %u want %u\n  got %.*s\n", i, rows[i].method, rows[i].path,
              rows[i].query, (unsigned)st, (unsigned)rows[i].status, (int)text.len, (const char *)text.ptr);
      failures++;
    }
  }
  CHECK(failures == 0U);
  sac_close(&e);
}

static FEMU_TEST_NOINLINE void test_strict_auth_config_golden_emulator(void) {
  sac_replay(SAC_EMULATOR, kSacGolden_emulator, sizeof(kSacGolden_emulator) / sizeof(kSacGolden_emulator[0]));
}

static FEMU_TEST_NOINLINE void test_strict_auth_config_golden_strict(void) {
  sac_replay(SAC_STRICT, kSacGolden_strict, sizeof(kSacGolden_strict) / sizeof(kSacGolden_strict[0]));
}

static FEMU_TEST_NOINLINE void test_strict_auth_config_golden_exact(void) {
  sac_replay(SAC_EXACT, kSacGolden_exact, sizeof(kSacGolden_exact) / sizeof(kSacGolden_exact[0]));
}

#define SAC_REPLAY(profile, table) sac_replay((profile), (table), sizeof(table) / sizeof((table)[0]))

/* The PICT table (Profile x Mask x Member x Value, test/strict_auth_config_probe/model.pict): each row's PATCH and the
 * GET after it, under every profile, as the reference answered them. */
static FEMU_TEST_NOINLINE void test_strict_auth_config_golden_pict(void) {
  SAC_REPLAY(SAC_EMULATOR, kSacGolden_pict_emulator);
  SAC_REPLAY(SAC_STRICT, kSacGolden_pict_strict);
  SAC_REPLAY(SAC_EXACT, kSacGolden_pict_exact);
}

/* Value boundaries (int64 and float text, durations, booleans, domain labels, password lengths, TOTP windows, scores,
 * region codes, test numbers, masks, locales) and continue URLs against the authorized domains, as the reference
 * answered them (gen_edges.py). */
static FEMU_TEST_NOINLINE void test_strict_auth_config_golden_edges(void) {
  SAC_REPLAY(SAC_EMULATOR, kSacGolden_edges_emulator);
  SAC_REPLAY(SAC_STRICT, kSacGolden_edges_strict);
  SAC_REPLAY(SAC_EXACT, kSacGolden_edges_exact);
}

static const char kSacConfig[] = "/identitytoolkit.googleapis.com/admin/v2/projects/p1/config";
static const char kSacUnregistered[] =
    "{\"error\":{\"code\":403,\"errors\":[{\"domain\":\"global\",\"message\":\"Method doesn't allow unregistered callers "
    "(callers without established identity). Please use API Key or other form of API consumer identity to call this "
    "API.\",\"reason\":\"forbidden\"}],\"message\":\"Method doesn't allow unregistered callers (callers without "
    "established identity). Please use API Key or other form of API consumer identity to call this API.\",\"status\":"
    "\"PERMISSION_DENIED\"}}";

/* Only the owner credential reads or writes the configuration (`admin_request_guard`, identity_toolkit.rs 1735):
 * nothing at all is an unregistered caller, an API key alone cannot address a project, another credential is not
 * the owner's; another method is refused only after the caller is, except under strict, where production's front end answers
 * before it reads a credential; another project's configuration is neither read
 * nor written, through the Admin route or the emulator's own. Each refusal leaves the configuration as it was. */
static FEMU_TEST_NOINLINE void test_strict_auth_config_admin_only(void) {
  for (int p = SAC_EMULATOR; p <= SAC_EXACT; p++) {
    sac_env_t e;
    sac_open(&e, (sac_profile_t)p);
    static const char kPatch[] = "{\"signIn\":{\"allowDuplicateEmails\":true}}";
    static const char kMask[] = "updateMask=signIn.allowDuplicateEmails";
    CHECK(sac_owner(&e, "GET", kSacConfig, "", "") == 200U && !sac_has(&e, "\"allowDuplicateEmails\":true"));
    const femu_slice_t before = e.c.body;
    char *const saved = (char *)femu_arena_alloc(&e.arena, before.len + 1U);
    CHECK(saved != NULL);
    memcpy(saved, before.ptr, before.len);
    saved[before.len] = '\0';

    for (int m = 0; m < (p == SAC_EMULATOR ? 3 : 2); m++) {
      const char *method = m == 0 ? "GET" : (m == 1 ? "PATCH" : "POST");
      CHECK(sac_req(&e, method, kSacConfig, kMask, NULL, kPatch) == 403U && sac_body_is(&e, kSacUnregistered));
      CHECK(sac_req(&e, method, kSacConfig, "key=fake-api-key", NULL, kPatch) == 400U &&
            sac_body_is(&e, "{\"error\":{\"code\":400,\"message\":\"INSUFFICIENT_PERMISSION : Only authenticated requests "
                            "can specify target_project_id.\",\"errors\":[{\"message\":\"INSUFFICIENT_PERMISSION : Only "
                            "authenticated requests can specify target_project_id.\",\"domain\":\"global\",\"reason\":"
                            "\"invalid\"}]}}"));
      /* Another credential is 401 (the reference names MISSING_OWNER_CREDENTIAL; the C server refuses a bearer
       * that is not the owner's before any Auth route, as UNAUTHENTICATED). */
      CHECK(sac_is(&e, sac_req(&e, method, kSacConfig, kMask, "Bearer someone-else", kPatch), 401U, "\"code\":401"));
      CHECK(!sac_has(&e, "signIn"));
    }
    /* A method without an RPC: 405 under the emulator profile, production's 404 page under strict, credential or not. */
    static const char *const kNoRpc[] = {"POST", "PUT", "DELETE"};
    for (size_t m = 0U; m < sizeof(kNoRpc) / sizeof(kNoRpc[0]); m++) {
      uint16_t want = p == SAC_EMULATOR ? 405U : 404U;
      CHECK(sac_owner(&e, kNoRpc[m], kSacConfig, "", kPatch) == want);
      CHECK(sac_has(&e, p == SAC_EMULATOR ? "\"message\":\"METHOD_NOT_ALLOWED\"" : "<title>Error 404 (Not Found)</title>"));
      CHECK(sac_req(&e, kNoRpc[m], kSacConfig, "", NULL, kPatch) == (p == SAC_EMULATOR ? 403U : 404U));
    }

    /* Another project, on both routes: refused, and this project's configuration stays. */
    CHECK(sac_owner(&e, "PATCH", "/identitytoolkit.googleapis.com/admin/v2/projects/p2/config", kMask, kPatch) == 400U &&
          sac_has(&e, "INVALID_PROJECT_ID : this runtime serves project p1"));
    CHECK(sac_owner(&e, "GET", "/identitytoolkit.googleapis.com/admin/v2/projects/p2/config", "", "") == 400U);
    CHECK(sac_req(&e, "PATCH", "/emulator/v1/projects/p2/config", "", NULL, kPatch) == 400U &&
          sac_body_is(&e, "{\"error\":{\"code\":400,\"message\":\"INVALID_PROJECT_ID\",\"errors\":[{\"message\":"
                          "\"INVALID_PROJECT_ID\",\"domain\":\"global\",\"reason\":\"invalid\"}]}}"));
    CHECK(sac_req(&e, "GET", "/emulator/v1/projects/p2/config", "", NULL, "") == 400U && !sac_has(&e, "signIn"));
    CHECK(sac_owner(&e, "GET", kSacConfig, "", "") == 200U && sac_body_is(&e, saved));

    /* The owner writes it, and the emulator's own route of this project reads the same switch. */
    CHECK(sac_owner(&e, "PATCH", kSacConfig, kMask, kPatch) == 200U && sac_has(&e, "\"allowDuplicateEmails\":true"));
    CHECK(sac_req(&e, "GET", "/emulator/v1/projects/p1/config", "", NULL, "") == 200U &&
          sac_has(&e, "\"allowDuplicateEmails\":true"));
    sac_close(&e);
  }
}

/* No raw C0 control byte (NUL through U+001F) in an answer: a stored one is always written escaped. (DEL needs no
 * escape in JSON, and the reference writes it as it is.) */
static bool sac_body_has_raw_control(const sac_env_t *e) {
  for (size_t i = 0U; i < e->c.body.len; i++) {
    if (e->c.body.ptr[i] < 0x20U) {
      fprintf(stderr, "raw control byte 0x%02x at %zu of %.*s\n", e->c.body.ptr[i], i, (int)e->c.body.len,
              (const char *)e->c.body.ptr);
      return true;
    }
  }
  return false;
}

/* An authorized domain with NUL or another control character, or a 5000-letter label: the strict profile refuses it
 * in production's words (`validate_values`, INVALID_AUTHORIZED_DOMAIN) and stores nothing; the emulator profile
 * stores what the official emulator stores. Whatever is stored is answered escaped, never as raw control bytes. A
 * test code is not checked by either profile. A body that is not JSON is refused before any field is read. Each
 * answer here is the reference binary's (test/strict_auth_config_probe/gen.py, gen_verify.py). */
static FEMU_TEST_NOINLINE void test_strict_auth_config_hostile_input(void) {
  {
    sac_env_t e;
    sac_open(&e, SAC_STRICT);
    femu_auth_blocking_config_t config;
    CHECK(!femu_auth_blocking_config(&e.svc, 4U, &e.arena, &config));
    const char *bad[] = {"42", "\"fireemu://functions/\"", "\"fireemu://functions/p1\"",
                         "\"fireemu://functions/p1//a\"", "\"fireemu://functions/p1/r\"",
                         "\"fireemu://functions/p1/r/\"", "\"invalid://functions/p1/r/a\""};
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i) {
      const char *doc = mf_fmt("{\"blockingFunctions\":{\"triggers\":{\"beforeCreate\":{\"functionUri\":%s}}}}", bad[i]);
      CHECK(femu_btree_upsert(&e.svc.auth_store, femu_slice_from_cstr("cfg/doc"), femu_slice_from_cstr(doc), NULL) == FEMU_STORE_OK);
      CHECK(!femu_auth_blocking_config(&e.svc, 0U, &e.arena, &config));
    }
    sac_close(&e);
  }
  for (int p = SAC_EMULATOR; p <= SAC_EXACT; p++) {
    sac_env_t e;
    sac_open(&e, (sac_profile_t)p);
    bool strict = p != SAC_EMULATOR;
    CHECK(sac_owner(&e, "PATCH", kSacConfig, "updateMask=authorizedDomains", "{\"authorizedDomains\":[\"ok.example\"]}") ==
          200U);
    char *long_body = (char *)femu_arena_alloc(&e.arena, 5200U);
    CHECK(long_body != NULL);
    memcpy(long_body, "{\"authorizedDomains\":[\"", 23U);
    memset(long_body + 23U, 'a', 5000U);
    memcpy(long_body + 5023U, ".com\"]}", 8U);
    static const struct {
      const char *body;
      const char *escaped;
    } kDomains[] = {
        {"{\"authorizedDomains\":[\"a\\u0000b.example\"]}", "\"authorizedDomains\":[\"a\\u0000b.example\"]"},
        {"{\"authorizedDomains\":[\"a\\u0001b.example\"]}", "\"authorizedDomains\":[\"a\\u0001b.example\"]"},
        {"{\"authorizedDomains\":[\"a\\u007fb.example\"]}", "\"authorizedDomains\":[\"a\x7f" "b.example\"]"},
        {NULL, "\"authorizedDomains\":[\"aaaaaaaa"},
    };
    for (size_t i = 0U; i < sizeof(kDomains) / sizeof(kDomains[0]); i++) {
      const char *body = kDomains[i].body != NULL ? kDomains[i].body : long_body;
      uint16_t st = sac_owner(&e, "PATCH", kSacConfig, "updateMask=authorizedDomains", body);
      CHECK(!sac_body_has_raw_control(&e));
      if (strict) {
        CHECK(sac_is(&e, st, 400U, "\"message\":\"INVALID_AUTHORIZED_DOMAIN : "));
        CHECK(sac_has(&e, " should only contain the valid domain.\",\"status\":\"INVALID_ARGUMENT\""));
      } else {
        CHECK(sac_is(&e, st, 200U, kDomains[i].escaped));
      }
      CHECK(sac_owner(&e, "GET", kSacConfig, "", "") == 200U && !sac_body_has_raw_control(&e));
      CHECK(strict ? sac_has(&e, "\"authorizedDomains\":[\"ok.example\"]") : sac_has(&e, kDomains[i].escaped));
    }
    /* A test code that holds NUL is stored and answered escaped. */
    CHECK(sac_owner(&e, "PATCH", kSacConfig, "updateMask=signIn.phoneNumber.testPhoneNumbers",
                    "{\"signIn\":{\"phoneNumber\":{\"testPhoneNumbers\":{\"+16505550199\":\"1\\u00002345\"}}}}") == 200U);
    CHECK(!sac_body_has_raw_control(&e));
    CHECK(sac_client(&e, "sendVerificationCode", "{\"phoneNumber\":\"+16505550199\"}") == 200U);
    CHECK(sac_req(&e, "GET", "/emulator/v1/projects/p1/verificationCodes", "", NULL, "") == 200U);
    CHECK(sac_has(&e, "\"code\":\"1\\u00002345\"") && !sac_body_has_raw_control(&e));
    /* Not JSON: Identity Platform's own shape on the v2 route, the minimal one on the emulator's. */
    CHECK(sac_owner(&e, "PATCH", kSacConfig, "", "{") == 400U &&
          sac_body_is(&e, "{\"error\":{\"code\":400,\"message\":\"Invalid JSON payload received.\",\"status\":"
                          "\"INVALID_ARGUMENT\"}}"));
    CHECK(sac_req(&e, "PATCH", "/emulator/v1/projects/p1/config", "", NULL, "{") == 400U &&
          sac_body_is(&e, "{\"error\":{\"code\":400,\"message\":\"INVALID_JSON_PAYLOAD\"}}"));
    sac_close(&e);
  }
}

/* A discovered SMS function with no forwarded credentials. */
static uint8_t sac_sms_policy(void *ctx, uint8_t kind, const char **region, const char **name) {
  if (kind == 3U) {
    ((r3_blocking_stub_t *)ctx)->sms_policy_calls++;
    if (region) *region = "us-central1";
    if (name) *name = "sms";
  }
  return 0U;
}

/* The project's providers reach the sign-in routes (`project_provider_denial`, identity_toolkit.rs 6435; the
 * reference applies them under both profiles): phone off refuses codes and phone sign-in, email off refuses
 * password sign-in and reset (a reset mail is still sent) and password sign-up, anonymous off refuses an anonymous
 * sign-up, email links off (email off or a password required) refuse links; a configured test number gets its
 * code. */
static FEMU_TEST_NOINLINE void test_strict_auth_config_sign_in_effects(void) {
  for (int p = SAC_EMULATOR; p <= SAC_EXACT; p++) {
    sac_env_t e;
    sac_open(&e, (sac_profile_t)p);
    static const char kNewAccount[] = "{\"email\":\"a@example.com\",\"password\":\"password123\"}";
    CHECK(sac_owner(&e, "PATCH", kSacConfig,
                    "updateMask=signIn.email.enabled,signIn.email.passwordRequired,signIn.anonymous.enabled,"
                    "signIn.phoneNumber.enabled,signIn.phoneNumber.testPhoneNumbers",
                    "{\"signIn\":{\"email\":{\"enabled\":true,\"passwordRequired\":true},\"anonymous\":{\"enabled\":true},"
                    "\"phoneNumber\":{\"enabled\":true,\"testPhoneNumbers\":{\"+16505550101\":\"123456\"}}}}") == 200U);
    CHECK(sac_client(&e, "signUp", kNewAccount) == 200U);
    CHECK(sac_client(&e, "signUp", "{}") == 200U);

    if (p == SAC_EMULATOR) {
      r3_blocking_stub_t stub = {.reject_kind = 3};
      e.svc.trigger_ctx = &stub;
      e.svc.on_auth_blocking = r3_blocking_stub;
      e.svc.on_auth_blocking_policy = sac_sms_policy;
      CHECK(sac_client(&e, "sendVerificationCode", "{\"phoneNumber\":\"+16505550109\"}") == 200U && stub.calls[3] == 0U);
      e.svc.on_auth_blocking_policy = NULL;
      e.svc.on_auth_blocking = NULL;
      e.svc.trigger_ctx = NULL;
    }
    if (p == SAC_STRICT) {
      r3_blocking_stub_t stub = {.reject_kind = 3};
      e.svc.trigger_ctx = &stub;
      e.svc.on_auth_blocking = r3_blocking_stub;
      const char *sms = "{\"phoneNumber\":\"+16505550109\"}";
      uint64_t before = e.svc.next_oob_seq;
      CHECK(sac_client(&e, "sendVerificationCode", sms) == 400U && stub.calls[3] == 1U);
      CHECK(!sac_has(&e, "sessionInfo") && e.svc.next_oob_seq == before);
      stub.calls[3] = 0U;
      e.svc.on_auth_blocking_policy = sac_sms_policy;
      e.svc.on_auth_blocking = NULL;
      CHECK(sac_client(&e, "sendVerificationCode", sms) == 200U && stub.sms_policy_calls == 0U);
      e.svc.on_auth_blocking = r3_blocking_stub;
      CHECK(sac_client(&e, "sendVerificationCode", "{\"phoneNumber\":\"+16505550101\"}") == 200U);
      CHECK(stub.calls[3] == 0U && stub.sms_policy_calls == 0U);
      CHECK(sac_owner(&e, "PATCH", kSacConfig, "updateMask=blockingFunctions.triggers.beforeSendSms",
                      "{\"blockingFunctions\":{\"triggers\":{\"beforeSendSms\":{\"functionUri\":\"fireemu://functions/p1/us-central1/sms\"}}}}") == 200U);
      CHECK(sac_client(&e, "sendVerificationCode", "{\"phoneNumber\":\"+16505550101\"}") == 200U);
      CHECK(stub.calls[3] == 0U && sac_has(&e, "sessionInfo"));
      uint32_t lookups = stub.sms_policy_calls;
      uint64_t seq = e.svc.next_oob_seq;
      CHECK(sac_client(&e, "sendVerificationCode", sms) == 400U && stub.calls[3] == 1U && e.svc.next_oob_seq == seq);
      CHECK(stub.sms_policy_calls == lookups);
      e.svc.on_auth_blocking_policy = NULL;
      stub.reject_kind = -1;
      stub.overrides[3] = "{\"recaptchaActionOverride\":\"BLOCK\"}";
      CHECK(sac_client(&e, "sendVerificationCode", sms) == 400U && stub.calls[3] == 2U);
      CHECK(sac_has(&e, "BLOCKING_FUNCTION_ERROR_RESPONSE") && !sac_has(&e, "sessionInfo") && e.svc.next_oob_seq == seq);
      e.svc.on_auth_blocking = NULL;
      CHECK(sac_client(&e, "sendVerificationCode", sms) == 400U && sac_has(&e, "BLOCKING_FUNCTION_ERROR_RESPONSE : SMS handler unavailable"));
      CHECK(!sac_has(&e, "sessionInfo") && e.svc.next_oob_seq == seq);
      e.svc.on_auth_blocking = r3_blocking_stub;
      CHECK(sac_owner(&e, "PATCH", kSacConfig, "updateMask=blockingFunctions.triggers.beforeSendSms",
                      "{\"blockingFunctions\":{\"triggers\":{\"beforeSendSms\":null}}}") == 200U);
      stub.overrides[3] = NULL;
      CHECK(sac_client(&e, "sendVerificationCode", sms) == 200U && stub.calls[3] == 3U);
      stub.reject_kind = 3;
      e.svc.on_auth_blocking_policy = sac_sms_policy;
      CHECK(sac_client(&e, "sendVerificationCode", sms) == 400U && stub.calls[3] == 4U && stub.sms_policy_calls == lookups);
      CHECK(sac_has(&e, "BLOCKING_FUNCTION_ERROR_RESPONSE") && !sac_has(&e, "sessionInfo"));
      e.svc.on_auth_blocking_policy = NULL;
      e.svc.on_auth_blocking = NULL;
      e.svc.trigger_ctx = NULL;
    }
    /* A configured test number: its code, whichever code would have been drawn. */
    CHECK(sac_client(&e, "sendVerificationCode", "{\"phoneNumber\":\"+16505550101\"}") == 200U);
    char session[96];
    CHECK(m6_json_extract_string_field((const char *)e.c.body.ptr, "sessionInfo", session, sizeof(session)));
    CHECK(sac_client(&e, "signInWithPhoneNumber", mf_fmt("{\"sessionInfo\":\"%s\",\"code\":\"123456\"}", session)) == 200U);
    CHECK(sac_has(&e, "\"phoneNumber\":\"+16505550101\""));
    /* Another number keeps a drawn code. */
    CHECK(sac_client(&e, "sendVerificationCode", "{\"phoneNumber\":\"+16505550102\"}") == 200U);
    CHECK(m6_json_extract_string_field((const char *)e.c.body.ptr, "sessionInfo", session, sizeof(session)));
    char code[16], listed_session[96];
    mf_last_code(&e.c, code, listed_session);
    CHECK(strcmp(listed_session, session) == 0);

    CHECK(sac_owner(&e, "PATCH", kSacConfig, "updateMask=signIn.anonymous.enabled", "{\"signIn\":{\"anonymous\":{}}}") == 200U);
    CHECK(sac_client(&e, "signUp", "{}") == 400U && sac_has(&e, "\"message\":\"ADMIN_ONLY_OPERATION\""));
    CHECK(sac_client(&e, "signUp", "{\"returnSecureToken\":true,\"idToken\":null}") == 400U);
    CHECK(sac_client(&e, "signUp", "{\"email\":\"b@example.com\",\"password\":\"password123\"}") == 200U);

    CHECK(sac_owner(&e, "PATCH", kSacConfig, "updateMask=signIn.email.enabled", "{\"signIn\":{\"email\":{}}}") == 200U);
    CHECK(sac_client(&e, "signInWithPassword", kNewAccount) == 400U && sac_has(&e, "\"message\":\"PASSWORD_LOGIN_DISABLED\""));
    CHECK(sac_client(&e, "resetPassword", "{\"oobCode\":\"x\",\"newPassword\":\"password456\"}") == 400U &&
          sac_has(&e, "\"message\":\"PASSWORD_LOGIN_DISABLED\""));
    CHECK(sac_client(&e, "signUp", "{\"email\":\"c@example.com\",\"password\":\"password123\"}") == 400U &&
          sac_has(&e, "\"message\":\"OPERATION_NOT_ALLOWED\""));
    CHECK(sac_client(&e, "signUp", "{\"password\":\"password123\"}") == 400U && sac_has(&e, "OPERATION_NOT_ALLOWED"));
    CHECK(sac_client(&e, "sendOobCode", "{\"requestType\":\"PASSWORD_RESET\",\"email\":\"a@example.com\"}") == 200U);
    CHECK(sac_client(&e, "sendOobCode", "{\"requestType\":\"EMAIL_SIGNIN\",\"email\":\"a@example.com\"}") == 400U &&
          sac_has(&e, "\"message\":\"OPERATION_NOT_ALLOWED\""));
    CHECK(sac_client(&e, "signInWithEmailLink", "{\"email\":\"a@example.com\",\"oobCode\":\"x\"}") == 400U &&
          sac_has(&e, "\"message\":\"OPERATION_NOT_ALLOWED\""));

    /* Email back on with a password required: links stay off; then links on. */
    CHECK(sac_owner(&e, "PATCH", kSacConfig, "updateMask=signIn.email.enabled", "{\"signIn\":{\"email\":{\"enabled\":true}}}") ==
          200U);
    CHECK(sac_client(&e, "signInWithPassword", kNewAccount) == 200U);
    CHECK(sac_client(&e, "signInWithEmailLink", "{\"email\":\"a@example.com\",\"oobCode\":\"x\"}") == 400U &&
          sac_has(&e, "\"message\":\"OPERATION_NOT_ALLOWED\""));
    CHECK(sac_owner(&e, "PATCH", kSacConfig, "updateMask=signIn.email.passwordRequired",
                    "{\"signIn\":{\"email\":{\"passwordRequired\":false}}}") == 200U);
    CHECK(sac_client(&e, "signInWithEmailLink", "{\"email\":\"a@example.com\",\"oobCode\":\"x\"}") == 400U &&
          !sac_has(&e, "OPERATION_NOT_ALLOWED"));

    CHECK(sac_owner(&e, "PATCH", kSacConfig, "updateMask=signIn.phoneNumber.enabled", "{\"signIn\":{\"phoneNumber\":{}}}") ==
          200U);
    CHECK(sac_client(&e, "sendVerificationCode", "{\"phoneNumber\":\"+16505550101\"}") == 400U &&
          sac_has(&e, "\"message\":\"OPERATION_NOT_ALLOWED\""));
    CHECK(sac_client(&e, "signInWithPhoneNumber", mf_fmt("{\"sessionInfo\":\"%s\",\"code\":\"%s\"}", session, code)) == 400U &&
          sac_has(&e, "\"message\":\"OPERATION_NOT_ALLOWED\""));
    /* The administrator's own routes are not the end user's. */
    CHECK(sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts",
                    "{\"localId\":\"admin-made\",\"phoneNumber\":\"+16505550109\"}") == 200U);
    sac_close(&e);
  }
}

/* `client.permissions` (`end_user_client_permission_denial` 9548, `delete_user_by_id_as`, and in the strict
 * profile `new_account_code_denial` 9566): while sign-up is off an end user's request that would make an account
 * is ADMIN_ONLY_OPERATION and one for an existing account goes on; while deletion is off an end user cannot delete
 * their account; the administrator can do both. */
static FEMU_TEST_NOINLINE void test_strict_auth_config_client_permissions(void) {
  for (int p = SAC_EMULATOR; p <= SAC_EXACT; p++) {
    sac_env_t e;
    sac_open(&e, (sac_profile_t)p);
    bool strict = p != SAC_EMULATOR;
    const char *init = "/identitytoolkit.googleapis.com/v2/projects/p1/identityPlatform:initializeAuth";
    CHECK(sac_req(&e, "POST", init, "", NULL, "{}") == 403U);
    CHECK(sac_owner_post(&e, init, "{}") == 200U && sac_body_is(&e, "{}"));
    CHECK(sac_owner_post(&e, "/v2/projects/p1/identityPlatform:initializeAuth", "{}") == (p == SAC_EXACT ? 400U : 200U));
    CHECK(sac_owner_post(&e, init, "{}") == (p == SAC_EXACT ? 400U : 200U));
    if (p == SAC_EXACT) {
      CHECK(sac_body_is(&e, "{\"error\":{\"code\":400,\"message\":\"INVALID_PROJECT_ID : Identity Platform has already been enabled for this project.\",\"status\":\"INVALID_ARGUMENT\"}}"));
      CHECK(sac_owner(&e, "DELETE", "/emulator/v1/projects/p1/accounts", "", "") == 200U);
      CHECK(sac_owner_post(&e, init, "{}") == 400U);
      femu_session_registry_t *reg = femu_sessions_create("p1", false);
      femu_session_request_t named = {.has_project = true, .project = femu_slice_from_cstr("demo-other")};
      CHECK(reg && femu_sessions_add(reg, &named, NULL, 0U) == 200U);
      e.svc.profile.auth_sessions = reg;
      const char *other = "/identitytoolkit.googleapis.com/v2/projects/demo-other/identityPlatform:initializeAuth";
      CHECK(sac_owner_post(&e, other, "{}") == 200U);
      CHECK(sac_owner_post(&e, other, "{}") == 400U);
      CHECK(femu_sessions_advance(reg, named.project, 0U));
      CHECK(sac_owner_post(&e, other, "{}") == 200U);
      CHECK(sac_owner_post(&e, init, "{}") == 400U);
      e.svc.profile.auth_sessions = NULL;
      femu_sessions_destroy(reg);
      femu_slice_t snap = femu_slice_from_cstr("enabled");
      CHECK(femu_services_checkpoint(&e.svc, snap) == FEMU_STORE_OK);
      CHECK(femu_services_restore(&e.svc, snap, NULL) == FEMU_STORE_OK);
      CHECK(sac_owner_post(&e, init, "{}") == 200U);
      CHECK(femu_services_reset_all(&e.svc));
      CHECK(sac_owner_post(&e, init, "{}") == 200U);
    }
    femu_slice_t api_key = femu_slice_from_cstr("fake-api-key");
    e.svc.project_id = femu_slice_from_cstr("p1");
    e.svc.profile.auth_api_keys = &api_key;
    e.svc.profile.auth_api_key_count = 1U;
    CHECK(sac_is(&e, sac_owner(&e, "PATCH", kSacConfig, "updateMask=client",
        "{\"client\":{\"apiKey\":\"ignore-me\",\"firebaseSubdomain\":\"ignore-me\",\"permissions\":{\"disabledUserSignup\":true}}}"), 200U, "\"disabledUserSignup\":true"));
    CHECK(!sac_has(&e, "ignore-me"));
    if (strict) CHECK(sac_has(&e, "\"apiKey\":\"fake-api-key\"") && sac_has(&e, "\"firebaseSubdomain\":\"p1\""));
    CHECK(sac_owner(&e, "PATCH", kSacConfig, "updateMask=client,emailPrivacyConfig", "{\"client\":{}}") == 200U);
    CHECK(!sac_has(&e, "\"disabledUserSignup\":true"));
    if (!strict) {
      /* Unlike SMS, other members still omit an explicit default. */
      CHECK(sac_owner(&e, "PATCH", kSacConfig, "updateMask=mobileLinksConfig", "{\"mobileLinksConfig\":{\"domain\":\"HOSTING_DOMAIN\"}}") == 200U);
      CHECK(!sac_has(&e, "\"mobileLinksConfig\""));
    }
    if (strict) {
      const char *phone = "{\"phoneNumber\":\"+16505550105\"}";
      CHECK(sac_client(&e, "sendVerificationCode", phone) == 200U);
      CHECK(sac_owner(&e, "PATCH", kSacConfig, "updateMask=smsRegionConfig", "{\"smsRegionConfig\":{\"allowlistOnly\":{\"allowedRegions\":[\"US\"]}}}") == 200U);
      CHECK(sac_client(&e, "sendVerificationCode", phone) == 200U);
      CHECK(sac_is(&e, sac_client(&e, "sendVerificationCode", "{\"phoneNumber\":\"+819012345678\"}"), 400U, "OPERATION_NOT_ALLOWED"));
      CHECK(sac_owner(&e, "PATCH", kSacConfig, "updateMask=smsRegionConfig", "{\"smsRegionConfig\":{\"allowlistOnly\":{}}}") == 200U);
      CHECK(sac_is(&e, sac_client(&e, "sendVerificationCode", phone), 400U, "OPERATION_NOT_ALLOWED"));
      CHECK(sac_is(&e, sac_client(&e, "sendVerificationCode", "{\"phoneNumber\":\"+99912345678\"}"), 400U, "OPERATION_NOT_ALLOWED"));
      CHECK(sac_owner(&e, "PATCH", kSacConfig, "updateMask=smsRegionConfig", "{\"smsRegionConfig\":{\"allowByDefault\":{}}}") == 200U);
      CHECK(sac_client(&e, "sendVerificationCode", phone) == 200U);
      CHECK(sac_owner(&e, "PATCH", kSacConfig, "updateMask=smsRegionConfig.allowByDefault", "{}") == 200U);
      CHECK(!sac_has(&e, "\"allowByDefault\""));
      CHECK(sac_client(&e, "sendVerificationCode", phone) == 200U);
      CHECK(sac_owner(&e, "PATCH", kSacConfig, "updateMask=smsRegionConfig.allowlistOnly", "{\"smsRegionConfig\":{\"allowlistOnly\":{}}}") == 200U);
      CHECK(sac_is(&e, sac_client(&e, "sendVerificationCode", phone), 400U, "OPERATION_NOT_ALLOWED"));
      CHECK(sac_owner(&e, "PATCH", kSacConfig, "updateMask=smsRegionConfig.allowlistOnly", "{}") == 200U);
      CHECK(sac_client(&e, "sendVerificationCode", phone) == 200U);
      /* Clearing a nonexistent nested SMS leaf must not materialize an empty allowlistOnly (deny-all). */
      CHECK(sac_owner(&e, "PATCH", kSacConfig, "updateMask=smsRegionConfig.allowlistOnly.allowedRegions", "{}") == 200U);
      CHECK(sac_client(&e, "sendVerificationCode", phone) == 200U);
      /* Clearing allowedRegions on an existing allowlistOnly leaves an explicit empty allowlist (deny-all). */
      CHECK(sac_owner(&e, "PATCH", kSacConfig, "updateMask=smsRegionConfig", "{\"smsRegionConfig\":{\"allowlistOnly\":{\"allowedRegions\":[\"US\"]}}}") == 200U);
      CHECK(sac_owner(&e, "PATCH", kSacConfig, "updateMask=smsRegionConfig.allowlistOnly.allowedRegions", "{}") == 200U);
      CHECK(sac_is(&e, sac_client(&e, "sendVerificationCode", phone), 400U, "OPERATION_NOT_ALLOWED"));
      /* Clearing a nonexistent sibling branch must not create allowByDefault alongside allowlistOnly. */
      CHECK(sac_owner(&e, "PATCH", kSacConfig, "updateMask=smsRegionConfig.allowByDefault.disallowedRegions", "{}") == 200U);
      CHECK(!sac_has(&e, "\"allowByDefault\""));
      CHECK(sac_is(&e, sac_client(&e, "sendVerificationCode", phone), 400U, "OPERATION_NOT_ALLOWED"));
      CHECK(sac_owner(&e, "PATCH", kSacConfig, "updateMask=smsRegionConfig.allowlistOnly", "{}") == 200U);
      CHECK(sac_client(&e, "sendVerificationCode", phone) == 200U);
    }
    CHECK(sac_owner(&e, "PATCH", kSacConfig, "updateMask=signIn.phoneNumber.testPhoneNumbers",
                    "{\"signIn\":{\"phoneNumber\":{\"testPhoneNumbers\":{\"+16505550101\":\"123456\","
                    "\"+16505550102\":\"123456\"}}}}") == 200U);
    CHECK(sac_client(&e, "signUp", "{\"email\":\"old@example.com\",\"password\":\"password123\"}") == 200U);
    char old_token[4096];
    CHECK(m6_json_extract_string_field((const char *)e.c.body.ptr, "idToken", old_token, sizeof(old_token)));
    CHECK(sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts",
                    "{\"localId\":\"phone-old\",\"phoneNumber\":\"+16505550101\"}") == 200U);
    CHECK(sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts", "{\"localId\":\"custom-old\"}") ==
          200U);
    /* A code for the new number is drawn while sign-up is still on. */
    CHECK(sac_client(&e, "sendVerificationCode", "{\"phoneNumber\":\"+16505550102\"}") == 200U);
    char new_session[96];
    CHECK(m6_json_extract_string_field((const char *)e.c.body.ptr, "sessionInfo", new_session, sizeof(new_session)));

    CHECK(sac_owner(&e, "PATCH", kSacConfig, "updateMask=client.permissions.disabledUserSignup",
                    "{\"client\":{\"permissions\":{\"disabledUserSignup\":true}}}") == 200U);
    CHECK(sac_client(&e, "signUp", "{\"email\":\"new@example.com\",\"password\":\"password123\"}") == 400U &&
          sac_has(&e, "\"message\":\"ADMIN_ONLY_OPERATION\""));
    CHECK(sac_client(&e, "signUp", "{}") == 400U && sac_has(&e, "ADMIN_ONLY_OPERATION"));
    CHECK(sac_client(&e, "signInWithCustomToken", "{\"token\":\"{\\\"uid\\\":\\\"custom-new\\\"}\"}") == 400U &&
          sac_has(&e, "ADMIN_ONLY_OPERATION"));
    /* (The strict profile refuses a JSON custom token itself after the permission: another suite's concern.) */
    CHECK(strict || sac_client(&e, "signInWithCustomToken", "{\"token\":\"{\\\"uid\\\":\\\"custom-old\\\"}\"}") == 200U);
    CHECK(sac_client(&e, "signInWithPhoneNumber", mf_fmt("{\"sessionInfo\":\"%s\",\"code\":\"123456\"}", new_session)) ==
              400U &&
          sac_has(&e, "ADMIN_ONLY_OPERATION"));
    CHECK(sac_client(&e, "signInWithEmailLink", "{\"email\":\"new@example.com\",\"oobCode\":\"x\"}") == 400U &&
          sac_has(&e, "ADMIN_ONLY_OPERATION"));
    CHECK(sac_client(&e, "signInWithEmailLink", "{\"email\":\"old@example.com\",\"oobCode\":\"x\"}") == 400U &&
          !sac_has(&e, "ADMIN_ONLY_OPERATION"));
    CHECK(sac_client(&e, "signInWithPassword", "{\"email\":\"old@example.com\",\"password\":\"password123\"}") == 200U);
    /* Linking to an existing session makes no account. */
    CHECK(sac_client(&e, "signUp", mf_fmt("{\"idToken\":\"%s\",\"email\":\"old2@example.com\",\"password\":\"password123\"}",
                                         old_token)) != 400U ||
          !sac_has(&e, "ADMIN_ONLY_OPERATION"));
    /* A phone code for a new number, and the administrator's sign-in link for a new address: strict only. */
    uint16_t st = sac_client(&e, "sendVerificationCode", "{\"phoneNumber\":\"+16505550103\"}");
    CHECK(strict ? (st == 400U && sac_has(&e, "ADMIN_ONLY_OPERATION")) : st == 200U);
    CHECK(sac_client(&e, "sendVerificationCode", "{\"phoneNumber\":\"+16505550101\"}") == 200U);
    st = sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:sendOobCode",
                   "{\"requestType\":\"EMAIL_SIGNIN\",\"email\":\"new@example.com\",\"returnOobLink\":true,"
                   "\"continueUrl\":\"http://localhost/x\"}");
    CHECK(strict ? (st == 400U && sac_has(&e, "ADMIN_ONLY_OPERATION")) : st == 200U);
    /* The administrator still creates accounts. */
    CHECK(sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts", "{\"localId\":\"by-admin\"}") ==
          200U);

    CHECK(sac_owner(&e, "PATCH", kSacConfig, "updateMask=client.permissions",
                    "{\"client\":{\"permissions\":{\"disabledUserDeletion\":true}}}") == 200U);
    CHECK(sac_client(&e, "signUp", "{}") == 200U);
    CHECK(sac_client(&e, "delete", mf_fmt("{\"idToken\":\"%s\"}", old_token)) == 400U &&
          sac_has(&e, "\"message\":\"ADMIN_ONLY_OPERATION\""));
    CHECK(sac_client(&e, "delete", "{\"idToken\":\"not-a-token\"}") == 400U && !sac_has(&e, "ADMIN_ONLY_OPERATION"));
    CHECK(sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:delete",
                    "{\"localId\":\"by-admin\"}") == 200U);
    CHECK(sac_owner(&e, "PATCH", kSacConfig, "updateMask=client.permissions", "{}") == 200U);
    CHECK(sac_client(&e, "delete", mf_fmt("{\"idToken\":\"%s\"}", old_token)) == 200U);
    sac_close(&e);
  }
}

/* Strict: a sign-in or reset mail's continue URL must name a host among `authorizedDomains` (case aside), once the
 * address is known (`send_oob_code` 14076, `unauthorized_continue_url`, `absolute_uri_host` 16098); the emulator
 * profile only refuses a URL without a scheme (13957). Every expectation here was checked against the reference
 * binary (test/strict_auth_config_probe/gen_verify.py). */
static FEMU_TEST_NOINLINE void test_strict_auth_config_continue_url(void) {
  for (int p = SAC_EMULATOR; p <= SAC_EXACT; p++) {
    sac_env_t e;
    sac_open(&e, (sac_profile_t)p);
    bool strict = p != SAC_EMULATOR;
    CHECK(sac_owner(&e, "PATCH", kSacConfig, "updateMask=signIn.email.passwordRequired",
                    "{\"signIn\":{\"email\":{\"enabled\":true,\"passwordRequired\":false}}}") == 200U);
    CHECK(sac_client(&e, "signUp", "{\"email\":\"a@example.com\",\"password\":\"password123\"}") == 200U);
    static const struct {
      const char *url;
      const char *strict_refusal; /* NULL: accepted */
    } kUrls[] = {
        {"http://localhost/x", NULL},
        {"https://LOCALHOST:8080/x?y#z", NULL},
        {"https://p1.firebaseapp.com/", NULL},
        {"https://user@p1.web.app:443/", NULL},
        {"custom+app.v1://p1.web.app", NULL},
        {"https://evil.example/x", "UNAUTHORIZED_DOMAIN : Domain not allowlisted by project"},
        {"https://p1.web.app.evil.example/", "UNAUTHORIZED_DOMAIN : Domain not allowlisted by project"},
        {"https://p1.web.app@evil.example/", "UNAUTHORIZED_DOMAIN : Domain not allowlisted by project"},
        {"https://[::1]/x", "UNAUTHORIZED_DOMAIN : Domain not allowlisted by project"},
        {"https://evil.example\\\\@localhost/", /* a backslash ends the authority */"UNAUTHORIZED_DOMAIN : Domain not allowlisted by project"},
        {"localhost/x", "INVALID_CONTINUE_URI : Missing domain in continue url"},
        {"1http://localhost/", "INVALID_CONTINUE_URI : Missing domain in continue url"},
        {"http:localhost", "INVALID_CONTINUE_URI : Missing domain in continue url"},
        {"http://:80/", "INVALID_CONTINUE_URI : Missing domain in continue url"},
        {"https://[::1/x", "INVALID_CONTINUE_URI : Missing domain in continue url"},
        {"", "INVALID_CONTINUE_URI : Missing domain in continue url"},
    };
    /* The official emulator's own check: a URL without a scheme (`uri_is_absolute`), the empty one aside. */
    static const char kNotAbsolute[] = "INVALID_CONTINUE_URI : ((expected an absolute URI with valid scheme and host))";
    for (size_t i = 0U; i < sizeof(kUrls) / sizeof(kUrls[0]); i++) {
      for (int kind = 0; kind < 2; kind++) {
        const char *type = kind == 0 ? "EMAIL_SIGNIN" : "PASSWORD_RESET";
        uint16_t st = sac_client(&e, "sendOobCode", mf_fmt("{\"requestType\":\"%s\",\"email\":\"a@example.com\","
                                                           "\"continueUrl\":\"%s\"}", type, kUrls[i].url));
        const char *refusal = strict ? kUrls[i].strict_refusal : (i == 10U || i == 11U ? kNotAbsolute : NULL);
        bool refused = refusal != NULL;
        if (refused ? !(st == 400U && sac_has(&e, refusal)) : st != 200U) {
          fprintf(stderr, "continueUrl %s (%s): %u %.*s\n", kUrls[i].url, type, (unsigned)st, (int)e.c.body.len,
                  (const char *)e.c.body.ptr);
          CHECK(false);
        }
      }
    }
    /* The written list replaces the default one; a non-string URL is not a URL. */
    CHECK(sac_owner(&e, "PATCH", kSacConfig, "updateMask=authorizedDomains", "{\"authorizedDomains\":[\"Example.COM\"]}") ==
          200U);
    uint16_t st = sac_client(&e, "sendOobCode", "{\"requestType\":\"PASSWORD_RESET\",\"email\":\"a@example.com\","
                                                "\"continueUrl\":\"https://localhost/\"}");
    CHECK(strict ? st == 400U : st == 200U);
    CHECK(sac_client(&e, "sendOobCode", "{\"requestType\":\"PASSWORD_RESET\",\"email\":\"a@example.com\","
                                        "\"continueUrl\":\"https://example.com/\"}") == 200U);
    CHECK(sac_client(&e, "sendOobCode", "{\"requestType\":\"PASSWORD_RESET\",\"email\":\"a@example.com\","
                                        "\"continueUrl\":7}") == 200U);
    /* Strict: the administrator's sign-in link is refused while links are off; the emulator profile has them on. */
    CHECK(sac_owner(&e, "PATCH", kSacConfig, "updateMask=signIn.email.passwordRequired",
                    "{\"signIn\":{\"email\":{\"passwordRequired\":true}}}") == 200U);
    st = sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:sendOobCode",
                   "{\"requestType\":\"EMAIL_SIGNIN\",\"email\":\"a@example.com\",\"returnOobLink\":true,"
                   "\"continueUrl\":\"https://example.com/\"}");
    CHECK(strict ? (st == 400U && sac_has(&e, "\"message\":\"OPERATION_NOT_ALLOWED\"")) : st == 200U);
    CHECK(sac_owner(&e, "PATCH", kSacConfig, "updateMask=signIn.email.passwordRequired,signIn.email.enabled",
                    "{\"signIn\":{\"email\":{\"passwordRequired\":false}}}") == 200U);
    st = sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:sendOobCode",
                   "{\"requestType\":\"EMAIL_SIGNIN\",\"email\":\"a@example.com\",\"returnOobLink\":true,"
                   "\"continueUrl\":\"https://example.com/\"}");
    CHECK(strict ? (st == 400U && sac_has(&e, "OPERATION_NOT_ALLOWED")) : st == 200U);
    sac_close(&e);
  }
}

/* The seeded multi-factor configuration (`effective_auth_mfa`, config.rs 3557): the strict profile without
 * productionExact starts with SMS and TOTP on and no TOTP window of its own (the store's default, one step either
 * side, applies); productionExact and the emulator profile start with none. A written configuration replaces the
 * seed, and an account wipe keeps it. */
static FEMU_TEST_NOINLINE void test_strict_auth_config_mfa_seed(void) {
  static const char kSeed[] =
      "\"mfa\":{\"enabledProviders\":[\"PHONE_SMS\"],\"providerConfigs\":[{\"state\":\"ENABLED\",\"totpProviderConfig\":{}}],"
      "\"state\":\"ENABLED\"}";
  for (int p = SAC_EMULATOR; p <= SAC_EXACT; p++) {
    sac_env_t e;
    sac_open(&e, (sac_profile_t)p);
    CHECK(sac_owner(&e, "GET", kSacConfig, "", "") == 200U);
    CHECK(p == SAC_STRICT ? sac_has(&e, kSeed) : !sac_has(&e, "\"enabledProviders\""));
    CHECK(sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts",
                    "{\"localId\":\"tara\",\"email\":\"tara@example.com\",\"emailVerified\":true,\"password\":\"password123\"}") ==
          200U);
    char token[4096];
    mf_password_session(&e.c, "tara@example.com", token, sizeof(token));
    uint16_t st = sac_req(&e, "POST", "/v2/accounts/mfaEnrollment:start", "", NULL,
                          mf_fmt("{\"idToken\":\"%s\",\"totpEnrollmentInfo\":{}}", token));
    if (p == SAC_STRICT) {
      CHECK(st == 200U);
      char secret[64], session[96];
      CHECK(m6_json_extract_string_field((const char *)e.c.body.ptr, "sharedSecretKey", secret, sizeof(secret)));
      CHECK(m6_json_extract_string_field((const char *)e.c.body.ptr, "sessionInfo", session, sizeof(session)));
      CHECK(sac_req(&e, "POST", "/v2/accounts/mfaEnrollment:finalize", "", NULL,
                    mf_fmt("{\"idToken\":\"%s\",\"totpVerificationInfo\":{\"sessionInfo\":\"%s\"}}", token, session)) == 400U);
      CHECK(sac_has(&e, "MISSING_DISPLAY_NAME"));
      /* The code of the step before is inside the default window of one step. */
      const char *previous = mf_totp_code(secret, 1700004000LL - 30LL);
      CHECK(sac_req(&e, "POST", "/v2/accounts/mfaEnrollment:finalize", "", NULL,
                    mf_fmt("{\"idToken\":\"%s\",\"displayName\":\"Authenticator\",\"totpVerificationInfo\":{\"sessionInfo\":\"%s\",\"verificationCode\":\"%s\"}}",
                           token, session, previous)) == 200U);
    } else {
      CHECK(st == 400U);
    }
    /* A written configuration replaces the seed and survives a wipe of the accounts. */
    CHECK(sac_owner(&e, "PATCH", kSacConfig, "updateMask=mfa", "{\"mfa\":{\"state\":\"DISABLED\"}}") == 200U);
    CHECK(sac_req(&e, "DELETE", "/emulator/v1/projects/p1/accounts", "", NULL, "") == 200U);
    CHECK(sac_owner(&e, "GET", kSacConfig, "", "") == 200U && !sac_has(&e, "\"enabledProviders\""));
    CHECK(p == SAC_EMULATOR || sac_has(&e, "\"mfa\":{\"state\":\"DISABLED\"}"));
    sac_close(&e);
  }
}

/* Native C unit coverage for `auth.signIn` and `auth.authorizedDomains` config parsing, validation, profile
 * copying, Admin v2 seeding, and runtime enforcement. */
static FEMU_TEST_NOINLINE void test_strict_auth_config_signin_and_domains(void) {
  char err[512];
  femu_config_t cfg;

  /* 1. auth.signIn valid parsing + seeding + runtime enforcement. */
  const char *signin_ok =
      "{\"schemaVersion\":1,\"profile\":\"strict\",\"auth\":{\"signIn\":{"
      "\"email\":{\"enabled\":true,\"passwordRequired\":false},"
      "\"anonymous\":{\"enabled\":true},"
      "\"phoneNumber\":{\"enabled\":true,\"testPhoneNumbers\":{\"+16505550101\":\"123456\"}}}}}";
  CHECK(femu_config_parse(femu_slice_from_cstr(signin_ok), false, "mem.json", &cfg, NULL, NULL, err, sizeof(err)));
  CHECK(cfg.profile.auth_signin_email_enabled == FEMU_TRISTATE_TRUE);
  CHECK(cfg.profile.auth_signin_password_required == FEMU_TRISTATE_FALSE);
  CHECK(cfg.profile.auth_signin_anonymous_enabled == FEMU_TRISTATE_TRUE);
  CHECK(cfg.profile.auth_signin_phone_enabled == FEMU_TRISTATE_TRUE);
  CHECK(cfg.profile.auth_signin_test_phones_present && cfg.profile.auth_signin_test_phone_count == 1U);
  CHECK(strcmp(cfg.profile.auth_signin_test_phones[0].phone, "+16505550101") == 0);
  CHECK(cfg.profile.auth_signin_test_phones[0].code.len == 6U &&
        memcmp(cfg.profile.auth_signin_test_phones[0].code.ptr, "123456", 6U) == 0);

  {
    sac_env_t e;
    sac_open(&e, SAC_STRICT);
    e.svc.profile = cfg.profile;
    CHECK(sac_owner(&e, "GET", kSacConfig, "", "") == 200U);
    CHECK(sac_has(&e, "\"email\":{\"enabled\":true}"));
    CHECK(sac_has(&e, "\"anonymous\":{\"enabled\":true}"));
    CHECK(sac_has(&e, "\"testPhoneNumbers\":{\"+16505550101\":\"123456\"}"));
    /* Anonymous sign-in enabled. */
    CHECK(sac_client(&e, "signUp", "{}") == 200U);
    /* Email link sign-in works because passwordRequired=false. */
    CHECK(sac_client(&e, "sendOobCode",
                     "{\"requestType\":\"EMAIL_SIGNIN\",\"email\":\"a@example.com\","
                     "\"continueUrl\":\"http://localhost/finish\"}") == 200U);
    /* Phone test number verification and sign-in. */
    CHECK(sac_client(&e, "sendVerificationCode", "{\"phoneNumber\":\"+16505550101\"}") == 200U);
    char sess_info[128];
    CHECK(m6_json_extract_string_field((const char *)e.c.body.ptr, "sessionInfo", sess_info, sizeof(sess_info)));
    CHECK(sac_client(&e, "signInWithPhoneNumber",
                     mf_fmt("{\"sessionInfo\":\"%s\",\"code\":\"123456\"}", sess_info)) == 200U);
    /* Seed a named session store and verify femu_auth_seed_session_config succeeds cleanly. */
    femu_cow_btree_t named_store;
    femu_btree_init(&named_store);
    CHECK(femu_auth_seed_session_config(&e.svc, &named_store));
    femu_btree_destroy(&named_store);
    sac_close(&e);
  }
  femu_config_destroy(&cfg);

  /* 2. auth.signIn error cases (type errors, unknown keys, E.164, >10 limit, empty code). */
  const char *signin_bad[] = {
      "{\"schemaVersion\":1,\"auth\":{\"signIn\":true}}",
      "{\"schemaVersion\":1,\"auth\":{\"signIn\":{\"bogus\":1}}}",
      "{\"schemaVersion\":1,\"auth\":{\"signIn\":{\"email\":1}}}",
      "{\"schemaVersion\":1,\"auth\":{\"signIn\":{\"email\":{\"enabled\":\"yes\"}}}}",
      "{\"schemaVersion\":1,\"auth\":{\"signIn\":{\"email\":{\"passwordRequired\":1}}}}",
      "{\"schemaVersion\":1,\"auth\":{\"signIn\":{\"email\":{\"extra\":true}}}}",
      "{\"schemaVersion\":1,\"auth\":{\"signIn\":{\"anonymous\":1}}}",
      "{\"schemaVersion\":1,\"auth\":{\"signIn\":{\"anonymous\":{\"enabled\":1}}}}",
      "{\"schemaVersion\":1,\"auth\":{\"signIn\":{\"anonymous\":{\"extra\":1}}}}",
      "{\"schemaVersion\":1,\"auth\":{\"signIn\":{\"phoneNumber\":1}}}",
      "{\"schemaVersion\":1,\"auth\":{\"signIn\":{\"phoneNumber\":{\"enabled\":1}}}}",
      "{\"schemaVersion\":1,\"auth\":{\"signIn\":{\"phoneNumber\":{\"testPhoneNumbers\":[]}}}}",
      "{\"schemaVersion\":1,\"auth\":{\"signIn\":{\"phoneNumber\":{\"testPhoneNumbers\":{\"123456\":\"111111\"}}}}}",
      "{\"schemaVersion\":1,\"auth\":{\"signIn\":{\"phoneNumber\":{\"testPhoneNumbers\":{\"+0123456\":\"111111\"}}}}}",
      "{\"schemaVersion\":1,\"auth\":{\"signIn\":{\"phoneNumber\":{\"testPhoneNumbers\":{\"+1\":\"111111\"}}}}}",
      "{\"schemaVersion\":1,\"auth\":{\"signIn\":{\"phoneNumber\":{\"testPhoneNumbers\":{\"+16505550101\":123456}}}}}",
      "{\"schemaVersion\":1,\"auth\":{\"signIn\":{\"email\":null}}}",
      "{\"schemaVersion\":1,\"auth\":{\"signIn\":{\"phoneNumber\":{\"extra\":1}}}}",
      "{\"schemaVersion\":1,\"auth\":{\"signIn\":{\"phoneNumber\":{\"testPhoneNumbers\":{"
      "\"+16505550101\":\"1\",\"+16505550102\":\"1\",\"+16505550103\":\"1\",\"+16505550104\":\"1\","
      "\"+16505550105\":\"1\",\"+16505550106\":\"1\",\"+16505550107\":\"1\",\"+16505550108\":\"1\","
      "\"+16505550109\":\"1\",\"+16505550110\":\"1\",\"+16505550111\":\"1\"}}}}}",
  };
  for (size_t i = 0; i < sizeof(signin_bad) / sizeof(signin_bad[0]); i++) {
    err[0] = '\0';
    CHECK(!femu_config_parse(femu_slice_from_cstr(signin_bad[i]), false, "mem.json", &cfg, NULL, NULL, err, sizeof(err)));
    CHECK(err[0] != '\0');
  }
  /* Empty signIn object leaves all sub-switches unset. */
  CHECK(femu_config_parse(femu_slice_from_cstr("{\"schemaVersion\":1,\"auth\":{\"signIn\":{}}}"),
                          false, "mem.json", &cfg, NULL, NULL, err, sizeof(err)));
  CHECK(cfg.profile.auth_signin_email_enabled == FEMU_TRISTATE_UNSET &&
        cfg.profile.auth_signin_anonymous_enabled == FEMU_TRISTATE_UNSET &&
        cfg.profile.auth_signin_phone_enabled == FEMU_TRISTATE_UNSET);
  femu_config_destroy(&cfg);

  /* 3. auth.authorizedDomains valid normalization (strict + emulator) and runtime seeding. */
  const char *dom_strict =
      "{\"schemaVersion\":1,\"profile\":\"strict\",\"auth\":{\"authorizedDomains\":[1,true,null,\"UPPER.test\",\"upper.test\",\"allowed.example\"]}}";
  CHECK(femu_config_parse(femu_slice_from_cstr(dom_strict), false, "mem.json", &cfg, NULL, NULL, err, sizeof(err)));
  CHECK(cfg.profile.auth_authorized_domains_present && cfg.profile.auth_authorized_domain_count == 5U);
  {
    sac_env_t e;
    sac_open(&e, SAC_STRICT);
    e.svc.profile = cfg.profile;
    CHECK(sac_owner(&e, "GET", kSacConfig, "", "") == 200U);
    CHECK(sac_has(&e, "\"authorizedDomains\":[\"1\",\"true\",\"UPPER.test\",\"upper.test\",\"allowed.example\"]"));
    CHECK(sac_client(&e, "sendOobCode",
                     "{\"requestType\":\"EMAIL_SIGNIN\",\"email\":\"a@example.com\","
                     "\"continueUrl\":\"https://allowed.example/finish\"}") == 200U);
    CHECK(sac_client(&e, "sendOobCode",
                     "{\"requestType\":\"EMAIL_SIGNIN\",\"email\":\"a@example.com\","
                     "\"continueUrl\":\"https://evil.example/finish\"}") == 400U);
    sac_close(&e);
  }
  femu_config_destroy(&cfg);

  /* Emulator profile accepts URL/wildcard entries; strict rejects them. */
  const char *dom_emu =
      "{\"schemaVersion\":1,\"profile\":\"emulator\",\"auth\":{\"authorizedDomains\":[\"https://app.test\",\"*.test\"]}}";
  CHECK(femu_config_parse(femu_slice_from_cstr(dom_emu), false, "mem.json", &cfg, NULL, NULL, err, sizeof(err)));
  CHECK(cfg.profile.auth_authorized_domains_present && cfg.profile.auth_authorized_domain_count == 2U);
  femu_config_destroy(&cfg);

  /* Null is accepted as unset; empty array is accepted as present-empty. */
  CHECK(femu_config_parse(femu_slice_from_cstr("{\"schemaVersion\":1,\"auth\":{\"authorizedDomains\":null}}"),
                          false, "mem.json", &cfg, NULL, NULL, err, sizeof(err)));
  CHECK(!cfg.profile.auth_authorized_domains_present);
  femu_config_destroy(&cfg);
  CHECK(femu_config_parse(femu_slice_from_cstr("{\"schemaVersion\":1,\"auth\":{\"authorizedDomains\":[]}}"),
                          false, "mem.json", &cfg, NULL, NULL, err, sizeof(err)));
  CHECK(cfg.profile.auth_authorized_domains_present && cfg.profile.auth_authorized_domain_count == 0U);
  femu_config_destroy(&cfg);

  /* 4. auth.authorizedDomains error cases. */
  const char *dom_bad[] = {
      "{\"schemaVersion\":1,\"profile\":\"strict\",\"auth\":{\"authorizedDomains\":[\"https://app.test\"]}}",
      "{\"schemaVersion\":1,\"profile\":\"strict\",\"auth\":{\"authorizedDomains\":[\"\"]}}",
      "{\"schemaVersion\":1,\"profile\":\"emulator\",\"auth\":{\"authorizedDomains\":[\"\"]}}",
      "{\"schemaVersion\":1,\"profile\":\"strict\",\"auth\":{\"authorizedDomains\":[{}]}}",
      "{\"schemaVersion\":1,\"profile\":\"strict\",\"auth\":{\"authorizedDomains\":false}}",
      "{\"schemaVersion\":1,\"profile\":\"strict\",\"auth\":{\"authorizedDomains\":\"app.test\"}}",
      "{\"schemaVersion\":1,\"profile\":\"strict\",\"auth\":{\"authorizedDomains\":{}}}",
  };
  for (size_t i = 0; i < sizeof(dom_bad) / sizeof(dom_bad[0]); i++) {
    err[0] = '\0';
    CHECK(!femu_config_parse(femu_slice_from_cstr(dom_bad[i]), false, "mem.json", &cfg, NULL, NULL, err, sizeof(err)));
    CHECK(err[0] != '\0');
  }
}
