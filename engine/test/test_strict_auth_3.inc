/* Strict-profile compatibility of Auth, third unit: tenant bookkeeping across a reset and a restore, imported
   password hashes (`accounts:batchCreate` with a `hashAlgorithm`), and the remaining AUTH-ACCOUNT rows.
   test/test_main.c includes this file after test_strict_auth_tenants.inc, whose `sac_*`, `sa2_*` and `sat_*` helpers
   it shares; each suite is listed in FEMU_TEST_SUITES_STRICT_AUTH_3 and in test/suites/65-strict-auth-3.suite. */

#include "femu_pwhash.h"

#define FEMU_TEST_SUITES_STRICT_AUTH_3(X) \
  X(test_strict_auth_3_reset_keeps_tenant_history)   \
  X(test_strict_auth_3_restore_keeps_tenant_history) \
  X(test_strict_auth_3_pwhash_digests)               \
  X(test_strict_auth_3_pwhash_scrypt)                \
  X(test_strict_auth_3_pwhash_argon2)                \
  X(test_strict_auth_3_pwhash_bcrypt)                \
  X(test_strict_auth_3_import_hash_sign_in)          \
  X(test_strict_auth_3_import_hash_options)          \
  X(test_strict_auth_3_import_hash_bytes)            \
  X(test_strict_auth_3_import_hash_unevaluable)      \
  X(test_strict_auth_3_import_upsert)                \
  X(test_strict_auth_3_import_sanity_check)          \
  X(test_strict_auth_3_import_raw_password)          \
  X(test_strict_auth_3_import_times)                 \
  X(test_strict_auth_3_import_hash_scope)            \
  X(test_strict_auth_3_custom_attributes)            \
  X(test_strict_auth_3_import_scrypt_largest)        \
  X(test_strict_auth_3_refresh_custom_session)       \
  X(test_strict_auth_3_refresh_auth_time)            \
  X(test_strict_auth_3_send_code_shape)              \
  X(test_strict_auth_3_import_stored_form)           \
  X(test_strict_auth_3_reader_edges)                 \
  X(test_strict_auth_3_pwhash_work_bounds)           \
  X(test_strict_auth_3_pwhash_block_edges)
static const char kSa3Project[] = "/identitytoolkit.googleapis.com/v1/projects/p1";

static void sa3_allow_tenants(sac_env_t *e) {
  CHECK(sac_owner(e, "PATCH", "/identitytoolkit.googleapis.com/admin/v2/projects/p1/config",
                  "updateMask=multiTenant.allowTenants", "{\"multiTenant\":{\"allowTenants\":true}}") == 200U);
}

/* An account `uid` with a password in `tenant`, made by the owner; returns its ID token after a sign-in. */
static const char *sa3_victim(sac_env_t *e, const char *tenant, const char *uid, const char *email, const char **out_refresh) {
  char body[256];
  snprintf(body, sizeof(body), "{\"localId\":\"%s\",\"email\":\"%s\",\"password\":\"password123\"}", uid, email);
  uint16_t st = sac_owner_post(e, sat_path(e, kSa3Project, tenant, "accounts"), body);
  if (st != 200U) fprintf(stderr, "admin create: %u %.*s\n", (unsigned)st, (int)e->c.body.len, (const char *)e->c.body.ptr);
  CHECK(st == 200U);
  CHECK(sac_client(e, "signInWithPassword", sat_password_body(e, email, tenant)) == 200U);
  if (out_refresh != NULL) *out_refresh = sa2_member(e, "refreshToken");
  return sa2_member(e, "idToken");
}

/* A reset forgets tenants but neither the creation sequence nor the tenants deleted in this run (the reference's
   `apply_default_scope_reset` retains `next_tenant_id` and `deleted_tenants`, store.rs 7460-7560): an ID is never
   handed out twice, so a token of an earlier tenant never names a later one. */
static bool sa3_count_cb(femu_slice_t key, femu_slice_t val, void *ctx) {
  (void)key;
  (void)val;
  *(size_t *)ctx += 1U;
  return true;
}

static FEMU_TEST_NOINLINE void test_strict_auth_3_reset_keeps_tenant_history(void) {
  sac_env_t e;
  sat_open(&e, SAC_EXACT);
  const char *gone = sat_create(&e, "{\"displayName\":\"atb-del-d\",\"allowPasswordSignup\":true}");
  const char *live = sat_create(&e, "{\"displayName\":\"atb-del-d\",\"allowPasswordSignup\":true}");
  const char *gone_rt = NULL, *live_rt = NULL;
  const char *gone_tok = sa3_victim(&e, gone, "victim", "v@example.com", &gone_rt);
  const char *live_tok = sa3_victim(&e, live, "victim", "v@example.com", &live_rt);
  CHECK(sac_owner(&e, "DELETE", sat_path(&e, "/identitytoolkit.googleapis.com/v2/projects/p1", gone, ""), "", "") == 200U);

  femu_services_reset_all(&e.svc);
  sa3_allow_tenants(&e);
  CHECK(sac_owner(&e, "GET", kSatTenants, "", "") == 200U && sac_body_is(&e, "{}"));

  /* The same display name twice more: neither earlier ID comes back, and the same account is made in both. */
  for (int i = 0; i < 2; i++) {
    const char *fresh = sat_create(&e, "{\"displayName\":\"atb-del-d\",\"allowPasswordSignup\":true}");
    CHECK(strcmp(fresh, gone) != 0 && strcmp(fresh, live) != 0);
    (void)sa3_victim(&e, fresh, "victim", "v@example.com", NULL);
  }
  /* The tenant deleted before the reset is still a deleted one; the one the reset removed is unknown. */
  CHECK(sa2_refused_with(&e, sac_client(&e, "lookup", sat_token_body(&e, gone_tok, NULL)), "TENANT_DELETED"));
  CHECK(sa2_refused_with(&e, sac_client(&e, "lookup", sat_token_body(&e, gone_tok, gone)), "TENANT_DELETED"));
  CHECK(sa2_secure_token_refusal(&e, sa2_token(&e, sa2_refresh_body(&e, gone_rt)), "TENANT_DELETED"));
  CHECK(sac_client(&e, "lookup", sat_token_body(&e, live_tok, NULL)) == 400U);
  CHECK(sa2_refused_with(&e, sac_client(&e, "lookup", sat_token_body(&e, live_tok, live)), "INVALID_TENANT_ID"));
  CHECK(sa2_token(&e, sa2_refresh_body(&e, live_rt)) == 400U);
  /* The records behind it, through two more resets: the deletion, the ID of the tenant the first reset removed,
     and those of the two tenants the second one removes. Keeping them reports success. */
  bool femu_auth_tenant_keep_history(femu_services_t *svc, femu_cow_btree_t *before);
  femu_services_reset_all(&e.svc);
  femu_cow_btree_t before;
  femu_btree_fork_view(&e.svc.auth_store, &before);
  (void)femu_btree_reset_state(&e.svc.auth_store);
  CHECK(femu_auth_tenant_keep_history(&e.svc, &before));
  char key[96];
  femu_slice_t record;
  snprintf(key, sizeof(key), "tgone/%s", gone);
  CHECK(femu_btree_get(&e.svc.auth_store, femu_slice_from_cstr(key), &record));
  snprintf(key, sizeof(key), "tpast/%s", gone);
  CHECK(!femu_btree_get(&e.svc.auth_store, femu_slice_from_cstr(key), &record));
  snprintf(key, sizeof(key), "tpast/%s", live);
  CHECK(femu_btree_get(&e.svc.auth_store, femu_slice_from_cstr(key), &record));
  femu_range_bound_t from = {FEMU_BOUND_INCLUDED, femu_slice_from_cstr("tpast/")};
  femu_range_bound_t to = {FEMU_BOUND_EXCLUDED, femu_slice_from_cstr("tpast0")};
  size_t past = 0U;
  (void)femu_btree_range_scan(&e.svc.auth_store, from, to, false, 0U, 0U, sa3_count_cb, &past);
  CHECK(past == 3U);
  sac_close(&e);

  /* The emulator profile's generated IDs are the sequence itself. */
  sat_open(&e, SAC_EMULATOR);
  const char *first = sat_create(&e, "{}");
  CHECK(strcmp(first, "fireemu-00000000000000000001") == 0);
  femu_services_reset_all(&e.svc);
  CHECK(strcmp(sat_create(&e, "{}"), "fireemu-00000000000000000002") == 0);
  femu_services_reset_all(&e.svc);
  femu_services_reset_all(&e.svc);
  CHECK(strcmp(sat_create(&e, "{}"), "fireemu-00000000000000000003") == 0);
  sac_close(&e);

  /* 指定IDはリセットや復元で消えても再作成できる。明示削除は履歴が重なっても優先する。 */
  for (int restore = 0; restore < 2; restore++) {
    sat_open(&e, SAC_EMULATOR);
    femu_slice_t empty = femu_slice_from_cstr("empty");
    if (restore) CHECK(femu_services_checkpoint(&e.svc, empty) == FEMU_STORE_OK);
    const char *tenant = "sdk-tenant";
    const char *email = "sdk@example.com";
    const char *old_refresh = NULL;
    (void)sat_sign_up(&e, email, tenant, &old_refresh);
    if (restore) CHECK(femu_services_restore(&e.svc, empty, NULL) == FEMU_STORE_OK);
    else CHECK(femu_services_reset_all(&e.svc));
    const char *token = sat_sign_up(&e, email, tenant, NULL);
    CHECK(strcmp(sat_token_tenant(&e, token), tenant) == 0);
    CHECK(sa2_token(&e, sa2_refresh_body(&e, old_refresh)) == 400U);
    CHECK(sac_owner(&e, "DELETE", sat_path(&e, "/identitytoolkit.googleapis.com/v2/projects/p1", tenant, ""), "", "") == 200U);
    CHECK(sa2_refused_with(&e, sac_client(&e, "signUp", sat_password_body(&e, email, tenant)), "TENANT_DELETED"));
    sac_close(&e);
  }
}

/* A restore brings back the tenants of the checkpoint, and likewise neither rewinds the sequence nor forgets a
   deletion: a tenant made and deleted after the checkpoint stays deleted, and its ID is not made again. */
static FEMU_TEST_NOINLINE void test_strict_auth_3_restore_keeps_tenant_history(void) {
  sac_env_t e;
  sat_open(&e, SAC_EXACT);
  const char *kept = sat_create(&e, "{\"displayName\":\"atb-del-d\",\"allowPasswordSignup\":true}");
  const char *kept_rt = NULL;
  const char *kept_tok = sa3_victim(&e, kept, "victim", "v@example.com", &kept_rt);
  CHECK(femu_services_checkpoint(&e.svc, femu_slice_from_cstr("cp")) == FEMU_STORE_OK);
  const char *gone = sat_create(&e, "{\"displayName\":\"atb-del-d\",\"allowPasswordSignup\":true}");
  const char *late = sat_create(&e, "{\"displayName\":\"atb-del-d\",\"allowPasswordSignup\":true}");
  const char *gone_rt = NULL, *late_rt = NULL;
  const char *gone_tok = sa3_victim(&e, gone, "victim", "v@example.com", &gone_rt);
  const char *late_tok = sa3_victim(&e, late, "victim", "v@example.com", &late_rt);
  CHECK(sac_owner(&e, "DELETE", sat_path(&e, "/identitytoolkit.googleapis.com/v2/projects/p1", gone, ""), "", "") == 200U);
  /* The checkpoint's tenant is deleted after it too: the restore revives it with the checkpoint's accounts. */
  CHECK(sac_owner(&e, "DELETE", sat_path(&e, "/identitytoolkit.googleapis.com/v2/projects/p1", kept, ""), "", "") == 200U);

  CHECK(femu_services_restore(&e.svc, femu_slice_from_cstr("cp"), NULL) == FEMU_STORE_OK);
  for (int i = 0; i < 2; i++) {
    const char *fresh = sat_create(&e, "{\"displayName\":\"atb-del-d\",\"allowPasswordSignup\":true}");
    CHECK(strcmp(fresh, gone) != 0 && strcmp(fresh, late) != 0 && strcmp(fresh, kept) != 0);
    (void)sa3_victim(&e, fresh, "victim", "v@example.com", NULL);
  }
  CHECK(sa2_refused_with(&e, sac_client(&e, "lookup", sat_token_body(&e, gone_tok, NULL)), "TENANT_DELETED"));
  CHECK(sa2_secure_token_refusal(&e, sa2_token(&e, sa2_refresh_body(&e, gone_rt)), "TENANT_DELETED"));
  CHECK(sac_client(&e, "lookup", sat_token_body(&e, late_tok, NULL)) == 400U);
  CHECK(sa2_token(&e, sa2_refresh_body(&e, late_rt)) == 400U);
  /* The revived tenant is the checkpoint's incarnation: the refresh token the checkpoint held works again, and so
     does its ID token, as the tenant names no lifecycle epoch (test_strict_auth_4_restore_revives_tenant). */
  CHECK(sac_client(&e, "lookup", sat_token_body(&e, kept_tok, NULL)) == 200U);
  CHECK(sa2_token(&e, sa2_refresh_body(&e, kept_rt)) == 200U);
  sac_close(&e);
}

/* --- Imported Password Hashes: The Primitives --- */

static bool sa3_hex_is(const uint8_t *got, size_t len, const char *want_hex) {
  static const char kHex[] = "0123456789abcdef";
  if (strlen(want_hex) != 2U * len) return false;
  for (size_t i = 0U; i < len; i++) {
    if (want_hex[2U * i] != kHex[got[i] >> 4] || want_hex[2U * i + 1U] != kHex[got[i] & 15U]) {
      fprintf(stderr, "digest differs at byte %zu (want %s)\n", i, want_hex);
      return false;
    }
  }
  return true;
}

static femu_slice_t sa3_repeat(femu_arena_t *arena, char c, size_t n) {
  uint8_t *p = (uint8_t *)femu_arena_alloc(arena, n + 1U);
  CHECK(p != NULL);
  memset(p, c, n);
  return femu_slice_from_bytes(p, n);
}

/* SHA-512 (FIPS 180-4, the "abc" and empty examples; the lengths around the padding boundary and a multi-block
   input against Python's hashlib), HMAC (RFC 2202 and RFC 4231, test case 2; a key longer than the block and a
   message longer than the stack buffer) and PBKDF2 (RFC 6070; RFC 7914 section 11 for SHA-256). */
static FEMU_TEST_NOINLINE void test_strict_auth_3_pwhash_digests(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 1U << 20));
  uint8_t out[128];
  femu_sha512(femu_slice_from_cstr("abc"), out);
  CHECK(sa3_hex_is(out, 64U, "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"));
  femu_sha512(femu_slice_from_bytes(NULL, 0U), out);
  CHECK(sa3_hex_is(out, 64U, "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"));
  femu_sha512(sa3_repeat(&arena, 'a', 111U), out);
  CHECK(sa3_hex_is(out, 64U, "fa9121c7b32b9e01733d034cfc78cbf67f926c7ed83e82200ef86818196921760b4beff48404df811b953828274461673c68d04e297b0eb7b2b4d60fc6b566a2"));
  femu_sha512(sa3_repeat(&arena, 'a', 112U), out);
  CHECK(sa3_hex_is(out, 64U, "c01d080efd492776a1c43bd23dd99d0a2e626d481e16782e75d54c2503b5dc32bd05f0f1ba33e568b88fd2d970929b719ecbb152f58f130a407c8830604b70ca"));
  femu_sha512(sa3_repeat(&arena, 'a', 300U), out);
  CHECK(sa3_hex_is(out, 64U, "a6a77010dd9696c23831e6549de51724df332c2075039b75fcfe6c2e6de42fbd3c80ed4073267e00c8c320712c3cdd9d65a96f90a3fe4a58a6b70a103be08e83"));

  static const struct {
    femu_pwhash_family_t family;
    size_t len;
    const char *jefe, *long_key;
  } kHmac[] = {
      {FEMU_PWHASH_FAMILY_MD5, 16U, "750c783e6ab0b503eaa86e310a5db738", "a3b6d95c7b913fbb69f790b6358e5624"},
      {FEMU_PWHASH_FAMILY_SHA1, 20U, "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79", "3b894c6632abff1507770c1b7b9ee1b03757a50a"},
      {FEMU_PWHASH_FAMILY_SHA256, 32U, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
       "39e89d462124b61321fe4c4be388f95ee0f39dcbf2c5f4a3d030732a7beda655"},
      {FEMU_PWHASH_FAMILY_SHA512, 64U,
       "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737",
       "d9ef7d5dae13ab4ecb43f2256b604872793855aa0a7d4146a411d1762837b95b02467069bb0e3e57726bee82fa21021e9bb670512e7b8ae8afe33db29ed8e040"},
  };
  for (size_t i = 0U; i < sizeof(kHmac) / sizeof(kHmac[0]); i++) {
    CHECK(femu_pwhash_digest_len(kHmac[i].family) == kHmac[i].len);
    CHECK(femu_pwhash_hmac(kHmac[i].family, femu_slice_from_cstr("Jefe"), femu_slice_from_cstr("what do ya want for nothing?"), out));
    CHECK(sa3_hex_is(out, kHmac[i].len, kHmac[i].jefe));
    CHECK(femu_pwhash_hmac(kHmac[i].family, sa3_repeat(&arena, (char)0xaa, 131U), sa3_repeat(&arena, 'm', 300U), out));
    CHECK(sa3_hex_is(out, kHmac[i].len, kHmac[i].long_key));
  }

  CHECK(femu_pwhash_pbkdf2(FEMU_PWHASH_FAMILY_SHA1, femu_slice_from_cstr("password"), femu_slice_from_cstr("salt"), 1U, out, 20U));
  CHECK(sa3_hex_is(out, 20U, "0c60c80f961f0e71f3a9b524af6012062fe037a6"));
  CHECK(femu_pwhash_pbkdf2(FEMU_PWHASH_FAMILY_SHA1, femu_slice_from_cstr("password"), femu_slice_from_cstr("salt"), 2U, out, 20U));
  CHECK(sa3_hex_is(out, 20U, "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957"));
  CHECK(femu_pwhash_pbkdf2(FEMU_PWHASH_FAMILY_SHA1, femu_slice_from_cstr("passwordPASSWORDpassword"),
                           femu_slice_from_cstr("saltSALTsaltSALTsaltSALTsaltSALTsalt"), 4096U, out, 25U));
  CHECK(sa3_hex_is(out, 25U, "3d2eec4fe41c849b80c8d83662c0e44a8b291a964cf2f07038"));
  CHECK(femu_pwhash_pbkdf2(FEMU_PWHASH_FAMILY_SHA256, femu_slice_from_cstr("passwd"), femu_slice_from_cstr("salt"), 1U, out, 64U));
  CHECK(sa3_hex_is(out, 64U, "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783"));
  CHECK(femu_pwhash_pbkdf2(FEMU_PWHASH_FAMILY_SHA256, femu_slice_from_cstr("password"), femu_slice_from_cstr("salt"), 2U, out, 40U));
  CHECK(sa3_hex_is(out, 40U, "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43830651afcb5c862f"));
  /* No iteration and no output are outside the function; nothing is written for them. */
  memset(out, 0x5a, sizeof(out));
  CHECK(!femu_pwhash_pbkdf2(FEMU_PWHASH_FAMILY_SHA1, femu_slice_from_cstr("password"), femu_slice_from_cstr("salt"), 0U, out, 20U));
  CHECK(!femu_pwhash_pbkdf2(FEMU_PWHASH_FAMILY_SHA1, femu_slice_from_cstr("password"), femu_slice_from_cstr("salt"), 1U, out, 0U));
  CHECK(out[0] == 0x5aU && out[19] == 0x5aU);
  femu_arena_destroy(&arena);
}

/* scrypt (RFC 7914 section 12, and OpenSSL's for several lanes and an output that is no multiple of the digest),
   AES-256 in counter mode from a zero counter (OpenSSL's `aes-256-ctr`; FIPS 197 appendix C.3 is its first block's
   cipher) and the parameters outside the function. */
static FEMU_TEST_NOINLINE void test_strict_auth_3_pwhash_scrypt(void) {
  uint8_t out[80];
  femu_slice_t empty = femu_slice_from_bytes(NULL, 0U);
  CHECK(femu_pwhash_scrypt(empty, empty, 4U, 1U, 1U, out, 64U));
  CHECK(sa3_hex_is(out, 64U, "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906"));
  CHECK(femu_pwhash_scrypt(femu_slice_from_cstr("password"), femu_slice_from_cstr("NaCl"), 10U, 8U, 16U, out, 64U));
  CHECK(sa3_hex_is(out, 64U, "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b3731622eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640"));
  CHECK(femu_pwhash_scrypt(femu_slice_from_cstr("pw"), femu_slice_from_cstr("s"), 1U, 2U, 3U, out, 70U));
  CHECK(sa3_hex_is(out, 70U, "b1979baaae033cb60694f473b0d4d59f9555e2fc654e711e09035d3f85cace80ecedee1c3c2d4a9518d938e593a831455ea3608c4dd1c4cbedf7e0631c7479db41f4f4445a5c"));
  /* Outside the function: no block size, no lane, no output, N at or above 2^(16r), r * p at 2^30, and memory above
     the bound (2^20 blocks of 1 KiB; 2^17 lanes of 1 KiB). */
  memset(out, 0x5a, sizeof(out));
  CHECK(!femu_pwhash_scrypt(empty, empty, 4U, 0U, 1U, out, 64U));
  CHECK(!femu_pwhash_scrypt(empty, empty, 4U, 1U, 0U, out, 64U));
  CHECK(!femu_pwhash_scrypt(empty, empty, 4U, 1U, 1U, out, 0U));
  CHECK(!femu_pwhash_scrypt(empty, empty, 16U, 1U, 1U, out, 64U));
  CHECK(!femu_pwhash_scrypt(empty, empty, 64U, 8U, 1U, out, 64U));
  CHECK(!femu_pwhash_scrypt(empty, empty, 4U, 1U << 15, 1U << 15, out, 64U));
  CHECK(!femu_pwhash_scrypt(empty, empty, 20U, 8U, 1U, out, 64U));
  CHECK(!femu_pwhash_scrypt(empty, empty, 1U, 8U, 1U << 17, out, 64U));
  CHECK(out[0] == 0x5aU && out[63] == 0x5aU);
  /* N = 2^15 with r = 1 is inside (log_n < 16r). */
  CHECK(femu_pwhash_scrypt(empty, empty, 15U, 1U, 1U, out, 8U));

  uint8_t key[32], data[40];
  for (size_t i = 0U; i < 32U; i++) key[i] = (uint8_t)i;
  memset(data, 0, sizeof(data));
  femu_pwhash_aes256_ctr_zero_iv(key, data, sizeof(data));
  CHECK(sa3_hex_is(data, 40U, "f29000b62a499fd0a9f39a6add2e7780f05d76ae4ab99fe5a6f69b3148c2363d0ebcb5deb52c83bd"));
  /* The stream is XORed: applying it again restores the input, and a prefix is the prefix of the stream. */
  femu_pwhash_aes256_ctr_zero_iv(key, data, sizeof(data));
  for (size_t i = 0U; i < sizeof(data); i++) CHECK(data[i] == 0U);
  femu_pwhash_aes256_ctr_zero_iv(key, data, 16U);
  CHECK(sa3_hex_is(data, 16U, "f29000b62a499fd0a9f39a6add2e7780") && data[16] == 0U);
  femu_pwhash_aes256_ctr_zero_iv(key, data, 0U);
  CHECK(sa3_hex_is(data, 16U, "f29000b62a499fd0a9f39a6add2e7780"));
}

/* BLAKE2b (RFC 7693 appendix A; other lengths against Python's hashlib) and Argon2 (RFC 9106 section 5.3; the
   other variants, version 1.0, long and short tags, one and several lanes against OpenSSL). */
static FEMU_TEST_NOINLINE void test_strict_auth_3_pwhash_argon2(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 1U << 20));
  uint8_t out[128];
  femu_blake2b(femu_slice_from_cstr("abc"), out, 64U);
  CHECK(sa3_hex_is(out, 64U, "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"));
  femu_blake2b(femu_slice_from_bytes(NULL, 0U), out, 32U);
  CHECK(sa3_hex_is(out, 32U, "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8"));
  femu_blake2b(sa3_repeat(&arena, 'x', 128U), out, 7U);
  CHECK(sa3_hex_is(out, 7U, "8d89dcc02e678d"));
  femu_blake2b(sa3_repeat(&arena, 'x', 129U), out, 64U);
  CHECK(sa3_hex_is(out, 64U, "362a53bbe2ec08097b2f358a41d0e153aeed4c132af928400872413650e7bf22f9ae428ff73770170bbd95f935e5dd1953c17de8c7264c72d1f99303bf22dfaa"));
  femu_blake2b(sa3_repeat(&arena, 'y', 256U), out, 64U);
  CHECK(sa3_hex_is(out, 64U, "88fae5ed39dccbc801bee57a2bf4f1337e570b2c1a39f4062cfcf5dcb8e2b52fb4b794c857c030e78fa66e9b33568741488506f3ddaf5744ec1504d783b16fbf"));

  femu_slice_t none = femu_slice_from_bytes(NULL, 0U);
  CHECK(femu_pwhash_argon2(FEMU_ARGON2_ID, 0x13U, 3U, 32U, 4U, sa3_repeat(&arena, 1, 32U), sa3_repeat(&arena, 2, 16U),
                           sa3_repeat(&arena, 3, 8U), sa3_repeat(&arena, 4, 12U), out, 32U));
  CHECK(sa3_hex_is(out, 32U, "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"));
  static const struct {
    femu_argon2_variant_t variant;
    const char *lanes4, *version10, *tiny, *long_tag;
  } kRows[] = {
      {FEMU_ARGON2_D, "e30fd829ef500d9db24ee87a7aeee69e86f0b48ff556cefd44a90857988f22d1",
       "90473ad39196f9b23ee081e0686d79635806d99acac1296c5472585d55ce7cb4ecc3dd869205f053dee14869a99769020b9fc2a6523f41bbf1be229500fa99ce03e6ec07c5844c39e1d26c4fd15e544dba7d89a978c6eccd07052517e769c69430d21d86",
       "e3594fc5",
       "31e28e294de47c4c4aa68f48a44048196ef810b2f1bbf19548d84c152c27c5a9437ef4cc406b6d66c3fdc2472cf7f5cacef33f6718793d9c10fd6ef8f920616379"},
      {FEMU_ARGON2_I, "13b03e5b2c0e9cb718ca9daf14c95f1435519928bb874133c0d73c46bdcfc7b6",
       "f0e69cb07dfac11c648790d4cd9f8a50317c9fb089d04ede6a42cb179a11f1ab243030eebfd728c20bd4c4150956c451ab9913fb97f3517c1ac7a24f3a1bc982a8b0c5edf8af5cf372e27e5a70b7776f5183812e18063c1c1ccf0d35f06d3576271fe142",
       "6df8e3d8",
       "1be0be98c30feaa4fe14c701b995debc57439d8b039be2977b9497be6eab680b2ddc93d2f20715a2f29ffa0271b0678cc429ee9d3adbd594153103881d178fc1f4"},
      {FEMU_ARGON2_ID, "d5ca7eae4ce6e2269a2dd0362ca3927b49dc0d0e8b344cfadb9e9d499fd5409e",
       "9e7c0781b743a0e8531a17872ff07129b20ababc9d1663d9d5f153689813d2b455cddef902d3636457379f9d80670b20f36a9a52d1ecbba92b19bbda348d9831645121f00c3547b2e77814d14ab73f0cbc414882caf35eea3392a0d118c645148ebab950",
       "fbb0ca73",
       "9fc3b60a4da0e97be090cd7b83d30c45d208e44a4700f567f0b5d84f5f92df7b0629bd91262ac8704795154b3e6a9fbe2ac1e00aab532f4a60018dd65ae0a53c40"},
  };
  for (size_t i = 0U; i < sizeof(kRows) / sizeof(kRows[0]); i++) {
    femu_argon2_variant_t v = kRows[i].variant;
    CHECK(femu_pwhash_argon2(v, 0x13U, 2U, 64U, 4U, femu_slice_from_cstr("password"), femu_slice_from_cstr("somesalt"), none, none, out, 32U));
    CHECK(sa3_hex_is(out, 32U, kRows[i].lanes4));
    CHECK(femu_pwhash_argon2(v, 0x10U, 3U, 35U, 2U, femu_slice_from_cstr("password"), femu_slice_from_cstr("somesalt"), none, none, out, 100U));
    CHECK(sa3_hex_is(out, 100U, kRows[i].version10));
    CHECK(femu_pwhash_argon2(v, 0x13U, 1U, 8U, 1U, none, femu_slice_from_cstr("saltsalt"), femu_slice_from_cstr("key"),
                             femu_slice_from_cstr("assoc"), out, 4U));
    CHECK(sa3_hex_is(out, 4U, kRows[i].tiny));
    CHECK(femu_pwhash_argon2(v, 0x13U, 2U, 300U, 1U, femu_slice_from_cstr("password123"), femu_slice_from_cstr("salt-value-01"), none, none,
                             out, 65U));
    CHECK(sa3_hex_is(out, 65U, kRows[i].long_tag));
  }
  /* Outside the function: an unknown version, no pass, no lane, under 8 KiB a lane, a 7-byte salt, a 3-byte tag,
     and memory above the bound. Nothing is written. */
  femu_slice_t pw = femu_slice_from_cstr("password"), salt = femu_slice_from_cstr("somesalt");
  memset(out, 0x5a, sizeof(out));
  CHECK(!femu_pwhash_argon2(FEMU_ARGON2_ID, 0x12U, 2U, 64U, 1U, pw, salt, none, none, out, 32U));
  CHECK(!femu_pwhash_argon2(FEMU_ARGON2_ID, 0x13U, 0U, 64U, 1U, pw, salt, none, none, out, 32U));
  CHECK(!femu_pwhash_argon2(FEMU_ARGON2_ID, 0x13U, 2U, 64U, 0U, pw, salt, none, none, out, 32U));
  CHECK(!femu_pwhash_argon2(FEMU_ARGON2_ID, 0x13U, 2U, 7U, 1U, pw, salt, none, none, out, 32U));
  CHECK(!femu_pwhash_argon2(FEMU_ARGON2_ID, 0x13U, 2U, 15U, 2U, pw, salt, none, none, out, 32U));
  CHECK(!femu_pwhash_argon2(FEMU_ARGON2_ID, 0x13U, 2U, 64U, 1U, pw, femu_slice_from_cstr("7 bytes"), none, none, out, 32U));
  CHECK(!femu_pwhash_argon2(FEMU_ARGON2_ID, 0x13U, 2U, 64U, 1U, pw, salt, none, none, out, 3U));
  CHECK(!femu_pwhash_argon2(FEMU_ARGON2_ID, 0x13U, 1U, (128U << 10) + 1U, 1U, pw, salt, none, none, out, 32U));
  CHECK(out[0] == 0x5aU && out[31] == 0x5aU);
  /* The edges inside: 8 KiB for one lane, 16 for two. */
  CHECK(femu_pwhash_argon2(FEMU_ARGON2_ID, 0x13U, 1U, 8U, 1U, pw, salt, none, none, out, 4U));
  CHECK(femu_pwhash_argon2(FEMU_ARGON2_ID, 0x13U, 1U, 16U, 2U, pw, salt, none, none, out, 4U));
  femu_arena_destroy(&arena);
}

/* bcrypt: the Openwall crypt_blowfish vector, Apache htpasswd's hashes (the empty password, 72 bytes and beyond),
   and the strings the reference's parser refuses. */
static FEMU_TEST_NOINLINE void test_strict_auth_3_pwhash_bcrypt(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 1U << 20));
#define SA3_BC(pw, hash) femu_pwhash_bcrypt_verify(femu_slice_from_cstr(pw), femu_slice_from_cstr(hash))
  CHECK(SA3_BC("U*U", "$2a$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW"));
  CHECK(!SA3_BC("U*V", "$2a$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW"));
  CHECK(!SA3_BC("", "$2a$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW"));
  CHECK(SA3_BC("password123", "$2y$04$/e9./YrBnNAt4HkQWlaJqehxKkb9QmyiFws6v1bgeI.0Hg/4l4Ovy"));
  CHECK(!SA3_BC("password124", "$2y$04$/e9./YrBnNAt4HkQWlaJqehxKkb9QmyiFws6v1bgeI.0Hg/4l4Ovy"));
  CHECK(SA3_BC("", "$2y$05$FcMiMpDwPg5ZTphihxJ97.FLv0KtuBeBmjGcVUqmo.cF/CjdV9y.."));
  CHECK(!SA3_BC("a", "$2y$05$FcMiMpDwPg5ZTphihxJ97.FLv0KtuBeBmjGcVUqmo.cF/CjdV9y.."));
  /* The corpus vector (conformance/src/auth-account/hash-vectors.json, Python's bcrypt). */
  CHECK(SA3_BC("password123", "$2a$10$abcdefghijklmnopqrstuu0SYq8twpcthS10uxQ26rv0s3Obj8Ufu"));
  /* Every prefix names the same algorithm; the leading `$` and empty tokens are skipped; the cost is a `u32`. */
  CHECK(SA3_BC("password123", "$2b$04$/e9./YrBnNAt4HkQWlaJqehxKkb9QmyiFws6v1bgeI.0Hg/4l4Ovy"));
  CHECK(SA3_BC("password123", "$2x$04$/e9./YrBnNAt4HkQWlaJqehxKkb9QmyiFws6v1bgeI.0Hg/4l4Ovy"));
  CHECK(SA3_BC("password123", "$2a$04$/e9./YrBnNAt4HkQWlaJqehxKkb9QmyiFws6v1bgeI.0Hg/4l4Ovy"));
  CHECK(SA3_BC("password123", "2y$04$/e9./YrBnNAt4HkQWlaJqehxKkb9QmyiFws6v1bgeI.0Hg/4l4Ovy"));
  CHECK(SA3_BC("password123", "$$2y$$+4$/e9./YrBnNAt4HkQWlaJqehxKkb9QmyiFws6v1bgeI.0Hg/4l4Ovy$"));
  CHECK(SA3_BC("password123", "$2y$004$/e9./YrBnNAt4HkQWlaJqehxKkb9QmyiFws6v1bgeI.0Hg/4l4Ovy"));
  /* A password is cut at 72 bytes: 72 `a` and beyond are one key; 71 `a` then `X` is the last one that differs. */
  femu_slice_t a72 = sa3_repeat(&arena, 'a', 72U), a100 = sa3_repeat(&arena, 'a', 100U), a71 = sa3_repeat(&arena, 'a', 71U);
  femu_slice_t long_hash = femu_slice_from_cstr("$2y$06$gDOhpTPHe8CiCOJ6CklqzOuBvGXaAe2TtzEdejw6wicw3ZrdJeULS");
  CHECK(femu_pwhash_bcrypt_verify(a100, long_hash) && femu_pwhash_bcrypt_verify(a72, long_hash));
  CHECK(!femu_pwhash_bcrypt_verify(a71, long_hash));
  uint8_t *edge = (uint8_t *)femu_arena_alloc(&arena, 73U);
  CHECK(edge != NULL);
  memset(edge, 'a', 73U);
  edge[72] = 'X';
  femu_slice_t edge_hash = femu_slice_from_cstr("$2y$04$CeOBflTtchwlXNcAko55J.ZgYi0jYqc01MV9AI2b2.IBr7.lhUbNa");
  CHECK(femu_pwhash_bcrypt_verify(femu_slice_from_bytes(edge, 73U), edge_hash));
  CHECK(femu_pwhash_bcrypt_verify(a72, edge_hash)); /* the 73rd byte is past the cut */
  edge[71] = 'X';
  CHECK(!femu_pwhash_bcrypt_verify(femu_slice_from_bytes(edge, 73U), edge_hash));
  /* Refused: another prefix, a cost outside 4 to 31 or not a number, a wrong length, a foreign character, low bits
     set in the last character of the salt or of the hash, too few or too many tokens, nothing at all. */
  static const char *const kBad[] = {
      "$2c$04$/e9./YrBnNAt4HkQWlaJqehxKkb9QmyiFws6v1bgeI.0Hg/4l4Ovy",
      "$2$04$/e9./YrBnNAt4HkQWlaJqehxKkb9QmyiFws6v1bgeI.0Hg/4l4Ovy",
      "$2yy$04$/e9./YrBnNAt4HkQWlaJqehxKkb9QmyiFws6v1bgeI.0Hg/4l4Ovy",
      "$2y$03$/e9./YrBnNAt4HkQWlaJqehxKkb9QmyiFws6v1bgeI.0Hg/4l4Ovy",
      "$2y$32$/e9./YrBnNAt4HkQWlaJqehxKkb9QmyiFws6v1bgeI.0Hg/4l4Ovy",
      "$2y$4x$/e9./YrBnNAt4HkQWlaJqehxKkb9QmyiFws6v1bgeI.0Hg/4l4Ovy",
      "$2y$-4$/e9./YrBnNAt4HkQWlaJqehxKkb9QmyiFws6v1bgeI.0Hg/4l4Ovy",
      "$2y$+$/e9./YrBnNAt4HkQWlaJqehxKkb9QmyiFws6v1bgeI.0Hg/4l4Ovy",
      "$2y$4294967300$/e9./YrBnNAt4HkQWlaJqehxKkb9QmyiFws6v1bgeI.0Hg/4l4Ovy",
      "$2y$04$/e9./YrBnNAt4HkQWlaJqehxKkb9QmyiFws6v1bgeI.0Hg/4l4Ov",
      "$2y$04$/e9./YrBnNAt4HkQWlaJqehxKkb9QmyiFws6v1bgeI.0Hg/4l4Ovyy",
      "$2y$04$/e9./YrBnNAt4HkQWlaJqehxKkb9QmyiFws6v1bgeI.0Hg/4l4Ov!",
      "$2y$04$!e9./YrBnNAt4HkQWlaJqehxKkb9QmyiFws6v1bgeI.0Hg/4l4Ovy",
      "$2y$04$/e9./YrBnNAt4HkQWlaJqfhxKkb9QmyiFws6v1bgeI.0Hg/4l4Ovy",
      "$2y$04$/e9./YrBnNAt4HkQWlaJqehxKkb9QmyiFws6v1bgeI.0Hg/4l4Ovz",
      "$2y$04",
      "$2y$04$/e9./YrBnNAt4HkQWlaJqehxKkb9QmyiFws6v1bgeI.0Hg/4l4Ovy$x",
      "$$$",
      "",
  };
  for (size_t i = 0U; i < sizeof(kBad) / sizeof(kBad[0]); i++) {
    if (SA3_BC("password123", kBad[i])) fprintf(stderr, "bcrypt accepted invalid case %zu\n", i);
    CHECK(!SA3_BC("password123", kBad[i]));
  }
#undef SA3_BC
  femu_arena_destroy(&arena);
}

/* --- Imported Password Hashes: batchCreate and the Password Sign-In --- */

static const char kSa3BatchCreate[] = "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:batchCreate";
static const char kSa3Lookup[] = "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:lookup";
static const char kSa3Imported[] = "{\"kind\":\"identitytoolkit#UploadAccountResponse\"}";

/* The corpus vectors (conformance/src/auth-account/hash-vectors.json, recorded against production): every hash is
   of `password123`. Each row is a name, the request's options and the user's members. */
static const struct {
  const char *name, *options, *user;
} kSa3Vectors[] = {
    {"ARGON2-ARGON2_D",
     "\"argon2Parameters\":{\"hashLengthBytes\":32,\"hashType\":\"ARGON2_D\",\"iterations\":2,\"memoryCostKib\":1024,\"parallelism\":1},\"hashAlgorithm\":\"ARGON2\"",
     "\"passwordHash\":\"spCiDD+UUE/Pu2A4QBznc8bQuvTPQuqU4MquEnjbV0Q=\",\"salt\":\"c2FsdC12YWx1ZS0wMQ==\""},
    {"ARGON2-ARGON2_I",
     "\"argon2Parameters\":{\"hashLengthBytes\":32,\"hashType\":\"ARGON2_I\",\"iterations\":2,\"memoryCostKib\":1024,\"parallelism\":1},\"hashAlgorithm\":\"ARGON2\"",
     "\"passwordHash\":\"9dFV2IabJDAfZVjn9BLMNb3TRcKicRmyARV6EmT6afo=\",\"salt\":\"c2FsdC12YWx1ZS0wMQ==\""},
    {"ARGON2-ARGON2_ID",
     "\"argon2Parameters\":{\"hashLengthBytes\":32,\"hashType\":\"ARGON2_ID\",\"iterations\":2,\"memoryCostKib\":1024,\"parallelism\":1},\"hashAlgorithm\":\"ARGON2\"",
     "\"passwordHash\":\"alx7x9eUA2KklCuymrWnfeHBRWv/eYcXCHgBxUXS19M=\",\"salt\":\"c2FsdC12YWx1ZS0wMQ==\""},
    {"BCRYPT",
     "\"hashAlgorithm\":\"BCRYPT\"",
     "\"passwordHash\":\"JDJhJDEwJGFiY2RlZmdoaWprbG1ub3BxcnN0dXUwU1lxOHR3cGN0aFMxMHV4UTI2cnYwczNPYmo4VWZ1\""},
    {"HMAC_MD5-default",
     "\"hashAlgorithm\":\"HMAC_MD5\",\"signerKey\":\"ZmlyZWVtdS10ZXN0LXNpZ25lci1rZXktbm90LWEtc2VjcmV0LTAxMjM0NTY3ODk=\"",
     "\"passwordHash\":\"QtUxMKEzmP6zJlwzAtMDpw==\",\"salt\":\"c2FsdC12YWx1ZS0wMQ==\""},
    {"HMAC_MD5-salt-and-password",
     "\"hashAlgorithm\":\"HMAC_MD5\",\"passwordHashOrder\":\"SALT_AND_PASSWORD\",\"signerKey\":\"ZmlyZWVtdS10ZXN0LXNpZ25lci1rZXktbm90LWEtc2VjcmV0LTAxMjM0NTY3ODk=\"",
     "\"passwordHash\":\"bK8V+ubgAu+W22poiuKsjQ==\",\"salt\":\"c2FsdC12YWx1ZS0wMQ==\""},
    {"HMAC_SHA1-default",
     "\"hashAlgorithm\":\"HMAC_SHA1\",\"signerKey\":\"ZmlyZWVtdS10ZXN0LXNpZ25lci1rZXktbm90LWEtc2VjcmV0LTAxMjM0NTY3ODk=\"",
     "\"passwordHash\":\"QYQ8FPnmQ8Csm5xJL4jVV+d/+rk=\",\"salt\":\"c2FsdC12YWx1ZS0wMQ==\""},
    {"HMAC_SHA1-salt-and-password",
     "\"hashAlgorithm\":\"HMAC_SHA1\",\"passwordHashOrder\":\"SALT_AND_PASSWORD\",\"signerKey\":\"ZmlyZWVtdS10ZXN0LXNpZ25lci1rZXktbm90LWEtc2VjcmV0LTAxMjM0NTY3ODk=\"",
     "\"passwordHash\":\"/IgSkcVC9AJewSTrOQY7jRVv0wY=\",\"salt\":\"c2FsdC12YWx1ZS0wMQ==\""},
    {"HMAC_SHA256-default",
     "\"hashAlgorithm\":\"HMAC_SHA256\",\"signerKey\":\"ZmlyZWVtdS10ZXN0LXNpZ25lci1rZXktbm90LWEtc2VjcmV0LTAxMjM0NTY3ODk=\"",
     "\"passwordHash\":\"8VgjOzrpgL/hh8e7rOukk+Gsnf+Fhf96IUGbGTINfDk=\",\"salt\":\"c2FsdC12YWx1ZS0wMQ==\""},
    {"HMAC_SHA256-salt-and-password",
     "\"hashAlgorithm\":\"HMAC_SHA256\",\"passwordHashOrder\":\"SALT_AND_PASSWORD\",\"signerKey\":\"ZmlyZWVtdS10ZXN0LXNpZ25lci1rZXktbm90LWEtc2VjcmV0LTAxMjM0NTY3ODk=\"",
     "\"passwordHash\":\"pBT7xLqk1MCIepnbFQe4fugpS+9zs1I8Zb2afQRHHx4=\",\"salt\":\"c2FsdC12YWx1ZS0wMQ==\""},
    {"HMAC_SHA512-default",
     "\"hashAlgorithm\":\"HMAC_SHA512\",\"signerKey\":\"ZmlyZWVtdS10ZXN0LXNpZ25lci1rZXktbm90LWEtc2VjcmV0LTAxMjM0NTY3ODk=\"",
     "\"passwordHash\":\"k0GYi4OwNw31kJfwJsvnvxPuGFHgZeWaDaO0f46gIl+fJgm+s73V51oSiFnDU+khFMUnYyqn46ItS+fYGzxEUg==\",\"salt\":\"c2FsdC12YWx1ZS0wMQ==\""},
    {"HMAC_SHA512-salt-and-password",
     "\"hashAlgorithm\":\"HMAC_SHA512\",\"passwordHashOrder\":\"SALT_AND_PASSWORD\",\"signerKey\":\"ZmlyZWVtdS10ZXN0LXNpZ25lci1rZXktbm90LWEtc2VjcmV0LTAxMjM0NTY3ODk=\"",
     "\"passwordHash\":\"oywSYQrvtBeI209UYccdtodpJp4ZO75D1StooIrQ95BfKLqdbpPt/E/NwNfgC5SmIdSTjtFz8U0v9rz2OE2OUQ==\",\"salt\":\"c2FsdC12YWx1ZS0wMQ==\""},
    {"MD5-r0",
     "\"hashAlgorithm\":\"MD5\",\"rounds\":0",
     "\"passwordHash\":\"NTVjZGM2NWFmNjgyMjNiMDI3YzY5NTI3OGExOGM3Mzg=\",\"salt\":\"c2FsdC12YWx1ZS0wMQ==\""},
    {"MD5-r1",
     "\"hashAlgorithm\":\"MD5\",\"rounds\":1",
     "\"passwordHash\":\"OTUzMTNiMjYzNWVhZjNlNjc4NTVjY2FhMjg1MGFmNTU=\",\"salt\":\"c2FsdC12YWx1ZS0wMQ==\""},
    {"MD5-r2",
     "\"hashAlgorithm\":\"MD5\",\"rounds\":2",
     "\"passwordHash\":\"YjU2MzU3NjUwMzg2OTc1MDk4ODI3ZTllNzJkZjJkMTM=\",\"salt\":\"c2FsdC12YWx1ZS0wMQ==\""},
    {"PBKDF2_SHA256",
     "\"hashAlgorithm\":\"PBKDF2_SHA256\",\"rounds\":1000",
     "\"passwordHash\":\"kCPjarpBbvCKB586M6v7ELi8bZU6G8MqbdDxxWBWFSw=\",\"salt\":\"c2FsdC12YWx1ZS0wMQ==\""},
    {"PBKDF_SHA1",
     "\"hashAlgorithm\":\"PBKDF_SHA1\",\"rounds\":1000",
     "\"passwordHash\":\"IWZWjqgZ+tNB9FhoHHHtNRWdU5I=\",\"salt\":\"c2FsdC12YWx1ZS0wMQ==\""},
    {"PBKDF_SHA1-dk64",
     "\"hashAlgorithm\":\"PBKDF_SHA1\",\"rounds\":1000",
     "\"passwordHash\":\"IWZWjqgZ+tNB9FhoHHHtNRWdU5L2jhiSmB6JzvsSYmvTkenQR4JvJetZejxwE6Q5G855Y4PqB78ctR1Zl/y9Bw==\",\"salt\":\"c2FsdC12YWx1ZS0wMQ==\""},
    {"SCRYPT",
     "\"hashAlgorithm\":\"SCRYPT\",\"memoryCost\":14,\"rounds\":8,\"saltSeparator\":\"AQ==\",\"signerKey\":\"ZmlyZWVtdS10ZXN0LXNpZ25lci1rZXktbm90LWEtc2VjcmV0LTAxMjM0NTY3ODk=\"",
     "\"passwordHash\":\"kpTohCD16EXInbtG8sZ026wT5qRpnJowl3OllMYOvbQgh4hjocr2yXNmGSITBS8=\",\"salt\":\"c2FsdC12YWx1ZS0wMQ==\""},
    {"SHA1-r1",
     "\"hashAlgorithm\":\"SHA1\",\"rounds\":1",
     "\"passwordHash\":\"zhQgjrJfwsWZHkAe+mD3cOhzesE=\",\"salt\":\"c2FsdC12YWx1ZS0wMQ==\""},
    {"SHA1-r1-password-and-salt",
     "\"hashAlgorithm\":\"SHA1\",\"passwordHashOrder\":\"PASSWORD_AND_SALT\",\"rounds\":1",
     "\"passwordHash\":\"mPKMKYJQKWJjExqk3q7Df3+DvIc=\",\"salt\":\"c2FsdC12YWx1ZS0wMQ==\""},
    {"SHA1-r2",
     "\"hashAlgorithm\":\"SHA1\",\"rounds\":2",
     "\"passwordHash\":\"+YsnGyLcSSqd7nPHgOEKTemsRhk=\",\"salt\":\"c2FsdC12YWx1ZS0wMQ==\""},
    {"SHA256-r1",
     "\"hashAlgorithm\":\"SHA256\",\"rounds\":1",
     "\"passwordHash\":\"7tZoySWNSBRvpfduGo1x1tSJvVEUZXAyNu/ieLbD9BM=\",\"salt\":\"c2FsdC12YWx1ZS0wMQ==\""},
    {"SHA256-r1-password-and-salt",
     "\"hashAlgorithm\":\"SHA256\",\"passwordHashOrder\":\"PASSWORD_AND_SALT\",\"rounds\":1",
     "\"passwordHash\":\"vFHYE9iVQNBq3XkD5EW0zExF2wUkNLOFbG/Fh1XR7gc=\",\"salt\":\"c2FsdC12YWx1ZS0wMQ==\""},
    {"SHA256-r2",
     "\"hashAlgorithm\":\"SHA256\",\"rounds\":2",
     "\"passwordHash\":\"MJOEsRWTi8DLIjW6uLJPLgfPp1aFYVndDtvjlOuQQms=\",\"salt\":\"c2FsdC12YWx1ZS0wMQ==\""},
    {"SHA512-r1",
     "\"hashAlgorithm\":\"SHA512\",\"rounds\":1",
     "\"passwordHash\":\"U2hsVTQPjSD6VGRgJQBG1ys3wV6c/9shj4KNnc9ohcITCRP2HnsS2YNmh4qlT/XO5xcvwArPtxbOKG1SYUSCpA==\",\"salt\":\"c2FsdC12YWx1ZS0wMQ==\""},
    {"SHA512-r1-password-and-salt",
     "\"hashAlgorithm\":\"SHA512\",\"passwordHashOrder\":\"PASSWORD_AND_SALT\",\"rounds\":1",
     "\"passwordHash\":\"Rxfl9OMRX7PyrEmcvXnd4c8E5yK9oziPt0/DOhv0O9+YFxl29ShUt1Wup2ZojDovw3tYd7gopfgze0M3Tdb5hQ==\",\"salt\":\"c2FsdC12YWx1ZS0wMQ==\""},
    {"SHA512-r2",
     "\"hashAlgorithm\":\"SHA512\",\"rounds\":2",
     "\"passwordHash\":\"UsUjyCk7QUSv96clbd1VyQEfbZYzzwCYGol26dxFuGEeBgchfnddXJf+VWHBNo/CaB+6qSByIIW7BzCTKAKOWQ==\",\"salt\":\"c2FsdC12YWx1ZS0wMQ==\""},
    {"STANDARD_SCRYPT",
     "\"blockSize\":8,\"cpuMemCost\":1024,\"dkLen\":64,\"hashAlgorithm\":\"STANDARD_SCRYPT\",\"parallelization\":1",
     "\"passwordHash\":\"EQFJM7AIB7I23wfy+f49HdwfnK7bk71NUdDqZKXxlGWQ2PLdf3W8qjoMipB3uyPGw9fA4/V82/RpSesOoVkU7A==\",\"salt\":\"c2FsdC12YWx1ZS0wMQ==\""},
};

/* `{<options>,"users":[{"localId":"<uid>","email":"<uid>@example.com"[,<user>]}]}` posted by the owner. */
static uint16_t sa3_import(sac_env_t *e, const char *path, const char *options, const char *uid, const char *user) {
  size_t cap = strlen(options) + strlen(uid) * 2U + strlen(user) + 128U;
  char *body = (char *)femu_arena_alloc(&e->arena, cap);
  CHECK(body != NULL);
  snprintf(body, cap, "{%s%s\"users\":[{\"localId\":\"%s\",\"email\":\"%s@example.com\"%s%s}]}", options,
           options[0] != '\0' ? "," : "", uid, uid, user[0] != '\0' ? "," : "", user);
  return sac_owner_post(e, path, body);
}

static uint16_t sa3_sign_in(sac_env_t *e, const char *uid, const char *password, const char *tenant) {
  char *body = (char *)femu_arena_alloc(&e->arena, strlen(password) + 512U);
  CHECK(body != NULL);
  snprintf(body, strlen(password) + 512U, "{\"email\":\"%s@example.com\",\"password\":\"%s\",\"returnSecureToken\":true%s%s%s}",
           uid, password, tenant != NULL ? ",\"tenantId\":\"" : "", tenant != NULL ? tenant : "", tenant != NULL ? "\"" : "");
  return sac_client(e, "signInWithPassword", body);
}

/* Whether the project's stored account `uid` holds an imported hash (rather than this emulator's digest). */
static bool sa3_stores_imported_hash(sac_env_t *e, const char *uid) {
  char key[160];
  femu_slice_t stored;
  snprintf(key, sizeof(key), "uid/%s", uid);
  CHECK(femu_btree_get(&e->svc.auth_store, femu_slice_from_cstr(key), &stored));
  char *text = (char *)sa2_cstr(&e->arena, stored);
  return strstr(text, "\"passwordHash\":\"{") != NULL;
}

static bool sa3_backend_error(sac_env_t *e, uint16_t st) {
  return sac_is(e, st, 500U, "{\"error\":{\"code\":500,\"message\":\"Internal error encountered.\"") &&
         sac_has(e, "\"reason\":\"backendError\"") && sac_has(e, "\"status\":\"INTERNAL\"");
}

/* Every algorithm of the corpus (admin/import-hash/<algorithm>): the import is accepted, the right password signs
   in, a wrong one does not, and the first sign-in replaces the imported hash with the emulator's digest, after
   which both answers stay. The lookup redacts the hash and stamps it with the import's time. */
static FEMU_TEST_NOINLINE void test_strict_auth_3_import_hash_sign_in(void) {
  sac_env_t e;
  sat_open(&e, SAC_EXACT);
  for (size_t i = 0U; i < sizeof(kSa3Vectors) / sizeof(kSa3Vectors[0]); i++) {
    char uid[48];
    snprintf(uid, sizeof(uid), "hash-%zu", i);
    uint16_t st = sa3_import(&e, kSa3BatchCreate, kSa3Vectors[i].options, uid, kSa3Vectors[i].user);
    if (st != 200U || !sac_body_is(&e, kSa3Imported)) fprintf(stderr, "vector %s\n", kSa3Vectors[i].name);
    CHECK(st == 200U && sac_body_is(&e, kSa3Imported));
    CHECK(sa3_stores_imported_hash(&e, uid));
    CHECK(sa2_refused_with(&e, sa3_sign_in(&e, uid, "password124", NULL), "INVALID_LOGIN_CREDENTIALS"));
    CHECK(sa3_stores_imported_hash(&e, uid));
    e.c.now = femu_i128_from_sec_nanos(1700004100LL, 0U);
    st = sa3_sign_in(&e, uid, "password123", NULL);
    if (st != 200U) fprintf(stderr, "vector %s: %u %.*s\n", kSa3Vectors[i].name, (unsigned)st, (int)e.c.body.len, (const char *)e.c.body.ptr);
    CHECK(st == 200U && strcmp(sa2_member(&e, "localId"), uid) == 0 && sa2_member(&e, "idToken")[0] != '\0');
    CHECK(!sa3_stores_imported_hash(&e, uid));
    CHECK(sa2_refused_with(&e, sa3_sign_in(&e, uid, "password124", NULL), "INVALID_LOGIN_CREDENTIALS"));
    CHECK(sa3_sign_in(&e, uid, "password123", NULL) == 200U);
    /* The password's time is the import's, not the first sign-in's. */
    char body[96];
    snprintf(body, sizeof(body), "{\"localId\":[\"%s\"]}", uid);
    CHECK(sac_is(&e, sac_owner_post(&e, kSa3Lookup, body), 200U, "\"passwordHash\":\"UkVEQUNURUQ=\""));
    CHECK(sac_has(&e, "\"passwordUpdatedAt\":1700004000000") && sac_has(&e, "\"providerId\":\"password\""));
    CHECK(sac_has(&e, "\"lastLoginAt\":\"1700004100000\""));
    e.c.now = femu_i128_from_sec_nanos(1700004000LL, 0U);
  }
  sac_close(&e);
}

/* The request's hash options are judged before any row (admin/import-hash/errors, `spec_from_options`): one
   refusal for the whole request, nothing imported. The edges inside each range are accepted. */
static FEMU_TEST_NOINLINE void test_strict_auth_3_import_hash_options(void) {
  static const char kArgon[] = "\"hashAlgorithm\":\"ARGON2\",\"argon2Parameters\":";
  static const struct {
    const char *options, *refusal; /* NULL: accepted */
  } kRows[] = {
      {"\"hashAlgorithm\":\"NOT_A_HASH\"", "INVALID_HASH_ALGORITHM"},
      {"\"hashAlgorithm\":\"\"", "INVALID_HASH_ALGORITHM"},
      {"\"hashAlgorithm\":\"md5\"", "INVALID_HASH_ALGORITHM"},
      {"\"hashAlgorithm\":\"MD5\\u0000\"", "INVALID_HASH_ALGORITHM"},
      {"\"hashAlgorithm\":\"MD5\\n\"", "INVALID_HASH_ALGORITHM"},
      {"\"hashAlgorithm\":\"MD5 \"", "INVALID_HASH_ALGORITHM"},
      {"\"hashAlgorithm\":\"HASH_ALGORITHM_UNSPECIFIED\"", "INVALID_HASH_ALGORITHM"},
      {"\"hashAlgorithm\":7", "MISSING_HASH_ALGORITHM"},
      {"\"hashAlgorithm\":[\"MD5\"]", "MISSING_HASH_ALGORITHM"},
      {"\"hashAlgorithm\":null", NULL},
      /* MD5 and SHA: 0 to 8192 rounds, absent or null is 0; an integer only. */
      {"\"hashAlgorithm\":\"MD5\"", NULL},
      {"\"hashAlgorithm\":\"MD5\",\"rounds\":null", NULL},
      {"\"hashAlgorithm\":\"MD5\",\"rounds\":0", NULL},
      {"\"hashAlgorithm\":\"MD5\",\"rounds\":8192", NULL},
      {"\"hashAlgorithm\":\"MD5\",\"rounds\":8193", "INVALID_HASH_ROUNDS"},
      {"\"hashAlgorithm\":\"MD5\",\"rounds\":-1", "INVALID_HASH_ROUNDS"},
      {"\"hashAlgorithm\":\"MD5\",\"rounds\":\"1\"", "INVALID_HASH_ROUNDS"},
      {"\"hashAlgorithm\":\"MD5\",\"rounds\":1.5", "INVALID_HASH_ROUNDS"},
      {"\"hashAlgorithm\":\"MD5\",\"rounds\":4294967297", "INVALID_HASH_ROUNDS"},
      {"\"hashAlgorithm\":\"SHA1\",\"rounds\":8192", NULL},
      {"\"hashAlgorithm\":\"SHA1\",\"rounds\":8193", "INVALID_HASH_ROUNDS"},
      {"\"hashAlgorithm\":\"SHA256\",\"rounds\":8193", "INVALID_HASH_ROUNDS"},
      {"\"hashAlgorithm\":\"SHA512\",\"rounds\":8193", "INVALID_HASH_ROUNDS"},
      {"\"hashAlgorithm\":\"SHA512\"", NULL},
      /* HMAC: a key, except that HMAC_SHA512 is accepted without one. */
      {"\"hashAlgorithm\":\"HMAC_MD5\"", "EMPTY_HASH_KEY"},
      {"\"hashAlgorithm\":\"HMAC_SHA1\"", "EMPTY_HASH_KEY"},
      {"\"hashAlgorithm\":\"HMAC_SHA256\",\"signerKey\":\"\"", "EMPTY_HASH_KEY"},
      {"\"hashAlgorithm\":\"HMAC_SHA256\",\"signerKey\":\"!!\"", "EMPTY_HASH_KEY"},
      {"\"hashAlgorithm\":\"HMAC_SHA256\",\"signerKey\":7", "EMPTY_HASH_KEY"},
      {"\"hashAlgorithm\":\"HMAC_SHA256\",\"signerKey\":\"a2V5\"", NULL},
      {"\"hashAlgorithm\":\"HMAC_SHA512\"", NULL},
      /* PBKDF: 1 to 120000 rounds. */
      {"\"hashAlgorithm\":\"PBKDF_SHA1\"", "INVALID_HASH_ROUNDS"},
      {"\"hashAlgorithm\":\"PBKDF_SHA1\",\"rounds\":null", "INVALID_HASH_ROUNDS"},
      {"\"hashAlgorithm\":\"PBKDF_SHA1\",\"rounds\":0", "INVALID_HASH_ROUNDS"},
      {"\"hashAlgorithm\":\"PBKDF_SHA1\",\"rounds\":1", NULL},
      {"\"hashAlgorithm\":\"PBKDF_SHA1\",\"rounds\":120000", NULL},
      {"\"hashAlgorithm\":\"PBKDF_SHA1\",\"rounds\":120001", "INVALID_HASH_ROUNDS"},
      {"\"hashAlgorithm\":\"PBKDF2_SHA256\",\"rounds\":120000", NULL},
      {"\"hashAlgorithm\":\"PBKDF2_SHA256\",\"rounds\":120001", "INVALID_HASH_ROUNDS"},
      {"\"hashAlgorithm\":\"PBKDF2_SHA256\",\"rounds\":0", "INVALID_HASH_ROUNDS"},
      /* Firebase scrypt: 1 to 8 rounds (judged first), a memory cost of 1 to 14; no key is required. */
      {"\"hashAlgorithm\":\"SCRYPT\",\"rounds\":8,\"memoryCost\":14", NULL},
      {"\"hashAlgorithm\":\"SCRYPT\",\"rounds\":1,\"memoryCost\":1", NULL},
      {"\"hashAlgorithm\":\"SCRYPT\",\"rounds\":9,\"memoryCost\":14", "INVALID_HASH_ROUNDS"},
      {"\"hashAlgorithm\":\"SCRYPT\",\"rounds\":0,\"memoryCost\":14", "INVALID_HASH_ROUNDS"},
      {"\"hashAlgorithm\":\"SCRYPT\",\"memoryCost\":14", "INVALID_HASH_ROUNDS"},
      {"\"hashAlgorithm\":\"SCRYPT\",\"rounds\":9,\"memoryCost\":15", "INVALID_HASH_ROUNDS"},
      {"\"hashAlgorithm\":\"SCRYPT\",\"rounds\":8,\"memoryCost\":15", "INVALID_HASH_MEMORY_COSTS"},
      {"\"hashAlgorithm\":\"SCRYPT\",\"rounds\":8,\"memoryCost\":0", "INVALID_HASH_MEMORY_COSTS"},
      {"\"hashAlgorithm\":\"SCRYPT\",\"rounds\":8", "INVALID_HASH_MEMORY_COSTS"},
      {"\"hashAlgorithm\":\"SCRYPT\",\"rounds\":8,\"memoryCost\":256", "INVALID_HASH_MEMORY_COSTS"},
      /* Standard scrypt: a power of two above 1, and memory within the bounds (128 * r * N <= 32 MiB, times p <=
         128 MiB, p <= 16, dkLen 1 to 1024). */
      {"\"hashAlgorithm\":\"STANDARD_SCRYPT\",\"cpuMemCost\":2,\"blockSize\":1,\"parallelization\":1,\"dkLen\":1", NULL},
      {"\"hashAlgorithm\":\"STANDARD_SCRYPT\",\"cpuMemCost\":32768,\"blockSize\":8,\"parallelization\":4,\"dkLen\":1024", NULL},
      {"\"hashAlgorithm\":\"STANDARD_SCRYPT\",\"cpuMemCost\":1024,\"blockSize\":8,\"parallelization\":16,\"dkLen\":32", NULL},
      {"\"hashAlgorithm\":\"STANDARD_SCRYPT\",\"blockSize\":8,\"parallelization\":1,\"dkLen\":32", "INVALID_HASH_PARAMETER"},
      {"\"hashAlgorithm\":\"STANDARD_SCRYPT\",\"cpuMemCost\":1,\"blockSize\":8,\"parallelization\":1,\"dkLen\":32", "INVALID_HASH_PARAMETER"},
      {"\"hashAlgorithm\":\"STANDARD_SCRYPT\",\"cpuMemCost\":0,\"blockSize\":8,\"parallelization\":1,\"dkLen\":32", "INVALID_HASH_PARAMETER"},
      {"\"hashAlgorithm\":\"STANDARD_SCRYPT\",\"cpuMemCost\":1000,\"blockSize\":8,\"parallelization\":1,\"dkLen\":32", "INVALID_HASH_PARAMETER"},
      {"\"hashAlgorithm\":\"STANDARD_SCRYPT\",\"cpuMemCost\":-2,\"blockSize\":8,\"parallelization\":1,\"dkLen\":32", "INVALID_HASH_PARAMETER"},
      {"\"hashAlgorithm\":\"STANDARD_SCRYPT\",\"cpuMemCost\":1024,\"blockSize\":0,\"parallelization\":1,\"dkLen\":32", "INVALID_HASH_PARAMETER"},
      {"\"hashAlgorithm\":\"STANDARD_SCRYPT\",\"cpuMemCost\":1024,\"blockSize\":8,\"parallelization\":0,\"dkLen\":32", "INVALID_HASH_PARAMETER"},
      {"\"hashAlgorithm\":\"STANDARD_SCRYPT\",\"cpuMemCost\":1024,\"blockSize\":8,\"parallelization\":1,\"dkLen\":0", "INVALID_HASH_PARAMETER"},
      {"\"hashAlgorithm\":\"STANDARD_SCRYPT\",\"cpuMemCost\":1024,\"blockSize\":8,\"parallelization\":1", "INVALID_HASH_PARAMETER"},
      {"\"hashAlgorithm\":\"STANDARD_SCRYPT\",\"cpuMemCost\":1024,\"blockSize\":8,\"parallelization\":1,\"dkLen\":1025", "INVALID_HASH_PARAMETER"},
      {"\"hashAlgorithm\":\"STANDARD_SCRYPT\",\"cpuMemCost\":1024,\"blockSize\":8,\"parallelization\":17,\"dkLen\":32", "INVALID_HASH_PARAMETER"},
      {"\"hashAlgorithm\":\"STANDARD_SCRYPT\",\"cpuMemCost\":65536,\"blockSize\":8,\"parallelization\":1,\"dkLen\":32", "INVALID_HASH_PARAMETER"},
      {"\"hashAlgorithm\":\"STANDARD_SCRYPT\",\"cpuMemCost\":32768,\"blockSize\":8,\"parallelization\":5,\"dkLen\":32", "INVALID_HASH_PARAMETER"},
      {"\"hashAlgorithm\":\"STANDARD_SCRYPT\",\"cpuMemCost\":4611686018427387904,\"blockSize\":1,\"parallelization\":1,\"dkLen\":32", "INVALID_HASH_PARAMETER"},
      {"\"hashAlgorithm\":\"STANDARD_SCRYPT\",\"cpuMemCost\":2,\"blockSize\":4294967296,\"parallelization\":1,\"dkLen\":32", "INVALID_HASH_PARAMETER"},
      {"\"hashAlgorithm\":\"STANDARD_SCRYPT\",\"cpuMemCost\":2,\"blockSize\":4294967295,\"parallelization\":1,\"dkLen\":32", "INVALID_HASH_PARAMETER"},
      {"\"hashAlgorithm\":\"BCRYPT\"", NULL},
      /* Argon2: each parameter in its range, judged in this order. */
      {"\"hashAlgorithm\":\"ARGON2\"", "INVALID_ARGON2_MEMORY_COST"},
      {"\"hashAlgorithm\":\"ARGON2\",\"argon2Parameters\":7", "INVALID_ARGON2_MEMORY_COST"},
      {"A{\"memoryCostKib\":1,\"iterations\":1,\"parallelism\":1,\"hashLengthBytes\":1,\"hashType\":\"ARGON2_ID\"}", NULL},
      {"A{\"memoryCostKib\":32768,\"iterations\":16,\"parallelism\":16,\"hashLengthBytes\":1024,\"hashType\":\"ARGON2_I\"}", NULL},
      {"A{\"memoryCostKib\":1024,\"iterations\":2,\"parallelism\":1,\"hashLengthBytes\":32,\"hashType\":\"ARGON2_D\",\"version\":\"VERSION_10\",\"associatedData\":\"YWQ=\"}", NULL},
      {"A{\"memoryCostKib\":0,\"iterations\":0,\"parallelism\":0,\"hashLengthBytes\":0,\"hashType\":\"X\"}", "INVALID_ARGON2_MEMORY_COST"},
      {"A{\"memoryCostKib\":32769,\"iterations\":2,\"parallelism\":1,\"hashLengthBytes\":32,\"hashType\":\"ARGON2_ID\"}", "INVALID_ARGON2_MEMORY_COST"},
      {"A{\"memoryCostKib\":\"1024\",\"iterations\":2,\"parallelism\":1,\"hashLengthBytes\":32,\"hashType\":\"ARGON2_ID\"}", "INVALID_ARGON2_MEMORY_COST"},
      {"A{\"memoryCostKib\":1024,\"iterations\":0,\"parallelism\":0,\"hashLengthBytes\":0,\"hashType\":\"X\"}", "INVALID_ARGON2_ITERATIONS"},
      {"A{\"memoryCostKib\":1024,\"iterations\":17,\"parallelism\":1,\"hashLengthBytes\":32,\"hashType\":\"ARGON2_ID\"}", "INVALID_ARGON2_ITERATIONS"},
      {"A{\"memoryCostKib\":1024,\"parallelism\":1,\"hashLengthBytes\":32,\"hashType\":\"ARGON2_ID\"}", "INVALID_ARGON2_ITERATIONS"},
      {"A{\"memoryCostKib\":1024,\"iterations\":2,\"parallelism\":0,\"hashLengthBytes\":0,\"hashType\":\"X\"}", "INVALID_ARGON2_PARALLELISM"},
      {"A{\"memoryCostKib\":1024,\"iterations\":2,\"parallelism\":17,\"hashLengthBytes\":32,\"hashType\":\"ARGON2_ID\"}", "INVALID_ARGON2_PARALLELISM"},
      {"A{\"memoryCostKib\":1024,\"iterations\":2,\"parallelism\":1,\"hashLengthBytes\":0,\"hashType\":\"X\"}", "INVALID_ARGON2_HASH_LENGTH"},
      {"A{\"memoryCostKib\":1024,\"iterations\":2,\"parallelism\":1,\"hashLengthBytes\":1025,\"hashType\":\"ARGON2_ID\"}", "INVALID_ARGON2_HASH_LENGTH"},
      {"A{\"memoryCostKib\":1024,\"iterations\":2,\"parallelism\":1,\"hashLengthBytes\":32}", "INVALID_ARGON2_HASH_TYPE"},
      {"A{\"memoryCostKib\":1024,\"iterations\":2,\"parallelism\":1,\"hashLengthBytes\":32,\"hashType\":\"ARGON2_TYPE_UNSPECIFIED\"}", "INVALID_ARGON2_HASH_TYPE"},
      {"A{\"memoryCostKib\":1024,\"iterations\":2,\"parallelism\":1,\"hashLengthBytes\":32,\"hashType\":\"argon2_id\"}", "INVALID_ARGON2_HASH_TYPE"},
      {"A{\"memoryCostKib\":1024,\"iterations\":2,\"parallelism\":1,\"hashLengthBytes\":32,\"hashType\":\"ARGON2_ID\",\"associatedData\":\"!\"}", "INVALID_ARGON2_ASSOCIATED_DATA"},
  };
  sac_env_t e;
  sat_open(&e, SAC_EXACT);
  for (size_t i = 0U; i < sizeof(kRows) / sizeof(kRows[0]); i++) {
    char options[512], uid[32];
    if (kRows[i].options[0] == 'A') {
      snprintf(options, sizeof(options), "%s%s", kArgon, kRows[i].options + 1);
    } else {
      snprintf(options, sizeof(options), "%s", kRows[i].options);
    }
    snprintf(uid, sizeof(uid), "opt-%zu", i);
    uint16_t st = sa3_import(&e, kSa3BatchCreate, options, uid, "\"passwordHash\":\"aGFzaA==\",\"salt\":\"c2FsdA==\"");
    bool held = kRows[i].refusal == NULL ? st == 200U && sac_body_is(&e, kSa3Imported) : sa2_refused_with(&e, st, kRows[i].refusal);
    if (!held) fprintf(stderr, "options row %zu (%s): %u %.*s\n", i, options, (unsigned)st, (int)e.c.body.len, (const char *)e.c.body.ptr);
    CHECK(held);
    /* A refused request imports nothing; an accepted one stores the hash, which this password does not match. */
    char body[96];
    snprintf(body, sizeof(body), "{\"localId\":[\"%s\"]}", uid);
    CHECK(sac_owner_post(&e, kSa3Lookup, body) == 200U);
    CHECK(sac_has(&e, "\"users\"") == (kRows[i].refusal == NULL));
  }
  sac_close(&e);
}

/* What a row's hash and salt may be (`decode_batch_rows`, `batch_row_imported_hash`): bytes that are not base64
   refuse the whole request in production's proto shape; an empty hash is no credential; a hash without an algorithm
   is a credential no password matches; either base64 alphabet and missing padding are read. */
static FEMU_TEST_NOINLINE void test_strict_auth_3_import_hash_bytes(void) {
  sac_env_t e;
  sat_open(&e, SAC_EXACT);
  static const char kMd5[] = "\"hashAlgorithm\":\"MD5\",\"rounds\":0";
  CHECK(sa3_import(&e, kSa3BatchCreate, kMd5, "bad-hash", "\"passwordHash\":\"not base64!\"") == 400U);
  CHECK(sac_body_is(&e,
                    "{\"error\":{\"code\":400,\"message\":\"Invalid value at 'users[0].password' (TYPE_BYTES), Base64 decoding failed for "
                    "\\\"not base64!\\\"\",\"errors\":[{\"message\":\"Invalid value at 'users[0].password' (TYPE_BYTES), Base64 decoding "
                    "failed for \\\"not base64!\\\"\",\"reason\":\"invalid\"}],\"status\":\"INVALID_ARGUMENT\",\"details\":[{\"@type\":"
                    "\"type.googleapis.com/google.rpc.BadRequest\",\"fieldViolations\":[{\"field\":\"users[0].password\",\"description\":"
                    "\"Invalid value at 'users[0].password' (TYPE_BYTES), Base64 decoding failed for \\\"not base64!\\\"\"}]}]}}"));
  CHECK(sac_is(&e, sa3_import(&e, kSa3BatchCreate, kMd5, "bad-salt", "\"passwordHash\":\"aGFzaA==\",\"salt\":\"a\""), 400U,
               "\"field\":\"users[0].salt\",\"description\":\"Invalid value at 'users[0].salt' (TYPE_BYTES), Base64 decoding failed for \\\"a\\\"\""));
  /* Control characters and a NUL in the text are named as Rust's debug form writes them, never raw. */
  CHECK(sac_is(&e, sa3_import(&e, kSa3BatchCreate, kMd5, "bad-nul", "\"passwordHash\":\"a\\u0000b\\nc\\u0001\""), 400U,
               "Base64 decoding failed for \\\"a\\\\0b\\\\nc\\\\u{1}\\\"\""));
  CHECK(!sac_body_has_raw_control(&e));
  /* The second row's field carries its index; the first row is not imported either. */
  CHECK(sac_is(&e, sac_owner_post(&e, kSa3BatchCreate,
                                  "{\"users\":[{\"localId\":\"row-0\",\"passwordHash\":\"aGFzaA==\"},{\"localId\":\"row-1\",\"salt\":\"*\"}]}"),
               400U, "\"field\":\"users[1].salt\""));
  CHECK(sac_owner_post(&e, kSa3Lookup, "{\"localId\":[\"bad-hash\",\"bad-salt\",\"bad-nul\",\"row-0\",\"row-1\"]}") == 200U);
  CHECK(!sac_has(&e, "\"users\""));

  /* Accepted forms of the same MD5 hash of `password123` with salt `salt-value-01`: URL-safe alphabet, no padding. */
  CHECK(sa3_import(&e, kSa3BatchCreate, kMd5, "unpadded", "\"passwordHash\":\"NTVjZGM2NWFmNjgyMjNiMDI3YzY5NTI3OGExOGM3Mzg\",\"salt\":\"c2FsdC12YWx1ZS0wMQ\"") == 200U);
  CHECK(sac_body_is(&e, kSa3Imported));
  CHECK(sa3_sign_in(&e, "unpadded", "password123", NULL) == 200U);
  /* An empty hash is no password credential: nothing to sign in with, nothing in the lookup. */
  CHECK(sa3_import(&e, kSa3BatchCreate, kMd5, "empty-hash", "\"passwordHash\":\"\",\"salt\":\"c2FsdA==\"") == 200U);
  CHECK(sa2_refused_with(&e, sa3_sign_in(&e, "empty-hash", "password123", NULL), "INVALID_LOGIN_CREDENTIALS"));
  CHECK(sac_owner_post(&e, kSa3Lookup, "{\"localId\":[\"empty-hash\"]}") == 200U);
  CHECK(!sac_has(&e, "passwordHash") && !sac_has(&e, "passwordUpdatedAt"));
  /* Without an algorithm the hash is kept as a credential that no password matches (errors#hash-without-algorithm). */
  CHECK(sa3_import(&e, kSa3BatchCreate, "", "no-algorithm", "\"passwordHash\":\"NTVjZGM2NWFmNjgyMjNiMDI3YzY5NTI3OGExOGM3Mzg=\",\"salt\":\"c2FsdC12YWx1ZS0wMQ==\"") == 200U);
  CHECK(sac_body_is(&e, kSa3Imported));
  CHECK(sa2_refused_with(&e, sa3_sign_in(&e, "no-algorithm", "password123", NULL), "INVALID_LOGIN_CREDENTIALS"));
  CHECK(sac_is(&e, sac_owner_post(&e, kSa3Lookup, "{\"localId\":[\"no-algorithm\"]}"), 200U, "\"passwordHash\":\"UkVEQUNURUQ=\""));
  CHECK(sac_has(&e, "\"passwordUpdatedAt\":1700004000000"));
  /* A hash without a salt is the hash of the password alone (errors#hash-without-salt): md5("password123"). */
  CHECK(sa3_import(&e, kSa3BatchCreate, kMd5, "no-salt", "\"passwordHash\":\"NDgyYzgxMWRhNWQ1YjRiYzZkNDk3ZmZhOTg0OTFlMzg=\"") == 200U);
  CHECK(sa3_sign_in(&e, "no-salt", "password123", NULL) == 200U);
  /* A row's member of the wrong type is that row's refusal. */
  CHECK(sac_is(&e, sac_owner_post(&e, kSa3BatchCreate, "{\"users\":[{\"localId\":\"typed\",\"passwordHash\":7},{\"localId\":\"typed-2\",\"salt\":{}},"
                                  "{\"localId\":\"typed-3\",\"passwordHash\":\"aGFzaA==\",\"salt\":7},{\"localId\":\"typed-4\",\"rawPassword\":7},"
                                  "{\"localId\":\"typed-5\",\"rawPassword\":\"secret\",\"salt\":7,\"passwordHash\":7}]}"),
               200U, "\"error\":[{\"index\":0,\"message\":\"INVALID_ARGUMENT : passwordHash must be a string\"},{\"index\":2,"));
  CHECK(sac_has(&e, "{\"index\":3,") && sac_has(&e, "{\"index\":4,") && !sac_has(&e, "{\"index\":1,"));
  sac_close(&e);
}

/* A hash that cannot be evaluated fails the sign-in internally instead of answering (`ImportedHashes::verify`): an
   HMAC without a key (errors#sign-in-hmac-sha512-without-key), and parameters outside the work bounds, for which
   nothing is derived: a bcrypt cost above 16 and a PBKDF output above 128 bytes. A bcrypt string that does not
   parse, and one within the bounds, are plain answers. */
static FEMU_TEST_NOINLINE void test_strict_auth_3_import_hash_unevaluable(void) {
  sac_env_t e;
  sat_open(&e, SAC_EXACT);
  CHECK(sa3_import(&e, kSa3BatchCreate, "\"hashAlgorithm\":\"HMAC_SHA512\"", "no-key", "\"passwordHash\":\"aGFzaA==\"") == 200U);
  CHECK(sa3_backend_error(&e, sa3_sign_in(&e, "no-key", "password123", NULL)));
  CHECK(sa3_stores_imported_hash(&e, "no-key"));
  /* `$2a$17$...`, `$2a$31$...` and a cost that is no number: outside the bounds. `$2a$16$` is inside (not derived here). */
  static const char *const kOver[] = {
      "JDJhJDE3JGFiY2RlZmdoaWprbG1ub3BxcnN0dXUwU1lxOHR3cGN0aFMxMHV4UTI2cnYwczNPYmo4VWZ1",
      "JDJhJDMxJGFiY2RlZmdoaWprbG1ub3BxcnN0dXUwU1lxOHR3cGN0aFMxMHV4UTI2cnYwczNPYmo4VWZ1",
      "JDJhJHh4JGFiY2RlZmdoaWprbG1ub3BxcnN0dXUwU1lxOHR3cGN0aFMxMHV4UTI2cnYwczNPYmo4VWZ1",
      "JDJhJA==",
      "/w==",
  };
  for (size_t i = 0U; i < sizeof(kOver) / sizeof(kOver[0]); i++) {
    char uid[32], user[160];
    snprintf(uid, sizeof(uid), "bcrypt-over-%zu", i);
    snprintf(user, sizeof(user), "\"passwordHash\":\"%s\"", kOver[i]);
    CHECK(sa3_import(&e, kSa3BatchCreate, "\"hashAlgorithm\":\"BCRYPT\"", uid, user) == 200U);
    CHECK(sa3_backend_error(&e, sa3_sign_in(&e, uid, "password123", NULL)));
  }
  /* Within the bounds but not a bcrypt hash of 53 characters: no match. */
  CHECK(sa3_import(&e, kSa3BatchCreate, "\"hashAlgorithm\":\"BCRYPT\"", "bcrypt-short", "\"passwordHash\":\"JDJhJDA0JGFiYw==\"") == 200U);
  CHECK(sa2_refused_with(&e, sa3_sign_in(&e, "bcrypt-short", "password123", NULL), "INVALID_LOGIN_CREDENTIALS"));
  /* PBKDF2: a stored hash of 128 bytes is derived (and does not match); one of 129 is not. */
  char *user = (char *)femu_arena_alloc(&e.arena, 512U);
  CHECK(user != NULL);
  char b64[180];
  memset(b64, 'A', sizeof(b64));
  snprintf(user, 512U, "\"passwordHash\":\"%.*s\",\"salt\":\"c2FsdA==\"", 172, b64); /* 129 bytes */
  CHECK(sa3_import(&e, kSa3BatchCreate, "\"hashAlgorithm\":\"PBKDF2_SHA256\",\"rounds\":1", "pbkdf-129", user) == 200U);
  CHECK(sa3_backend_error(&e, sa3_sign_in(&e, "pbkdf-129", "password123", NULL)));
  snprintf(user, 512U, "\"passwordHash\":\"%.*sAAA=\",\"salt\":\"c2FsdA==\"", 168, b64); /* 128 bytes */
  CHECK(sa3_import(&e, kSa3BatchCreate, "\"hashAlgorithm\":\"PBKDF2_SHA256\",\"rounds\":1", "pbkdf-128", user) == 200U);
  CHECK(sa2_refused_with(&e, sa3_sign_in(&e, "pbkdf-128", "password123", NULL), "INVALID_LOGIN_CREDENTIALS"));
  /* Argon2 parameters the import accepts but the function does not (under 8 KiB a lane, a 3-byte tag, more than
     32 bytes of associated data): no match, no failure. */
  static const char *const kNoMatch[] = {
      "{\"memoryCostKib\":7,\"iterations\":1,\"parallelism\":1,\"hashLengthBytes\":32,\"hashType\":\"ARGON2_ID\"}",
      "{\"memoryCostKib\":64,\"iterations\":1,\"parallelism\":1,\"hashLengthBytes\":3,\"hashType\":\"ARGON2_ID\"}",
      ("{\"memoryCostKib\":64,\"iterations\":1,\"parallelism\":1,\"hashLengthBytes\":32,\"hashType\":\"ARGON2_ID\","
       "\"associatedData\":\"MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDEy\"}"),
  };
  for (size_t i = 0U; i < sizeof(kNoMatch) / sizeof(kNoMatch[0]); i++) {
    char uid[32], options[320];
    snprintf(uid, sizeof(uid), "argon-odd-%zu", i);
    snprintf(options, sizeof(options), "\"hashAlgorithm\":\"ARGON2\",\"argon2Parameters\":%s", kNoMatch[i]);
    CHECK(sa3_import(&e, kSa3BatchCreate, options, uid, "\"passwordHash\":\"aGFzaA==\",\"salt\":\"c2FsdC12YWx1ZS0wMQ==\"") == 200U);
    CHECK(sa2_refused_with(&e, sa3_sign_in(&e, uid, "password123", NULL), "INVALID_LOGIN_CREDENTIALS"));
  }
  /* A disabled account is reported before its hash is looked at. */
  CHECK(sac_owner_post(&e, kSa3BatchCreate,
                       "{\"hashAlgorithm\":\"HMAC_SHA512\",\"users\":[{\"localId\":\"off\",\"email\":\"off@example.com\",\"disabled\":true,"
                       "\"passwordHash\":\"aGFzaA==\"}]}") == 200U);
  CHECK(sa2_refused_with(&e, sa3_sign_in(&e, "off", "password123", NULL), "USER_DISABLED"));
  sac_close(&e);
}

/* --- batchCreate: Production's Rules for Rows and Requests --- */

/* `{"localId":[<ids>]}` looked up by the owner. */
static uint16_t sa3_lookup(sac_env_t *e, const char *ids) {
  char *body = (char *)femu_arena_alloc(&e->arena, strlen(ids) + 32U);
  CHECK(body != NULL);
  snprintf(body, strlen(ids) + 32U, "{\"localId\":[%s]}", ids);
  return sac_owner_post(e, kSa3Lookup, body);
}

/* A request of 1001 rows `bulk-<i>`. */
static const char *sa3_bulk_body(sac_env_t *e) {
  femu_sbuf_t rows;
  femu_sbuf_init(&rows, &e->arena, 64U * 1024U);
  (void)femu_sbuf_puts(&rows, "{\"users\":[");
  for (int i = 0; i < 1001; i++) {
    char row[64];
    int n = snprintf(row, sizeof(row), "%s{\"localId\":\"bulk-%d\"}", i > 0 ? "," : "", i);
    (void)femu_sbuf_put(&rows, row, (size_t)n);
  }
  (void)femu_sbuf_puts(&rows, "]}");
  femu_slice_t bulk;
  CHECK(femu_sbuf_finish_arena(&rows, &bulk));
  return sa2_cstr(&e->arena, bulk);
}

/* Strict upserts by localId whatever `allowOverwrite` says (admin/import#import-existing-without-overwrite,
   #import-duplicate-local-id-in-request): an existing account is replaced without an error and of two rows naming
   one localId the later one stays. The emulator profile keeps the official emulator's refusals. */
static FEMU_TEST_NOINLINE void test_strict_auth_3_import_upsert(void) {
  sac_env_t e;
  sat_open(&e, SAC_EXACT);
  CHECK(sac_owner_post(&e, kSa3BatchCreate,
                       "{\"users\":[{\"localId\":\"i1\",\"email\":\"i1@example.com\",\"emailVerified\":true,\"displayName\":\"Imported\","
                       "\"rawPassword\":\"password123\"}]}") == 200U);
  CHECK(sac_body_is(&e, kSa3Imported));
  CHECK(sa3_sign_in(&e, "i1", "password123", NULL) == 200U);
  const char *old_token = sa2_member(&e, "idToken");
  const char *old_refresh = sa2_member(&e, "refreshToken");
  /* Replaced: the new row's members only, and the old address names nobody. The import is a later second, so the
     replaced account's tokens are older than the new account's `validSince`. */
  e.c.now = femu_i128_from_sec_nanos(1700004002LL, 0U);
  CHECK(sac_owner_post(&e, kSa3BatchCreate, "{\"users\":[{\"localId\":\"i1\",\"email\":\"i1-new@example.com\"}]}") == 200U);
  CHECK(sac_body_is(&e, kSa3Imported));
  CHECK(sac_is(&e, sa3_lookup(&e, "\"i1\""), 200U, "\"email\":\"i1-new@example.com\",\"emailVerified\":false"));
  CHECK(!sac_has(&e, "Imported") && !sac_has(&e, "passwordHash") && !sac_has(&e, "i1@example.com"));
  CHECK(sa2_refused_with(&e, sa3_sign_in(&e, "i1", "password123", NULL), "INVALID_LOGIN_CREDENTIALS"));
  CHECK(sa2_refused_with(&e, sa3_sign_in(&e, "i1-new", "password123", NULL), "INVALID_LOGIN_CREDENTIALS"));
  /* The replaced account's tokens do not name the new one. */
  CHECK(sac_client(&e, "lookup", sat_token_body(&e, old_token, NULL)) == 400U);
  CHECK(sa2_token(&e, sa2_refresh_body(&e, old_refresh)) == 400U);
  /* `allowOverwrite` false or true is the same answer; a value that is no boolean is refused. */
  CHECK(sac_owner_post(&e, kSa3BatchCreate, "{\"allowOverwrite\":false,\"users\":[{\"localId\":\"i1\",\"displayName\":\"Third\"}]}") == 200U);
  CHECK(sac_body_is(&e, kSa3Imported));
  CHECK(sac_is(&e, sa3_lookup(&e, "\"i1\""), 200U, "\"displayName\":\"Third\"") && !sac_has(&e, "i1-new@example.com"));
  CHECK(sa2_refused_with(&e, sac_owner_post(&e, kSa3BatchCreate, "{\"allowOverwrite\":\"no\",\"users\":[{\"localId\":\"i1\"}]}"),
                         "INVALID_ARGUMENT : allowOverwrite must be a boolean"));
  /* Two rows, one localId: the later row stays, and no row is reported. */
  CHECK(sac_owner_post(&e, kSa3BatchCreate,
                       "{\"users\":[{\"localId\":\"i6\",\"email\":\"i6a@example.com\"},{\"localId\":\"i6\",\"email\":\"i6b@example.com\"}]}") == 200U);
  CHECK(sac_body_is(&e, kSa3Imported));
  CHECK(sac_is(&e, sa3_lookup(&e, "\"i6\""), 200U, "\"email\":\"i6b@example.com\"") && !sac_has(&e, "i6a@example.com"));
  /* A replacement that is refused leaves the existing account as it was. */
  CHECK(sac_is(&e, sac_owner_post(&e, kSa3BatchCreate, "{\"users\":[{\"localId\":\"i1\",\"email\":\"not-an-address\"}]}"), 200U,
               "\"error\":[{\"index\":0,\"message\":"));
  CHECK(sac_is(&e, sa3_lookup(&e, "\"i1\""), 200U, "\"displayName\":\"Third\""));
  /* A replacement onto an address another account holds is imported, as production imports it (`allow_shared_email`,
     identity_toolkit.rs 12904): both hold the address (test_strict_auth_6_shared_email). */
  CHECK(sac_owner_post(&e, kSa3BatchCreate, "{\"users\":[{\"localId\":\"i1\",\"email\":\"i6b@example.com\"}]}") == 200U);
  CHECK(sac_body_is(&e, kSa3Imported));
  CHECK(sac_is(&e, sac_owner_post(&e, kSa3Lookup, "{\"email\":[\"i6b@example.com\"]}"), 200U, "\"localId\":\"i6\"") &&
        sac_has(&e, "\"localId\":\"i1\""));
  /* Production takes more than 1000 rows. */
  const char *bulk_body = sa3_bulk_body(&e);
  CHECK(sac_owner_post(&e, kSa3BatchCreate, bulk_body) == 200U && sac_body_is(&e, kSa3Imported));
  CHECK(sac_is(&e, sa3_lookup(&e, "\"bulk-0\",\"bulk-1000\""), 200U, "\"localId\":\"bulk-1000\"") && sac_has(&e, "\"localId\":\"bulk-0\""));
  CHECK(sa2_refused_with(&e, sac_owner_post(&e, kSa3BatchCreate, "{\"users\":[]}"), "MISSING_USER_ACCOUNT"));
  sac_close(&e);

  /* The emulator profile: no overwrite without the flag, a repeated localId refuses the request,
     and an unknown algorithm does not discard the row's raw password or timestamps. */
  sat_open(&e, SAC_EMULATOR);
  CHECK(sac_owner_post(&e, kSa3BatchCreate,
                       "{\"hashAlgorithm\":\"NOT_A_HASH\",\"users\":[{\"localId\":\"i1\",\"email\":\"i1@example.com\",\"rawPassword\":\"password123\","
                       "\"passwordHash\":\"not base64!\",\"createdAt\":\"1600000000000\"}]}") == 200U);
  CHECK(sac_body_is(&e, kSa3Imported));
  CHECK(sac_is(&e, sa3_lookup(&e, "\"i1\""), 200U, "\"createdAt\":\"1600000000000\"") && sac_has(&e, "passwordHash"));
  CHECK(sa3_sign_in(&e, "i1", "password123", NULL) == 200U);
  CHECK(sa3_sign_in(&e, "i1", "password124", NULL) == 400U);
  CHECK(sac_is(&e, sac_owner_post(&e, kSa3BatchCreate, "{\"users\":[{\"localId\":\"i1\",\"email\":\"i1-new@example.com\"}]}"), 200U,
               "\"error\":[{\"index\":0,\"message\":\"localId belongs to an existing account - can not overwrite.\"}]"));
  CHECK(sa2_refused_with(&e, sac_owner_post(&e, kSa3BatchCreate, "{\"users\":[{\"localId\":\"i6\"},{\"localId\":\"i6\"}]}"),
                         "DUPLICATE_LOCAL_ID : i6"));
  CHECK(sac_owner_post(&e, kSa3BatchCreate, sa3_bulk_body(&e)) == 200U && sac_body_is(&e, kSa3Imported));
  /* Only the request with sanityCheck enabled rejects both rows before importing either. */
  CHECK(sa2_refused_with(&e, sac_owner_post(&e, kSa3BatchCreate,
                                            "{\"sanityCheck\":true,\"users\":[{\"localId\":\"s1\",\"email\":\"s@example.com\"},{\"localId\":\"s2\",\"email\":\"s@example.com\"}]}"),
                         "DUPLICATE_EMAIL : s@example.com"));
  CHECK(sa3_lookup(&e, "\"s1\",\"s2\"") == 200U && !sac_has(&e, "\"localId\""));
  CHECK(sac_is(&e, sac_owner_post(&e, kSa3BatchCreate,
                                  "{\"sanityCheck\":false,\"users\":[{\"localId\":\"s1\",\"email\":\"s@example.com\"},{\"localId\":\"s2\",\"email\":\"s@example.com\"}]}"),
               200U, "\"error\":[{\"index\":1,"));
  sac_close(&e);
}

/* `sanityCheck` refuses an address repeated inside the request before anything is imported
   (admin/import#import-duplicate-email-sanity-check, `production_batch_request_refusal`): addresses are compared in
   canonical form, the message names the repeating row's address as it is written, and the first repeating row
   decides. */
static FEMU_TEST_NOINLINE void test_strict_auth_3_import_sanity_check(void) {
  sac_env_t e;
  sat_open(&e, SAC_EXACT);
  CHECK(sa2_refused_with(&e,
                         sac_owner_post(&e, kSa3BatchCreate,
                                        "{\"sanityCheck\":true,\"users\":[{\"localId\":\"s0\",\"email\":\"z@example.com\"},"
                                        "{\"localId\":\"s1\",\"email\":\"i8@example.com\"},{\"localId\":\"s2\"},{\"localId\":\"s3\",\"email\":\"\"},"
                                        "{\"localId\":\"s4\",\"email\":\"\"},{\"localId\":\"s5\",\"email\":\"I8@Example.com\"},"
                                        "{\"localId\":\"s6\",\"email\":\"z@example.com\"},{\"localId\":\"s7\",\"email\":\"i8@example.com\"}]}"),
                         "DUPLICATE_EMAIL : I8@Example.com"));
  CHECK(sa3_lookup(&e, "\"s0\",\"s1\",\"s2\",\"s5\"") == 200U && !sac_has(&e, "\"users\""));
  /* The earliest repeating row is named even when a later pair sorts first. */
  CHECK(sa2_refused_with(&e,
                         sac_owner_post(&e, kSa3BatchCreate,
                                        "{\"sanityCheck\":true,\"users\":[{\"localId\":\"s0\",\"email\":\"z@example.com\"},{\"localId\":\"s1\",\"email\":\"a@example.com\"},"
                                        "{\"localId\":\"s2\",\"email\":\"z@example.com\"},{\"localId\":\"s3\",\"email\":\"a@example.com\"}]}"),
                         "DUPLICATE_EMAIL : z@example.com"));
  /* A prefix of another address is a different address. */
  CHECK(sac_owner_post(&e, kSa3BatchCreate,
                       "{\"sanityCheck\":true,\"users\":[{\"localId\":\"p1\",\"email\":\"ab@example.com\"},{\"localId\":\"p2\",\"email\":\"ab@example.co\"},"
                       "{\"localId\":\"p3\",\"email\":\"b@example.com\"}]}") == 200U);
  CHECK(sac_body_is(&e, kSa3Imported));
  /* Only `true` asks for the check: without it the request is imported row by row. */
  static const char *const kOff[] = {"", "\"sanityCheck\":false,", "\"sanityCheck\":\"true\",", "\"sanityCheck\":1,", "\"sanityCheck\":null,"};
  for (size_t i = 0U; i < sizeof(kOff) / sizeof(kOff[0]); i++) {
    char body[256];
    snprintf(body, sizeof(body), "{%s\"users\":[{\"localId\":\"q%zu\",\"email\":\"q%zu@example.com\"},{\"localId\":\"r%zu\",\"email\":\"q%zu@example.com\"}]}",
             kOff[i], i, i, i, i);
    CHECK(sac_owner_post(&e, kSa3BatchCreate, body) == 200U);
    CHECK(!sac_has(&e, "DUPLICATE_EMAIL"));
    snprintf(body, sizeof(body), "\"q%zu\"", i);
    CHECK(sac_is(&e, sa3_lookup(&e, body), 200U, "\"users\""));
  }
  sac_close(&e);
}

/* A row's password (`batch_row_password`): a `rawPassword` of any length up to 4096 UTF-16 units without control
   characters (production stores one below the minimum, admin/import#sign-in-raw-password), or a hash in the
   emulator's reversible `fakeHash` form, which is a password under the registration rule. */
static FEMU_TEST_NOINLINE void test_strict_auth_3_import_raw_password(void) {
  sac_env_t e;
  sat_open(&e, SAC_EXACT);
  CHECK(sac_owner_post(&e, kSa3BatchCreate,
                       "{\"users\":[{\"localId\":\"raw\",\"email\":\"raw@example.com\",\"rawPassword\":\"password123\"},"
                       "{\"localId\":\"short\",\"email\":\"short@example.com\",\"rawPassword\":\"abc\",\"salt\":\"c2FsdA==\"},"
                       "{\"localId\":\"fake\",\"email\":\"fake@example.com\",\"passwordHash\":\"fakeHash:salt=fakeSalt:password=secret:password=x\"},"
                       "{\"localId\":\"both\",\"email\":\"both@example.com\",\"rawPassword\":\"password123\",\"passwordHash\":\"aGFzaA==\"}]}") == 200U);
  CHECK(sac_body_is(&e, kSa3Imported));
  CHECK(sa3_sign_in(&e, "raw", "password123", NULL) == 200U);
  CHECK(sa2_refused_with(&e, sa3_sign_in(&e, "raw", "password124", NULL), "INVALID_LOGIN_CREDENTIALS"));
  CHECK(sa3_sign_in(&e, "short", "abc", NULL) == 200U);
  CHECK(sa3_sign_in(&e, "fake", "secret:password=x", NULL) == 200U);
  CHECK(sa2_refused_with(&e, sa3_sign_in(&e, "fake", "secret", NULL), "INVALID_LOGIN_CREDENTIALS"));
  CHECK(sa3_sign_in(&e, "both", "password123", NULL) == 200U);
  /* A raw password wins over a hash in the same row. */
  CHECK(!sa3_stores_imported_hash(&e, "raw") && !sa3_stores_imported_hash(&e, "fake") && !sa3_stores_imported_hash(&e, "both"));
  CHECK(sac_is(&e, sa3_lookup(&e, "\"raw\""), 200U, "\"passwordHash\":\"UkVEQUNURUQ=\"") && sac_has(&e, "\"passwordUpdatedAt\":1700004000000"));

  /* Refused rows: a control character or a NUL, 4097 units, a `fakeHash` password under six characters; the other
     rows of the request are still imported. A `fakeHash` text without its password part is bytes that do not decode,
     and exempt from the request-level check. */
  char *long_password = (char *)femu_arena_alloc(&e.arena, 4200U);
  char *body = (char *)femu_arena_alloc(&e.arena, 10000U);
  CHECK(long_password != NULL && body != NULL);
  memset(long_password, 'p', 4097U);
  long_password[4097] = '\0';
  snprintf(body, 10000U,
           "{\"users\":[{\"localId\":\"nul\",\"rawPassword\":\"pass\\u0000word\"},{\"localId\":\"ctl\",\"rawPassword\":\"pass\\u001fword\"},"
           "{\"localId\":\"del\",\"rawPassword\":\"pass\\u007fword\"},{\"localId\":\"long\",\"rawPassword\":\"%s\"},"
           "{\"localId\":\"edge\",\"email\":\"edge@example.com\",\"rawPassword\":\"%s\"},"
           "{\"localId\":\"weak\",\"passwordHash\":\"fakeHash:salt=s:password=12345\"},"
           "{\"localId\":\"fake-ctl\",\"passwordHash\":\"fakeHash:salt=s:password=123\\u000045\"},"
           "{\"localId\":\"fake-cut\",\"passwordHash\":\"fakeHash:salt=s\"},"
           "{\"localId\":\"fake-odd\",\"passwordHash\":\"fakeHash:other\"}]}",
           long_password, long_password + 1);
  CHECK(sac_is(&e, sac_owner_post(&e, kSa3BatchCreate, body), 200U,
               "\"error\":[{\"index\":0,\"message\":\"WEAK_PASSWORD : Password should be at least 6 characters\"},"
               "{\"index\":1,\"message\":\"WEAK_PASSWORD : Password should be at least 6 characters\"},"
               "{\"index\":2,\"message\":\"WEAK_PASSWORD : Password should be at least 6 characters\"},"
               "{\"index\":3,\"message\":\"PASSWORD_DOES_NOT_MEET_REQUIREMENTS : Password cannot be longer than 4096 characters\"},"
               "{\"index\":5,\"message\":\"WEAK_PASSWORD : Password should be at least 6 characters\"},"
               "{\"index\":6,\"message\":\"WEAK_PASSWORD : Password should be at least 6 characters\"},"
               "{\"index\":7,\"message\":\"INVALID_PASSWORD_HASH\"},{\"index\":8,\"message\":\"INVALID_PASSWORD_HASH\"}]"));
  CHECK(!sac_body_has_raw_control(&e));
  CHECK(sac_is(&e, sa3_lookup(&e, "\"nul\",\"ctl\",\"del\",\"long\",\"edge\",\"weak\",\"fake-ctl\",\"fake-cut\",\"fake-odd\""), 200U,
               "\"localId\":\"edge\""));
  CHECK(!sac_has(&e, "\"localId\":\"nul\"") && !sac_has(&e, "\"localId\":\"long\"") && !sac_has(&e, "\"localId\":\"weak\"") &&
        !sac_has(&e, "\"localId\":\"fake-cut\""));
  CHECK(sa3_sign_in(&e, "edge", long_password + 1, NULL) == 200U);
  sac_close(&e);
}

/* A row's `createdAt` and `lastLoginAt` (admin/import#lookup-imported, values#import-created-at-invalid): an
   integer or its decimal text is taken as the account's; anything else refuses the whole request in production's
   proto shape. `validSince` is the import's second either way, and an imported account without an address still
   reports `emailVerified`. */
static FEMU_TEST_NOINLINE void test_strict_auth_3_import_times(void) {
  sac_env_t e;
  sat_open(&e, SAC_EXACT);
  CHECK(sac_owner_post(&e, kSa3BatchCreate,
                       "{\"users\":[{\"localId\":\"t1\",\"email\":\"t1@example.com\",\"disabled\":true,\"createdAt\":\"1600000000000\","
                       "\"lastLoginAt\":\"1600000100000\"},{\"localId\":\"t2\",\"phoneNumber\":\"+16505550103\",\"createdAt\":1600000000001,"
                       "\"lastLoginAt\":null},{\"localId\":\"t3\",\"createdAt\":\"+5\",\"lastLoginAt\":\"-7\"},{\"localId\":\"t4\",\"createdAt\":null}]}") == 200U);
  CHECK(sac_body_is(&e, kSa3Imported));
  CHECK(sac_is(&e, sa3_lookup(&e, "\"t1\""), 200U, "\"createdAt\":\"1600000000000\",\"lastLoginAt\":\"1600000100000\""));
  CHECK(sac_has(&e, "\"validSince\":\"1700004000\""));
  CHECK(sac_is(&e, sa3_lookup(&e, "\"t2\""), 200U, "\"createdAt\":\"1600000000001\"") && !sac_has(&e, "lastLoginAt"));
  CHECK(sac_has(&e, "\"emailVerified\":false"));
  CHECK(sac_is(&e, sa3_lookup(&e, "\"t3\""), 200U, "\"createdAt\":\"5\",\"lastLoginAt\":\"-7\""));
  CHECK(sac_is(&e, sa3_lookup(&e, "\"t4\""), 200U, "\"createdAt\":\"1700004000000\"") && !sac_has(&e, "lastLoginAt"));
  CHECK(sac_owner_post(&e, kSa3BatchCreate, "{\"users\":[{\"localId\":\"v1\",\"createdAt\":\"yesterday\"}]}") == 400U);
  CHECK(sac_body_is(&e,
                    "{\"error\":{\"code\":400,\"message\":\"Invalid value at 'users[0].created_at' (TYPE_INT64), \\\"yesterday\\\"\",\"errors\":"
                    "[{\"message\":\"Invalid value at 'users[0].created_at' (TYPE_INT64), \\\"yesterday\\\"\",\"reason\":\"invalid\"}],\"status\":"
                    "\"INVALID_ARGUMENT\",\"details\":[{\"@type\":\"type.googleapis.com/google.rpc.BadRequest\",\"fieldViolations\":[{\"field\":"
                    "\"users[0].created_at\",\"description\":\"Invalid value at 'users[0].created_at' (TYPE_INT64), \\\"yesterday\\\"\"}]}]}}"));
  static const struct {
    const char *row, *violation;
  } kBad[] = {
      {"{\"localId\":\"v1\"},{\"localId\":\"v2\",\"lastLoginAt\":true}", "Invalid value at 'users[1].last_login_at' (TYPE_INT64), true"},
      {"{\"localId\":\"v1\",\"createdAt\":1.5}", "Invalid value at 'users[0].created_at' (TYPE_INT64), 1.5"},
      {"{\"localId\":\"v1\",\"createdAt\":\"\"}", "Invalid value at 'users[0].created_at' (TYPE_INT64), \\\"\\\""},
      {"{\"localId\":\"v1\",\"createdAt\":\"-\"}", "Invalid value at 'users[0].created_at' (TYPE_INT64), \\\"-\\\""},
      {"{\"localId\":\"v1\",\"createdAt\":\"12a\"}", "Invalid value at 'users[0].created_at' (TYPE_INT64), \\\"12a\\\""},
      {"{\"localId\":\"v1\",\"createdAt\":\" 12\"}", "Invalid value at 'users[0].created_at' (TYPE_INT64), \\\" 12\\\""},
      {"{\"localId\":\"v1\",\"createdAt\":\"9223372036854775808\"}", "(TYPE_INT64), \\\"9223372036854775808\\\""},
      {"{\"localId\":\"v1\",\"createdAt\":\"-9223372036854775809\"}", "(TYPE_INT64), \\\"-9223372036854775809\\\""},
      {"{\"localId\":\"v1\",\"createdAt\":\"1\",\"lastLoginAt\":[1]}", "Invalid value at 'users[0].last_login_at' (TYPE_INT64), [1]"},
      /* The timestamps are decoded before the bytes, and before the hash algorithm is judged. */
      {"{\"localId\":\"v1\",\"createdAt\":{},\"passwordHash\":\"!\"}],\"hashAlgorithm\":\"NOT_A_HASH\",\"x\":[{}", "Invalid value at 'users[0].created_at' (TYPE_INT64), {}"},
      {"{\"localId\":\"v1\",\"passwordHash\":\"!\"}],\"hashAlgorithm\":\"NOT_A_HASH\",\"x\":[{}", "Invalid value at 'users[0].password' (TYPE_BYTES)"},
  };
  for (size_t i = 0U; i < sizeof(kBad) / sizeof(kBad[0]); i++) {
    char body[320];
    snprintf(body, sizeof(body), "{\"users\":[%s]}", kBad[i].row);
    if (!sac_is(&e, sac_owner_post(&e, kSa3BatchCreate, body), 400U, kBad[i].violation)) fprintf(stderr, "times row %zu\n", i);
    CHECK(sac_has(&e, kBad[i].violation) && sac_has(&e, "\"status\":\"INVALID_ARGUMENT\""));
  }
  /* The edges of an int64 are read; the account stores a time of up to 18 digits and keeps the import's instant
     for one beyond. */
  CHECK(sac_owner_post(&e, kSa3BatchCreate,
                       "{\"users\":[{\"localId\":\"max\",\"createdAt\":\"9223372036854775807\",\"lastLoginAt\":\"1000000000000000000\"},"
                       "{\"localId\":\"min\",\"createdAt\":\"-9223372036854775808\",\"lastLoginAt\":\"-1000000000000000000\"},"
                       "{\"localId\":\"big\",\"createdAt\":\"999999999999999999\",\"lastLoginAt\":\"-999999999999999999\"},"
                       "{\"localId\":\"low\",\"createdAt\":\"-999999999999999999\",\"lastLoginAt\":\"999999999999999999\"}]}") == 200U);
  CHECK(sac_body_is(&e, kSa3Imported));
  CHECK(sac_is(&e, sa3_lookup(&e, "\"max\""), 200U, "\"createdAt\":\"1700004000000\"") && !sac_has(&e, "lastLoginAt"));
  CHECK(sac_is(&e, sa3_lookup(&e, "\"min\""), 200U, "\"createdAt\":\"1700004000000\"") && !sac_has(&e, "lastLoginAt"));
  CHECK(sac_is(&e, sa3_lookup(&e, "\"big\""), 200U, "\"createdAt\":\"999999999999999999\",\"lastLoginAt\":\"-999999999999999999\""));
  CHECK(sac_is(&e, sa3_lookup(&e, "\"low\""), 200U, "\"createdAt\":\"-999999999999999999\",\"lastLoginAt\":\"999999999999999999\""));
  CHECK(sa3_lookup(&e, "\"v1\",\"v2\"") == 200U && !sac_has(&e, "\"users\""));
  /* The sanityCheck refusal precedes the decoding. */
  CHECK(sa2_refused_with(&e,
                         sac_owner_post(&e, kSa3BatchCreate,
                                        "{\"sanityCheck\":true,\"users\":[{\"localId\":\"a\",\"email\":\"d@example.com\",\"createdAt\":\"x\"},"
                                        "{\"localId\":\"b\",\"email\":\"d@example.com\"}]}"),
                         "DUPLICATE_EMAIL : d@example.com"));
  sac_close(&e);
}

/* An imported hash belongs to the scope it was imported into: the same address in another tenant or in the
   project is another account, and the hash signs in only where it is. */
static FEMU_TEST_NOINLINE void test_strict_auth_3_import_hash_scope(void) {
  sac_env_t e;
  sat_open(&e, SAC_EXACT);
  const char *home = sat_create(&e, "{\"displayName\":\"home\",\"allowPasswordSignup\":true}");
  const char *other = sat_create(&e, "{\"displayName\":\"other\",\"allowPasswordSignup\":true}");
  static const char kMd5[] = "\"hashAlgorithm\":\"MD5\",\"rounds\":0";
  static const char kUser[] = "\"passwordHash\":\"NTVjZGM2NWFmNjgyMjNiMDI3YzY5NTI3OGExOGM3Mzg=\",\"salt\":\"c2FsdC12YWx1ZS0wMQ==\"";
  CHECK(sa3_import(&e, sat_path(&e, kSa3Project, home, "accounts:batchCreate"), kMd5, "scoped", kUser) == 200U);
  CHECK(sac_body_is(&e, kSa3Imported));
  CHECK(sa2_refused_with(&e, sa3_sign_in(&e, "scoped", "password123", NULL), "INVALID_LOGIN_CREDENTIALS"));
  CHECK(sa2_refused_with(&e, sa3_sign_in(&e, "scoped", "password123", other), "EMAIL_NOT_FOUND"));
  CHECK(sa3_lookup(&e, "\"scoped\"") == 200U && !sac_has(&e, "\"users\""));
  CHECK(sa3_sign_in(&e, "scoped", "password123", home) == 200U);
  CHECK(strcmp(sat_token_tenant(&e, sa2_member(&e, "idToken")), home) == 0);
  /* A wrong hash options request in the tenant is refused there as in the project. */
  CHECK(sa2_refused_with(&e, sa3_import(&e, sat_path(&e, kSa3Project, home, "accounts:batchCreate"), "\"hashAlgorithm\":\"NOPE\"", "scoped-2", kUser),
                         "INVALID_HASH_ALGORITHM"));
  /* An import needs the owner: a client key alone is not enough. */
  CHECK(sac_req(&e, "POST", kSa3BatchCreate, "key=fake-api-key", NULL,
                "{\"users\":[{\"localId\":\"anon\",\"email\":\"anon@example.com\",\"rawPassword\":\"password123\"}]}") != 200U);
  CHECK(sa3_lookup(&e, "\"anon\"") == 200U && !sac_has(&e, "\"users\""));
  sac_close(&e);
}

/* --- customAttributes as Production Judges and Reports Them --- */

static const char kSa3Update[] = "/identitytoolkit.googleapis.com/v1/projects/p1/accounts:update";

/* The owner's update of account `ca` with `attributes` as the `customAttributes` text (JSON-escaped here). */
static uint16_t sa3_set_attributes(sac_env_t *e, const char *attributes) {
  femu_sbuf_t b;
  femu_sbuf_init(&b, &e->arena, strlen(attributes) * 2U + 64U);
  (void)femu_sbuf_puts(&b, "{\"localId\":\"ca\",\"customAttributes\":");
  (void)femu_sbuf_put_json_str(&b, femu_slice_from_cstr(attributes));
  (void)femu_sbuf_put_byte(&b, '}');
  femu_slice_t body;
  CHECK(femu_sbuf_finish_arena(&b, &body));
  return sac_owner_post(e, kSa3Update, sa2_cstr(&e->arena, body));
}

/* Strict (admin/custom-attributes, `parse_custom_claims`): the attributes are read back as they were set, an empty
   object included; a reserved name, text beyond 1000 bytes and text that is no JSON object are refused in
   production's words, and a refusal leaves the stored attributes alone. The claims reach the ID token. The emulator
   profile keeps its canonical read-back and its own refusal. */
static FEMU_TEST_NOINLINE void test_strict_auth_3_custom_attributes(void) {
  sac_env_t e;
  sat_open(&e, SAC_EXACT);
  CHECK(sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts",
                       "{\"localId\":\"ca\",\"email\":\"ca@example.com\",\"password\":\"password123\"}") == 200U);
  CHECK(sa3_set_attributes(&e, "{a:\"\x7f\"}") == 200U);
  CHECK(sa3_set_attributes(&e, "{a:\"\xc2\x80\"}") == 200U);
  CHECK(sac_is(&e, sa3_set_attributes(&e, "{\"a\":1e400"), 400U, "EOFException: End of input at line 1 column 11 path $.a"));
  CHECK(sac_is(&e, sa3_set_attributes(&e, "1e400 x"), 400U, "malformed JSON at line 1 column 8 path $"));
  CHECK(sa3_set_attributes(&e, "{\"role\":\"editor\",\"level\":3}") == 200U);
  CHECK(sac_is(&e, sa3_lookup(&e, "\"ca\""), 200U, "\"customAttributes\":\"{\\\"role\\\":\\\"editor\\\",\\\"level\\\":3}\""));
  CHECK(sa3_sign_in(&e, "ca", "password123", NULL) == 200U);
  const char *token = sa2_member(&e, "idToken");
  sa2_jwt_t jwt = sa2_jwt(&e.arena, token);
  CHECK(strstr(jwt.claims, "\"role\":\"editor\"") != NULL && strstr(jwt.claims, "\"level\":3") != NULL);
  CHECK(sac_is(&e, sac_client(&e, "lookup", sat_token_body(&e, token, NULL)), 200U,
               "\"customAttributes\":\"{\\\"role\\\":\\\"editor\\\",\\\"level\\\":3}\""));
  /* Whitespace and member order are the caller's. */
  CHECK(sa3_set_attributes(&e, "{ \"b\": 1,  \"a\" : [ 2 ] }") == 200U);
  CHECK(sac_is(&e, sa3_lookup(&e, "\"ca\""), 200U, "\"customAttributes\":\"{ \\\"b\\\": 1,  \\\"a\\\" : [ 2 ] }\""));
  /* Production keeps Gson's lenient spelling as it was sent, and the token carries what it means (recorded 2026-12-17). */
  CHECK(sa3_set_attributes(&e, "{'a':yes;b=>1.2.3,/*c*/\"n\":1x, l:[1,]}") == 200U);
  CHECK(sac_is(&e, sa3_lookup(&e, "\"ca\""), 200U, "\"customAttributes\":\"{'a':yes;b=>1.2.3,/*c*/\\\"n\\\":1x, l:[1,]}\""));
  CHECK(sa3_sign_in(&e, "ca", "password123", NULL) == 200U);
  jwt = sa2_jwt(&e.arena, sa2_member(&e, "idToken"));
  CHECK(strstr(jwt.claims, "\"a\":\"yes\"") != NULL && strstr(jwt.claims, "\"b\":\"1.2.3\"") != NULL &&
        strstr(jwt.claims, "\"n\":\"1x\"") != NULL && strstr(jwt.claims, "\"l\":[1,null]") != NULL);
  CHECK(sa2_refused_with(&e, sa3_set_attributes(&e, "{'sub':1}"), "FORBIDDEN_CLAIM : sub"));
  /* Exactly 1000 bytes are stored; one more is refused. */
  char *text = (char *)femu_arena_alloc(&e.arena, 1100U);
  CHECK(text != NULL);
  memset(text, 'v', 1100U);
  memcpy(text, "{\"k\":\"", 6U);
  memcpy(text + 998, "\"}", 3U);
  CHECK(strlen(text) == 1000U && sa3_set_attributes(&e, text) == 200U);
  CHECK(sac_is(&e, sa3_lookup(&e, "\"ca\""), 200U, "vvvv\\\"}\""));
  text[998] = 'v';
  memcpy(text + 999, "\"}", 3U);
  CHECK(sa2_refused_with(&e, sa3_set_attributes(&e, text), "CLAIMS_TOO_LARGE"));
  /* Padding counts: a small object in 1001 bytes of text is refused too. */
  memset(text, ' ', 1001U);
  memcpy(text, "{\"k\":1", 6U);
  memcpy(text + 1000, "}", 2U);
  CHECK(sa2_refused_with(&e, sa3_set_attributes(&e, text), "CLAIMS_TOO_LARGE"));
  static const struct {
    const char *attributes, *refusal;
  } kRefused[] = {
      {"{\"sub\":\"x\"}", "FORBIDDEN_CLAIM : sub"},
      {"{\"ok\":1,\"firebase\":{}}", "FORBIDDEN_CLAIM : firebase"},
      {"{\"iss\":\"x\"}", "FORBIDDEN_CLAIM : iss"},
      {"{\"aud\":\"x\"}", "FORBIDDEN_CLAIM : aud"},
      {"{\"exp\":1}", "FORBIDDEN_CLAIM : exp"},
      {"{\"iat\":1}", "FORBIDDEN_CLAIM : iat"},
      {"{\"auth_time\":1}", "FORBIDDEN_CLAIM : auth_time"},
      {"{\"amr\":[]}", "FORBIDDEN_CLAIM : amr"},
      {"{\"nonce\":\"x\"}", "FORBIDDEN_CLAIM : nonce"},
      {"{\"at_hash\":\"x\"}", "FORBIDDEN_CLAIM : at_hash"},
      {"{\"cnf\":\"x\"}", "FORBIDDEN_CLAIM : cnf"},
      {"{\"acr\":\"x\"}", "FORBIDDEN_CLAIM : acr"},
      {"{\"c_hash\":\"x\"}", "FORBIDDEN_CLAIM : c_hash"},
      {"{\"azp\":\"x\"}", "FORBIDDEN_CLAIM : azp"},
      {"[1,2]", "INVALID_CLAIMS : Not a JSON Object: [1,2]"},
      {"\"text\"", "INVALID_CLAIMS : Not a JSON Object: \\\"text\\\""},
      {"null", "INVALID_CLAIMS : Not a JSON Object: null"},
      {"7", "INVALID_CLAIMS : Not a JSON Object: 7"},
      {"{not json",
       "INVALID_CLAIMS : com.google.gson.stream.MalformedJsonException: Expected ':' at line 1 column 7 path $.not\\nSee "
       "https://github.com/google/gson/blob/main/Troubleshooting.md#malformed-json"},
      {" {\n $a_1\t\nb",
       "INVALID_CLAIMS : com.google.gson.stream.MalformedJsonException: Expected ':' at line 3 column 2 path $.$a_1\\nSee "
       "https://github.com/google/gson/blob/main/Troubleshooting.md#malformed-json"},
      /* Gson reports the first missing delimiter or incomplete value. */
      {"", "INVALID_CLAIMS : Not a JSON Object: null"},
      /* Gson reads a bare word as a string, and a second one as malformed. */
      {"not json", "INVALID_CLAIMS : com.google.gson.stream.MalformedJsonException: Use JsonReader.setStrictness(Strictness.LENIENT) to accept malformed JSON at line 1 column 6 path $\\nSee https://github.com/google/gson/blob/main/Troubleshooting.md#malformed-json"},
      {" 1.2.3 ", "INVALID_CLAIMS : Not a JSON Object: \\\"1.2.3\\\""},
      {"1e2e3", "INVALID_CLAIMS : Not a JSON Object: \\\"1e2e3\\\""},
      {"trueX", "INVALID_CLAIMS : Not a JSON Object: \\\"trueX\\\""},
      {"-1e400", "INVALID_CLAIMS : Not a JSON Object: -1e400"},
      {"TRUE", "INVALID_CLAIMS : Not a JSON Object: true"},
      {"False", "INVALID_CLAIMS : Not a JSON Object: false"},
      {"nULL", "INVALID_CLAIMS : Not a JSON Object: null"},
      {"{", "INVALID_CLAIMS : java.io.EOFException: End of input at line 1 column 2 path $."},
      {"{ ", "INVALID_CLAIMS : java.io.EOFException: End of input at line 1 column 3 path $."},
      {"{1a b", "INVALID_CLAIMS : com.google.gson.stream.MalformedJsonException: Expected ':' at line 1 column 6 path $.1a\\nSee https://github.com/google/gson/blob/main/Troubleshooting.md#malformed-json"},
      {"{a", "INVALID_CLAIMS : java.io.EOFException: End of input at line 1 column 3 path $.a"},
      {"{a:1", "INVALID_CLAIMS : java.io.EOFException: End of input at line 1 column 5 path $.a"},
      {"{a ", "INVALID_CLAIMS : java.io.EOFException: End of input at line 1 column 4 path $.a"},
      {"{a 1", "INVALID_CLAIMS : com.google.gson.stream.MalformedJsonException: Expected ':' at line 1 column 5 path $.a\\nSee https://github.com/google/gson/blob/main/Troubleshooting.md#malformed-json"},
      {"{a \"b\"", "INVALID_CLAIMS : com.google.gson.stream.MalformedJsonException: Expected ':' at line 1 column 5 path $.a\\nSee https://github.com/google/gson/blob/main/Troubleshooting.md#malformed-json"},
      {"{\"a\":1,}", "INVALID_CLAIMS : com.google.gson.stream.MalformedJsonException: Expected name at line 1 column 9 path $.a\\nSee https://github.com/google/gson/blob/main/Troubleshooting.md#malformed-json"},
      {"{\"a\":\"\x01\"}", "INVALID_CLAIMS : customAttributes must be a JSON object"},
      {"{aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa b", "INVALID_CLAIMS : com.google.gson.stream.MalformedJsonException: Expected ':' at line 1 column 69 path $.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\\nSee https://github.com/google/gson/blob/main/Troubleshooting.md#malformed-json"},
  };
  for (size_t i = 0U; i < sizeof(kRefused) / sizeof(kRefused[0]); i++) {
    if (!sa2_refused_with(&e, sa3_set_attributes(&e, kRefused[i].attributes), kRefused[i].refusal)) fprintf(stderr, "attributes row %zu\n", i);
    CHECK(sac_has(&e, kRefused[i].refusal) && !sac_body_has_raw_control(&e));
  }
  /* A name of 64 characters is still named; `user_id` is not reserved here. */
  CHECK(sac_is(&e, sa3_set_attributes(&e, "{aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa b"), 400U,
               "column 68 path $.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\\n"));
  /* Check the original size before decoding any claims. */
  memset(text, ' ', 1040U);
  memcpy(text, "{a", 2U);
  memcpy(text + 1030, "b", 2U);
  CHECK(sa2_refused_with(&e, sa3_set_attributes(&e, text), "CLAIMS_TOO_LARGE"));
  /* Nothing of the refusals was stored. */
  CHECK(sac_is(&e, sa3_lookup(&e, "\"ca\""), 200U, "vvvv\\\"}\"") && !sac_has(&e, "firebase"));
  CHECK(sa3_set_attributes(&e, "{\"user_id\":\"x\"}") == 200U);
  /* An empty object clears the claims and is still reported; a null leaves the attributes alone. */
  CHECK(sa3_set_attributes(&e, "{}") == 200U);
  CHECK(sac_is(&e, sa3_lookup(&e, "\"ca\""), 200U, "\"customAttributes\":\"{}\""));
  CHECK(sac_owner_post(&e, kSa3Update, "{\"localId\":\"ca\",\"customAttributes\":null,\"displayName\":\"N\"}") == 200U);
  CHECK(sac_is(&e, sa3_lookup(&e, "\"ca\""), 200U, "\"customAttributes\":\"{}\"") && sac_has(&e, "\"displayName\":\"N\""));
  CHECK(sa3_sign_in(&e, "ca", "password123", NULL) == 200U);
  CHECK(strstr(sa2_jwt(&e.arena, sa2_member(&e, "idToken")).claims, "editor") == NULL);
  /* An imported row's attributes follow the same rules. */
  CHECK(sac_is(&e,
               sac_owner_post(&e, kSa3BatchCreate,
                              "{\"users\":[{\"localId\":\"row-ok\",\"customAttributes\":\"{ \\\"imported\\\" : true }\"},"
                              "{\"localId\":\"row-sub\",\"customAttributes\":\"{\\\"sub\\\":1}\"},{\"localId\":\"row-list\",\"customAttributes\":\"[]\"},"
                              "{\"localId\":\"row-empty\",\"customAttributes\":\"\"}]}"),
               200U,
               "\"error\":[{\"index\":1,\"message\":\"FORBIDDEN_CLAIM : sub\"},{\"index\":2,\"message\":\"INVALID_CLAIMS : Not a JSON Object: []\"}]"));
  CHECK(sac_is(&e, sa3_lookup(&e, "\"row-ok\""), 200U, "\"customAttributes\":\"{ \\\"imported\\\" : true }\""));
  CHECK(sac_is(&e, sa3_lookup(&e, "\"row-empty\""), 200U, "\"localId\":\"row-empty\"") && !sac_has(&e, "customAttributes"));
  sac_close(&e);

  sat_open(&e, SAC_EMULATOR);
  CHECK(sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts",
                       "{\"localId\":\"ca\",\"email\":\"ca@example.com\",\"password\":\"password123\"}") == 200U);
  CHECK(sa3_set_attributes(&e, "{ \"b\": 1,  \"a\" : [ 2 ] }") == 200U);
  const char *expected_attributes = "\"customAttributes\":\"{ \\\"b\\\": 1,  \\\"a\\\" : [ 2 ] }\"";
  CHECK(sac_is(&e, sa3_lookup(&e, "\"ca\""), 200U, expected_attributes));
  CHECK(sa2_refused_with(&e, sa3_set_attributes(&e, "[1,2]"), "INVALID_CLAIMS : Not a JSON Object: [1,2]"));
  CHECK(sac_is(&e, sa3_lookup(&e, "\"ca\""), 200U, expected_attributes));
  CHECK(sa3_set_attributes(&e, "{}") == 200U);
  CHECK(sac_is(&e, sa3_lookup(&e, "\"ca\""), 200U, "\"customAttributes\":\"{}\""));
  sac_close(&e);
}

/* The largest standard scrypt the import admits is also derived: N = 2 with 128 * r * N = 32 MiB and p = 4 needs
   128 MiB of work memory (V, B and the scratch chunks). The vector is OpenSSL's. Found by the model check of the
   work bounds (verification/cbmc/verify_pwhash.c): the function's own memory bound was below what the import
   accepts, so such a hash never matched. One step beyond the bounds is refused at import. */
static FEMU_TEST_NOINLINE void test_strict_auth_3_import_scrypt_largest(void) {
  sac_env_t e;
  sat_open(&e, SAC_EXACT);
  static const char kUser[] = "\"passwordHash\":\"eMuiGFN81k5UOwpfmXaFZM2PqeFXruioCLHtmIB4LeI=\",\"salt\":\"c2FsdC12YWx1ZS0wMQ==\"";
  CHECK(sa3_import(&e, kSa3BatchCreate, "\"hashAlgorithm\":\"STANDARD_SCRYPT\",\"cpuMemCost\":2,\"blockSize\":131072,\"parallelization\":4,\"dkLen\":32",
                   "scrypt-largest", kUser) == 200U);
  CHECK(sac_body_is(&e, kSa3Imported));
  CHECK(sa2_refused_with(&e, sa3_sign_in(&e, "scrypt-largest", "password124", NULL), "INVALID_LOGIN_CREDENTIALS"));
  CHECK(sa3_sign_in(&e, "scrypt-largest", "password123", NULL) == 200U);
  CHECK(sa2_refused_with(&e,
                         sa3_import(&e, kSa3BatchCreate,
                                    "\"hashAlgorithm\":\"STANDARD_SCRYPT\",\"cpuMemCost\":2,\"blockSize\":131072,\"parallelization\":5,\"dkLen\":32",
                                    "scrypt-over", kUser),
                         "INVALID_HASH_PARAMETER"));
  CHECK(sa2_refused_with(&e,
                         sa3_import(&e, kSa3BatchCreate,
                                    "\"hashAlgorithm\":\"STANDARD_SCRYPT\",\"cpuMemCost\":2,\"blockSize\":131073,\"parallelization\":1,\"dkLen\":32",
                                    "scrypt-over", kUser),
                         "INVALID_HASH_PARAMETER"));
  sac_close(&e);
}

/* --- A Custom-Token Session Across Refresh --- */

/* The `id_token` claims of a refresh with `rt`, or NULL when it is refused. */
static const char *sa3_refreshed_claims(sac_env_t *e, const char *rt) {
  if (sa2_token(e, sa2_refresh_body(e, rt)) != 200U) return NULL;
  return sa2_jwt(&e->arena, sa2_member(e, "id_token")).claims;
}

static size_t sa3_dots(const char *text) {
  size_t dots = 0U;
  for (; *text != '\0'; text++) dots += *text == '.' ? 1U : 0U;
  return dots;
}

/* Strict (claims/precedence, refresh/exchange#custom-refresh; `RefreshSession.provider` / `.claims`): the ID tokens
   a custom-token session renews stay `custom` and keep the token's developer claims, which win over the account's
   claims of the same name; the account's current claims are read at each renewal. The claims ride in the refresh
   token: one whose claims were changed, dropped or moved to another token is not this emulator's. A password
   session of the same account has none of it. Both profiles preserve custom-token claims across renewals. */
static FEMU_TEST_NOINLINE void test_strict_auth_3_refresh_custom_session(void) {
  for (int strict = 0; strict <= 1; strict++) {
    sac_env_t env;
    sat_open(&env, strict ? SAC_EXACT : SAC_EMULATOR);
    sa2_trust_signers(&env);
    int64_t seconds = femu_services_i128_to_ts(env.c.now).seconds;
    const char *allowed = sa2_make_jwt(&env.arena, kSa2Rs256,
        sa2_ct_claims(&env, kSa2OwnSigner, "\"claims\"", seconds, 3600,
                      ",\"claims\":{\"email_verified\":true,\"email\":\"a@b.co\",\"identities\":{},\"phone_number\":\"123\",\"sign_in_provider\":\"test\",\"developer\":true}"), &kSa2TestSigner);
    CHECK(sa2_custom_sign_in(&env, allowed) == 200U);
    const char *rt = sa2_member(&env, "refreshToken");
    CHECK(sac_owner_post(&env, kSa3Update, "{\"localId\":\"claims\",\"customAttributes\":\"{\\\"email_verified\\\":true,\\\"email\\\":\\\"a@b.co\\\",\\\"identities\\\":{},\\\"phone_number\\\":\\\"123\\\",\\\"sign_in_provider\\\":\\\"test\\\"}\"}") == 200U);
    for (int i = 0; i < 3; i++) {
      const char *payload = sa3_refreshed_claims(&env, rt);
      CHECK(payload && strstr(payload, "\"developer\":true") && strstr(payload, "\"sign_in_provider\":\"custom\""));
      CHECK(strstr(payload, "\"email_verified\":true") && strstr(payload, "\"email\":\"a@b.co\""));
      CHECK(strstr(strstr(payload, "\"email_verified\":") + 1, "\"email_verified\":") == NULL);
      rt = sa2_member(&env, "refresh_token");
    }
    CHECK(sac_owner_post(&env, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts",
        "{\"localId\":\"protected\",\"email\":\"real@example.com\",\"emailVerified\":false,\"phoneNumber\":\"+16505550123\",\"password\":\"password123\"}") == 200U);
    CHECK(sac_owner_post(&env, kSa3Update,
        "{\"localId\":\"protected\",\"customAttributes\":\"{\\\"email_verified\\\":true,\\\"email\\\":\\\"spoof@x\\\",\\\"phone_number\\\":\\\"+1000\\\",\\\"role\\\":\\\"ok\\\"}\"}") == 200U);
    const char *protected_token = sa2_make_jwt(&env.arena, kSa2Rs256,
        sa2_ct_claims(&env, kSa2OwnSigner, "\"protected\"", seconds, 3600,
                      ",\"claims\":{\"email_verified\":true,\"phone_number\":\"+2000\"}"), &kSa2TestSigner);
    CHECK(sa2_custom_sign_in(&env, protected_token) == 200U);
    rt = sa2_member(&env, "refreshToken");
    for (int renewal = 0; renewal <= 1; renewal++) {
      const char *payload = renewal ? sa3_refreshed_claims(&env, rt) : sa2_jwt(&env.arena, sa2_member(&env, "idToken")).claims;
      CHECK(payload && strstr(payload, "\"email_verified\":false") && strstr(payload, "\"email\":\"real@example.com\""));
      CHECK(strstr(payload, "\"phone_number\":\"+16505550123\"") && strstr(payload, "\"role\":\"ok\""));
      CHECK(!strstr(payload, "spoof@x") && !strstr(payload, "\"email_verified\":true") && !strstr(payload, "+1000") && !strstr(payload, "+2000"));
    }
    static const char *const forbidden[] = {"acr","amr","at_hash","aud","auth_time","azp","c_hash","cnf","exp","firebase","iat","iss","jti","nbf","nonce","sub"};
    for (size_t i = 0; i < sizeof(forbidden) / sizeof(*forbidden); i++) {
      char extra[160];
      snprintf(extra, sizeof(extra), ",\"claims\":{\"%s\":true}", forbidden[i]);
      const char *bad = sa2_make_jwt(&env.arena, kSa2Rs256, sa2_ct_claims(&env, kSa2OwnSigner, "\"claims\"", seconds, 3600, extra), &kSa2TestSigner);
      CHECK(sa2_custom_sign_in(&env, bad) == 400U);
      snprintf(extra, sizeof(extra), "{\"localId\":\"claims\",\"customAttributes\":\"{\\\"%s\\\":true}\"}", forbidden[i]);
      CHECK(sac_owner_post(&env, kSa3Update, extra) == 400U);
    }
    sac_close(&env);
  }
  sac_env_t e;
  sat_open(&e, SAC_EXACT);
  sa2_trust_signers(&e);
  CHECK(sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts",
                       "{\"localId\":\"prec\",\"email\":\"prec@example.com\",\"password\":\"password123\"}") == 200U);
  CHECK(sac_owner_post(&e, kSa3Update, "{\"localId\":\"prec\",\"customAttributes\":\"{\\\"role\\\":\\\"account\\\",\\\"tier\\\":\\\"gold\\\"}\"}") == 200U);
  int64_t now = femu_services_i128_to_ts(e.c.now).seconds;
  const char *token = sa2_make_jwt(&e.arena, kSa2Rs256,
                                   sa2_ct_claims(&e, kSa2OwnSigner, "\"prec\"", now, 3600,
                                                 ",\"claims\":{\"role\":\"session\",\"only_session\":true}"),
                                   &kSa2TestSigner);
  CHECK(sa2_custom_sign_in(&e, token) == 200U);
  const char *custom_rt = sa2_member(&e, "refreshToken");
  CHECK(sa3_dots(custom_rt) == 5U);
  const char *plain_token = sa2_make_jwt(&e.arena, kSa2Rs256, sa2_ct_claims(&e, kSa2OwnSigner, "\"prec\"", now, 3600, ""), &kSa2TestSigner);
  CHECK(sa2_custom_sign_in(&e, plain_token) == 200U);
  const char *plain_rt = sa2_member(&e, "refreshToken");
  CHECK(sa3_dots(plain_rt) == 5U);
  CHECK(sa3_sign_in(&e, "prec", "password123", NULL) == 200U);
  const char *password_rt = sa2_member(&e, "refreshToken");
  CHECK(sa3_dots(password_rt) == 4U);

  CHECK(sac_owner_post(&e, kSa3Update, "{\"localId\":\"prec\",\"customAttributes\":\"{\\\"role\\\":\\\"changed\\\",\\\"tier\\\":\\\"platinum\\\",\\\"added\\\":1}\"}") == 200U);
  const char *claims = sa3_refreshed_claims(&e, custom_rt);
  CHECK(claims != NULL && strstr(claims, "\"sign_in_provider\":\"custom\"") != NULL);
  CHECK(strstr(claims, "\"role\":\"session\"") != NULL && strstr(claims, "\"only_session\":true") != NULL);
  CHECK(strstr(claims, "\"tier\":\"platinum\"") != NULL && strstr(claims, "\"added\":1") != NULL && strstr(claims, "changed") == NULL);
  /* The response names the token it was asked with. */
  CHECK(strcmp(sa2_member(&e, "refresh_token"), custom_rt) == 0);
  claims = sa3_refreshed_claims(&e, plain_rt);
  CHECK(claims != NULL && strstr(claims, "\"sign_in_provider\":\"custom\"") != NULL);
  CHECK(strstr(claims, "\"role\":\"changed\"") != NULL && strstr(claims, "only_session") == NULL);
  claims = sa3_refreshed_claims(&e, password_rt);
  CHECK(claims != NULL && strstr(claims, "\"sign_in_provider\":\"password\"") != NULL);
  CHECK(strstr(claims, "\"role\":\"changed\"") != NULL && strstr(claims, "only_session") == NULL);

  CHECK(sac_owner_post(&e, kSa3Update, "{\"localId\":\"prec\",\"customAttributes\":\"{}\"}") == 200U);
  claims = sa3_refreshed_claims(&e, custom_rt);
  CHECK(claims != NULL && strstr(claims, "\"role\":\"session\"") != NULL && strstr(claims, "\"only_session\":true") != NULL);
  CHECK(strstr(claims, "tier") == NULL && strstr(claims, "added") == NULL);

  /* The pieces of the two custom sessions' tokens: `rt.<uid>.<epoch>.<issued>` + `.<claims>.<mac>`. */
  const char *custom_claims_at = custom_rt, *plain_claims_at = plain_rt;
  for (size_t dots = 0U; dots < 4U; custom_claims_at++) dots += *custom_claims_at == '.' ? 1U : 0U;
  for (size_t dots = 0U; dots < 4U; plain_claims_at++) dots += *plain_claims_at == '.' ? 1U : 0U;
  const char *custom_mac_at = strchr(custom_claims_at, '.') + 1;
  const char *plain_mac_at = strchr(plain_claims_at, '.') + 1;
  const char *password_mac_at = strrchr(password_rt, '.') + 1;
  char forged[2048];
  static const char kRefused[] = "INVALID_REFRESH_TOKEN";
  /* The claims of one session under the MAC of the other, either way. */
  snprintf(forged, sizeof(forged), "%.*s%s", (int)(custom_mac_at - custom_rt), custom_rt, plain_mac_at);
  CHECK(sa2_refused_with(&e, sa2_token(&e, sa2_refresh_body(&e, forged)), kRefused));
  snprintf(forged, sizeof(forged), "%.*s%s", (int)(plain_mac_at - plain_rt), plain_rt, custom_mac_at);
  CHECK(sa2_refused_with(&e, sa2_token(&e, sa2_refresh_body(&e, forged)), kRefused));
  /* The claims dropped: the session's MAC is not the plain token's, and a password session's MAC signs no claims. */
  snprintf(forged, sizeof(forged), "%.*s%s", (int)(custom_claims_at - custom_rt), custom_rt, custom_mac_at);
  CHECK(sa2_refused_with(&e, sa2_token(&e, sa2_refresh_body(&e, forged)), kRefused));
  snprintf(forged, sizeof(forged), "%.*s%.*s%s", (int)(password_mac_at - password_rt), password_rt,
           (int)(custom_mac_at - custom_claims_at), custom_claims_at, password_mac_at);
  CHECK(sa2_refused_with(&e, sa2_token(&e, sa2_refresh_body(&e, forged)), kRefused));
  /* Claims that are no base64url, no JSON object, or absent; a MAC of another length; one part too many. */
  snprintf(forged, sizeof(forged), "%.*s!!!.%s", (int)(custom_claims_at - custom_rt), custom_rt, custom_mac_at);
  CHECK(sa2_refused_with(&e, sa2_token(&e, sa2_refresh_body(&e, forged)), kRefused));
  snprintf(forged, sizeof(forged), "%.*sW10.%s", (int)(custom_claims_at - custom_rt), custom_rt, custom_mac_at);
  CHECK(sa2_refused_with(&e, sa2_token(&e, sa2_refresh_body(&e, forged)), kRefused));
  snprintf(forged, sizeof(forged), "%.*s.%s", (int)(custom_claims_at - custom_rt), custom_rt, custom_mac_at);
  CHECK(sa2_refused_with(&e, sa2_token(&e, sa2_refresh_body(&e, forged)), kRefused));
  snprintf(forged, sizeof(forged), "%sAA", custom_rt);
  CHECK(sa2_refused_with(&e, sa2_token(&e, sa2_refresh_body(&e, forged)), kRefused));
  snprintf(forged, sizeof(forged), "%s.AA", custom_rt);
  CHECK(sa2_refused_with(&e, sa2_token(&e, sa2_refresh_body(&e, forged)), kRefused));
  CHECK(!sac_has(&e, "only_session"));
  /* The session ends with the account's other sessions: after a revocation the token is expired. */
  CHECK(sa3_refreshed_claims(&e, custom_rt) != NULL);
  char revoke[96];
  snprintf(revoke, sizeof(revoke), "{\"localId\":\"prec\",\"validSince\":\"%" PRId64 "\"}", now + 5);
  CHECK(sac_owner_post(&e, kSa3Update, revoke) == 200U);
  CHECK(sa2_refused_with(&e, sa2_token(&e, sa2_refresh_body(&e, custom_rt)), "TOKEN_EXPIRED"));
  sac_close(&e);
}

/* Strict (custom-token/sign-in#refresh, `RefreshSession.issued_at`): a renewed ID token's `auth_time` is the second
   its own session began in, whatever sign-ins the account has had since. The emulator profile's refresh token does
   not name that second, and the account's last sign-in stands for it. */
static FEMU_TEST_NOINLINE void test_strict_auth_3_refresh_auth_time(void) {
  for (int strict = 1; strict >= 0; strict--) {
    sac_env_t e;
    sat_open(&e, strict ? SAC_EXACT : SAC_EMULATOR);
    const int64_t t0 = 1700004000LL;
    sa2_at(&e, t0, 0U);
    CHECK(sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts",
                         "{\"localId\":\"at\",\"email\":\"at@example.com\",\"password\":\"password123\"}") == 200U);
    CHECK(sa3_sign_in(&e, "at", "password123", NULL) == 200U);
    const char *first_rt = sa2_member(&e, "refreshToken");
    sa2_at(&e, t0 + 40, 0U);
    CHECK(sa3_sign_in(&e, "at", "password123", NULL) == 200U);
    const char *second_rt = sa2_member(&e, "refreshToken");
    sa2_at(&e, t0 + 90, 0U);
    char want_first[48], want_second[48], want_iat[48];
    snprintf(want_first, sizeof(want_first), "\"auth_time\":%" PRId64 ",", strict ? t0 : t0 + 40);
    snprintf(want_second, sizeof(want_second), "\"auth_time\":%" PRId64 ",", t0 + 40);
    snprintf(want_iat, sizeof(want_iat), "\"iat\":%" PRId64 ",", t0 + 90);
    const char *claims = sa3_refreshed_claims(&e, first_rt);
    CHECK(claims != NULL && strstr(claims, want_first) != NULL && strstr(claims, want_iat) != NULL);
    claims = sa3_refreshed_claims(&e, second_rt);
    CHECK(claims != NULL && strstr(claims, want_second) != NULL && strstr(claims, want_iat) != NULL);
    sac_close(&e);
  }
}

/* Strict (id-token/methods#phone-send-code): production answers `sendVerificationCode` with the session alone; the
   emulator profile names the response's kind. */
static FEMU_TEST_NOINLINE void test_strict_auth_3_send_code_shape(void) {
  for (int strict = 1; strict >= 0; strict--) {
    sac_env_t e;
    sat_open(&e, strict ? SAC_EXACT : SAC_EMULATOR);
    CHECK(sac_owner(&e, "PATCH", kSacConfig, "updateMask=signIn.phoneNumber",
                    "{\"signIn\":{\"phoneNumber\":{\"enabled\":true,\"testPhoneNumbers\":{\"+16505550101\":\"123456\"}}}}") == 200U);
    CHECK(sac_client(&e, "sendVerificationCode", "{\"phoneNumber\":\"+16505550101\"}") == 200U);
    CHECK(sac_has(&e, "\"sessionInfo\":\""));
    CHECK(strict ? e.c.body.len > 16U && memcmp(e.c.body.ptr, "{\"sessionInfo\":\"", 16U) == 0 && !sac_has(&e, "kind")
                 : sac_has(&e, "{\"kind\":\"identitytoolkit#IdentitytoolkitRelyingpartySendVerificationCodeResponse\",\"sessionInfo\":\""));
    sac_close(&e);
  }
}

/* The stored form of an imported hash (`auth_imported_hash_encode` / `auth_imported_hash_check`): every part of
   the spec is read back (Argon2's associated data decides the match), a stored number outside its range is no spec
   at all, and only text that opens an object is an imported hash. */
static FEMU_TEST_NOINLINE void test_strict_auth_3_import_stored_form(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 4096U));
  CHECK(!auth_password_hash_is_imported(femu_slice_from_bytes((const uint8_t *)"", 0U)));
  CHECK(!auth_password_hash_is_imported(femu_slice_from_bytes(NULL, 0U)));
  CHECK(auth_password_hash_is_imported(femu_slice_from_cstr("{")));
  CHECK(!auth_password_hash_is_imported(femu_slice_from_cstr("x{")));

  femu_slice_t password = femu_slice_from_cstr("password123"), salt = femu_slice_from_cstr("salt-value-01");
  femu_slice_t none = femu_slice_from_bytes(NULL, 0U);
  uint8_t derived[32];
  CHECK(femu_pwhash_argon2(FEMU_ARGON2_ID, 0x13U, 1U, 64U, 1U, password, salt, none, femu_slice_from_cstr("ad"), derived, sizeof(derived)));
  femu_pwhash_spec_t spec;
  memset(&spec, 0, sizeof(spec));
  spec.algorithm = FEMU_PWHASH_ARGON2;
  spec.variant = FEMU_ARGON2_ID;
  spec.version = 0x13U;
  spec.iterations = 1U;
  spec.memory_kib = 64U;
  spec.parallelism = 1U;
  spec.hash_len = 32U;
  spec.key = spec.separator = femu_slice_from_bytes((const uint8_t *)"", 0U);
  spec.associated_data = femu_slice_from_cstr("ad");
  femu_slice_t stored;
  CHECK(auth_imported_hash_encode(&spec, femu_slice_from_bytes(derived, sizeof(derived)), salt, &arena, &stored));
  CHECK(auth_password_hash_is_imported(stored));
  CHECK(auth_imported_hash_check(true, stored, password, &arena) == AUTH_IMPORTED_MATCH);
  CHECK(auth_imported_hash_check(true, stored, femu_slice_from_cstr("password124"), &arena) == AUTH_IMPORTED_NO_MATCH);
  spec.associated_data = femu_slice_from_cstr("ae");
  femu_slice_t other;
  CHECK(auth_imported_hash_encode(&spec, femu_slice_from_bytes(derived, sizeof(derived)), salt, &arena, &other));
  CHECK(auth_imported_hash_check(true, other, password, &arena) == AUTH_IMPORTED_NO_MATCH);

  /* `"o"` (salt first) is 0 or 1: one beyond either end is not a spec, though the derivation would not read it. */
  static const char kMember[] = "\"o\":0,";
  char text[1024];
  CHECK(stored.len < sizeof(text) - 4U);
  memcpy(text, stored.ptr, stored.len);
  text[stored.len] = '\0';
  char *at = strstr(text, kMember);
  CHECK(at != NULL);
  at[4] = '1';
  CHECK(auth_imported_hash_check(true, femu_slice_from_cstr(text), password, &arena) == AUTH_IMPORTED_MATCH);
  at[4] = '2';
  CHECK(auth_imported_hash_check(true, femu_slice_from_cstr(text), password, &arena) == AUTH_IMPORTED_NO_MATCH);
  memmove(at + 5, at + 4, strlen(at + 4) + 1U);
  at[4] = '-';
  at[5] = '1';
  CHECK(auth_imported_hash_check(true, femu_slice_from_cstr(text), password, &arena) == AUTH_IMPORTED_NO_MATCH);
  femu_arena_destroy(&arena);
}

/* The edges of the strict attribute and import-row readers (found by mutation testing): which bytes are a name in
   Gson's diagnostic, the longest malformed text that is scanned, the line a value's first byte is on, the digits
   of a row's time and the largest time an account stores, a one-byte attribute text, and a `fakeHash:` marker with
   nothing after it. */
static FEMU_TEST_NOINLINE void test_strict_auth_3_reader_edges(void) {
  sac_env_t e;
  sat_open(&e, SAC_EXACT);
  CHECK(sac_owner_post(&e, "/identitytoolkit.googleapis.com/v1/projects/p1/accounts", "{\"localId\":\"ca\"}") == 200U);
  /* A name without quotes ends at a delimiter, and at nothing else. */
  static const struct {
    const char *attributes, *path, *reason; /* NULL: a missing colon */
  } kNames[] = {
      {"{a b", "column 5 path $.a\\n", NULL},     {"{z b", "column 5 path $.z\\n", NULL},     {"{A b", "column 5 path $.A\\n", NULL},
      {"{Z b", "column 5 path $.Z\\n", NULL},     {"{_ b", "column 5 path $._\\n", NULL},     {"{$ b", "column 5 path $.$\\n", NULL},
      {"{a0 b", "column 6 path $.a0\\n", NULL},   {"{a9 b", "column 6 path $.a9\\n", NULL},   {"{a z", "column 5 path $.a\\n", NULL},
      {"{a Z", "column 5 path $.a\\n", NULL},     {"{a A", "column 5 path $.a\\n", NULL},     {"{a a", "column 5 path $.a\\n", NULL},
      {"{a b\nc", "line 1 column 5 path $.a\\n", NULL}, {"{a\nb\n", "line 2 column 2 path $.a\\n", NULL},
      {"{` b", "column 5 path $.`\\n", NULL}, {"{{ b", "column 2 path $.\\n", "Expected name"}, {"{@ b", "column 5 path $.@\\n", NULL},
      {"{[ b", "column 2 path $.\\n", "Expected name"}, {"{0 b", "column 5 path $.0\\n", NULL}, {"{a/ b", "column 4 path $.a\\n", NULL}, {"{a: b", "column 6 path $.a\"", "End of input"},
      {"{a `", "column 5 path $.a\\n", NULL}, {"{a {", "column 5 path $.a\\n", NULL}, {"{a @", "column 5 path $.a\\n", NULL}, {"{a [", "column 5 path $.a\\n", NULL}, {"{a 0", "column 5 path $.a\\n", NULL},
  };
  for (size_t i = 0U; i < sizeof(kNames) / sizeof(kNames[0]); i++) {
    uint16_t st = sa3_set_attributes(&e, kNames[i].attributes);
    bool ok = sac_is(&e, st, 400U, kNames[i].path) && sac_has(&e, kNames[i].reason != NULL ? kNames[i].reason : "Expected ':'");
    if (!ok) fprintf(stderr, "name row %zu\n", i);
    CHECK(ok);
  }
  /* A malformed 1000-byte input is diagnosed, 1001 bytes exceeds the limit. */
  char text[1100];
  memset(text, ' ', sizeof(text));
  memcpy(text, "{a", 2U);
  memcpy(text + 999, "b", 2U);
  CHECK(sac_is(&e, sa3_set_attributes(&e, text), 400U, "at line 1 column 1001 path $.a\\n"));
  text[999] = ' ';
  memcpy(text + 1000, "b", 2U);
  CHECK(sa2_refused_with(&e, sa3_set_attributes(&e, text), "CLAIMS_TOO_LARGE"));

  /* A row's attributes of one byte are judged as any other. */
  CHECK(sac_is(&e, sac_owner_post(&e, kSa3BatchCreate, "{\"users\":[{\"localId\":\"one\",\"customAttributes\":\"7\"}]}"), 200U,
               "\"error\":[{\"index\":0,\"message\":\"INVALID_CLAIMS : Not a JSON Object: 7\"}]"));
  /* A `fakeHash` whose password marker ends the text holds the empty password; without the marker it is no hash. */
  CHECK(sac_is(&e,
               sac_owner_post(&e, kSa3BatchCreate,
                              "{\"users\":[{\"localId\":\"f1\",\"passwordHash\":\"fakeHash:salt=s:password=\"},"
                              "{\"localId\":\"f2\",\"passwordHash\":\"fakeHash:salt=s:password\"},{\"localId\":\"f3\",\"passwordHash\":\"fakeHash:\"}]}"),
               200U,
               "\"error\":[{\"index\":0,\"message\":\"WEAK_PASSWORD : Password should be at least 6 characters\"},"
               "{\"index\":1,\"message\":\"INVALID_PASSWORD_HASH\"},{\"index\":2,\"message\":\"INVALID_PASSWORD_HASH\"}]"));
  /* A time's digits are 0-9 alone. */
  CHECK(sac_is(&e, sac_owner_post(&e, kSa3BatchCreate, "{\"users\":[{\"localId\":\"d1\",\"createdAt\":\"1/2\"}]}"), 400U, "(TYPE_INT64), \\\"1/2\\\""));
  CHECK(sac_is(&e, sac_owner_post(&e, kSa3BatchCreate, "{\"users\":[{\"localId\":\"d1\",\"lastLoginAt\":\"1:2\"}]}"), 400U, "(TYPE_INT64), \\\"1:2\\\""));
  CHECK(sac_is(&e, sac_owner_post(&e, kSa3BatchCreate, "{\"users\":[{\"localId\":\"d1\",\"createdAt\":\"09\",\"lastLoginAt\":\"90\"}]}"), 200U, "{"));
  CHECK(sac_is(&e, sa3_lookup(&e, "\"d1\""), 200U, "\"createdAt\":\"9\",\"lastLoginAt\":\"90\""));
  /* The largest times an account stores have 18 digits; one more and the import's instant stands. */
  CHECK(sac_owner_post(&e, kSa3BatchCreate,
                       "{\"users\":[{\"localId\":\"m1\",\"createdAt\":\"999999999999999999\",\"lastLoginAt\":\"999999999999999999\"},"
                       "{\"localId\":\"m2\",\"createdAt\":\"1000000000000000000\",\"lastLoginAt\":\"1000000000000000000\"},"
                       "{\"localId\":\"m3\",\"createdAt\":\"-999999999999999999\",\"lastLoginAt\":\"-999999999999999999\"},"
                       "{\"localId\":\"m4\",\"createdAt\":\"-1000000000000000000\",\"lastLoginAt\":\"-1000000000000000000\"}]}") == 200U);
  CHECK(sac_body_is(&e, kSa3Imported));
  CHECK(sac_is(&e, sa3_lookup(&e, "\"m1\""), 200U, "\"createdAt\":\"999999999999999999\",\"lastLoginAt\":\"999999999999999999\""));
  CHECK(sac_is(&e, sa3_lookup(&e, "\"m2\""), 200U, "\"createdAt\":\"1700004000000\"") && !sac_has(&e, "lastLoginAt"));
  CHECK(sac_is(&e, sa3_lookup(&e, "\"m3\""), 200U, "\"createdAt\":\"-999999999999999999\",\"lastLoginAt\":\"-999999999999999999\""));
  CHECK(sac_is(&e, sa3_lookup(&e, "\"m4\""), 200U, "\"createdAt\":\"1700004000000\"") && !sac_has(&e, "lastLoginAt"));
  sac_close(&e);
}

/* The work bounds (`within_work_bounds`), at each bound and one step beyond it, for every algorithm; and the cost
   of a bcrypt string as its own parser splits it. */
static FEMU_TEST_NOINLINE void test_strict_auth_3_pwhash_work_bounds(void) {
  static const uint8_t kBytes[200] = {0};
  static const struct {
    femu_pwhash_spec_t spec;
    const char *hash; /* NULL: `hash_len` zero bytes */
    size_t hash_len;
    bool want;
  } kRows[] = {
      {{.algorithm = FEMU_PWHASH_MD5, .rounds = 0U}, NULL, 0U, true},
      {{.algorithm = FEMU_PWHASH_MD5, .rounds = 8192U}, NULL, 0U, true},
      {{.algorithm = FEMU_PWHASH_MD5, .rounds = 8193U}, NULL, 0U, false},
      {{.algorithm = FEMU_PWHASH_SHA, .rounds = 8192U}, NULL, 0U, true},
      {{.algorithm = FEMU_PWHASH_SHA, .rounds = 8193U}, NULL, 0U, false},
      {{.algorithm = FEMU_PWHASH_HMAC, .rounds = 4000000000U}, NULL, 0U, true},
      {{.algorithm = FEMU_PWHASH_PBKDF, .rounds = 0U}, NULL, 32U, false},
      {{.algorithm = FEMU_PWHASH_PBKDF, .rounds = 1U}, NULL, 32U, true},
      {{.algorithm = FEMU_PWHASH_PBKDF, .rounds = 120000U}, NULL, 128U, true},
      {{.algorithm = FEMU_PWHASH_PBKDF, .rounds = 120001U}, NULL, 32U, false},
      {{.algorithm = FEMU_PWHASH_PBKDF, .rounds = 1U}, NULL, 129U, false},
      {{.algorithm = FEMU_PWHASH_FIREBASE_SCRYPT, .rounds = 0U, .memory_cost = 14U}, NULL, 0U, false},
      {{.algorithm = FEMU_PWHASH_FIREBASE_SCRYPT, .rounds = 1U, .memory_cost = 1U}, NULL, 0U, true},
      {{.algorithm = FEMU_PWHASH_FIREBASE_SCRYPT, .rounds = 8U, .memory_cost = 14U}, NULL, 0U, true},
      {{.algorithm = FEMU_PWHASH_FIREBASE_SCRYPT, .rounds = 9U, .memory_cost = 14U}, NULL, 0U, false},
      {{.algorithm = FEMU_PWHASH_FIREBASE_SCRYPT, .rounds = 8U, .memory_cost = 0U}, NULL, 0U, false},
      {{.algorithm = FEMU_PWHASH_FIREBASE_SCRYPT, .rounds = 8U, .memory_cost = 15U}, NULL, 0U, false},
      /* Standard scrypt: N up to 2^25 (with nothing to hold), 128 * r * N up to 32 MiB, that times p up to 128 MiB. */
      {{.algorithm = FEMU_PWHASH_STANDARD_SCRYPT, .log_n = 25U, .block_size = 0U, .parallelization = 1U, .dk_len = 32U}, NULL, 0U, true},
      {{.algorithm = FEMU_PWHASH_STANDARD_SCRYPT, .log_n = 26U, .block_size = 0U, .parallelization = 1U, .dk_len = 32U}, NULL, 0U, false},
      {{.algorithm = FEMU_PWHASH_STANDARD_SCRYPT, .log_n = 1U, .block_size = 131072U, .parallelization = 1U, .dk_len = 32U}, NULL, 0U, true},
      {{.algorithm = FEMU_PWHASH_STANDARD_SCRYPT, .log_n = 1U, .block_size = 131073U, .parallelization = 1U, .dk_len = 32U}, NULL, 0U, false},
      {{.algorithm = FEMU_PWHASH_STANDARD_SCRYPT, .log_n = 1U, .block_size = 131072U, .parallelization = 4U, .dk_len = 32U}, NULL, 0U, true},
      {{.algorithm = FEMU_PWHASH_STANDARD_SCRYPT, .log_n = 1U, .block_size = 131072U, .parallelization = 5U, .dk_len = 32U}, NULL, 0U, false},
      {{.algorithm = FEMU_PWHASH_STANDARD_SCRYPT, .log_n = 4U, .block_size = 8U, .parallelization = 0U, .dk_len = 32U}, NULL, 0U, false},
      {{.algorithm = FEMU_PWHASH_STANDARD_SCRYPT, .log_n = 4U, .block_size = 8U, .parallelization = 16U, .dk_len = 32U}, NULL, 0U, true},
      {{.algorithm = FEMU_PWHASH_STANDARD_SCRYPT, .log_n = 4U, .block_size = 8U, .parallelization = 17U, .dk_len = 32U}, NULL, 0U, false},
      {{.algorithm = FEMU_PWHASH_STANDARD_SCRYPT, .log_n = 4U, .block_size = 8U, .parallelization = 1U, .dk_len = 0U}, NULL, 0U, false},
      {{.algorithm = FEMU_PWHASH_STANDARD_SCRYPT, .log_n = 4U, .block_size = 8U, .parallelization = 1U, .dk_len = 1U}, NULL, 0U, true},
      {{.algorithm = FEMU_PWHASH_STANDARD_SCRYPT, .log_n = 4U, .block_size = 8U, .parallelization = 1U, .dk_len = 1024U}, NULL, 0U, true},
      {{.algorithm = FEMU_PWHASH_STANDARD_SCRYPT, .log_n = 4U, .block_size = 8U, .parallelization = 1U, .dk_len = 1025U}, NULL, 0U, false},
      /* bcrypt: the cost is the second non-empty `$` token, at most 16. */
      {{.algorithm = FEMU_PWHASH_BCRYPT}, "$2b$16$x", 0U, true},
      {{.algorithm = FEMU_PWHASH_BCRYPT}, "$2b$17$x", 0U, false},
      {{.algorithm = FEMU_PWHASH_BCRYPT}, "$2b$5", 0U, true},
      {{.algorithm = FEMU_PWHASH_BCRYPT}, "$2b$5x", 0U, false},
      {{.algorithm = FEMU_PWHASH_BCRYPT}, "a$5", 0U, true},
      {{.algorithm = FEMU_PWHASH_BCRYPT}, "$$2b$$5$$", 0U, true},
      {{.algorithm = FEMU_PWHASH_BCRYPT}, "$2b$x$", 0U, false},
      {{.algorithm = FEMU_PWHASH_BCRYPT}, "$2b$9$", 0U, true},
      {{.algorithm = FEMU_PWHASH_BCRYPT}, "$2b$08$", 0U, true},
      {{.algorithm = FEMU_PWHASH_BCRYPT}, "$2b$1/$", 0U, false},
      {{.algorithm = FEMU_PWHASH_BCRYPT}, "$2b$1:$", 0U, false},
      {{.algorithm = FEMU_PWHASH_BCRYPT}, "$2b$4294967296$", 0U, false},
      {{.algorithm = FEMU_PWHASH_BCRYPT}, "$2b$", 0U, false},
      {{.algorithm = FEMU_PWHASH_BCRYPT}, "$2b", 0U, false},
      {{.algorithm = FEMU_PWHASH_BCRYPT}, "$", 0U, false},
      {{.algorithm = FEMU_PWHASH_BCRYPT}, "", 0U, false},
      {{.algorithm = FEMU_PWHASH_BCRYPT}, "\xff$5", 0U, false},
      {{.algorithm = FEMU_PWHASH_ARGON2, .memory_kib = 0U, .iterations = 1U, .parallelism = 1U, .hash_len = 32U}, NULL, 0U, false},
      {{.algorithm = FEMU_PWHASH_ARGON2, .memory_kib = 1U, .iterations = 1U, .parallelism = 1U, .hash_len = 1U}, NULL, 0U, true},
      {{.algorithm = FEMU_PWHASH_ARGON2, .memory_kib = 32768U, .iterations = 16U, .parallelism = 16U, .hash_len = 1024U}, NULL, 0U, true},
      {{.algorithm = FEMU_PWHASH_ARGON2, .memory_kib = 32769U, .iterations = 1U, .parallelism = 1U, .hash_len = 32U}, NULL, 0U, false},
      {{.algorithm = FEMU_PWHASH_ARGON2, .memory_kib = 64U, .iterations = 0U, .parallelism = 1U, .hash_len = 32U}, NULL, 0U, false},
      {{.algorithm = FEMU_PWHASH_ARGON2, .memory_kib = 64U, .iterations = 17U, .parallelism = 1U, .hash_len = 32U}, NULL, 0U, false},
      {{.algorithm = FEMU_PWHASH_ARGON2, .memory_kib = 64U, .iterations = 1U, .parallelism = 0U, .hash_len = 32U}, NULL, 0U, false},
      {{.algorithm = FEMU_PWHASH_ARGON2, .memory_kib = 64U, .iterations = 1U, .parallelism = 17U, .hash_len = 32U}, NULL, 0U, false},
      {{.algorithm = FEMU_PWHASH_ARGON2, .memory_kib = 64U, .iterations = 1U, .parallelism = 1U, .hash_len = 0U}, NULL, 0U, false},
      {{.algorithm = FEMU_PWHASH_ARGON2, .memory_kib = 64U, .iterations = 1U, .parallelism = 1U, .hash_len = 1025U}, NULL, 0U, false},
      {{.algorithm = (femu_pwhash_algorithm_t)0}, NULL, 0U, false},
      {{.algorithm = (femu_pwhash_algorithm_t)((int)FEMU_PWHASH_ARGON2 + 1)}, NULL, 0U, false},
  };
  for (size_t i = 0U; i < sizeof(kRows) / sizeof(kRows[0]); i++) {
    femu_slice_t hash = kRows[i].hash != NULL ? femu_slice_from_cstr(kRows[i].hash) : femu_slice_from_bytes(kBytes, kRows[i].hash_len);
    bool got = femu_pwhash_within_work_bounds(&kRows[i].spec, hash);
    if (got != kRows[i].want) fprintf(stderr, "work bounds row %zu\n", i);
    CHECK(got == kRows[i].want);
  }
}

/* Block and output edges of the primitives (found by mutation testing; the values are OpenSSL's): an HMAC key of
   one byte, of exactly the block size and of one byte more; PBKDF2 and scrypt outputs one byte short of and one
   byte beyond a digest; a scrypt password of the block size and of one byte more; Argon2 at the largest work
   memory. Outputs go to buffers of their exact size, so a byte too many is an overrun under ASan. */
static FEMU_TEST_NOINLINE void test_strict_auth_3_pwhash_block_edges(void) {
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 4096U));
  uint8_t mac[FEMU_PWHASH_MAX_DIGEST_BYTES];
  femu_slice_t message = femu_slice_from_cstr("message");
  CHECK(femu_pwhash_hmac(FEMU_PWHASH_FAMILY_SHA256, femu_slice_from_cstr("k"), message, mac));
  CHECK(sa3_hex_is(mac, 32U, "9831a5afefa770d5fe6c985f6c343796ca3d27651d69e24864f1f9948debfacf"));
  CHECK(femu_pwhash_hmac(FEMU_PWHASH_FAMILY_SHA256, sa3_repeat(&arena, 'k', 64U), message, mac));
  CHECK(sa3_hex_is(mac, 32U, "890f3a16e0ca0aaa3bf180f70fa8e3970b3fd6505e98fde157988dcc19d1685c"));
  CHECK(femu_pwhash_hmac(FEMU_PWHASH_FAMILY_SHA256, sa3_repeat(&arena, 'k', 65U), message, mac));
  CHECK(sa3_hex_is(mac, 32U, "0c256505306af48015530c139bb7add5ad7a6a9291cd511278a067e765816fbd"));
  CHECK(femu_pwhash_hmac(FEMU_PWHASH_FAMILY_SHA512, sa3_repeat(&arena, 'k', 128U), message, mac));
  CHECK(sa3_hex_is(mac, 64U,
                   "805f06d4d6d9c923f1a7efd79ca62a1478d7c4e894197141c86ff559583f500e6c2c704f9dd8c308a9e28e35537b5a8991d8ae7decbd1d3da1807a1c7c45ea55"));
  CHECK(femu_pwhash_hmac(FEMU_PWHASH_FAMILY_SHA512, sa3_repeat(&arena, 'k', 129U), message, mac));
  CHECK(sa3_hex_is(mac, 64U,
                   "45fbc89230c41637233ee17b490378762bbbf97f33ca184570a79d3bd33ec952313f97605c20aa4b2ca01760fe03f3f454cd03db86acb45ec652fb97c66a4878"));

  /* PBKDF2: every length is a prefix of the longer output (RFC 7914's PBKDF2-HMAC-SHA256 vector is checked above). */
  femu_slice_t password = femu_slice_from_cstr("passwd"), salt = femu_slice_from_cstr("salt");
  uint8_t full[64];
  CHECK(femu_pwhash_pbkdf2(FEMU_PWHASH_FAMILY_SHA256, password, salt, 1U, full, sizeof(full)));
  CHECK(sa3_hex_is(full, 64U,
                   "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783"));
  static const size_t kLengths[] = {1U, 31U, 32U, 33U, 63U};
  for (size_t i = 0U; i < sizeof(kLengths) / sizeof(kLengths[0]); i++) {
    uint8_t *part = (uint8_t *)malloc(kLengths[i]);
    CHECK(part != NULL);
    memset(part, 0xAA, kLengths[i]);
    CHECK(femu_pwhash_pbkdf2(FEMU_PWHASH_FAMILY_SHA256, password, salt, 1U, part, kLengths[i]));
    CHECK(memcmp(part, full, kLengths[i]) == 0);
    free(part);
  }

  femu_slice_t scrypt_salt = femu_slice_from_cstr("salt-value-01");
  uint8_t *derived = (uint8_t *)malloc(33U);
  CHECK(derived != NULL);
  memset(derived, 0xAA, 33U);
  CHECK(femu_pwhash_scrypt(sa3_repeat(&arena, 'a', 64U), scrypt_salt, 4U, 1U, 1U, derived, 33U));
  CHECK(sa3_hex_is(derived, 33U, "e8e9ee7ab5da904ed9b464f4ec058622ff30af2121bcb95f3e1c3439da5f799f3e"));
  free(derived);
  derived = (uint8_t *)malloc(31U);
  CHECK(derived != NULL);
  CHECK(femu_pwhash_scrypt(sa3_repeat(&arena, 'a', 65U), scrypt_salt, 4U, 1U, 1U, derived, 31U));
  CHECK(sa3_hex_is(derived, 31U, "494e3cadb0227d020986209266f87337b2d97f9baabf55ef79f6693ce71d17"));
  free(derived);

  /* Argon2 takes exactly the largest work memory (128 MiB) and nothing above it. */
  uint8_t tag[32];
  femu_slice_t none = femu_slice_from_bytes(NULL, 0U);
  CHECK(femu_pwhash_argon2(FEMU_ARGON2_ID, 0x13U, 1U, 128U << 10, 1U, password, scrypt_salt, none, none, tag, sizeof(tag)));
  CHECK(!femu_pwhash_argon2(FEMU_ARGON2_ID, 0x13U, 1U, (128U << 10) + 1U, 1U, password, scrypt_salt, none, none, tag, sizeof(tag)));
  femu_arena_destroy(&arena);
}
