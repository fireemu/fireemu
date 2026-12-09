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
  X(test_strict_auth_3_pwhash_bcrypt)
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

  CHECK(femu_services_restore(&e.svc, femu_slice_from_cstr("cp")) == FEMU_STORE_OK);
  for (int i = 0; i < 2; i++) {
    const char *fresh = sat_create(&e, "{\"displayName\":\"atb-del-d\",\"allowPasswordSignup\":true}");
    CHECK(strcmp(fresh, gone) != 0 && strcmp(fresh, late) != 0 && strcmp(fresh, kept) != 0);
    (void)sa3_victim(&e, fresh, "victim", "v@example.com", NULL);
  }
  CHECK(sa2_refused_with(&e, sac_client(&e, "lookup", sat_token_body(&e, gone_tok, NULL)), "TENANT_DELETED"));
  CHECK(sa2_secure_token_refusal(&e, sa2_token(&e, sa2_refresh_body(&e, gone_rt)), "TENANT_DELETED"));
  CHECK(sac_client(&e, "lookup", sat_token_body(&e, late_tok, NULL)) == 400U);
  CHECK(sa2_token(&e, sa2_refresh_body(&e, late_rt)) == 400U);
  /* The revived tenant is the checkpoint's incarnation: its own tokens work again. */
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
  CHECK(!femu_pwhash_argon2(FEMU_ARGON2_ID, 0x13U, 1U, (113U << 10) + 1U, 1U, pw, salt, none, none, out, 32U));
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
    if (SA3_BC("password123", kBad[i])) fprintf(stderr, "bcrypt accepted %s\n", kBad[i]);
    CHECK(!SA3_BC("password123", kBad[i]));
  }
#undef SA3_BC
  femu_arena_destroy(&arena);
}
