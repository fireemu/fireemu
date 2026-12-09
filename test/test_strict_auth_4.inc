/* Strict-profile compatibility of Auth, fourth unit: the findings of the security review of the third unit (the
   tenant history when a write of it fails, a tenant deleted after a checkpoint and restored, the work of one imported
   hash, refresh token tampering, batchCreate's tenant boundary, imported keys in answers).
   test/test_main.c includes this file after test_strict_auth_3.inc, whose `sac_*`, `sa2_*`, `sat_*` and `sa3_*`
   helpers it shares; each suite is listed in FEMU_TEST_SUITES_STRICT_AUTH_4 and in
   test/suites/64-strict-auth-4.suite. */

#define FEMU_TEST_SUITES_STRICT_AUTH_4(X) \
  X(test_strict_auth_4_history_write_failure)

/* Declared in native/services/femu_auth_tenant.c for test builds: the n-th write of the tenant history from now and
   every one after it fail, as allocations do once memory is out (0: none). */
void femu_auth_tenant_debug_fail_history_write(size_t nth);

static const char kSa4Tenant[] = "{\"displayName\":\"atb-del-d\",\"allowPasswordSignup\":true}";

/* S1 of the review: a reset or a restore whose history cannot be written. */
static FEMU_TEST_NOINLINE void test_strict_auth_4_history_write_failure(void) {
  sac_env_t e;
  /* The emulator profile's IDs are the sequence itself: a sequence that went back would repeat one. */
  sat_open(&e, SAC_EMULATOR);
  const char *first = sat_create(&e, "{}");
  CHECK(strcmp(first, "fireemu-00000000000000000001") == 0);
  femu_auth_tenant_debug_fail_history_write(1U);
  femu_services_reset_all(&e.svc);
  femu_auth_tenant_debug_fail_history_write(0U);
  CHECK(strcmp(sat_create(&e, "{}"), first) != 0);
  sac_close(&e);
}
