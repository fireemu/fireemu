/* Compatibility regressions for Auth project configuration (Admin v2 config) under the strict and emulator profiles.
   test/test_main.c includes this file; each suite here is listed in FEMU_TEST_SUITES_STRICT_AUTH_CONFIG and in
   test/suites/62-strict-auth-config.suite, so the main table and the shared files need no edit to add one. */

#define FEMU_TEST_SUITES_STRICT_AUTH_CONFIG(X) X(test_strict_auth_config_placeholder)

static FEMU_TEST_NOINLINE void test_strict_auth_config_placeholder(void) {
}
