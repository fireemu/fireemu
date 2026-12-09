/* Compatibility regressions for the strict profile, the configuration file, the CLI and the per-product extra-route tables.
   test/test_main.c includes this file; each suite here is listed in FEMU_TEST_SUITES_COMPAT_INFRA and in
   test/suites/12-compat-infra.suite, so the main table and the shared files need no edit to add one. */

#define FEMU_TEST_SUITES_COMPAT_INFRA(X) X(test_compat_infra_placeholder)

static FEMU_TEST_NOINLINE void test_compat_infra_placeholder(void) {
}
