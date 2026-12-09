/* Compatibility regressions for Functions callable streaming and App Check's Admin SDK verification and dynamic debug tokens.
   test/test_main.c includes this file; each suite here is listed in FEMU_TEST_SUITES_COMPAT_FNAC and in
   test/suites/67-compat-fnac.suite, so the main table and the shared files need no edit to add one. */

#define FEMU_TEST_SUITES_COMPAT_FNAC(X) X(test_compat_fnac_placeholder)

static FEMU_TEST_NOINLINE void test_compat_fnac_placeholder(void) {
}
