/* Compatibility regressions for Cloud Functions under the strict profile.
   test/test_main.c includes this file; each suite here is listed in FEMU_TEST_SUITES_STRICT_FUNCTIONS and in
   test/suites/94-strict-functions.suite, so the main table and the shared files need no edit to add one. */

#define FEMU_TEST_SUITES_STRICT_FUNCTIONS(X) X(test_strict_functions_placeholder)

static FEMU_TEST_NOINLINE void test_strict_functions_placeholder(void) {
}
