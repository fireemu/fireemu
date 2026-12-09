/* Compatibility regressions for Cloud Storage under the strict profile.
   test/test_main.c includes this file; each suite here is listed in FEMU_TEST_SUITES_STRICT_STORAGE and in
   test/suites/57-strict-storage.suite, so the main table and the shared files need no edit to add one. */

#define FEMU_TEST_SUITES_STRICT_STORAGE(X) X(test_strict_storage_placeholder)

static FEMU_TEST_NOINLINE void test_strict_storage_placeholder(void) {
}
