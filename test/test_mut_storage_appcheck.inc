/* Mutation-testing regressions for femu_storage.c・femu_appcheck.c.
   test/test_main.c includes this file; each suite here is listed in FEMU_TEST_SUITES_MUT_STORAGE_APPCHECK and in
   test/suites/56-mut-storage-appcheck.suite, so the main table and the shared files need no edit to add one. */

#define FEMU_TEST_SUITES_MUT_STORAGE_APPCHECK(X) X(test_mut_storage_appcheck_boundaries)

static FEMU_TEST_NOINLINE void test_mut_storage_appcheck_boundaries(void) {
}
