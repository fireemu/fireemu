/* Mutation-testing regressions for femu_crypto.c・femu_cel.c・femu_wire.c.
   test/test_main.c includes this file; each suite here is listed in FEMU_TEST_SUITES_MUT_CORE and in
   test/suites/15-mut-core.suite, so the main table and the shared files need no edit to add one. */

#define FEMU_TEST_SUITES_MUT_CORE(X) X(test_mut_core_boundaries)

static FEMU_TEST_NOINLINE void test_mut_core_boundaries(void) {
}
