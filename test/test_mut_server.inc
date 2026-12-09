/* Mutation-testing regressions for femu_server.c (listeners, HTTP/1 and h2c connections, origin gate) and
   femu_functions_runtime.c (Functions port and worker runtime).
   test/test_main.c includes this file; each suite here is listed in FEMU_TEST_SUITES_MUT_SERVER and in
   test/suites/25-mut-server.suite, so the main table and the shared files need no edit to add one. */

#define FEMU_TEST_SUITES_MUT_SERVER(X) X(test_mut_server_boundaries)

static FEMU_TEST_NOINLINE void test_mut_server_boundaries(void) {
}
