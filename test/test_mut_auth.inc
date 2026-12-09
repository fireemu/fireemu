/* Mutation-testing regressions for femu_auth.c（Identity Toolkitのルート・アカウント・MFA・トークン）.
   test/test_main.c includes this file; each suite here is listed in FEMU_TEST_SUITES_MUT_AUTH and in
   test/suites/63-mut-auth.suite, so the main table and the shared files need no edit to add one. */

#define FEMU_TEST_SUITES_MUT_AUTH(X) X(test_mut_auth_boundaries)

static FEMU_TEST_NOINLINE void test_mut_auth_boundaries(void) {
}
