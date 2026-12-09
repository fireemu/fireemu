/* Mutation-testing regressions for femu_services.c（Firestore REST・gRPC・クエリ検証）.
   test/test_main.c includes this file; each suite here is listed in FEMU_TEST_SUITES_MUT_FIRESTORE and in
   test/suites/43-mut-firestore.suite, so the main table and the shared files need no edit to add one. */

#define FEMU_TEST_SUITES_MUT_FIRESTORE(X) X(test_mut_firestore_boundaries)

static FEMU_TEST_NOINLINE void test_mut_firestore_boundaries(void) {
}
