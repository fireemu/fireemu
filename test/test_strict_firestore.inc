/* Compatibility regressions for the Firestore data plane under the strict profile (limits, production wording, ruleset and database existence).
   test/test_main.c includes this file; each suite here is listed in FEMU_TEST_SUITES_STRICT_FIRESTORE and in
   test/suites/44-strict-firestore.suite, so the main table and the shared files need no edit to add one. */

#define FEMU_TEST_SUITES_STRICT_FIRESTORE(X) X(test_strict_firestore_placeholder)

static FEMU_TEST_NOINLINE void test_strict_firestore_placeholder(void) {
}
