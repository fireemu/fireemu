#include "test_tu_common.h"

#define m7_connect_loopback femu_test_connect_loopback
#define m7_send_all femu_test_send_all
#define m7_write_text_file femu_test_write_text_file
#define split_tsv_cols femu_test_split_tsv_cols

#include "test_ps_1.inc"
#include "test_ps_2.inc"
#include "test_ps_3.inc"
#include "test_ps_4.inc"
#include "test_ps_5.inc"
#include "test_ps_6.inc"

const femu_test_suite_t kFemuTuPubsubSuites[] = {
    FEMU_TEST_SUITES_PS_1(FEMU_TEST_SUITE_ENTRY)
    FEMU_TEST_SUITES_PS_2(FEMU_TEST_SUITE_ENTRY)
    FEMU_TEST_SUITES_PS_3(FEMU_TEST_SUITE_ENTRY)
    FEMU_TEST_SUITES_PS_4(FEMU_TEST_SUITE_ENTRY)
    FEMU_TEST_SUITES_PS_5(FEMU_TEST_SUITE_ENTRY)
    FEMU_TEST_SUITES_PS_6(FEMU_TEST_SUITE_ENTRY)
};
const size_t kFemuTuPubsubSuiteCount = sizeof(kFemuTuPubsubSuites) / sizeof(kFemuTuPubsubSuites[0]);
