#include "test_tu_common.h"

#define m7_connect_loopback femu_test_connect_loopback
#define m7_send_all femu_test_send_all
#define m7_write_text_file femu_test_write_text_file
#define split_tsv_cols femu_test_split_tsv_cols

#include "test_rtdb_1.inc"
#include "test_rtdb_2.inc"
#include "test_rtdb_3.inc"
#include "test_rtdb_12b.inc"
#include "test_rtdb_12.inc"
#include "test_rtdb_4.inc"

const femu_test_suite_t kFemuTuRtdbSuites[] = {
    FEMU_TEST_SUITES_RTDB_1(FEMU_TEST_SUITE_ENTRY)
    FEMU_TEST_SUITES_RTDB_2(FEMU_TEST_SUITE_ENTRY)
    FEMU_TEST_SUITES_RTDB_3(FEMU_TEST_SUITE_ENTRY)
    FEMU_TEST_SUITES_RTDB_12B(FEMU_TEST_SUITE_ENTRY)
    FEMU_TEST_SUITES_RTDB_12(FEMU_TEST_SUITE_ENTRY)
    FEMU_TEST_SUITES_RTDB_4(FEMU_TEST_SUITE_ENTRY)
};
const size_t kFemuTuRtdbSuiteCount = sizeof(kFemuTuRtdbSuites) / sizeof(kFemuTuRtdbSuites[0]);
