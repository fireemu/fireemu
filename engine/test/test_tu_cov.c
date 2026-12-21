#include "test_tu_common.h"

#define m7_connect_loopback femu_test_connect_loopback
#define m7_send_all femu_test_send_all
#define m7_write_text_file femu_test_write_text_file
#define split_tsv_cols femu_test_split_tsv_cols

#include "test_cov_managed_export.inc"
#include "test_cov_eventarc.inc"
#include "test_cov_hub_ui.inc"
#include "test_cov_config.inc"
#include "test_cov_functions_rt.inc"
#include "test_cov_hosting_rc.inc"
#include "test_cov_rtdb_ws_ea.inc"
#include "test_cov_fn100_pubsub.inc"
#include "test_cov_fn100_services.inc"
#include "test_cov_fn100_functions.inc"
#include "test_cov_fn100_io_rtdb.inc"
#include "test_cov_fn100_misc.inc"

const femu_test_suite_t kFemuTuCovSuites[] = {
    FEMU_TEST_SUITES_COV_MANAGED_EXPORT(FEMU_TEST_SUITE_ENTRY)
    FEMU_TEST_SUITES_COV_EVENTARC(FEMU_TEST_SUITE_ENTRY)
    FEMU_TEST_SUITES_COV_HUB_UI(FEMU_TEST_SUITE_ENTRY)
    FEMU_TEST_SUITES_COV_CONFIG(FEMU_TEST_SUITE_ENTRY)
    FEMU_TEST_SUITES_COV_FUNCTIONS_RT(FEMU_TEST_SUITE_ENTRY)
    FEMU_TEST_SUITES_COV_HOSTING_RC(FEMU_TEST_SUITE_ENTRY)
    FEMU_TEST_SUITES_COV_RTDB_WS_EA(FEMU_TEST_SUITE_ENTRY)
    FEMU_TEST_SUITES_COV_FN100_PUBSUB(FEMU_TEST_SUITE_ENTRY)
    FEMU_TEST_SUITES_COV_FN100_SERVICES(FEMU_TEST_SUITE_ENTRY)
    FEMU_TEST_SUITES_COV_FN100_FUNCTIONS(FEMU_TEST_SUITE_ENTRY)
    FEMU_TEST_SUITES_COV_FN100_IO_RTDB(FEMU_TEST_SUITE_ENTRY)
    FEMU_TEST_SUITES_COV_FN100_MISC(FEMU_TEST_SUITE_ENTRY)
};
const size_t kFemuTuCovSuiteCount = sizeof(kFemuTuCovSuites) / sizeof(kFemuTuCovSuites[0]);
