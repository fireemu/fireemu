#ifndef FEMU_TEST_TU_COMMON_H
#define FEMU_TEST_TU_COMMON_H

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <float.h>
#include <limits.h>
#include <locale.h>
#include <math.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "../native/toml/femu_toml.h"
#include "FemuPbWire.h"
#include "FemuWireSpec.h"
#include "femu_appcheck.h"
#include "femu_appcheck_fields.h"
#include "femu_arena.h"
#include "femu_cel.h"
#include "femu_clock.h"
#include "femu_control_sessions.h"
#include "femu_cow_btree.h"
#include "femu_crypto.h"
#include "femu_event_loop.h"
#include "femu_eventarc_channels.h"
#include "femu_functions.h"
#include "femu_functions_activity.h"
#include "femu_functions_control_test.h"
#include "femu_functions_runtime.h"
#include "femu_json.h"
#include "femu_order_key.h"
#include "femu_pb_groups.h"
#include "femu_product_registry.h"
#include "femu_re2.h"
#include "femu_server.h"
#include "femu_services.h"
#include "femu_services_internal.h"
#include "femu_slice.h"
#include "femu_storage_form.h"
#include "femu_storage_xml.h"
#include "femu_tzdb_bundle.h"
#include "femu_ui.h"
#include "femu_ui_assets.h"
extern const femu_ui_bundle_file_t femu_ui_bundle_files[];
extern const size_t femu_ui_bundle_file_count;
#include "femu_wire.h"
#include "test_check.h"

typedef struct {
  const char *name;
  void (*fn)(void);
} femu_test_suite_t;

#define FEMU_TEST_SUITE_ENTRY(f) {#f, f},

int femu_test_connect_loopback(uint16_t port);
void femu_test_send_all(femu_server_t *srv, int fd, const char *bytes, size_t len);
void femu_test_write_text_file(const char *dir, const char *rel_name, const char *content);

/* `femu_storage_serve_http1` with the answer's headers copied to `headers`, which must have room for all of them. */
static inline bool femu_test_storage_serve(femu_services_t *svc, const femu_http1_req_t *req, femu_slice_t project,
                                           femu_i128_t now, femu_arena_t *arena, uint16_t *status, const char **reason,
                                           const char **ct, femu_http_header_t *headers, size_t cap, size_t *count,
                                           femu_slice_t *body, bool dedicated_storage_port) {
  const femu_http_header_t *made = NULL;
  bool served = femu_storage_serve_http1(svc, req, project, now, arena, status, reason, ct, &made, count, body,
                                         dedicated_storage_port);
  CHECK(*count <= cap);
  if (*count > 0U) memcpy(headers, made, *count * sizeof(*headers));
  return served;
}

static inline size_t femu_test_split_tsv_cols(char *line, char *cols[], size_t max_cols) {
  size_t n = 0U;
  char *p = line;
  while (*p != '\0' && *p != '\r' && *p != '\n' && n < max_cols) {
    cols[n++] = p;
    char *tab = strchr(p, '\t');
    if (tab == NULL) {
      while (*p != '\0' && *p != '\r' && *p != '\n') p++;
      *p = '\0';
      break;
    }
    *tab = '\0';
    p = tab + 1;
  }
  return n;
}

extern const femu_test_suite_t kFemuTuPubsubSuites[];
extern const size_t kFemuTuPubsubSuiteCount;
extern const femu_test_suite_t kFemuTuRtdbSuites[];
extern const size_t kFemuTuRtdbSuiteCount;
extern const femu_test_suite_t kFemuTuCovSuites[];
extern const size_t kFemuTuCovSuiteCount;

#endif
