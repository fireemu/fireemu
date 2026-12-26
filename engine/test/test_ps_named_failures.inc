#include "femu_session_pubsub.h"

#define PS_NAMED_FAILURE_PROJECT "snapshot-project"
#define PS_NAMED_FAILURE_DOCS "/v1/projects/" PS_NAMED_FAILURE_PROJECT "/databases/(default)/documents/items/"
#define PS_NAMED_FAILURE_TOPICS "projects/" PS_NAMED_FAILURE_PROJECT "/topics/"

static const char kPsNamedOriginalClock[] = "2025-01-01T00:00:00Z";
static const char kPsNamedLaterClock[] = "2025-01-01T00:00:01Z";

typedef struct {
  sf_ctx_t fs;
  femu_session_registry_t *sessions;
  femu_ps_registry_t *pubsub;
  femu_slice_t session;
  femu_slice_t snapshot;
  femu_slice_t later_topic;
  uint64_t retained_bytes;
  uint64_t serial;
} ps_named_failure_fixture_t;

static void ps_named_failure_open(ps_named_failure_fixture_t *f) {
  sf_open(&f->fs, FEMU_PROFILE_EMULATOR);
  f->sessions = femu_sessions_create("p1", false);
  CHECK(f->sessions != NULL);
  f->session = femu_slice_from_cstr(PS_NAMED_FAILURE_PROJECT);
  f->snapshot = femu_slice_from_cstr("original");
  f->later_topic = femu_slice_from_cstr(PS_NAMED_FAILURE_TOPICS "later");
  femu_session_request_t request = {.has_project = true, .project = f->session};
  CHECK(femu_sessions_add(f->sessions, &request, NULL, 0U) == 200U);
  f->fs.svc.profile.auth_sessions = f->sessions;

  f->pubsub = femu_ps_registry_new();
  CHECK(f->pubsub != NULL);
  femu_ps_topic_t topic = {.name = femu_slice_from_cstr(PS_NAMED_FAILURE_TOPICS "first")};
  CHECK(femu_ps_registry_create_topic(f->pubsub, &topic, NULL));
  femu_slice_t body;
  CHECK(fsc_req(&f->fs.svc, &f->fs.arena, f->fs.now, "PATCH", PS_NAMED_FAILURE_DOCS "first",
                "", "owner", "{\"fields\":{}}", &body) == 200U);
  CHECK(femu_session_scope_capture_with_pubsub(&f->fs.svc, f->sessions, f->session, f->snapshot,
                                              kPsNamedOriginalClock, f->pubsub, NULL, NULL, NULL, 0U, NULL) == 200U);
  const femu_session_snapshots_t *snapshots = femu_session_scope_snapshots(f->sessions, f->session);
  CHECK(snapshots != NULL && snapshots->count == 1U);
  f->retained_bytes = femu_session_snapshots_bytes(snapshots);
  CHECK(f->retained_bytes != 0U);
  uint64_t projected = 0U;
  CHECK(femu_session_scope_capture_with_pubsub(&f->fs.svc, f->sessions, f->session, f->snapshot,
          kPsNamedLaterClock, f->pubsub, NULL, NULL, NULL, FEMU_SESSION_SNAPSHOT_BYTES_MAX, &projected) == 429U);
  CHECK(projected == FEMU_SESSION_SNAPSHOT_BYTES_MAX + f->retained_bytes);
  CHECK(femu_session_snapshots_bytes(snapshots) == f->retained_bytes);

  topic.name = f->later_topic;
  CHECK(femu_ps_registry_create_topic(f->pubsub, &topic, NULL));
  CHECK(fsc_req(&f->fs.svc, &f->fs.arena, f->fs.now, "PATCH", PS_NAMED_FAILURE_DOCS "later",
                "", "owner", "{\"fields\":{}}", &body) == 200U);
  CHECK(femu_sessions_named_serial(f->sessions, f->session, &f->serial, NULL));
}

static void ps_named_failure_close(ps_named_failure_fixture_t *f) {
  f->fs.svc.profile.auth_sessions = NULL;
  femu_sessions_destroy(f->sessions);
  femu_ps_registry_free(f->pubsub);
  sf_close(&f->fs);
}

static void ps_named_failure_check_preserved(ps_named_failure_fixture_t *f) {
  const femu_session_snapshots_t *snapshots = femu_session_scope_snapshots(f->sessions, f->session);
  CHECK(snapshots != NULL && snapshots->count == 1U);
  CHECK(femu_slice_eq(femu_session_snap_name(snapshots->items[0]), f->snapshot));
  CHECK(strcmp(femu_session_snap_clock(snapshots->items[0]), kPsNamedOriginalClock) == 0);
  CHECK(femu_session_snapshots_bytes(snapshots) == f->retained_bytes);
  uint64_t serial;
  CHECK(femu_sessions_named_serial(f->sessions, f->session, &serial, NULL) && serial == f->serial);

  femu_slice_t body;
  CHECK(fsc_req(&f->fs.svc, &f->fs.arena, f->fs.now, "GET", PS_NAMED_FAILURE_DOCS "later",
                "", "owner", NULL, &body) == 200U);
  CHECK(femu_ps_registry_topic_exists(f->pubsub, f->later_topic));
}

static void ps_named_failure_check_original_restores(ps_named_failure_fixture_t *f) {
  const char *clock = NULL;
  CHECK(femu_session_scope_restore_with_pubsub(&f->fs.svc, f->sessions, f->session, f->snapshot,
                                              f->pubsub, NULL, &clock) == 200U);
  CHECK(clock != NULL && strcmp(clock, kPsNamedOriginalClock) == 0);
  uint64_t serial;
  CHECK(femu_sessions_named_serial(f->sessions, f->session, &serial, NULL) && serial != f->serial);
  femu_slice_t body;
  CHECK(fsc_req(&f->fs.svc, &f->fs.arena, f->fs.now, "GET", PS_NAMED_FAILURE_DOCS "first",
                "", "owner", NULL, &body) == 200U);
  CHECK(fsc_req(&f->fs.svc, &f->fs.arena, f->fs.now, "GET", PS_NAMED_FAILURE_DOCS "later",
                "", "owner", NULL, &body) == 404U);
  CHECK(femu_ps_registry_topic_exists(f->pubsub, femu_slice_from_cstr(PS_NAMED_FAILURE_TOPICS "first")));
  CHECK(!femu_ps_registry_topic_exists(f->pubsub, f->later_topic));
}

static void ps_named_capture_failure_row(bool timeline_fault, bool replace, bool open) {
  ps_named_failure_fixture_t f;
  ps_named_failure_open(&f);
  femu_slice_t target = replace ? f.snapshot : femu_slice_from_cstr("candidate");

  if (timeline_fault) {
    femu_services_test_fail_timeline_capture();
  } else {
    femu_ps_registry_debug_fail_at(1U);
  }
  femu_ps_error_t error;
  femu_ps_error_init(&error);
  bool replaced = !replace;
  size_t retained = SIZE_MAX;
  uint64_t projected = UINT64_MAX;
  uint16_t status = femu_session_scope_capture_with_pubsub(&f.fs.svc, f.sessions, f.session, target,
                                                          kPsNamedLaterClock, open ? f.pubsub : NULL, &error,
                                                          &replaced, &retained, 0U, &projected);
  femu_ps_registry_debug_fail_at(0U);
  CHECK(status == 500U);
  if (timeline_fault) {
    CHECK(error.code == FEMU_PS_OK && !error.out_of_memory && error.message == NULL);
  } else {
    CHECK(error.code == FEMU_PS_RESOURCE_EXHAUSTED && error.out_of_memory);
  }
  femu_ps_error_reset(&error);
  CHECK(replaced == !replace && retained == SIZE_MAX && projected == 0U);
  ps_named_failure_check_preserved(&f);
  ps_named_failure_check_original_restores(&f);
  ps_named_failure_close(&f);
}

static FEMU_TEST_NOINLINE void test_ps_named_capture_failures(void) {
  FILE *table = fopen("verification/pict/pubsub-named-capture-failures.tsv", "r");
  CHECK(table != NULL);
  char line[128];
  CHECK(fgets(line, sizeof(line), table) != NULL && strcmp(line, "Fault\tTarget\tListener\n") == 0);
  size_t rows = 0U;
  while (fgets(line, sizeof(line), table) != NULL) {
    char fault[16], target[16], listener[16], extra;
    CHECK(sscanf(line, "%15s %15s %15s %c", fault, target, listener, &extra) == 3);
    bool timeline_fault = strcmp(fault, "Timeline") == 0;
    bool replace = strcmp(target, "Replace") == 0;
    bool open = strcmp(listener, "Open") == 0;
    CHECK(timeline_fault || strcmp(fault, "PubSub") == 0);
    CHECK(replace || strcmp(target, "New") == 0);
    CHECK((open || strcmp(listener, "Closed") == 0) && (timeline_fault || open));
    ps_named_capture_failure_row(timeline_fault, replace, open);
    rows++;
  }
  CHECK(!ferror(table) && rows > 0U);
  fclose(table);
}

static FEMU_TEST_NOINLINE void test_ps_named_restore_without_listener(void) {
  ps_named_failure_fixture_t f;
  ps_named_failure_open(&f);
  femu_ps_error_t error;
  femu_ps_error_init(&error);
  const char *clock = kPsNamedLaterClock;
  CHECK(femu_session_scope_restore_with_pubsub(&f.fs.svc, f.sessions, f.session, f.snapshot,
                                              NULL, &error, &clock) == 500U);
  CHECK(error.code == FEMU_PS_FAILED_PRECONDITION && !error.out_of_memory);
  CHECK(error.message != NULL && strcmp(error.message, "the Pub/Sub listener is closed") == 0);
  CHECK(clock == kPsNamedLaterClock);
  femu_ps_error_reset(&error);
  ps_named_failure_check_preserved(&f);
  ps_named_failure_check_original_restores(&f);
  ps_named_failure_close(&f);
}

#undef PS_NAMED_FAILURE_PROJECT
#undef PS_NAMED_FAILURE_DOCS
#undef PS_NAMED_FAILURE_TOPICS
