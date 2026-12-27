#include "femu_ps_delivery.h"
#include "femu_ps_snapshot.h"

#define FEMU_TEST_SUITES_PS_SCOPE_CLONE(X) \
  X(test_ps_scope_clone_pict)             \
  X(test_ps_scope_clone_mixed)            \
  X(test_ps_scope_clone_exempt)

#define PS_SCOPE_SECOND 1000000000LL

static femu_slice_t ps_scope_slice(const char *text) {
  return femu_slice_from_bytes((const uint8_t *)text, strlen(text));
}

static void ps_scope_enqueue(femu_ps_sub_state_t *state, const femu_ps_subscription_config_t *config,
                             const char *id, femu_ps_times_t now) {
  const femu_ps_message_t payload = {.data = ps_scope_slice(id)};
  femu_ps_stored_t *message = femu_ps_stored_new(&payload, ps_scope_slice(id), now.logical);
  CHECK(message != NULL);
  CHECK(femu_ps_sub_enqueue(state, config, message, now, NULL));
  femu_ps_stored_release(message);
}

static size_t ps_scope_ack_id(void *ctx, char out[FEMU_PS_ACK_ID_LEN]) {
  unsigned *next = ctx;
  out[0] = (char)('a' + (*next)++);
  return 1U;
}

static void ps_scope_check_payload(const femu_ps_stored_t *message, const char *id, int64_t time) {
  femu_slice_t expected = ps_scope_slice(id);
  CHECK(message->message_id.len == expected.len);
  CHECK(memcmp(message->message_id.ptr, expected.ptr, expected.len) == 0);
  CHECK(message->message.data.len == expected.len);
  CHECK(memcmp(message->message.data.ptr, expected.ptr, expected.len) == 0);
  CHECK(message->publish_nanos == time);
}

static void ps_scope_check_counts(const femu_ps_sub_state_t *state, size_t entries, size_t outstanding) {
  CHECK(femu_ps_sub_entry_count(state) == entries);
  CHECK(femu_ps_sub_outstanding_count(state) == outstanding);
}

static void ps_scope_clone_row(bool ready, bool leased, bool push, bool source_first, size_t fail_at) {
  femu_ps_subscription_config_t config = {.ack_deadline_seconds = 10U};
  if (push) config.push_endpoint = ps_scope_slice("http://localhost:9/push");
  femu_ps_times_t now = femu_ps_times(PS_SCOPE_SECOND, 30 * PS_SCOPE_SECOND);
  size_t entries = ready || leased ? 2U : 0U;
  size_t outstanding = leased ? 2U : 0U;
  int64_t lease_at = (push ? 11 : 40) * PS_SCOPE_SECOND;
  femu_slice_t first_id = ps_scope_slice("a");
  femu_slice_t second_id = ps_scope_slice("b");
  femu_ps_error_t error;
  femu_ps_error_init(&error);
  femu_ps_sub_state_t *source = femu_ps_sub_state_new();
  CHECK(source != NULL);
  femu_ps_sub_set_push_minimum(source, 3 * PS_SCOPE_SECOND);
  if (entries != 0U) {
    ps_scope_enqueue(source, &config, "first", now);
    ps_scope_enqueue(source, &config, "second", now);
  }
  unsigned next_ack = 0U;
  femu_ps_pull_options_t options = {.max = 2U, .next_ack_id = ps_scope_ack_id, .ack_id_ctx = &next_ack};
  femu_ps_pull_result_t pulled;
  femu_ps_pull_result_init(&pulled);
  if (leased) {
    CHECK(femu_ps_sub_pull(source, &config, now, &options, &pulled, &error));
    CHECK(pulled.received_count == 2U);
    CHECK(pulled.received[0].ack_id[0] == 'a' && pulled.received[1].ack_id[0] == 'b');
    CHECK(femu_ps_stored_refs(pulled.received[0].message) == 2U && femu_ps_stored_refs(pulled.received[1].message) == 2U);
  }
  if (fail_at != 0U) {
    femu_ps_registry_debug_fail_at(fail_at);
    CHECK(femu_ps_sub_state_clone(source, &error) == NULL);
    CHECK(femu_ps_registry_debug_allocs() == fail_at);
    femu_ps_registry_debug_fail_at(0U);
    CHECK(error.code == FEMU_PS_RESOURCE_EXHAUSTED && error.out_of_memory);
    CHECK(strcmp(femu_ps_error_message(&error), "out of memory") == 0);
    femu_ps_error_reset(&error);
    ps_scope_check_counts(source, entries, outstanding);
    CHECK(femu_ps_sub_retained_bytes(source) == (entries == 0U ? 0U : 11U));
    CHECK(femu_ps_sub_push_minimum(source) == 3 * PS_SCOPE_SECOND);
    if (leased) {
      int64_t observed = 0;
      CHECK(femu_ps_sub_is_outstanding(source, first_id) && femu_ps_sub_is_outstanding(source, second_id));
      CHECK(femu_ps_sub_next_pull_deadline(source, &config, now, &observed) && observed == lease_at);
      CHECK(femu_ps_stored_refs(pulled.received[0].message) == 2U && femu_ps_stored_refs(pulled.received[1].message) == 2U);
    }
  }
  femu_ps_registry_debug_fail_at(0U);
  femu_ps_sub_state_t *clone = femu_ps_sub_state_clone(source, NULL);
  CHECK(clone != NULL);
  CHECK(femu_ps_registry_debug_allocs() == 1U + (entries != 0U ? 1U : 0U) + (leased ? 1U : 0U));
  ps_scope_check_counts(source, entries, outstanding);
  ps_scope_check_counts(clone, entries, outstanding);
  CHECK(femu_ps_sub_retained_bytes(clone) == (entries == 0U ? 0U : 11U));
  CHECK(femu_ps_sub_push_minimum(clone) == 3 * PS_SCOPE_SECOND);
  femu_ps_sub_set_push_minimum(source, 0);
  CHECK(femu_ps_sub_push_minimum(clone) == 3 * PS_SCOPE_SECOND);
  if (leased) {
    int64_t observed = 0;
    CHECK(femu_ps_stored_refs(pulled.received[0].message) == 3U && femu_ps_stored_refs(pulled.received[1].message) == 3U);
    CHECK(femu_ps_sub_is_outstanding(clone, first_id) && femu_ps_sub_is_outstanding(clone, second_id));
    CHECK(femu_ps_sub_next_pull_deadline(clone, &config, now, &observed) && observed == lease_at);
    CHECK(femu_ps_sub_acknowledge(clone, &first_id, 1U) == 1U);
    CHECK(femu_ps_sub_is_outstanding(source, first_id));
    CHECK(!femu_ps_sub_is_outstanding(clone, first_id) && femu_ps_sub_is_outstanding(clone, second_id));
    femu_ps_sub_modify_ack_deadline(source, &config, first_id, 20U, now);
    femu_ps_times_t due = femu_ps_times(11 * PS_SCOPE_SECOND, 40 * PS_SCOPE_SECOND);
    femu_ps_sub_expire_deadlines(source, &config, due);
    CHECK(femu_ps_sub_is_outstanding(source, first_id) && !femu_ps_sub_is_outstanding(source, second_id));
    CHECK(femu_ps_sub_is_outstanding(clone, second_id));
    CHECK(femu_ps_sub_next_pull_deadline(source, &config, due, &observed) && observed == lease_at + 10 * PS_SCOPE_SECOND);
  }
  ps_scope_enqueue(source, &config, "extra", now);
  ps_scope_check_counts(source, entries + 1U, leased ? 1U : 0U);
  ps_scope_check_counts(clone, entries, leased ? 1U : 0U);
  femu_ps_sub_state_t *survivor = source_first ? clone : source;
  femu_ps_sub_state_free(source_first ? source : clone);
  for (size_t i = 0U; i < pulled.received_count; i++) CHECK(femu_ps_stored_refs(pulled.received[i].message) == 2U);
  femu_ps_pull_result_free(&pulled);

  femu_ps_times_t later = femu_ps_times(14 * PS_SCOPE_SECOND, 43 * PS_SCOPE_SECOND);
  if (leased) {
    femu_slice_t live_ack = source_first ? second_id : first_id;
    CHECK(femu_ps_sub_is_outstanding(survivor, live_ack));
    CHECK(femu_ps_sub_acknowledge(survivor, &live_ack, 1U) == 1U);
    if (source_first) {
      CHECK(femu_ps_sub_pull(survivor, &config, later, &options, &pulled, &error));
      CHECK(pulled.received_count == 0U);
    } else {
      CHECK(femu_ps_sub_pull(survivor, &config, later, &options, &pulled, &error));
      CHECK(pulled.received_count == 2U);
      ps_scope_check_payload(pulled.received[0].message, "second", now.logical);
      CHECK(pulled.received[0].delivery_attempt == 2U);
      ps_scope_check_payload(pulled.received[1].message, "extra", now.logical);
    }
  } else {
    CHECK(femu_ps_sub_pull(survivor, &config, later, &options, &pulled, &error));
    size_t expected = ready ? 2U : (source_first ? 0U : 1U);
    CHECK(pulled.received_count == expected);
    if (ready) {
      ps_scope_check_payload(pulled.received[0].message, "first", now.logical);
      ps_scope_check_payload(pulled.received[1].message, "second", now.logical);
    } else if (!source_first) {
      ps_scope_check_payload(pulled.received[0].message, "extra", now.logical);
    }
  }
  ps_scope_enqueue(survivor, &config, "survivor", later);
  CHECK(femu_ps_sub_entry_count(survivor) == entries + (source_first ? 1U : 2U));
  femu_ps_sub_state_free(survivor);
  for (size_t i = 0U; i < pulled.received_count; i++) CHECK(femu_ps_stored_refs(pulled.received[i].message) == 1U);
  femu_ps_pull_result_free(&pulled);
  femu_ps_error_reset(&error);
}

static FEMU_TEST_NOINLINE void test_ps_scope_clone_pict(void) {
  FILE *table = fopen("verification/pict/pubsub-scope-clone.tsv", "r");
  CHECK(table != NULL);
  char line[128];
  CHECK(fgets(line, sizeof(line), table) != NULL);
  CHECK(strcmp(line, "Log\tClock\tFirstDestroyed\tFailure\n") == 0);
  size_t rows = 0U;
  while (fgets(line, sizeof(line), table) != NULL) {
    char log[10], clock[10], first[10], failure[10];
    CHECK(sscanf(line, "%9s %9s %9s %9s", log, clock, first, failure) == 4);
    bool ready = strcmp(log, "ready") == 0;
    bool leased = strcmp(log, "leased") == 0;
    bool push = strcmp(clock, "push") == 0;
    bool source_first = strcmp(first, "source") == 0;
    CHECK(ready || leased || strcmp(log, "empty") == 0);
    CHECK(push || strcmp(clock, "pull") == 0);
    CHECK(source_first || strcmp(first, "clone") == 0);
    size_t fail_at = 0U;
    if (strcmp(failure, "state") == 0) fail_at = 1U;
    else if (strcmp(failure, "log") == 0) fail_at = 2U;
    else if (strcmp(failure, "index") == 0) fail_at = 3U;
    else CHECK(strcmp(failure, "none") == 0);
    ps_scope_clone_row(ready, leased, push, source_first, fail_at);
    rows++;
  }
  CHECK(!ferror(table) && rows == 36U);
  fclose(table);
}

static FEMU_TEST_NOINLINE void test_ps_scope_clone_mixed(void) {
  femu_ps_subscription_config_t config = {.ack_deadline_seconds = 10U, .has_dead_letter_policy = true,
                                          .max_delivery_attempts = 1U};
  femu_ps_sub_state_t *source = femu_ps_sub_state_new();
  CHECK(source != NULL);
  femu_ps_times_t now = femu_ps_times_logical(PS_SCOPE_SECOND);
  ps_scope_enqueue(source, &config, "acked", now);
  ps_scope_enqueue(source, &config, "forward", now);
  unsigned next_ack = 0U;
  femu_ps_pull_options_t options = {.max = 2U, .forwarding_authorized = true,
                                    .next_ack_id = ps_scope_ack_id, .ack_id_ctx = &next_ack};
  femu_ps_pull_result_t result;
  femu_ps_pull_result_init(&result);
  CHECK(femu_ps_sub_pull(source, &config, now, &options, &result, NULL) && result.received_count == 2U);
  femu_ps_pull_result_free(&result);
  femu_slice_t first = ps_scope_slice("a");
  CHECK(femu_ps_sub_acknowledge(source, &first, 1U) == 1U);
  femu_ps_sub_modify_ack_deadline(source, &config, ps_scope_slice("b"), 0U, now);
  CHECK(femu_ps_sub_pull(source, &config, now, &options, &result, NULL));
  CHECK(result.received_count == 0U && result.dead_letter_count == 1U);
  femu_ps_stored_t *forward = result.dead_lettered[0];
  femu_ps_sub_state_t *clone = femu_ps_sub_state_clone(source, NULL);
  CHECK(clone != NULL);
  uint32_t attempt = 0U;
  CHECK(femu_ps_sub_forwarding_attempt(clone, forward, &attempt) && attempt == 1U);
  size_t unacked = 0U;
  uint64_t live_bytes = 0U, acked_bytes = 0U;
  femu_ps_sub_retention_accounting(clone, &unacked, &live_bytes, &acked_bytes);
  CHECK(unacked == 1U && live_bytes == 7U && acked_bytes == 5U);
  CHECK(femu_ps_sub_complete_forward(clone, forward->message_id));
  CHECK(femu_ps_sub_pending_forward_count(clone) == 0U);
  CHECK(femu_ps_sub_pending_forward_count(source) == 1U);
  femu_ps_sub_state_free(clone);
  CHECK(femu_ps_sub_forwarding_attempt(source, forward, &attempt) && attempt == 1U);
  femu_ps_sub_state_free(source);
  CHECK(femu_ps_stored_refs(forward) == 1U);
  ps_scope_check_payload(forward, "forward", now.logical);
  femu_ps_pull_result_free(&result);
}

static FEMU_TEST_NOINLINE void test_ps_scope_clone_exempt(void) {
  femu_ps_subscription_config_t config = {.ack_deadline_seconds = 10U, .has_message_retention = true,
                                          .message_retention = {.seconds = 10}};
  femu_ps_sub_state_t *publisher = femu_ps_sub_state_new();
  femu_ps_sub_state_t *source = femu_ps_sub_state_new();
  CHECK(publisher != NULL && source != NULL);
  femu_ps_times_t now = femu_ps_times_logical(PS_SCOPE_SECOND);
  ps_scope_enqueue(publisher, &config, "older", now);
  femu_ps_snap_capture_t capture;
  femu_ps_snap_capture_init(&capture);
  CHECK(femu_ps_sub_capture(publisher, &capture));
  CHECK(femu_ps_sub_seek_to_snapshot(source, &config, NULL, &capture, now.logical, now, NULL));
  femu_ps_snap_capture_free(&capture);
  femu_ps_sub_state_free(publisher);
  ps_scope_enqueue(source, &config, "ordinary", now);

  femu_ps_sub_state_t *clone = femu_ps_sub_state_clone(source, NULL);
  CHECK(clone != NULL);
  femu_ps_sub_state_free(source);
  femu_ps_times_t later = femu_ps_times_logical(11 * PS_SCOPE_SECOND);
  unsigned next_ack = 0U;
  femu_ps_pull_options_t options = {.max = 2U, .next_ack_id = ps_scope_ack_id, .ack_id_ctx = &next_ack};
  femu_ps_pull_result_t result;
  femu_ps_pull_result_init(&result);
  CHECK(femu_ps_sub_pull(clone, &config, later, &options, &result, NULL));
  CHECK(result.received_count == 1U);
  ps_scope_check_payload(result.received[0].message, "older", now.logical);
  femu_ps_pull_result_free(&result);
  femu_ps_sub_state_free(clone);
}
