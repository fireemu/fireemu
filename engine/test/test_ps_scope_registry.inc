#include "femu_ps_delivery.h"
#include "femu_ps_name.h"
#include "femu_ps_pb_delivery.h"
#include "generated/femu_ps_pb_schema.h"
#include "femu_ps_rest.h"

#include "femu_ps_snapshot.h"

#include "test_ps_named_failures.inc"

#define FEMU_TEST_SUITES_PS_SCOPE_REGISTRY(X) \
  X(test_ps_scope_registry_capture)          \
  X(test_ps_scope_registry_capture_oom)      \
  X(test_ps_scope_registry_budget)           \
  X(test_ps_scope_registry_wire_budget)      \
  X(test_ps_scope_registry_restore)          \
  X(test_ps_scope_registry_restore_oom)      \
  X(test_ps_scope_registry_restore_limit)    \
  X(test_ps_scope_registry_restore_seek_budget) \
  X(test_ps_named_capture_failures)             \
  X(test_ps_named_restore_without_listener)

static femu_slice_t ps_scope_registry_slice(const char *text) {
  return femu_slice_from_bytes((const uint8_t *)text, strlen(text));
}

static bool ps_scope_registry_eq(femu_slice_t value, const char *expected) {
  return value.len == strlen(expected) && memcmp(value.ptr, expected, value.len) == 0;
}

static bool ps_scope_registry_owns(void *ctx, femu_slice_t project) {
  const char *selected = ctx;
  return strcmp(selected, "all") == 0 ||
         (strcmp(selected, "one") == 0 && ps_scope_registry_eq(project, "owned"));
}

#define PS_SCOPE_TOPIC "projects/owned/topics/main"
#define PS_SCOPE_FOREIGN "projects/foreign/topics/main"
#define PS_SCOPE_SUB "projects/owned/subscriptions/queue"
#define PS_SCOPE_SNAPSHOT "projects/owned/snapshots/point"
#define PS_SCOPE_CONTEXT "projects/owned/subscriptions"

static void ps_scope_registry_publish(femu_ps_registry_t *reg, const char *topic, const char *id, int64_t at) {
  femu_ps_attr_t label = {ps_scope_registry_slice("class"), ps_scope_registry_slice("fixture")};
  femu_ps_message_t message = {.data = ps_scope_registry_slice(id), .attrs = &label, .attr_count = 1U};
  femu_slice_t chosen_id = ps_scope_registry_slice(id);
  CHECK(femu_ps_publish_with_message_ids(reg, ps_scope_registry_slice(topic), &message, &chosen_id, 1U, at, NULL, NULL));
}

static void ps_scope_registry_prepare_token(femu_ps_registry_t *reg, char token[FEMU_PS_PAGE_TOKEN_LEN + 1U]) {
  femu_slice_t names[] = {ps_scope_registry_slice("projects/owned/subscriptions/middle"),
                         ps_scope_registry_slice(PS_SCOPE_SUB)};
  femu_ps_page_t page;
  CHECK(femu_ps_registry_paginate(reg, ps_scope_registry_slice(PS_SCOPE_CONTEXT), names, 2U, 1,
                                  ps_scope_registry_slice(""), true, &page, NULL));
  CHECK(page.next_page_token.len == FEMU_PS_PAGE_TOKEN_LEN);
  memcpy(token, page.next_page_token.ptr, FEMU_PS_PAGE_TOKEN_LEN);
  token[FEMU_PS_PAGE_TOKEN_LEN] = '\0';
}

static bool ps_scope_registry_replay_token(femu_ps_registry_t *reg, const char *token) {
  femu_slice_t remaining = ps_scope_registry_slice(PS_SCOPE_SUB);
  femu_ps_page_t page;
  return femu_ps_registry_paginate(reg, ps_scope_registry_slice(PS_SCOPE_CONTEXT), &remaining, 1U, 1,
                                  ps_scope_registry_slice(token), true, &page, NULL) &&
         page.first == 0U && page.count == 1U;
}

static femu_ps_registry_t *ps_scope_registry_fixture(const char *attachment,
                                                    char token[FEMU_PS_PAGE_TOKEN_LEN + 1U]) {
  femu_ps_registry_t *reg = femu_ps_registry_new();
  CHECK(reg != NULL);
  femu_ps_attr_t label = {ps_scope_registry_slice("kind"), ps_scope_registry_slice("kept")};
  femu_ps_topic_t topic = {.name = ps_scope_registry_slice(PS_SCOPE_TOPIC), .labels = &label, .label_count = 1U};
  CHECK(femu_ps_registry_create_topic(reg, &topic, NULL));
  topic.name = ps_scope_registry_slice(PS_SCOPE_FOREIGN);
  CHECK(femu_ps_registry_create_topic(reg, &topic, NULL));

  const char *destination = strcmp(attachment, "external") == 0 ? PS_SCOPE_FOREIGN : PS_SCOPE_TOPIC;
  femu_ps_subscription_config_t sub = {.name = ps_scope_registry_slice(PS_SCOPE_SUB),
                                       .topic = ps_scope_registry_slice(destination), .ack_deadline_seconds = 10U,
                                       .filter = ps_scope_registry_slice("attributes.class = \"fixture\"")};
  CHECK(femu_ps_registry_create_subscription(reg, &sub, NULL));
  sub.name = ps_scope_registry_slice("projects/foreign/subscriptions/foreign");
  sub.topic = ps_scope_registry_slice(PS_SCOPE_TOPIC);
  CHECK(femu_ps_registry_create_subscription(reg, &sub, NULL));
  CHECK(femu_ps_registry_mark_function_subscription(reg, sub.name, NULL));

  femu_ps_policy_t policy;
  femu_slice_t name = ps_scope_registry_slice(PS_SCOPE_SUB);
  femu_slice_t member = ps_scope_registry_slice("user:fixture@example.test");
  femu_ps_binding_t binding = {.role = ps_scope_registry_slice("roles/pubsub.subscriber"), .members = &member,
                               .member_count = 1U};
  CHECK(femu_ps_registry_get_policy(reg, name, &policy, NULL));
  CHECK(femu_ps_registry_set_policy(reg, name, policy.etag, true, 1U, &binding, 1U, NULL, NULL));

  ps_scope_registry_publish(reg, destination, "initial6", 100);
  CHECK(femu_ps_create_snapshot(reg, ps_scope_registry_slice(PS_SCOPE_SNAPSHOT), name, &label, 1U, 100, NULL, NULL));
  if (strcmp(attachment, "detached") == 0) {
    CHECK(femu_ps_registry_delete_topic(reg, ps_scope_registry_slice(PS_SCOPE_TOPIC), NULL));
  }
  ps_scope_registry_prepare_token(reg, token);
  return reg;
}

static void ps_scope_registry_check_owned(femu_ps_scope_snapshot_t *capture, const char *scope, const char *attachment,
                                          const char *token, uint64_t expected_external, size_t expected_live_messages) {
  femu_ps_registry_t *image = femu_ps_scope_snapshot_debug_registry(capture);
  bool have_owned = strcmp(scope, "none") != 0;
  bool have_foreign = strcmp(scope, "all") == 0;
  bool detached = strcmp(attachment, "detached") == 0;
  bool external = strcmp(attachment, "external") == 0;
  femu_slice_t name = ps_scope_registry_slice(PS_SCOPE_SUB);
  CHECK(femu_ps_registry_topic_exists(image, ps_scope_registry_slice(PS_SCOPE_TOPIC)) == (have_owned && !detached));
  CHECK(femu_ps_registry_topic_exists(image, ps_scope_registry_slice(PS_SCOPE_FOREIGN)) == have_foreign);
  CHECK(femu_ps_registry_subscription_count(image) == (have_owned ? 1U : 0U) + (have_foreign ? 1U : 0U));
  CHECK(femu_ps_registry_snapshot_count(image) == (have_owned ? 1U : 0U));
  CHECK(femu_ps_registry_is_function_subscription(image, ps_scope_registry_slice("projects/foreign/subscriptions/foreign")) == have_foreign);
  CHECK(femu_ps_scope_snapshot_debug_external_topic(capture, name) == (external && !have_foreign ? expected_external : 0));
  CHECK(ps_scope_registry_replay_token(image, token) == have_owned);
  if (!have_owned) return;

  if (!detached) {
    femu_ps_topic_t topic;
    CHECK(femu_ps_registry_get_topic(image, ps_scope_registry_slice(PS_SCOPE_TOPIC), &topic, NULL));
    CHECK(topic.label_count == 1U && ps_scope_registry_eq(topic.labels[0].value, "kept"));
    CHECK(topic.incarnation == 1U);
  }
  femu_ps_sub_ref_t sub;
  CHECK(femu_ps_registry_sub_ref(image, name, &sub));
  CHECK(sub.attached == !detached && sub.generation == 1U && !sub.function_owned && sub.filter != NULL);
  CHECK(ps_scope_registry_eq(sub.config->topic, detached ? FEMU_PS_DELETED_TOPIC : external ? PS_SCOPE_FOREIGN : PS_SCOPE_TOPIC));
  CHECK(femu_ps_sub_entry_count(sub.state) == expected_live_messages);
  femu_ps_policy_t policy;
  CHECK(femu_ps_registry_get_policy(image, name, &policy, NULL));
  CHECK(policy.has_version && policy.version == 1U && policy.binding_count == 1U && policy.bindings[0].member_count == 1U);
  CHECK(ps_scope_registry_eq(policy.bindings[0].members[0], "user:fixture@example.test"));

  const femu_ps_snap_capture_t *seek;
  femu_ps_snapshot_t view;
  femu_slice_t snapshot = ps_scope_registry_slice(PS_SCOPE_SNAPSHOT);
  CHECK(femu_ps_registry_snapshot_capture(image, snapshot, 101, &view, &seek, NULL));
  CHECK(seek->count == expected_live_messages && view.label_count == 1U);
  CHECK(ps_scope_registry_eq(seek->messages[0]->message.data, "initial6"));
  CHECK(femu_ps_snap_capture_unacked(seek, seek->messages[0]->message_id));
  CHECK(femu_ps_snapshot_retained_bytes(image) > 0U);
  if (!external && !detached) {
    CHECK(femu_ps_seek_to_snapshot(image, name, snapshot, femu_ps_times_logical(101), NULL));
  }
}

static void ps_scope_registry_capture_row(char *scope, const char *attachment, bool publish) {
  char token[FEMU_PS_PAGE_TOKEN_LEN + 1U];
  femu_ps_registry_t *reg = ps_scope_registry_fixture(attachment, token);
  femu_ps_topic_t foreign;
  CHECK(femu_ps_registry_get_topic(reg, ps_scope_registry_slice(PS_SCOPE_FOREIGN), &foreign, NULL));
  femu_ps_scope_snapshot_t *capture = femu_ps_registry_capture_scope(reg, ps_scope_registry_owns, scope, NULL);
  CHECK(capture != NULL);
  if (publish && strcmp(attachment, "detached") != 0) {
    ps_scope_registry_publish(reg, strcmp(attachment, "external") == 0 ? PS_SCOPE_FOREIGN : PS_SCOPE_TOPIC, "later", 101);
    const femu_ps_snap_capture_t *live;
    femu_ps_snapshot_t view;
    CHECK(femu_ps_registry_snapshot_capture(reg, ps_scope_registry_slice(PS_SCOPE_SNAPSHOT), 101, &view, &live, NULL));
    CHECK(live->count == 2U);
    femu_ps_sub_ref_t sub;
    CHECK(femu_ps_registry_sub_ref(reg, ps_scope_registry_slice(PS_SCOPE_SUB), &sub));
    CHECK(femu_ps_sub_entry_count(sub.state) == 2U);
  }
  if (!publish) {
    femu_ps_registry_free(reg);
    reg = NULL;
  }
  uint64_t external = strcmp(scope, "one") == 0 ? foreign.incarnation : 0U;
  ps_scope_registry_check_owned(capture, scope, attachment, token, external, 1U);
  femu_ps_scope_snapshot_free(capture);
  femu_ps_registry_free(reg);
}

static FEMU_TEST_NOINLINE void test_ps_scope_registry_capture(void) {
  FILE *table = fopen("verification/pict/pubsub-scope-registry.tsv", "r");
  CHECK(table != NULL);
  char line[128];
  CHECK(fgets(line, sizeof(line), table) != NULL);
  CHECK(strcmp(line, "Scope\tAttachment\tSourceChange\n") == 0);
  size_t rows = 0U;
  while (fgets(line, sizeof(line), table) != NULL) {
    char scope[10], attachment[10], source_change[10];
    CHECK(sscanf(line, "%9s %9s %9s", scope, attachment, source_change) == 3);
    CHECK(strcmp(scope, "none") == 0 || strcmp(scope, "one") == 0 || strcmp(scope, "all") == 0);
    CHECK(strcmp(attachment, "local") == 0 || strcmp(attachment, "external") == 0 || strcmp(attachment, "detached") == 0);
    bool publish = strcmp(source_change, "publish") == 0;
    CHECK(publish || strcmp(source_change, "drop") == 0);
    ps_scope_registry_capture_row(scope, attachment, publish);
    rows++;
  }
  CHECK(!ferror(table) && rows >= 9U);
  fclose(table);
}

static void ps_scope_registry_budget_row(const char *attachment, const char *delivery, const char *holders, uint64_t expected) {
  femu_ps_registry_t *reg = femu_ps_registry_new();
  CHECK(reg != NULL);
  const char *destination = PS_SCOPE_TOPIC;
  if (strcmp(attachment, "external") == 0) destination = PS_SCOPE_FOREIGN;
  if (strcmp(attachment, "long") == 0) destination = "projects/foreign-project-with-a-long-name/topics/long-name";
  femu_ps_attr_t label = {ps_scope_registry_slice("label"), ps_scope_registry_slice("value")};
  femu_ps_attr_t tag = {ps_scope_registry_slice("tag"), label.value};
  femu_ps_topic_t topic = {.name = ps_scope_registry_slice(destination), .labels = &label, .label_count = 1U,
                           .tags = &tag, .tag_count = 1U, .kms_key_name = ps_scope_registry_slice("kms")};
  CHECK(femu_ps_registry_create_topic(reg, &topic, NULL));

  femu_ps_attr_t push = {ps_scope_registry_slice("x-goog-version"), ps_scope_registry_slice("v1")};
  femu_slice_t first = ps_scope_registry_slice(PS_SCOPE_SUB);
  femu_ps_subscription_config_t sub = {
      .name = first, .topic = topic.name, .ack_deadline_seconds = 10U, .labels = &label, .label_count = 1U,
      .filter = ps_scope_registry_slice("attributes.class = \"fixture\""),
      .push_endpoint = ps_scope_registry_slice("http://localhost/push"),
      .push_attributes = &push, .push_attribute_count = 1U};
  CHECK(femu_ps_registry_create_subscription(reg, &sub, NULL));
  if (strcmp(holders, "fanout") == 0 || strcmp(holders, "shared") == 0) {
    sub.name = ps_scope_registry_slice("projects/owned/subscriptions/other");
    CHECK(femu_ps_registry_create_subscription(reg, &sub, NULL));
  }

  if (strcmp(delivery, "empty") != 0) {
    femu_ps_attr_t attribute = {ps_scope_registry_slice("class"), ps_scope_registry_slice("fixture")};
    femu_ps_message_t messages[] = {
        {.data = ps_scope_registry_slice("data"), .ordering_key = ps_scope_registry_slice("order"),
         .attrs = &attribute, .attr_count = 1U},
        {.attrs = &attribute, .attr_count = 1U}};
    CHECK(femu_ps_publish(reg, topic.name, messages, 2U, 100, NULL, NULL));
  }
  if (strcmp(delivery, "leased") == 0) {
    femu_ps_pull_request_t request = {.max = 1U};
    femu_ps_pull_result_t result;
    femu_ps_pull_result_init(&result);
    CHECK(femu_ps_pull(reg, first, &request, femu_ps_times_logical(100), &result, NULL));
    CHECK(result.received_count == 1U);
    femu_ps_pull_result_free(&result);
  }
  if (strcmp(holders, "shared") == 0 || strcmp(holders, "seek") == 0) {
    CHECK(femu_ps_create_snapshot(reg, ps_scope_registry_slice(PS_SCOPE_SNAPSHOT), first, &label, 1U, 100, NULL, NULL));
  }
  if (strcmp(attachment, "detached") == 0) CHECK(femu_ps_registry_delete_topic(reg, topic.name, NULL));
  if (strcmp(holders, "seek") == 0) CHECK(femu_ps_registry_delete_subscription(reg, first, NULL));

  char scope[] = "one";
  femu_ps_scope_snapshot_t *capture = femu_ps_registry_capture_scope(reg, ps_scope_registry_owns, scope, NULL);
  CHECK(capture != NULL);
  femu_ps_registry_free(reg);
  CHECK(femu_ps_scope_snapshot_retained_bytes(capture) == expected);
  femu_ps_scope_snapshot_free(capture);
}

static FEMU_TEST_NOINLINE void test_ps_scope_registry_budget(void) {
  FILE *table = fopen("verification/pict/pubsub-scope-budget.expected.tsv", "r");
  CHECK(table != NULL);
  char line[128];
  CHECK(fgets(line, sizeof(line), table) != NULL);
  CHECK(strcmp(line, "Attachment\tDelivery\tHolders\tBytes\n") == 0);
  size_t rows = 0U;
  while (fgets(line, sizeof(line), table) != NULL) {
    char attachment[10], delivery[10], holders[10];
    unsigned long long bytes;
    CHECK(sscanf(line, "%9s %9s %9s %llu", attachment, delivery, holders, &bytes) == 4);
    ps_scope_registry_budget_row(attachment, delivery, holders, bytes);
    rows++;
  }
  CHECK(!ferror(table) && rows == 48U);
  fclose(table);
}

static uint64_t ps_scope_registry_wire_charge(const femu_ps_message_t *message, const char *json) {
  femu_ps_registry_t *reg = femu_ps_registry_new();
  CHECK(reg != NULL);
  femu_ps_topic_t topic = {.name = ps_scope_registry_slice(PS_SCOPE_TOPIC)};
  femu_ps_subscription_config_t sub = {.name = ps_scope_registry_slice(PS_SCOPE_SUB), .topic = topic.name,
                                       .ack_deadline_seconds = 10U};
  CHECK(femu_ps_registry_create_topic(reg, &topic, NULL));
  CHECK(femu_ps_registry_create_subscription(reg, &sub, NULL));
  if (json == NULL) {
    CHECK(femu_ps_publish(reg, topic.name, message, 1U, 100, NULL, NULL));
  } else {
    femu_ps_service_t service = {.reg = reg};
    femu_ps_rest_request_t req = {.method = ps_scope_registry_slice("POST"),
                                  .path = ps_scope_registry_slice("/v1/" PS_SCOPE_TOPIC ":publish"),
                                  .body = ps_scope_registry_slice(json)};
    femu_ps_rest_reply_t reply;
    femu_ps_rest_reply_init(&reply);
    femu_ps_rest_handle(&service, &req, (femu_ps_reading_t){.logical = 100}, &reply);
    CHECK(reply.status == 200U);
    femu_ps_rest_reply_free(&reply);
  }
  char scope[] = "all";
  femu_ps_scope_snapshot_t *capture = femu_ps_registry_capture_scope(reg, ps_scope_registry_owns, scope, NULL);
  CHECK(capture != NULL);
  uint64_t bytes = femu_ps_scope_snapshot_retained_bytes(capture);
  femu_ps_scope_snapshot_free(capture);
  femu_ps_registry_free(reg);
  return bytes;
}

static void ps_scope_registry_wire_grpc(const char *scalar, bool map_replaced) {
  const uint8_t before_growth[] = {10U, 1U, 'z'};
  const uint8_t before_scalar[] = {10U, 9U, 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i'};
  const uint8_t scalars[] = {10U, 1U, 'a', 42U, 1U, 'a'};
  const uint8_t before_map[] = {18U, 16U, 10U, 9U, 'o', 'l', 'd', 'l', 'e', 'n', 'g', 't', 'h', 10U, 1U, 'k', 18U, 0U};
  const uint8_t map[] = {18U, 6U, 10U, 1U, 'k', 18U, 1U, 'v'};
  uint8_t encoded[sizeof(before_growth) + sizeof(before_scalar) + sizeof(scalars) + sizeof(before_map) + sizeof(map)];
  size_t bytes = 0U;
  bool grew = strcmp(scalar, "grow") == 0;
  if (grew) {
    memcpy(encoded, before_growth, sizeof(before_growth));
    bytes += sizeof(before_growth);
  }
  bool scalar_replaced = strcmp(scalar, "absent") != 0;
  if (scalar_replaced) {
    memcpy(encoded + bytes, before_scalar, sizeof(before_scalar));
    bytes += sizeof(before_scalar);
  }
  memcpy(encoded + bytes, scalars, sizeof(scalars));
  bytes += sizeof(scalars);
  if (map_replaced) {
    memcpy(encoded + bytes, before_map, sizeof(before_map));
    bytes += sizeof(before_map);
  }
  memcpy(encoded + bytes, map, sizeof(map));
  bytes += sizeof(map);

  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 4096U));
  femu_ps_pb_error_t error;
  femu_ps_pb_msg_t *pb = femu_ps_pb_decode(&arena, FEMU_PS_PB_DESC_PUBSUB_MESSAGE, encoded, bytes, &error);
  CHECK(pb != NULL);
  femu_ps_message_t message;
  CHECK(femu_ps_pb_message_read(&arena, pb, &message));
  // See pubsub-scope-wire-oracle.rs for the reference counts.
  uint64_t expected = 1537U + (grew ? 8U : (uint64_t)scalar_replaced) + (uint64_t)map_replaced;
  CHECK(ps_scope_registry_wire_charge(&message, NULL) == expected);
  femu_arena_destroy(&arena);
}

static FEMU_TEST_NOINLINE void test_ps_scope_registry_wire_budget(void) {
  FILE *table = fopen("verification/pict/pubsub-scope-wire.tsv", "r");
  CHECK(table != NULL);
  char line[128];
  CHECK(fgets(line, sizeof(line), table) != NULL);
  CHECK(strcmp(line, "Protocol\tScalarReplacement\tMapReplacement\n") == 0);
  size_t rows = 0U;
  while (fgets(line, sizeof(line), table) != NULL) {
    char protocol[10], scalar[10], map[10];
    CHECK(sscanf(line, "%9s %9s %9s", protocol, scalar, map) == 3);
    if (strcmp(protocol, "grpc") == 0) {
      CHECK(strcmp(scalar, "absent") == 0 || strcmp(scalar, "shrink") == 0 || strcmp(scalar, "grow") == 0);
      ps_scope_registry_wire_grpc(scalar, strcmp(map, "present") == 0);
    } else {
      CHECK(strcmp(protocol, "rest0") == 0 || strcmp(protocol, "rest1") == 0 || strcmp(protocol, "rest2") == 0);
      const char *data = strcmp(protocol, "rest0") == 0 ? "YWFh" : strcmp(protocol, "rest1") == 0 ? "YWE=" : "YQ==";
      char json[96];
      int size = snprintf(json, sizeof(json), "{\"messages\":[{\"data\":\"%s\",\"orderingKey\":\"a\",\"attributes\":{\"k\":\"v\"}}]}", data);
      CHECK(size > 0 && (size_t)size < sizeof(json));
      CHECK(ps_scope_registry_wire_charge(NULL, json) == 1511U);
    }
    rows++;
  }
  CHECK(!ferror(table) && rows == 9U);
  fclose(table);
}

static FEMU_TEST_NOINLINE void test_ps_scope_registry_capture_oom(void) {
  char token[FEMU_PS_PAGE_TOKEN_LEN + 1U];
  char scope[] = "one";
  femu_ps_registry_t *source = ps_scope_registry_fixture("external", token);
  femu_ps_registry_debug_fail_at(0U);
  femu_ps_scope_snapshot_t *baseline = femu_ps_registry_capture_scope(source, ps_scope_registry_owns, scope, NULL);
  CHECK(baseline != NULL);
  size_t count = femu_ps_registry_debug_allocs();
  femu_ps_scope_snapshot_free(baseline);
  femu_ps_snapshot_t view;
  const femu_ps_snap_capture_t *seek;
  CHECK(femu_ps_registry_snapshot_capture(source, ps_scope_registry_slice(PS_SCOPE_SNAPSHOT), 101, &view, &seek, NULL));
  femu_ps_stored_t *initial = seek->messages[0];
  size_t refs = femu_ps_stored_refs(initial);
  uint64_t charged = femu_ps_snapshot_retained_bytes(source);
  femu_ps_error_t error;
  femu_ps_error_init(&error);
  for (size_t i = 1U; i <= count; i++) {
    femu_ps_registry_debug_fail_at(i);
    CHECK(femu_ps_registry_capture_scope(source, ps_scope_registry_owns, scope, &error) == NULL);
    CHECK(error.code == FEMU_PS_RESOURCE_EXHAUSTED && error.out_of_memory);
    femu_ps_error_reset(&error);
    femu_ps_registry_debug_fail_at(0U);
    CHECK(femu_ps_stored_refs(initial) == refs);
    CHECK(femu_ps_snapshot_retained_bytes(source) == charged);
    CHECK(femu_ps_registry_topic_count(source) == 2U && femu_ps_registry_subscription_count(source) == 2U);
    CHECK(ps_scope_registry_replay_token(source, token));
  }
  baseline = femu_ps_registry_capture_scope(source, ps_scope_registry_owns, scope, NULL);
  CHECK(baseline != NULL);
  ps_scope_registry_check_owned(baseline, scope, "external", token, 2U, 1U);
  femu_ps_scope_snapshot_free(baseline);

  /* "initial6" occupies the last slot of a fresh sixteen-slot message ID table. */
  femu_slice_t last = ps_scope_registry_slice("projects/owned/snapshots/z-early");
  CHECK(femu_ps_create_snapshot(source, last, ps_scope_registry_slice(PS_SCOPE_SUB), NULL, 0U, 99, NULL, NULL));
  baseline = femu_ps_registry_capture_scope(source, ps_scope_registry_owns, scope, NULL);
  CHECK(baseline != NULL);
  femu_ps_registry_t *image = femu_ps_scope_snapshot_debug_registry(baseline);
  CHECK(femu_ps_snapshot_retained_bytes(image) == femu_ps_snapshot_retained_bytes(source));
  CHECK(femu_ps_registry_snapshot_count(image) == 2U);
  CHECK(femu_ps_registry_get_snapshot(image, last, 99, &view, NULL));
  femu_ps_registry_expire_snapshots(image, view.expire_at_nanos);
  CHECK(femu_ps_registry_snapshot_count(image) == 1U);
  CHECK(femu_ps_snapshot_retained_bytes(image) == charged);
  femu_ps_scope_snapshot_free(baseline);
  femu_ps_registry_free(source);

  source = femu_ps_registry_new();
  CHECK(source != NULL);
  femu_ps_topic_t topic = {.name = ps_scope_registry_slice(PS_SCOPE_TOPIC)};
  CHECK(femu_ps_registry_create_topic(source, &topic, NULL));
  femu_ps_subscription_config_t config = {.name = ps_scope_registry_slice(PS_SCOPE_SUB), .topic = topic.name,
                                          .ack_deadline_seconds = 10U};
  CHECK(femu_ps_registry_create_subscription(source, &config, NULL));
  int64_t near_limit = INT64_MAX - FEMU_PS_SNAPSHOT_TTL_SECONDS * 1000000000LL;
  CHECK(femu_ps_create_snapshot(source, ps_scope_registry_slice(PS_SCOPE_SNAPSHOT), config.name, NULL, 0U, near_limit, NULL, NULL));
  CHECK(femu_ps_create_snapshot(source, last, config.name, NULL, 0U, near_limit - 1, NULL, NULL));
  baseline = femu_ps_registry_capture_scope(source, ps_scope_registry_owns, scope, NULL);
  CHECK(baseline != NULL);
  image = femu_ps_scope_snapshot_debug_registry(baseline);
  femu_ps_registry_expire_snapshots(image, INT64_MAX - 1);
  CHECK(femu_ps_registry_snapshot_count(image) == 1U);
  femu_ps_scope_snapshot_free(baseline);
  femu_ps_registry_free(source);
}

static void ps_scope_restore_topic(femu_ps_registry_t *reg, femu_slice_t name) {
  femu_ps_topic_t topic = {.name = name};
  CHECK(femu_ps_registry_create_topic(reg, &topic, NULL));
}

static void ps_scope_restore_row(const char *attachment, const char *topic, bool commit) {
  const bool outgoing = strcmp(attachment, "outgoing") == 0;
  const bool incoming = strcmp(attachment, "incoming") == 0;
  const bool removed = strcmp(topic, "removed") == 0;
  const bool recreated = strcmp(topic, "recreated") == 0;
  const bool expected = outgoing ? !removed && !recreated : !(incoming && recreated);
  char token[FEMU_PS_PAGE_TOKEN_LEN + 1U];
  char scope[] = "one";
  femu_ps_registry_t *reg = ps_scope_registry_fixture(outgoing ? "external" : "local", token);
  femu_slice_t foreign_sub = ps_scope_registry_slice("projects/foreign/subscriptions/foreign");
  femu_slice_t owned_sub = ps_scope_registry_slice(PS_SCOPE_SUB);
  femu_slice_t tested_topic = ps_scope_registry_slice(outgoing ? PS_SCOPE_FOREIGN : PS_SCOPE_TOPIC);
  if (!incoming) CHECK(femu_ps_registry_delete_subscription(reg, foreign_sub, NULL));
  femu_slice_t trailing = ps_scope_registry_slice("projects/preserved/topics/late-key");
  ps_scope_restore_topic(reg, trailing);
  femu_slice_t foreign_context = ps_scope_registry_slice("projects/preserved/topics");
  femu_slice_t list[] = {ps_scope_registry_slice("projects/preserved/topics/earlier"), trailing};
  femu_ps_page_t page;
  CHECK(femu_ps_registry_paginate(reg, foreign_context, list, 2U, 1, ps_scope_registry_slice(""), true, &page, NULL));
  CHECK(page.next_page_token.len == FEMU_PS_PAGE_TOKEN_LEN);
  uint8_t foreign_token[FEMU_PS_PAGE_TOKEN_LEN];
  memcpy(foreign_token, page.next_page_token.ptr, sizeof(foreign_token));

  femu_ps_scope_snapshot_t *capture = femu_ps_registry_capture_scope(reg, ps_scope_registry_owns, scope, NULL);
  CHECK(capture != NULL);
  ps_scope_registry_publish(reg, outgoing ? PS_SCOPE_FOREIGN : PS_SCOPE_TOPIC, "later", 101);
  femu_ps_policy_t policy;
  CHECK(femu_ps_registry_get_policy(reg, owned_sub, &policy, NULL));
  CHECK(femu_ps_registry_set_policy(reg, owned_sub, policy.etag, true, 1U, NULL, 0U, NULL, NULL));
  if (removed || recreated) CHECK(femu_ps_registry_delete_topic(reg, tested_topic, NULL));
  if (recreated) {
    ps_scope_restore_topic(reg, tested_topic);
    if (incoming) {
      CHECK(femu_ps_registry_delete_subscription(reg, foreign_sub, NULL));
      femu_ps_subscription_config_t subscription = {.name = foreign_sub, .topic = tested_topic,
                                                     .ack_deadline_seconds = 10U};
      CHECK(femu_ps_registry_create_subscription(reg, &subscription, NULL));
    }
  }
  femu_slice_t later_topic = ps_scope_registry_slice("projects/owned/topics/late");
  ps_scope_restore_topic(reg, later_topic);
  femu_ps_sub_ref_t old_owned, old_foreign;
  CHECK(femu_ps_registry_sub_ref(reg, owned_sub, &old_owned));
  uint64_t generation = old_owned.generation;
  CHECK(femu_ps_registry_sub_ref(reg, foreign_sub, &old_foreign) == incoming);
  femu_ps_broker_t *broker = femu_ps_registry_broker(reg);
  char ack[FEMU_PS_ACK_ID_LEN + 1U];
  femu_ps_broker_next_ack_id(broker, ack);
  uint64_t rng = broker->ack_rng;
  femu_ps_error_t error;
  femu_ps_error_init(&error);
  femu_ps_scope_restore_t *stage = femu_ps_registry_prepare_scope_restore(reg, capture, ps_scope_registry_owns, scope, &error);
  CHECK((stage != NULL) == expected);
  CHECK(femu_ps_registry_topic_exists(reg, later_topic));
  if (!expected) {
    CHECK(error.code == FEMU_PS_FAILED_PRECONDITION && !error.out_of_memory);
    CHECK(strstr(femu_ps_error_message(&error), "topic incarnation") != NULL);
  } else if (commit) {
    femu_ps_scope_restore_commit(stage);
    CHECK(!femu_ps_registry_topic_exists(reg, later_topic));
    CHECK(femu_ps_registry_sub_ref(reg, owned_sub, &old_owned) && old_owned.generation > generation);
    CHECK(femu_ps_sub_entry_count(old_owned.state) == 1U);
    CHECK(ps_scope_registry_replay_token(reg, token));
    CHECK(femu_ps_registry_get_policy(reg, owned_sub, &policy, NULL) && policy.binding_count == 1U);
    const femu_ps_snap_capture_t *seek;
    femu_ps_snapshot_t view;
    CHECK(femu_ps_registry_snapshot_capture(reg, ps_scope_registry_slice(PS_SCOPE_SNAPSHOT), 101, &view, &seek, NULL));
    CHECK(seek->count == 1U && ps_scope_registry_eq(seek->messages[0]->message_id, "initial6"));
    CHECK(femu_ps_seek_to_snapshot(reg, owned_sub, ps_scope_registry_slice(PS_SCOPE_SNAPSHOT),
                                   femu_ps_times_logical(102), NULL));
    generation = old_owned.generation;
    stage = femu_ps_registry_prepare_scope_restore(reg, capture, ps_scope_registry_owns, scope, &error);
    CHECK(stage != NULL);
    femu_ps_scope_restore_commit(stage);
    CHECK(femu_ps_registry_sub_ref(reg, owned_sub, &old_owned) && old_owned.generation > generation);
  } else {
    femu_ps_scope_restore_free(stage);
  }
  CHECK(broker->ack_rng == rng);
  CHECK(femu_ps_registry_topic_exists(reg, trailing));
  CHECK(femu_ps_registry_paginate(reg, foreign_context, &trailing, 1U, 1,
                                  femu_slice_from_bytes(foreign_token, sizeof(foreign_token)), true, &page, NULL));
  CHECK(page.first == 0U && page.count == 1U);
  if (incoming) {
    femu_ps_sub_ref_t foreign;
    CHECK(femu_ps_registry_sub_ref(reg, foreign_sub, &foreign));
    CHECK(foreign.state == old_foreign.state && foreign.generation == old_foreign.generation);
  }
  if (!commit || !expected) {
    CHECK(femu_ps_registry_topic_exists(reg, later_topic));
    CHECK(femu_ps_registry_sub_ref(reg, owned_sub, &old_owned) && old_owned.generation == generation);
    CHECK(femu_ps_sub_entry_count(old_owned.state) == 2U);
  }
  femu_ps_error_reset(&error);
  femu_ps_scope_snapshot_free(capture);
  femu_ps_registry_free(reg);
}

static FEMU_TEST_NOINLINE void test_ps_scope_registry_restore(void) {
  FILE *table = fopen("verification/pict/pubsub-scope-restore.tsv", "r");
  CHECK(table != NULL);
  char line[128];
  CHECK(fgets(line, sizeof(line), table) != NULL);
  CHECK(strcmp(line, "Attachment\tTopic\tAttempt\n") == 0);
  size_t rows = 0U;
  while (fgets(line, sizeof(line), table) != NULL) {
    char attachment[10], topic[10], attempt[10];
    CHECK(sscanf(line, "%9s %9s %9s", attachment, topic, attempt) == 3);
    CHECK(strcmp(attachment, "none") == 0 || strcmp(attachment, "incoming") == 0 || strcmp(attachment, "outgoing") == 0);
    CHECK(strcmp(topic, "original") == 0 || strcmp(topic, "removed") == 0 || strcmp(topic, "recreated") == 0);
    bool commit = strcmp(attempt, "commit") == 0;
    CHECK(commit || strcmp(attempt, "abort") == 0);
    ps_scope_restore_row(attachment, topic, commit);
    rows++;
  }
  CHECK(!ferror(table) && rows >= 9U);
  fclose(table);
}

static FEMU_TEST_NOINLINE void test_ps_scope_registry_restore_oom(void) {
  char token[FEMU_PS_PAGE_TOKEN_LEN + 1U];
  char scope[] = "one";
  femu_ps_registry_t *source = ps_scope_registry_fixture("external", token);
  femu_ps_scope_snapshot_t *capture = femu_ps_registry_capture_scope(source, ps_scope_registry_owns, scope, NULL);
  CHECK(capture != NULL);
  femu_ps_registry_debug_fail_at(0U);
  femu_ps_scope_restore_t *baseline = femu_ps_registry_prepare_scope_restore(source, capture, ps_scope_registry_owns, scope, NULL);
  CHECK(baseline != NULL);
  size_t count = femu_ps_registry_debug_allocs();
  femu_ps_scope_restore_free(baseline);
  uint64_t charged = femu_ps_snapshot_retained_bytes(source);
  femu_ps_sub_ref_t original;
  CHECK(femu_ps_registry_sub_ref(source, ps_scope_registry_slice(PS_SCOPE_SUB), &original));
  femu_ps_error_t error;
  femu_ps_error_init(&error);
  for (size_t i = 1U; i <= count; i++) {
    femu_ps_registry_debug_fail_at(i);
    CHECK(femu_ps_registry_prepare_scope_restore(source, capture, ps_scope_registry_owns, scope, &error) == NULL);
    CHECK(error.code == FEMU_PS_RESOURCE_EXHAUSTED && error.out_of_memory);
    femu_ps_error_reset(&error);
    femu_ps_registry_debug_fail_at(0U);
    femu_ps_sub_ref_t current;
    CHECK(femu_ps_registry_sub_ref(source, ps_scope_registry_slice(PS_SCOPE_SUB), &current));
    CHECK(current.state == original.state && current.generation == original.generation);
    CHECK(femu_ps_snapshot_retained_bytes(source) == charged);
    CHECK(femu_ps_registry_topic_count(source) == 2U && femu_ps_registry_subscription_count(source) == 2U);
    CHECK(ps_scope_registry_replay_token(source, token));
  }
  baseline = femu_ps_registry_prepare_scope_restore(source, capture, ps_scope_registry_owns, scope, NULL);
  CHECK(baseline != NULL);
  femu_ps_registry_debug_fail_at(1U);
  femu_ps_scope_restore_commit(baseline);
  CHECK(femu_ps_registry_debug_allocs() == 0U);
  femu_ps_registry_debug_fail_at(0U);
  CHECK(femu_ps_snapshot_retained_bytes(source) == charged);
  femu_ps_scope_snapshot_free(capture);
  femu_ps_registry_free(source);
}

static FEMU_TEST_NOINLINE void test_ps_scope_registry_restore_limit(void) {
  femu_ps_registry_t *source = femu_ps_registry_new();
  CHECK(source != NULL);
  char scope[] = "one";
  ps_scope_restore_topic(source, ps_scope_registry_slice("projects/owned/topics/first"));
  ps_scope_restore_topic(source, ps_scope_registry_slice("projects/owned/topics/second"));
  femu_ps_scope_snapshot_t *capture = femu_ps_registry_capture_scope(source, ps_scope_registry_owns, scope, NULL);
  CHECK(capture != NULL);
  femu_ps_registry_clear_project(source, ps_scope_registry_slice("owned"));
  for (unsigned i = 0U; i < FEMU_PS_MAX_TOPICS - 1U; i++) {
    char name[64];
    int length = snprintf(name, sizeof(name), "projects/foreign/topics/foreign-%05u", i);
    CHECK(length > 0 && (size_t)length < sizeof(name));
    ps_scope_restore_topic(source, ps_scope_registry_slice(name));
  }
  femu_ps_error_t error;
  femu_ps_error_init(&error);
  CHECK(femu_ps_registry_prepare_scope_restore(source, capture, ps_scope_registry_owns, scope, &error) == NULL);
  CHECK(error.code == FEMU_PS_RESOURCE_EXHAUSTED && !error.out_of_memory);
  CHECK(femu_ps_registry_topic_count(source) == FEMU_PS_MAX_TOPICS - 1U);
  CHECK(femu_ps_registry_delete_topic(source, ps_scope_registry_slice("projects/foreign/topics/foreign-00000"), NULL));
  femu_ps_scope_restore_t *valid = femu_ps_registry_prepare_scope_restore(source, capture, ps_scope_registry_owns, scope, NULL);
  CHECK(valid != NULL);
  femu_ps_scope_restore_commit(valid);
  CHECK(femu_ps_registry_topic_count(source) == FEMU_PS_MAX_TOPICS);
  femu_ps_error_reset(&error);
  femu_ps_scope_snapshot_free(capture);
  femu_ps_registry_free(source);
}

static void ps_scope_restore_charge(femu_ps_registry_t *reg, const char *project, const uint8_t *data, size_t length) {
  char topic[64], subscription[64], snapshot[64];
  CHECK(snprintf(topic, sizeof(topic), "projects/%s/topics/main", project) > 0);
  CHECK(snprintf(subscription, sizeof(subscription), "projects/%s/subscriptions/main", project) > 0);
  CHECK(snprintf(snapshot, sizeof(snapshot), "projects/%s/snapshots/main", project) > 0);
  ps_scope_restore_topic(reg, ps_scope_registry_slice(topic));
  femu_ps_subscription_config_t config = {.name = ps_scope_registry_slice(subscription),
                                          .topic = ps_scope_registry_slice(topic), .ack_deadline_seconds = 10U};
  CHECK(femu_ps_registry_create_subscription(reg, &config, NULL));
  femu_ps_message_t message = {.data = femu_slice_from_bytes(data, length)};
  for (unsigned i = 0U; i < 4U; i++) {
    char id[32];
    CHECK(snprintf(id, sizeof(id), "%s-%u", project, i) > 0);
    femu_slice_t chosen = ps_scope_registry_slice(id);
    CHECK(femu_ps_publish_with_message_ids(reg, config.topic, &message, &chosen, 1U, 100, NULL, NULL));
  }
  CHECK(femu_ps_create_snapshot(reg, ps_scope_registry_slice(snapshot), config.name, NULL, 0U, 100, NULL, NULL));
}

static FEMU_TEST_NOINLINE void test_ps_scope_registry_restore_seek_budget(void) {
  char scope[] = "one";
  const size_t bytes = 9U * 1024U * 1024U;
  uint8_t *data = calloc(bytes, 1U);
  femu_ps_registry_t *source = femu_ps_registry_new();
  CHECK(data != NULL && source != NULL);
  ps_scope_restore_charge(source, "owned", data, bytes);
  uint64_t owned = femu_ps_snapshot_retained_bytes(source);
  femu_ps_scope_snapshot_t *capture = femu_ps_registry_capture_scope(source, ps_scope_registry_owns, scope, NULL);
  CHECK(capture != NULL);
  femu_ps_registry_clear_project(source, ps_scope_registry_slice("owned"));
  ps_scope_restore_charge(source, "foreign", data, bytes);
  free(data);
  uint64_t foreign = femu_ps_snapshot_retained_bytes(source);
  CHECK(owned < FEMU_PS_MAX_SNAPSHOT_RETAINED_BYTES && foreign < FEMU_PS_MAX_SNAPSHOT_RETAINED_BYTES);
  CHECK(owned + foreign > FEMU_PS_MAX_SNAPSHOT_RETAINED_BYTES);
  femu_ps_error_t error;
  femu_ps_error_init(&error);
  CHECK(femu_ps_registry_prepare_scope_restore(source, capture, ps_scope_registry_owns, scope, &error) == NULL);
  CHECK(error.code == FEMU_PS_RESOURCE_EXHAUSTED && !error.out_of_memory);
  CHECK(femu_ps_snapshot_retained_bytes(source) == foreign);
  CHECK(femu_ps_registry_topic_count(source) == 1U && femu_ps_registry_snapshot_count(source) == 1U);
  CHECK(femu_ps_registry_delete_snapshot(source, ps_scope_registry_slice("projects/foreign/snapshots/main"), 101, NULL));
  femu_ps_scope_restore_t *stage = femu_ps_registry_prepare_scope_restore(source, capture, ps_scope_registry_owns, scope, NULL);
  CHECK(stage != NULL);
  femu_ps_scope_restore_commit(stage);
  CHECK(femu_ps_snapshot_retained_bytes(source) == owned);
  CHECK(femu_ps_registry_topic_count(source) == 2U && femu_ps_registry_snapshot_count(source) == 1U);
  femu_ps_error_reset(&error);
  femu_ps_scope_snapshot_free(capture);
  femu_ps_registry_free(source);
}
