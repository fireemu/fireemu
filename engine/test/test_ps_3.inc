/* PS-3: the Pub/Sub registry (topics, subscriptions, snapshots, pagination, IAM policies) and the subscriber-side
   message conversions (native/pubsub/femu_ps_registry.c, femu_ps_pb_delivery.c; reference:
   crates/fireemu-core-pubsub/src/{state,pagination,iam,configuration,subscription}.rs and
   crates/fireemu-adapter-pubsub/src/{convert,subscriber,admission,ack_token,push}.rs). test/test_main.c includes this
   file; each suite here is listed in FEMU_TEST_SUITES_PS_3 and in test/suites/122-ps-3.suite. The token, etag and ack
   id vectors were computed apart from the implementation (FNV-1a and base64 in Python); the differential oracle
   (tools/diff-oracle/src/pubsub_registry.rs) checks the same functions against the reference. */

#include "femu_ps_pb_delivery.h"
#include "femu_ps_registry.h"

#define FEMU_TEST_SUITES_PS_3(X)          \
  X(test_ps_3_kernels)                    \
  X(test_ps_3_pagination_lean_corpus)     \
  X(test_ps_3_subscription_lean_corpus)   \
  X(test_ps_3_tokens)                     \
  X(test_ps_3_durations)                  \
  X(test_ps_3_paginate)                   \
  X(test_ps_3_issued_cursors)             \
  X(test_ps_3_topics)                     \
  X(test_ps_3_subscriptions)              \
  X(test_ps_3_deleted_topic)              \
  X(test_ps_3_update_atomic)              \
  X(test_ps_3_snapshots)                  \
  X(test_ps_3_iam)                        \
  X(test_ps_3_limits)                     \
  X(test_ps_3_project_isolation)          \
  X(test_ps_3_hostile_input)              \
  X(test_ps_3_alloc_failure)              \
  X(test_ps_3_subscription_pict)          \
  X(test_ps_3_push_endpoint)              \
  X(test_ps_3_subscription_convert)       \
  X(test_ps_3_subscription_update_read)   \
  X(test_ps_3_ack_token)                  \
  X(test_ps_3_delivery_requests)          \
  X(test_ps_3_delivery_responses)         \
  X(test_ps_3_mutation_gaps)              \
  X(test_ps_3_delivery_boundaries)

/* --- Shared helpers --- */

#define PS3_T "projects/p/topics/t-0"
#define PS3_S "projects/p/subscriptions/s-0"
/* A string literal with its length, embedded NULs included. */
#define PS3_BYTES(s) {s, sizeof(s) - 1U}

static bool ps3_err_is(const femu_ps_error_t *err, femu_ps_code_t code, const char *expected) {
  size_t n = strlen(expected);
  bool ok = err->code == code && err->message != NULL && err->message_len == n &&
            memcmp(err->message, expected, n) == 0;
  if (!ok) {
    fprintf(stderr, "ps3: expected %s [%s]\n          got %s [%.*s]\n", femu_ps_code_name(code), expected,
            femu_ps_code_name(err->code), (int)(err->message != NULL ? err->message_len : 0U),
            femu_ps_error_message(err));
  }
  return ok;
}

static bool ps3_err_starts(const femu_ps_error_t *err, femu_ps_code_t code, const char *prefix) {
  size_t n = strlen(prefix);
  bool ok = err->code == code && err->message != NULL && err->message_len >= n &&
            memcmp(err->message, prefix, n) == 0;
  if (!ok) {
    fprintf(stderr, "ps3: expected %s [%s...]\n          got %s [%.*s]\n", femu_ps_code_name(code), prefix,
            femu_ps_code_name(err->code), (int)(err->message != NULL ? err->message_len : 0U),
            femu_ps_error_message(err));
  }
  return ok;
}

/* Runs `call` (a bool expression using `err`), which must fail with exactly this error. */
#define PS3_FAILS(call, code, message)      \
  do {                                      \
    femu_ps_error_t err;                    \
    femu_ps_error_init(&err);               \
    CHECK(!(call));                         \
    CHECK(ps3_err_is(&err, code, message)); \
    femu_ps_error_reset(&err);              \
  } while (0)

#define PS3_FAILS_LIKE(call, code, prefix)      \
  do {                                          \
    femu_ps_error_t err;                        \
    femu_ps_error_init(&err);                   \
    CHECK(!(call));                             \
    CHECK(ps3_err_starts(&err, code, prefix));  \
    femu_ps_error_reset(&err);                  \
  } while (0)

/* Runs `call`, which must succeed. */
#define PS3_OK(call)                                                       \
  do {                                                                     \
    femu_ps_error_t err;                                                   \
    femu_ps_error_init(&err);                                              \
    bool ps3_ok_ = (call);                                                 \
    if (!ps3_ok_) fprintf(stderr, "ps3: %s\n", femu_ps_error_message(&err)); \
    CHECK(ps3_ok_);                                                        \
    femu_ps_error_reset(&err);                                             \
  } while (0)

static femu_ps_duration_t ps3_secs(int64_t seconds) {
  femu_ps_duration_t d = {seconds, 0};
  return d;
}

static femu_ps_duration_t ps3_nanos(int64_t nanos) {
  femu_ps_duration_t d;
  d.seconds = nanos / 1000000000LL;
  d.nanos = (int32_t)(nanos % 1000000000LL);
  if (d.nanos < 0) {
    d.seconds -= 1;
    d.nanos += 1000000000;
  }
  return d;
}

static femu_ps_subscription_config_t ps3_config(const char *name, const char *topic) {
  femu_ps_subscription_config_t c;
  memset(&c, 0, sizeof(c));
  c.name = ps2_s(name);
  c.topic = ps2_s(topic);
  c.ack_deadline_seconds = 10U;
  c.filter = ps2_s("");
  c.dead_letter_topic = ps2_s("");
  c.push_endpoint = ps2_s("");
  return c;
}

static bool ps3_create_topic(femu_ps_registry_t *reg, const char *name, femu_ps_error_t *err) {
  femu_ps_topic_t topic;
  memset(&topic, 0, sizeof(topic));
  topic.name = ps2_s(name);
  topic.kms_key_name = ps2_s("");
  return femu_ps_registry_create_topic(reg, &topic, err);
}

static bool ps3_create_sub(femu_ps_registry_t *reg, const char *name, const char *topic, femu_ps_error_t *err) {
  femu_ps_subscription_config_t c = ps3_config(name, topic);
  return femu_ps_registry_create_subscription(reg, &c, err);
}

static bool ps3_create_snapshot(femu_ps_registry_t *reg, const char *name, const char *sub, int64_t now,
                                femu_ps_error_t *err) {
  return femu_ps_registry_create_snapshot(reg, ps2_s(name), ps2_s(sub), NULL, 0U, now, NULL, NULL, err);
}

/* A registry with the topic PS3_T and the subscription PS3_S. */
static femu_ps_registry_t *ps3_registry(void) {
  femu_ps_registry_t *reg = femu_ps_registry_new();
  CHECK(reg != NULL);
  PS3_OK(ps3_create_topic(reg, PS3_T, &err));
  PS3_OK(ps3_create_sub(reg, PS3_S, PS3_T, &err));
  return reg;
}

/* Whether `names` is exactly the comma-separated `expected`. */
static bool ps3_names_are(const femu_ps_names_t *names, const char *expected) {
  femu_ps_buf_t b;
  femu_ps_buf_init(&b);
  for (size_t i = 0U; i < names->count; i++) {
    if (i > 0U) femu_ps_buf_bytes(&b, ",", 1U);
    femu_ps_buf_slice(&b, names->items[i]);
  }
  bool ok = !b.failed && b.len == strlen(expected) && (b.len == 0U || memcmp(b.ptr, expected, b.len) == 0);
  if (!ok) fprintf(stderr, "ps3: expected names [%s]\n          got [%.*s]\n", expected, (int)b.len, b.ptr);
  femu_ps_buf_free(&b);
  return ok;
}

static bool ps3_topics_are(femu_ps_registry_t *reg, const char *project, const char *expected) {
  femu_ps_names_t names;
  CHECK(femu_ps_registry_list_topics(reg, ps2_s(project), &names));
  bool ok = ps3_names_are(&names, expected);
  femu_ps_names_free(&names);
  return ok;
}

static bool ps3_subs_are(femu_ps_registry_t *reg, const char *project, const char *expected) {
  femu_ps_names_t names;
  CHECK(femu_ps_registry_list_subscriptions(reg, ps2_s(project), &names));
  bool ok = ps3_names_are(&names, expected);
  femu_ps_names_free(&names);
  return ok;
}

static bool ps3_snapshots_are(femu_ps_registry_t *reg, const char *project, int64_t now, const char *expected) {
  femu_ps_names_t names;
  CHECK(femu_ps_registry_list_snapshots(reg, ps2_s(project), now, &names));
  bool ok = ps3_names_are(&names, expected);
  femu_ps_names_free(&names);
  return ok;
}

static bool ps3_topic_subs_are(femu_ps_registry_t *reg, const char *topic, const char *expected) {
  femu_ps_names_t names;
  PS3_OK(femu_ps_registry_topic_subscriptions(reg, ps2_s(topic), &names, &err));
  bool ok = ps3_names_are(&names, expected);
  femu_ps_names_free(&names);
  return ok;
}

static bool ps3_human_is(femu_ps_duration_t d, const char *expected) {
  femu_ps_buf_t b;
  femu_ps_buf_init(&b);
  femu_ps_human_duration(&b, d);
  bool ok = !b.failed && b.len == strlen(expected) && (b.len == 0U || memcmp(b.ptr, expected, b.len) == 0);
  if (!ok) fprintf(stderr, "ps3: expected duration [%s] got [%.*s]\n", expected, (int)b.len, b.ptr);
  femu_ps_buf_free(&b);
  return ok;
}

/* --- Kernels --- */

static FEMU_TEST_NOINLINE void test_ps_3_kernels(void) {
  CHECK(femu_ps_page_size_ok(true, 0) && femu_ps_page_size_ok(true, 1000));
  CHECK(!femu_ps_page_size_ok(true, -1) && !femu_ps_page_size_ok(true, 1001));
  CHECK(!femu_ps_page_size_ok(true, INT32_MIN) && !femu_ps_page_size_ok(true, INT32_MAX));
  CHECK(femu_ps_page_size_ok(false, -1) && femu_ps_page_size_ok(false, 1001) && femu_ps_page_size_ok(false, 0));

  CHECK(femu_ps_page_limit(true, 0) == UINT32_MAX && femu_ps_page_limit(true, -5) == UINT32_MAX);
  CHECK(femu_ps_page_limit(false, 0) == 1000U && femu_ps_page_limit(false, -1) == 1000U);
  CHECK(femu_ps_page_limit(false, INT32_MIN) == 1000U);
  CHECK(femu_ps_page_limit(true, 1) == 1U && femu_ps_page_limit(false, 1) == 1U);
  CHECK(femu_ps_page_limit(false, 5000) == 5000U && femu_ps_page_limit(true, 1000) == 1000U);
  CHECK(femu_ps_page_limit(false, INT32_MAX) == (uint32_t)INT32_MAX);

  CHECK(femu_ps_page_end(0U, 3U, 10U) == 3U && femu_ps_page_end(8U, 3U, 10U) == 10U);
  CHECK(femu_ps_page_end(7U, 3U, 10U) == 10U && femu_ps_page_end(6U, 3U, 10U) == 9U);
  CHECK(femu_ps_page_end(10U, 3U, 10U) == 10U && femu_ps_page_end(0U, UINT32_MAX, 10U) == 10U);
  CHECK(femu_ps_page_end(0U, 1U, 0U) == 0U);
  CHECK(femu_ps_page_end(UINT32_MAX - 1U, UINT32_MAX, UINT32_MAX) == UINT32_MAX);

  CHECK(femu_ps_duration_cmp(1, 0, 1, 0) == 0);
  CHECK(femu_ps_duration_cmp(1, 5, 1, 6) == -1 && femu_ps_duration_cmp(1, 6, 1, 5) == 1);
  CHECK(femu_ps_duration_cmp(0, 999999999, 1, 0) == -1 && femu_ps_duration_cmp(1, 0, 0, 999999999) == 1);
  CHECK(femu_ps_duration_cmp(-1, 0, 0, 0) == -1 && femu_ps_duration_cmp(INT64_MAX, 0, INT64_MIN, 0) == 1);

  CHECK(femu_ps_retention_in_bounds(600, 0) && femu_ps_retention_in_bounds(2678400, 0));
  CHECK(femu_ps_retention_in_bounds(600, 1) && femu_ps_retention_in_bounds(2678399, 999999999));
  CHECK(!femu_ps_retention_in_bounds(599, 999999999) && !femu_ps_retention_in_bounds(2678400, 1));
  CHECK(!femu_ps_retention_in_bounds(2678401, 0) && !femu_ps_retention_in_bounds(0, 0));
  CHECK(!femu_ps_retention_in_bounds(-1, 0));

  CHECK(femu_ps_backoff_in_bounds(0, 0) && femu_ps_backoff_in_bounds(600, 0) && femu_ps_backoff_in_bounds(0, 1));
  CHECK(femu_ps_backoff_in_bounds(599, 999999999));
  CHECK(!femu_ps_backoff_in_bounds(-1, 999999999) && !femu_ps_backoff_in_bounds(600, 1));
  CHECK(!femu_ps_backoff_in_bounds(601, 0));

  CHECK(femu_ps_policy_next_incarnation(0U) == 1U && femu_ps_policy_next_incarnation(0xfffffeU) == 0xffffffU);
  CHECK(femu_ps_policy_next_incarnation(0xffffffU) == 0U && femu_ps_policy_next_incarnation(UINT32_MAX) == 0U);
  CHECK(femu_ps_policy_next_revision(0U) == 1U);
  CHECK(femu_ps_policy_next_revision(0xfffffffffffeULL) == 0xffffffffffffULL);
  CHECK(femu_ps_policy_next_revision(0xffffffffffffULL) == 0U && femu_ps_policy_next_revision(UINT64_MAX) == 0U);

  static const char kStd[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  static const char kUrl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  for (uint32_t v = 0U; v < 64U; v++) {
    CHECK(femu_ps_base64_char(v, false) == (uint8_t)kStd[v]);
    CHECK(femu_ps_base64_char(v, true) == (uint8_t)kUrl[v]);
    CHECK(femu_ps_pb_base64url_value((uint8_t)kUrl[v]) == v);
  }
  size_t alphabet = 0U;
  for (uint32_t c = 0U; c < 256U; c++) {
    if (femu_ps_pb_base64url_value((uint8_t)c) != 255U) alphabet++;
  }
  CHECK(alphabet == 64U);
  CHECK(femu_ps_pb_base64url_value('+') == 255U && femu_ps_pb_base64url_value('/') == 255U);
  CHECK(femu_ps_pb_base64url_value('=') == 255U && femu_ps_pb_base64url_value('@') == 255U);
  CHECK(femu_ps_pb_base64url_value('[') == 255U && femu_ps_pb_base64url_value('`') == 255U);
  CHECK(femu_ps_pb_base64url_value('{') == 255U && femu_ps_pb_base64url_value(':') == 255U);

  CHECK(femu_ps_pb_stream_lease_seconds(0) == 0U && femu_ps_pb_stream_lease_seconds(-1) == 0U);
  CHECK(femu_ps_pb_stream_lease_seconds(INT32_MIN) == 0U);
  CHECK(femu_ps_pb_stream_lease_seconds(1) == 10U && femu_ps_pb_stream_lease_seconds(9) == 10U);
  CHECK(femu_ps_pb_stream_lease_seconds(10) == 10U && femu_ps_pb_stream_lease_seconds(11) == 11U);
  CHECK(femu_ps_pb_stream_lease_seconds(599) == 599U && femu_ps_pb_stream_lease_seconds(600) == 600U);
  CHECK(femu_ps_pb_stream_lease_seconds(601) == 600U && femu_ps_pb_stream_lease_seconds(INT32_MAX) == 600U);

  CHECK(femu_ps_pb_ack_deadline_admitted(0) && femu_ps_pb_ack_deadline_admitted(600));
  CHECK(!femu_ps_pb_ack_deadline_admitted(-1) && !femu_ps_pb_ack_deadline_admitted(601));
}

/* --- Lean corpora --- */

static size_t ps3_corpus_name(char *out, size_t cap, unsigned index) {
  int n = snprintf(out, cap, "projects/p/subscriptions/sub-%04u", index);
  CHECK(n > 0 && (size_t)n < cap);
  return (size_t)n;
}

static FEMU_TEST_NOINLINE void test_ps_3_pagination_lean_corpus(void) {
  FILE *fp = ps1_open_corpus("test/data/pubsub/lean-pubsub-pagination.corpus", 252U);
  enum { kMaxNames = 1001 };
  static char storage[kMaxNames][40];
  static femu_slice_t names[kMaxNames];
  for (unsigned i = 0U; i < kMaxNames; i++) {
    size_t n = ps3_corpus_name(storage[i], sizeof(storage[i]), i);
    names[i] = femu_slice_from_bytes((const uint8_t *)storage[i], n);
  }
  char *line = NULL;
  size_t cap = 0U;
  size_t rows = 0U;
  size_t pages = 0U;
  size_t size_errors = 0U;
  size_t cursor_errors = 0U;
  while (getline(&line, &cap, fp) > 0) {
    line[strcspn(line, "\n")] = '\0';
    char *f[10];
    CHECK(ps1_fields(line, f, 10U) == 9U);
    bool strict = strcmp(f[0], "strict") == 0;
    CHECK(strict || strcmp(f[0], "emulator") == 0);
    char token[64];
    token[0] = '\0';
    if (strcmp(f[2], "known") == 0 || strcmp(f[2], "last") == 0) {
      unsigned index = strcmp(f[2], "known") == 0 ? 0U : 2U;
      if (strict) {
        femu_ps_page_token(names[index].ptr, names[index].len, token);
      } else {
        memcpy(token, storage[index], names[index].len + 1U);
      }
    } else if (strcmp(f[2], "between") == 0) {
      snprintf(token, sizeof(token), "%s-extra", storage[0]);
    } else if (strcmp(f[2], "past") == 0) {
      snprintf(token, sizeof(token), "zz-past");
    } else if (strcmp(f[2], "garbage") == 0) {
      snprintf(token, sizeof(token), "!opaque?");
    } else {
      CHECK(strcmp(f[2], "initial") == 0);
    }
    size_t count = (size_t)strtoul(f[3], NULL, 10);
    CHECK(count <= kMaxNames);
    int32_t page_size = (int32_t)strtol(f[4], NULL, 10);
    femu_ps_page_t page;
    femu_ps_error_t err;
    femu_ps_error_init(&err);
    bool ok = femu_ps_paginate(names, count, page_size, ps2_s(token), strict, NULL, &page, &err);
    char expected[160];
    if (strcmp(f[5], "size") == 0) {
      snprintf(expected, sizeof(expected),
               "The value for page_size is out of bounds. You passed %d in the request, but the value must be "
               "between 0 and 1000.",
               (int)page_size);
      CHECK(!ok && ps3_err_is(&err, FEMU_PS_INVALID_ARGUMENT, expected));
      size_errors++;
    } else if (strcmp(f[5], "cursor") == 0) {
      snprintf(expected, sizeof(expected), "Invalid page token given (token=%s).", token);
      CHECK(!ok && ps3_err_is(&err, FEMU_PS_INVALID_ARGUMENT, expected));
      cursor_errors++;
    } else {
      CHECK(strcmp(f[5], "page") == 0);
      CHECK(ok);
      CHECK(page.count == (size_t)strtoul(f[7], NULL, 10));
      /* The corpus gives the first index only for a page that has resources. */
      if (page.count > 0U) CHECK(page.first == (size_t)strtoul(f[6], NULL, 10));
      if (strcmp(f[8], "-") == 0) {
        CHECK(page.next_page_token.len == 0U);
      } else {
        unsigned index = (unsigned)strtoul(f[8], NULL, 10);
        CHECK(index < kMaxNames);
        if (strict) {
          femu_ps_page_token(names[index].ptr, names[index].len, expected);
        } else {
          memcpy(expected, storage[index], names[index].len + 1U);
        }
        CHECK(ps2_slice_is(page.next_page_token, expected));
      }
      pages++;
    }
    femu_ps_error_reset(&err);
    rows++;
  }
  free(line);
  fclose(fp);
  CHECK(rows == 252U);
  CHECK(pages > 0U && size_errors > 0U && cursor_errors > 0U);
  CHECK(pages + size_errors + cursor_errors == rows);
}

static void ps3_check_issue(bool ok, const femu_ps_error_t *err, const char *expected) {
  static const struct {
    const char *issue;
    const char *prefix;
  } kIssues[] = {
      {"coreAck", "ackDeadlineSeconds must be "},
      {"productionAck", "Invalid ack deadline given "},
      {"retention", "The value for message retention duration is out of bounds."},
      {"deadLow", "The value for max_delivery_attempts is too small."},
      {"deadHigh", "The value for max_delivery_attempts is too large."},
      {"retryMin", "The value for minimum_backoff is out of bounds."},
      {"retryMax", "The value for maximum_backoff is out of bounds."},
      {"retryOrder", "The specified maximum_backoff "},
      {"labels", "You have passed an invalid argument to the service (argument=Invalid labels:"},
      {"expiryMinimum", "The value for expiration duration is too small."},
      {"retentionAfterExpiry", "The subscription's message retention duration "},
  };
  if (strcmp(expected, "ok") == 0) {
    if (!ok) fprintf(stderr, "ps3: unexpected [%s]\n", femu_ps_error_message(err));
    CHECK(ok);
    return;
  }
  CHECK(!ok);
  for (size_t i = 0U; i < sizeof(kIssues) / sizeof(kIssues[0]); i++) {
    if (strcmp(kIssues[i].issue, expected) == 0) {
      CHECK(ps3_err_starts(err, FEMU_PS_INVALID_ARGUMENT, kIssues[i].prefix));
      return;
    }
  }
  CHECK(false);
}

static bool ps3_optional_nanos(const char *field, femu_ps_duration_t *out) {
  if (strcmp(field, "-") == 0) return false;
  *out = ps3_nanos(strtoll(field, NULL, 10));
  return true;
}

static FEMU_TEST_NOINLINE void test_ps_3_subscription_lean_corpus(void) {
  FILE *fp = ps1_open_corpus("test/data/pubsub/lean-pubsub-subscription.corpus", 2478U);
  char *line = NULL;
  size_t cap = 0U;
  size_t core = 0U;
  size_t production = 0U;
  size_t refused = 0U;
  femu_ps_attr_t invalid_label = {ps2_s("A"), ps2_s("value")};
  while (getline(&line, &cap, fp) > 0) {
    line[strcspn(line, "\n")] = '\0';
    char *f[12];
    size_t nf = ps1_fields(line, f, 12U);
    femu_ps_error_t err;
    femu_ps_error_init(&err);
    femu_ps_subscription_config_t c = ps3_config("projects/p/subscriptions/sub", "projects/p/topics/topic");
    const char *expected = NULL;
    bool ok = false;
    if (nf == 11U && strcmp(f[0], "core") == 0) {
      c.ack_deadline_seconds = (uint32_t)strtoul(f[5], NULL, 10);
      c.has_message_retention = ps3_optional_nanos(f[6], &c.message_retention);
      if (strcmp(f[7], "-") != 0) {
        c.has_dead_letter_policy = true;
        c.dead_letter_topic = ps2_s("projects/p/topics/dead");
        c.max_delivery_attempts = (uint32_t)strtoul(f[7], NULL, 10);
      }
      if (ps3_optional_nanos(f[8], &c.retry_minimum_backoff)) {
        c.has_retry_policy = true;
        CHECK(ps3_optional_nanos(f[9], &c.retry_maximum_backoff));
      }
      expected = f[10];
      ok = femu_ps_subscription_config_validate(&c, &err);
      core++;
    } else {
      CHECK(nf == 10U && strcmp(f[0], "production") == 0);
      if (strcmp(f[4], "invalid") == 0) {
        c.labels = &invalid_label;
        c.label_count = 1U;
      }
      c.ack_deadline_seconds = (uint32_t)strtoul(f[5], NULL, 10);
      c.has_message_retention = ps3_optional_nanos(f[6], &c.message_retention);
      if (strcmp(f[7], "never") == 0) {
        c.has_expiration_policy = true;
      } else if (strcmp(f[7], "default") != 0) {
        c.has_expiration_policy = true;
        c.has_expiration_ttl = ps3_optional_nanos(f[7], &c.expiration_ttl);
        CHECK(c.has_expiration_ttl);
      }
      femu_ps_duration_t resolved = femu_ps_subscription_resolved_retention(&c);
      femu_ps_duration_t want = ps3_nanos(strtoll(f[9], NULL, 10));
      CHECK(resolved.seconds == want.seconds && resolved.nanos == want.nanos);
      expected = f[8];
      ok = femu_ps_subscription_config_validate_production(&c, &err);
      production++;
    }
    ps3_check_issue(ok, &err, expected);
    if (!ok) refused++;
    femu_ps_error_reset(&err);
  }
  free(line);
  fclose(fp);
  CHECK(core == 1890U && production == 588U);
  CHECK(refused > 0U && refused < core + production);
}

/* --- Tokens and etags --- */

static FEMU_TEST_NOINLINE void test_ps_3_tokens(void) {
  char token[FEMU_PS_PAGE_TOKEN_LEN + 1U];
  femu_ps_page_token((const uint8_t *)"", 0U, token);
  CHECK(strcmp(token, "y_Kc5IQiIyWEIiMly_Kc5J43eQ") == 0);
  const char *name = "projects/p/subscriptions/sub-0000";
  femu_ps_page_token((const uint8_t *)name, strlen(name), token);
  CHECK(strcmp(token, "cJnC12agfCP3p2wfk55wLFwmmA") == 0);
  name = "projects/p/topics/t1";
  femu_ps_page_token((const uint8_t *)name, strlen(name), token);
  CHECK(strcmp(token, "OhkQOHre_23E51zBZv6PePSD0Q") == 0);
  CHECK(strlen(token) == FEMU_PS_PAGE_TOKEN_LEN);

  char etag[FEMU_PS_ETAG_MAX_LEN + 1U];
  femu_ps_policy_etag(1U, 0U, false, etag);
  CHECK(strcmp(etag, "AAAB") == 0);
  femu_ps_policy_etag(2U, 99U, false, etag);
  CHECK(strcmp(etag, "AAAC") == 0);
  femu_ps_policy_etag(0xffffffU, 0U, false, etag);
  CHECK(strcmp(etag, "////") == 0);
  femu_ps_policy_etag(1U, 1U, true, etag);
  CHECK(strcmp(etag, "AAABAAAAAAAB") == 0);
  femu_ps_policy_etag(3U, 2U, true, etag);
  CHECK(strcmp(etag, "AAADAAAAAAAC") == 0);
  femu_ps_policy_etag(0xfbf0ffU, 0xffffffffffffULL, true, etag);
  CHECK(strcmp(etag, "+/D/////////") == 0);

  /* One and two trailing bytes give two and three characters, without padding. */
  char out[16];
  CHECK(femu_ps_base64_nopad((const uint8_t *)"", 0U, false, out) == 0U && out[0] == '\0');
  CHECK(femu_ps_base64_nopad((const uint8_t *)"f", 1U, false, out) == 2U && strcmp(out, "Zg") == 0);
  CHECK(femu_ps_base64_nopad((const uint8_t *)"fo", 2U, false, out) == 3U && strcmp(out, "Zm8") == 0);
  CHECK(femu_ps_base64_nopad((const uint8_t *)"foo", 3U, false, out) == 4U && strcmp(out, "Zm9v") == 0);
  CHECK(femu_ps_base64_nopad((const uint8_t *)"foob", 4U, false, out) == 6U && strcmp(out, "Zm9vYg") == 0);
  CHECK(femu_ps_base64_nopad((const uint8_t *)"\xfb\xff\xbf", 3U, true, out) == 4U && strcmp(out, "-_-_") == 0);
  CHECK(femu_ps_base64_nopad((const uint8_t *)"\xfb\xff\xbf", 3U, false, out) == 4U && strcmp(out, "+/+/") == 0);
}

/* --- Durations --- */

static FEMU_TEST_NOINLINE void test_ps_3_durations(void) {
  CHECK(ps3_human_is(ps3_secs(0), "0s"));
  CHECK(ps3_human_is(ps3_secs(1), "1s"));
  CHECK(ps3_human_is(ps3_secs(59), "59s"));
  CHECK(ps3_human_is(ps3_secs(60), "1m"));
  CHECK(ps3_human_is(ps3_secs(61), "1m1s"));
  CHECK(ps3_human_is(ps3_secs(3599), "59m59s"));
  CHECK(ps3_human_is(ps3_secs(3600), "1h"));
  CHECK(ps3_human_is(ps3_secs(3601), "1h1s"));
  CHECK(ps3_human_is(ps3_secs(3660), "1h1m"));
  CHECK(ps3_human_is(ps3_secs(3723), "1h2m3s"));
  CHECK(ps3_human_is(ps3_secs(2678400), "744h"));
  CHECK(ps3_human_is(ps3_nanos(500000000), "0.5s"));
  CHECK(ps3_human_is(ps3_nanos(1), "0.000000001s"));
  CHECK(ps3_human_is(ps3_nanos(999999999), "0.999999999s"));
  CHECK(ps3_human_is(ps3_nanos(1100000000), "1.1s"));
  CHECK(ps3_human_is(ps3_nanos(60000000010LL), "1m0.00000001s"));
  CHECK(ps3_human_is(ps3_nanos(3600500000000LL), "1h0.5s"));
  CHECK(ps3_human_is(ps3_nanos(3723004000000LL), "1h2m3.004s"));
  CHECK(ps3_human_is(ps3_secs(-1), "-1s"));
  CHECK(ps3_human_is(ps3_secs(-60), "-1m"));
  CHECK(ps3_human_is(ps3_secs(-3600), "-1h"));
  CHECK(ps3_human_is(ps3_nanos(-1), "-0.000000001s"));
  CHECK(ps3_human_is(ps3_nanos(-1500000000), "-1.5s"));
  CHECK(ps3_human_is(ps3_nanos(-61500000000LL), "-1m1.5s"));
  CHECK(ps3_human_is(ps3_secs(INT64_MAX), "2562047788015215h30m7s"));
  CHECK(ps3_human_is(ps3_secs(INT64_MIN), "-2562047788015215h30m8s"));

  PS3_OK(femu_ps_validate_retention(ps3_secs(600), &err));
  PS3_OK(femu_ps_validate_retention(ps3_secs(2678400), &err));
  PS3_FAILS(femu_ps_validate_retention(ps3_nanos(599999999999LL), &err), FEMU_PS_INVALID_ARGUMENT,
            "The value for message retention duration is out of bounds. You passed 9m59.999999999s in the request, "
            "but the value must be between 10m and 744h.");
  PS3_FAILS(femu_ps_validate_retention(ps3_nanos(2678400000000001LL), &err), FEMU_PS_INVALID_ARGUMENT,
            "The value for message retention duration is out of bounds. You passed 744h0.000000001s in the request, "
            "but the value must be between 10m and 744h.");

  /* Each configuration diagnostic in full. */
  femu_ps_subscription_config_t c = ps3_config(PS3_S, PS3_T);
  PS3_OK(femu_ps_subscription_config_validate(&c, &err));
  c.ack_deadline_seconds = 0U;
  PS3_FAILS(femu_ps_subscription_config_validate(&c, &err), FEMU_PS_INVALID_ARGUMENT,
            "ackDeadlineSeconds must be 1..=600");
  c.ack_deadline_seconds = 601U;
  PS3_FAILS(femu_ps_subscription_config_validate(&c, &err), FEMU_PS_INVALID_ARGUMENT,
            "ackDeadlineSeconds must be 1..=600");
  c.ack_deadline_seconds = 1U;
  PS3_OK(femu_ps_subscription_config_validate(&c, &err));
  c.ack_deadline_seconds = 600U;
  PS3_OK(femu_ps_subscription_config_validate(&c, &err));
  c.has_dead_letter_policy = true;
  c.dead_letter_topic = ps2_s("projects/p/topics/dead");
  c.max_delivery_attempts = 4U;
  PS3_FAILS(femu_ps_subscription_config_validate(&c, &err), FEMU_PS_INVALID_ARGUMENT,
            "The value for max_delivery_attempts is too small. You passed 4 in the request, but the minimum value "
            "is 5.");
  c.max_delivery_attempts = 101U;
  PS3_FAILS(femu_ps_subscription_config_validate(&c, &err), FEMU_PS_INVALID_ARGUMENT,
            "The value for max_delivery_attempts is too large. You passed 101 in the request, but the maximum value "
            "is 100.");
  c.max_delivery_attempts = 5U;
  PS3_OK(femu_ps_subscription_config_validate(&c, &err));
  c.max_delivery_attempts = 100U;
  PS3_OK(femu_ps_subscription_config_validate(&c, &err));
  c.has_retry_policy = true;
  c.retry_minimum_backoff = ps3_secs(-1);
  c.retry_maximum_backoff = ps3_secs(601);
  PS3_FAILS(femu_ps_subscription_config_validate(&c, &err), FEMU_PS_INVALID_ARGUMENT,
            "The value for minimum_backoff is out of bounds. You passed -1s in the request, but the value must be "
            "between 0 and 10m.");
  c.retry_minimum_backoff = ps3_secs(0);
  PS3_FAILS(femu_ps_subscription_config_validate(&c, &err), FEMU_PS_INVALID_ARGUMENT,
            "The value for maximum_backoff is out of bounds. You passed 10m1s in the request, but the value must be "
            "between 0 and 10m.");
  c.retry_minimum_backoff = ps3_secs(20);
  c.retry_maximum_backoff = ps3_secs(10);
  PS3_FAILS(femu_ps_subscription_config_validate(&c, &err), FEMU_PS_INVALID_ARGUMENT,
            "The specified maximum_backoff 10s cannot be smaller than minimum_backoff 20s.");
  c.retry_maximum_backoff = ps3_secs(20);
  PS3_OK(femu_ps_subscription_config_validate(&c, &err));
  /* A policy that is switched off is not looked at. */
  c.retry_minimum_backoff = ps3_secs(700);
  c.has_retry_policy = false;
  c.max_delivery_attempts = 0U;
  c.has_dead_letter_policy = false;
  c.message_retention = ps3_secs(1);
  PS3_OK(femu_ps_subscription_config_validate(&c, &err));

  c = ps3_config(PS3_S, PS3_T);
  c.ack_deadline_seconds = 9U;
  PS3_FAILS(femu_ps_subscription_config_validate_production(&c, &err), FEMU_PS_INVALID_ARGUMENT,
            "Invalid ack deadline given (ack_deadline=9). The ack deadline must be between 10 and 600 seconds.");
  c.ack_deadline_seconds = 601U;
  PS3_FAILS(femu_ps_subscription_config_validate_production(&c, &err), FEMU_PS_INVALID_ARGUMENT,
            "Invalid ack deadline given (ack_deadline=601). The ack deadline must be between 10 and 600 seconds.");
  c.ack_deadline_seconds = 600U;
  PS3_OK(femu_ps_subscription_config_validate_production(&c, &err));
  c.ack_deadline_seconds = 10U;
  c.has_expiration_policy = true;
  c.has_expiration_ttl = true;
  c.expiration_ttl = ps3_nanos(86399999999999LL);
  PS3_FAILS(femu_ps_subscription_config_validate_production(&c, &err), FEMU_PS_INVALID_ARGUMENT,
            "The value for expiration duration is too small. You passed 23h59m59.999999999s in the request, but the "
            "minimum value is 24h.");
  c.expiration_ttl = ps3_secs(86400);
  PS3_FAILS(femu_ps_subscription_config_validate_production(&c, &err), FEMU_PS_INVALID_ARGUMENT,
            "The subscription's message retention duration (604800 seconds) cannot be greater than the TTL in the "
            "subscription's expiration policy (86400 seconds), since messages cannot be retained past subscription "
            "expiration.");
  c.has_message_retention = true;
  c.message_retention = ps3_secs(86400);
  PS3_OK(femu_ps_subscription_config_validate_production(&c, &err));
  c.message_retention = ps3_nanos(86400000000001LL);
  PS3_FAILS_LIKE(femu_ps_subscription_config_validate_production(&c, &err), FEMU_PS_INVALID_ARGUMENT,
                 "The subscription's message retention duration (86400 seconds) cannot be greater than the TTL in the "
                 "subscription's expiration policy (86400 seconds)");
  /* Without a TTL the subscription never expires, so any retention fits. */
  c.has_expiration_ttl = false;
  c.message_retention = ps3_secs(99999999);
  PS3_OK(femu_ps_subscription_config_validate_production(&c, &err));
  /* No policy at all means 31 days. */
  c.has_expiration_policy = false;
  c.message_retention = ps3_secs(2678400);
  PS3_OK(femu_ps_subscription_config_validate_production(&c, &err));
  c.message_retention = ps3_secs(2678401);
  PS3_FAILS_LIKE(femu_ps_subscription_config_validate_production(&c, &err), FEMU_PS_INVALID_ARGUMENT,
                 "The subscription's message retention duration (2678401 seconds) cannot be greater than the TTL in "
                 "the subscription's expiration policy (2678400 seconds)");

  /* Labels are judged in key order whatever order they arrive in: "A" is refused before "B". */
  femu_ps_attr_t labels[3] = {{ps2_s("zeta"), ps2_s("ok")}, {ps2_s("B"), ps2_s("x")}, {ps2_s("A"), ps2_s("x")}};
  c = ps3_config(PS3_S, PS3_T);
  c.labels = labels;
  c.label_count = 3U;
  femu_ps_error_t first;
  femu_ps_error_init(&first);
  CHECK(!femu_ps_subscription_config_validate_production(&c, &first));
  femu_ps_attr_t only_a = {ps2_s("A"), ps2_s("x")};
  femu_ps_error_t alone;
  femu_ps_error_init(&alone);
  CHECK(!femu_ps_label_validate(only_a.key, only_a.value, &alone));
  CHECK(first.message_len == alone.message_len && memcmp(first.message, alone.message, alone.message_len) == 0);
  femu_ps_error_reset(&first);
  femu_ps_error_reset(&alone);
  labels[1].key = ps2_s("beta");
  labels[2].key = ps2_s("alpha");
  PS3_OK(femu_ps_subscription_config_validate_production(&c, &err));
  /* Sorted input with the bad key last, and a repeated key. */
  labels[0].key = ps2_s("alpha");
  labels[1].key = ps2_s("beta");
  labels[2].key = ps2_s("Z");
  PS3_FAILS_LIKE(femu_ps_subscription_config_validate_production(&c, &err), FEMU_PS_INVALID_ARGUMENT,
                 "You have passed an invalid argument to the service (argument=Invalid labels:");
  labels[2].key = ps2_s("alpha");
  PS3_OK(femu_ps_subscription_config_validate_production(&c, &err));
}

/* --- Pagination --- */

static FEMU_TEST_NOINLINE void test_ps_3_paginate(void) {
  femu_slice_t names[4] = {ps2_s("a"), ps2_s("b"), ps2_s("c"), ps2_s("d")};
  femu_ps_page_t page;
  char tok_a[FEMU_PS_PAGE_TOKEN_LEN + 1U];
  char tok_b[FEMU_PS_PAGE_TOKEN_LEN + 1U];
  char tok_d[FEMU_PS_PAGE_TOKEN_LEN + 1U];
  femu_ps_page_token((const uint8_t *)"a", 1U, tok_a);
  femu_ps_page_token((const uint8_t *)"b", 1U, tok_b);
  femu_ps_page_token((const uint8_t *)"d", 1U, tok_d);

  /* Strict: the token names the last resource of the page. */
  PS3_OK(femu_ps_paginate(names, 4U, 2, ps2_s(""), true, NULL, &page, &err));
  CHECK(page.first == 0U && page.count == 2U && ps2_slice_is(page.next_page_token, tok_b));
  CHECK(page.next_page_token.ptr == (const uint8_t *)page.token);
  PS3_OK(femu_ps_paginate(names, 4U, 2, ps2_s(tok_b), true, NULL, &page, &err));
  CHECK(page.first == 2U && page.count == 2U && page.next_page_token.len == 0U && page.token[0] == '\0');
  PS3_OK(femu_ps_paginate(names, 4U, 0, ps2_s(""), true, NULL, &page, &err));
  CHECK(page.first == 0U && page.count == 4U && page.next_page_token.len == 0U);
  PS3_OK(femu_ps_paginate(names, 4U, 1000, ps2_s(tok_a), true, NULL, &page, &err));
  CHECK(page.first == 1U && page.count == 3U);
  PS3_OK(femu_ps_paginate(names, 4U, 1, ps2_s(tok_d), true, NULL, &page, &err));
  CHECK(page.first == 4U && page.count == 0U && page.next_page_token.len == 0U);
  PS3_OK(femu_ps_paginate(names, 0U, 1, ps2_s(""), true, NULL, &page, &err));
  CHECK(page.first == 0U && page.count == 0U && page.next_page_token.len == 0U);
  PS3_FAILS(femu_ps_paginate(names, 4U, 1001, ps2_s(""), true, NULL, &page, &err), FEMU_PS_INVALID_ARGUMENT,
            "The value for page_size is out of bounds. You passed 1001 in the request, but the value must be "
            "between 0 and 1000.");
  CHECK(page.count == 0U && page.first == 0U && page.next_page_token.len == 0U);
  PS3_FAILS(femu_ps_paginate(names, 4U, -2147483647 - 1, ps2_s(""), true, NULL, &page, &err),
            FEMU_PS_INVALID_ARGUMENT,
            "The value for page_size is out of bounds. You passed -2147483648 in the request, but the value must "
            "be between 0 and 1000.");
  /* The size is judged before the token. */
  PS3_FAILS_LIKE(femu_ps_paginate(names, 4U, -1, ps2_s("bogus"), true, NULL, &page, &err), FEMU_PS_INVALID_ARGUMENT,
                 "The value for page_size is out of bounds.");
  /* A name is not a strict token, nor is a token with one character changed or cut. */
  PS3_FAILS(femu_ps_paginate(names, 4U, 1, ps2_s("a"), true, NULL, &page, &err), FEMU_PS_INVALID_ARGUMENT,
            "Invalid page token given (token=a).");
  char near[FEMU_PS_PAGE_TOKEN_LEN + 2U];
  memcpy(near, tok_a, sizeof(tok_a));
  near[FEMU_PS_PAGE_TOKEN_LEN - 1U] = near[FEMU_PS_PAGE_TOKEN_LEN - 1U] == 'A' ? 'B' : 'A';
  PS3_FAILS_LIKE(femu_ps_paginate(names, 4U, 1, ps2_s(near), true, NULL, &page, &err), FEMU_PS_INVALID_ARGUMENT,
                 "Invalid page token given (token=");
  memcpy(near, tok_a, sizeof(tok_a));
  near[FEMU_PS_PAGE_TOKEN_LEN - 1U] = '\0';
  PS3_FAILS_LIKE(femu_ps_paginate(names, 4U, 1, ps2_s(near), true, NULL, &page, &err), FEMU_PS_INVALID_ARGUMENT,
                 "Invalid page token given (token=");
  memcpy(near, tok_a, FEMU_PS_PAGE_TOKEN_LEN);
  near[FEMU_PS_PAGE_TOKEN_LEN] = 'A';
  PS3_FAILS_LIKE(femu_ps_paginate(names, 4U, 1, femu_slice_from_bytes((const uint8_t *)near, sizeof(near)), true,
                                  NULL, &page, &err),
                 FEMU_PS_INVALID_ARGUMENT, "Invalid page token given (token=");

  /* A remembered boundary resumes after it when no live name carries the token; a live name wins. */
  char tok_bb[FEMU_PS_PAGE_TOKEN_LEN + 1U];
  femu_ps_page_token((const uint8_t *)"bb", 2U, tok_bb);
  femu_slice_t boundary = ps2_s("bb");
  PS3_OK(femu_ps_paginate(names, 4U, 1, ps2_s(tok_bb), true, &boundary, &page, &err));
  CHECK(page.first == 2U && page.count == 1U);
  boundary = ps2_s("b");
  PS3_OK(femu_ps_paginate(names, 4U, 1, ps2_s(tok_bb), true, &boundary, &page, &err));
  CHECK(page.first == 2U);
  boundary = ps2_s("zz");
  PS3_OK(femu_ps_paginate(names, 4U, 1, ps2_s(tok_bb), true, &boundary, &page, &err));
  CHECK(page.first == 4U && page.count == 0U);
  boundary = ps2_s("");
  PS3_OK(femu_ps_paginate(names, 4U, 1, ps2_s(tok_bb), true, &boundary, &page, &err));
  CHECK(page.first == 0U && page.count == 1U);
  boundary = ps2_s("zz");
  PS3_OK(femu_ps_paginate(names, 4U, 1, ps2_s(tok_a), true, &boundary, &page, &err));
  CHECK(page.first == 1U);

  /* Emulator: the token is the first name of the next page; any string resumes at the first name not below it. */
  PS3_OK(femu_ps_paginate(names, 4U, 2, ps2_s(""), false, NULL, &page, &err));
  CHECK(page.first == 0U && page.count == 2U && ps2_slice_is(page.next_page_token, "c"));
  CHECK(page.next_page_token.ptr == names[2].ptr);
  PS3_OK(femu_ps_paginate(names, 4U, 2, ps2_s("c"), false, NULL, &page, &err));
  CHECK(page.first == 2U && page.count == 2U && page.next_page_token.len == 0U);
  PS3_OK(femu_ps_paginate(names, 4U, 1, ps2_s("bb"), false, NULL, &page, &err));
  CHECK(page.first == 2U && page.count == 1U && ps2_slice_is(page.next_page_token, "d"));
  PS3_OK(femu_ps_paginate(names, 4U, 1, ps2_s("zz"), false, NULL, &page, &err));
  CHECK(page.first == 4U && page.count == 0U);
  PS3_OK(femu_ps_paginate(names, 4U, 1, ps2_s("\x01"), false, NULL, &page, &err));
  CHECK(page.first == 0U);
  PS3_OK(femu_ps_paginate(names, 4U, 0, ps2_s(""), false, NULL, &page, &err));
  CHECK(page.count == 4U);
  PS3_OK(femu_ps_paginate(names, 4U, -7, ps2_s(""), false, NULL, &page, &err));
  CHECK(page.count == 4U);
  PS3_OK(femu_ps_paginate(names, 4U, 5000, ps2_s(""), false, NULL, &page, &err));
  CHECK(page.count == 4U);
  /* The emulator ignores a boundary. */
  boundary = ps2_s("c");
  PS3_OK(femu_ps_paginate(names, 4U, 1, ps2_s(tok_bb), false, &boundary, &page, &err));
  CHECK(page.first == 4U || page.first < 4U);
  PS3_OK(femu_ps_paginate(names, 4U, 1, ps2_s("a"), false, &boundary, &page, &err));
  CHECK(page.first == 0U);
}

static FEMU_TEST_NOINLINE void test_ps_3_issued_cursors(void) {
  femu_ps_registry_t *reg = femu_ps_registry_new();
  CHECK(reg != NULL);
  femu_slice_t ctx = ps2_s("projects/p/topics");
  femu_slice_t other_ctx = ps2_s("projects/p/subscriptions");
  femu_slice_t names[4] = {ps2_s("a"), ps2_s("b"), ps2_s("c"), ps2_s("d")};
  femu_ps_page_t page;
  PS3_OK(femu_ps_registry_paginate(reg, ctx, names, 4U, 2, ps2_s(""), true, &page, &err));
  char cursor[FEMU_PS_PAGE_TOKEN_LEN + 1U];
  memcpy(cursor, page.token, sizeof(cursor));
  CHECK(ps2_slice_is(page.next_page_token, cursor));

  /* "b" is deleted between the pages: the cursor still resumes after where "b" was. */
  femu_slice_t without_b[3] = {ps2_s("a"), ps2_s("c"), ps2_s("d")};
  PS3_OK(femu_ps_registry_paginate(reg, ctx, without_b, 3U, 2, ps2_s(cursor), true, &page, &err));
  CHECK(page.first == 1U && page.count == 2U && page.next_page_token.len == 0U);
  /* Without the registry's memory the same cursor is unknown. */
  PS3_FAILS_LIKE(femu_ps_paginate(without_b, 3U, 2, ps2_s(cursor), true, NULL, &page, &err), FEMU_PS_INVALID_ARGUMENT,
                 "Invalid page token given (token=");
  /* The cursor belongs to its list: another context does not know it. */
  PS3_FAILS_LIKE(femu_ps_registry_paginate(reg, other_ctx, without_b, 3U, 2, ps2_s(cursor), true, &page, &err),
                 FEMU_PS_INVALID_ARGUMENT, "Invalid page token given (token=");
  /* A name inserted after the boundary is seen; everything deleted gives an empty last page. */
  femu_slice_t with_bb[4] = {ps2_s("a"), ps2_s("bb"), ps2_s("c"), ps2_s("d")};
  PS3_OK(femu_ps_registry_paginate(reg, ctx, with_bb, 4U, 0, ps2_s(cursor), true, &page, &err));
  CHECK(page.first == 1U && page.count == 3U);
  PS3_OK(femu_ps_registry_paginate(reg, ctx, names, 0U, 0, ps2_s(cursor), true, &page, &err));
  CHECK(page.first == 0U && page.count == 0U);
  /* The emulator records nothing: its tokens are names. */
  femu_ps_registry_t *emu = femu_ps_registry_new();
  CHECK(emu != NULL);
  PS3_OK(femu_ps_registry_paginate(emu, ctx, names, 4U, 2, ps2_s(""), false, &page, &err));
  CHECK(ps2_slice_is(page.next_page_token, "c"));
  PS3_FAILS_LIKE(femu_ps_registry_paginate(emu, ctx, without_b, 3U, 2, ps2_s(cursor), true, &page, &err),
                 FEMU_PS_INVALID_ARGUMENT, "Invalid page token given (token=");
  femu_ps_registry_free(emu);
  /* A full last page issues no cursor and records nothing. */
  femu_ps_registry_debug_fail_at(0U);
  PS3_OK(femu_ps_registry_paginate(reg, other_ctx, names, 4U, 4, ps2_s(""), true, &page, &err));
  CHECK(femu_ps_registry_debug_allocs() == 0U && page.next_page_token.len == 0U);
  /* Issuing the same cursor for the same boundary again allocates nothing. */
  PS3_OK(femu_ps_registry_paginate(reg, ctx, names, 4U, 2, ps2_s(""), true, &page, &err));
  CHECK(femu_ps_registry_debug_allocs() == 0U);
  /* Several cursors in one context are told apart. */
  PS3_OK(femu_ps_registry_paginate(reg, ctx, names, 4U, 1, ps2_s(""), true, &page, &err));
  char cursor_a[FEMU_PS_PAGE_TOKEN_LEN + 1U];
  memcpy(cursor_a, page.token, sizeof(cursor_a));
  PS3_OK(femu_ps_registry_paginate(reg, ctx, names, 4U, 3, ps2_s(""), true, &page, &err));
  char cursor_c[FEMU_PS_PAGE_TOKEN_LEN + 1U];
  memcpy(cursor_c, page.token, sizeof(cursor_c));
  femu_slice_t only_d[1] = {ps2_s("d")};
  PS3_OK(femu_ps_registry_paginate(reg, ctx, only_d, 1U, 0, ps2_s(cursor_a), true, &page, &err));
  CHECK(page.first == 0U && page.count == 1U);
  PS3_OK(femu_ps_registry_paginate(reg, ctx, only_d, 1U, 0, ps2_s(cursor), true, &page, &err));
  CHECK(page.first == 0U && page.count == 1U);
  PS3_OK(femu_ps_registry_paginate(reg, ctx, only_d, 1U, 0, ps2_s(cursor_c), true, &page, &err));
  CHECK(page.first == 0U && page.count == 1U);
  femu_slice_t only_b[1] = {ps2_s("bz")};
  PS3_OK(femu_ps_registry_paginate(reg, ctx, only_b, 1U, 0, ps2_s(cursor_c), true, &page, &err));
  CHECK(page.first == 1U && page.count == 0U);
  PS3_OK(femu_ps_registry_paginate(reg, ctx, only_b, 1U, 0, ps2_s(cursor_a), true, &page, &err));
  CHECK(page.first == 0U && page.count == 1U);

  /* `clear` forgets the cursors. */
  femu_ps_registry_clear(reg);
  PS3_FAILS_LIKE(femu_ps_registry_paginate(reg, ctx, without_b, 3U, 2, ps2_s(cursor), true, &page, &err),
                 FEMU_PS_INVALID_ARGUMENT, "Invalid page token given (token=");

  /* `clear_project` forgets the cursors of that project only. */
  femu_slice_t q_ctx = ps2_s("projects/q/topics");
  femu_slice_t pp_ctx = ps2_s("projects/pp/topics");
  PS3_OK(femu_ps_registry_paginate(reg, ctx, names, 4U, 2, ps2_s(""), true, &page, &err));
  PS3_OK(femu_ps_registry_paginate(reg, q_ctx, names, 4U, 2, ps2_s(""), true, &page, &err));
  PS3_OK(femu_ps_registry_paginate(reg, pp_ctx, names, 4U, 2, ps2_s(""), true, &page, &err));
  femu_ps_registry_clear_project(reg, ps2_s("p"));
  PS3_FAILS_LIKE(femu_ps_registry_paginate(reg, ctx, without_b, 3U, 2, ps2_s(cursor), true, &page, &err),
                 FEMU_PS_INVALID_ARGUMENT, "Invalid page token given (token=");
  PS3_OK(femu_ps_registry_paginate(reg, q_ctx, without_b, 3U, 2, ps2_s(cursor), true, &page, &err));
  CHECK(page.first == 1U);
  PS3_OK(femu_ps_registry_paginate(reg, pp_ctx, without_b, 3U, 2, ps2_s(cursor), true, &page, &err));
  CHECK(page.first == 1U);

  /* Deleting a topic forgets the cursors of the lists under it, and no others. */
  PS3_OK(ps3_create_topic(reg, PS3_T, &err));
  PS3_OK(ps3_create_topic(reg, "projects/p/topics/t2-0", &err));
  femu_slice_t under = ps2_s(PS3_T "/subscriptions");
  femu_slice_t under_snapshots = ps2_s(PS3_T "/snapshots");
  femu_slice_t sibling = ps2_s("projects/p/topics/t2-0/subscriptions");
  PS3_OK(femu_ps_registry_paginate(reg, under, names, 4U, 2, ps2_s(""), true, &page, &err));
  PS3_OK(femu_ps_registry_paginate(reg, under_snapshots, names, 4U, 2, ps2_s(""), true, &page, &err));
  PS3_OK(femu_ps_registry_paginate(reg, sibling, names, 4U, 2, ps2_s(""), true, &page, &err));
  PS3_OK(femu_ps_registry_paginate(reg, ctx, names, 4U, 2, ps2_s(""), true, &page, &err));
  PS3_OK(femu_ps_registry_delete_topic(reg, ps2_s(PS3_T), &err));
  PS3_FAILS_LIKE(femu_ps_registry_paginate(reg, under, without_b, 3U, 2, ps2_s(cursor), true, &page, &err),
                 FEMU_PS_INVALID_ARGUMENT, "Invalid page token given (token=");
  PS3_FAILS_LIKE(femu_ps_registry_paginate(reg, under_snapshots, without_b, 3U, 2, ps2_s(cursor), true, &page, &err),
                 FEMU_PS_INVALID_ARGUMENT, "Invalid page token given (token=");
  PS3_OK(femu_ps_registry_paginate(reg, sibling, without_b, 3U, 2, ps2_s(cursor), true, &page, &err));
  PS3_OK(femu_ps_registry_paginate(reg, ctx, without_b, 3U, 2, ps2_s(cursor), true, &page, &err));
  femu_ps_registry_free(reg);
}

/* --- Topics --- */

static FEMU_TEST_NOINLINE void test_ps_3_topics(void) {
  femu_ps_registry_t *reg = femu_ps_registry_new();
  CHECK(reg != NULL);
  femu_ps_attr_t labels[2] = {{ps2_s("team"), ps2_s("core")}, {ps2_s("env"), ps2_s("prod")}};
  femu_ps_attr_t tags[1] = {{ps2_s("tk"), ps2_s("tv")}};
  femu_slice_t regions[2] = {ps2_s("us-east1"), ps2_s("us-east1")};
  char name_buf[32];
  snprintf(name_buf, sizeof(name_buf), "%s", PS3_T);
  femu_ps_topic_t topic;
  memset(&topic, 0, sizeof(topic));
  topic.name = ps2_s(name_buf);
  topic.labels = labels;
  topic.label_count = 2U;
  topic.has_message_retention = true;
  topic.message_retention = ps3_secs(600);
  topic.has_storage_policy = true;
  topic.allowed_persistence_regions = regions;
  topic.region_count = 2U;
  topic.enforce_in_transit = true;
  topic.kms_key_name = ps2_s("projects/p/locations/l/keyRings/r/cryptoKeys/k");
  topic.tags = tags;
  topic.tag_count = 1U;
  topic.incarnation = 777U;
  PS3_OK(femu_ps_registry_create_topic(reg, &topic, &err));
  /* The registry keeps its own copy. */
  memset(name_buf, 'x', sizeof(name_buf) - 1U);
  labels[0].key = ps2_s("gone");

  femu_ps_topic_t got;
  PS3_OK(femu_ps_registry_get_topic(reg, ps2_s(PS3_T), &got, &err));
  CHECK(ps2_slice_is(got.name, PS3_T) && got.incarnation == 1U);
  CHECK(got.label_count == 2U && ps2_slice_is(got.labels[0].key, "env") && ps2_slice_is(got.labels[0].value, "prod"));
  CHECK(ps2_slice_is(got.labels[1].key, "team") && ps2_slice_is(got.labels[1].value, "core"));
  CHECK(got.has_message_retention && got.message_retention.seconds == 600 && got.message_retention.nanos == 0);
  CHECK(got.has_storage_policy && got.region_count == 2U && got.enforce_in_transit);
  CHECK(ps2_slice_is(got.allowed_persistence_regions[0], "us-east1"));
  CHECK(ps2_slice_is(got.allowed_persistence_regions[1], "us-east1"));
  CHECK(ps2_slice_is(got.kms_key_name, "projects/p/locations/l/keyRings/r/cryptoKeys/k"));
  CHECK(got.tag_count == 1U && ps2_slice_is(got.tags[0].key, "tk") && ps2_slice_is(got.tags[0].value, "tv"));
  CHECK(femu_ps_registry_topic_exists(reg, ps2_s(PS3_T)));
  CHECK(!femu_ps_registry_topic_exists(reg, ps2_s("projects/p/topics/absent")));
  CHECK(femu_ps_registry_topic_count(reg) == 1U);

  PS3_FAILS(ps3_create_topic(reg, PS3_T, &err), FEMU_PS_ALREADY_EXISTS, "topic " PS3_T " already exists");
  PS3_FAILS(femu_ps_registry_get_topic(reg, ps2_s("projects/p/topics/absent"), &got, &err), FEMU_PS_NOT_FOUND,
            "topic projects/p/topics/absent not found");
  /* Retention is checked before existence. */
  memset(&topic, 0, sizeof(topic));
  topic.name = ps2_s(PS3_T);
  topic.kms_key_name = ps2_s("");
  topic.has_message_retention = true;
  topic.message_retention = ps3_secs(599);
  PS3_FAILS_LIKE(femu_ps_registry_create_topic(reg, &topic, &err), FEMU_PS_INVALID_ARGUMENT,
                 "The value for message retention duration is out of bounds. You passed 9m59s");
  topic.name = ps2_s("projects/p/topics/t9-0");
  PS3_FAILS_LIKE(femu_ps_registry_create_topic(reg, &topic, &err), FEMU_PS_INVALID_ARGUMENT,
                 "The value for message retention duration is out of bounds.");
  CHECK(femu_ps_registry_topic_count(reg) == 1U);
  /* A retention that is switched off is not judged; without a policy the regions are dropped. */
  topic.has_message_retention = false;
  topic.allowed_persistence_regions = regions;
  topic.region_count = 2U;
  topic.enforce_in_transit = true;
  PS3_OK(femu_ps_registry_create_topic(reg, &topic, &err));
  PS3_OK(femu_ps_registry_get_topic(reg, ps2_s("projects/p/topics/t9-0"), &got, &err));
  CHECK(!got.has_message_retention && !got.has_storage_policy && got.region_count == 0U && !got.enforce_in_transit);
  CHECK(got.incarnation == 2U && got.label_count == 0U && got.tag_count == 0U && got.kms_key_name.len == 0U);

  /* Lists are in name order and per project. */
  PS3_OK(ps3_create_topic(reg, "projects/p/topics/a-0", &err));
  PS3_OK(ps3_create_topic(reg, "projects/q/topics/t-0", &err));
  PS3_OK(ps3_create_topic(reg, "projects/pp/topics/t-0", &err));
  CHECK(ps3_topics_are(reg, "p", "projects/p/topics/a-0," PS3_T ",projects/p/topics/t9-0"));
  CHECK(ps3_topics_are(reg, "q", "projects/q/topics/t-0"));
  CHECK(ps3_topics_are(reg, "pp", "projects/pp/topics/t-0"));
  CHECK(ps3_topics_are(reg, "absent", ""));
  CHECK(ps3_topics_are(reg, "", ""));
  CHECK(femu_ps_registry_topic_count(reg) == 5U);

  /* Update replaces only the selected fields. */
  femu_ps_attr_t new_labels[1] = {{ps2_s("k"), ps2_s("v")}};
  femu_ps_topic_update_t update;
  memset(&update, 0, sizeof(update));
  update.labels = new_labels;
  update.label_count = 1U;
  update.kms_key_name = ps2_s("ignored");
  PS3_OK(femu_ps_registry_update_topic(reg, ps2_s(PS3_T), &update, true, &err));
  PS3_OK(femu_ps_registry_get_topic(reg, ps2_s(PS3_T), &got, &err));
  CHECK(got.label_count == 2U && got.region_count == 2U && got.kms_key_name.len == 46U);
  update.set_labels = true;
  PS3_OK(femu_ps_registry_update_topic(reg, ps2_s(PS3_T), &update, true, &err));
  PS3_OK(femu_ps_registry_get_topic(reg, ps2_s(PS3_T), &got, &err));
  CHECK(got.label_count == 1U && ps2_slice_is(got.labels[0].key, "k") && ps2_slice_is(got.labels[0].value, "v"));
  CHECK(got.has_storage_policy && got.region_count == 2U && got.kms_key_name.len == 46U && got.tag_count == 1U);
  CHECK(got.has_message_retention && got.incarnation == 1U && ps2_slice_is(got.name, PS3_T));
  memset(&update, 0, sizeof(update));
  update.set_kms_key_name = true;
  update.kms_key_name = ps2_s("key2");
  update.set_storage_policy = true;
  update.has_storage_policy = true;
  femu_slice_t one_region[1] = {ps2_s("europe-west1")};
  update.allowed_persistence_regions = one_region;
  update.region_count = 1U;
  PS3_OK(femu_ps_registry_update_topic(reg, ps2_s(PS3_T), &update, false, &err));
  PS3_OK(femu_ps_registry_get_topic(reg, ps2_s(PS3_T), &got, &err));
  CHECK(ps2_slice_is(got.kms_key_name, "key2") && got.region_count == 1U && !got.enforce_in_transit);
  CHECK(ps2_slice_is(got.allowed_persistence_regions[0], "europe-west1") && got.label_count == 1U);
  update.set_kms_key_name = false;
  update.has_storage_policy = false;
  PS3_OK(femu_ps_registry_update_topic(reg, ps2_s(PS3_T), &update, false, &err));
  PS3_OK(femu_ps_registry_get_topic(reg, ps2_s(PS3_T), &got, &err));
  CHECK(!got.has_storage_policy && got.region_count == 0U && ps2_slice_is(got.kms_key_name, "key2"));
  /* Strict validates new labels, and does so before looking the topic up; the emulator stores them. */
  femu_ps_attr_t bad_labels[1] = {{ps2_s("A"), ps2_s("v")}};
  memset(&update, 0, sizeof(update));
  update.set_labels = true;
  update.labels = bad_labels;
  update.label_count = 1U;
  PS3_FAILS_LIKE(femu_ps_registry_update_topic(reg, ps2_s(PS3_T), &update, true, &err), FEMU_PS_INVALID_ARGUMENT,
                 "You have passed an invalid argument to the service (argument=Invalid labels:");
  PS3_FAILS_LIKE(femu_ps_registry_update_topic(reg, ps2_s("projects/p/topics/absent"), &update, true, &err),
                 FEMU_PS_INVALID_ARGUMENT, "You have passed an invalid argument to the service");
  PS3_OK(femu_ps_registry_get_topic(reg, ps2_s(PS3_T), &got, &err));
  CHECK(ps2_slice_is(got.labels[0].key, "k"));
  PS3_FAILS(femu_ps_registry_update_topic(reg, ps2_s("projects/p/topics/absent"), &update, false, &err),
            FEMU_PS_NOT_FOUND, "topic projects/p/topics/absent not found");
  /* Unselected bad labels are not judged. */
  update.set_labels = false;
  PS3_OK(femu_ps_registry_update_topic(reg, ps2_s(PS3_T), &update, true, &err));
  update.set_labels = true;
  PS3_OK(femu_ps_registry_update_topic(reg, ps2_s(PS3_T), &update, false, &err));
  PS3_OK(femu_ps_registry_get_topic(reg, ps2_s(PS3_T), &got, &err));
  CHECK(ps2_slice_is(got.labels[0].key, "A"));

  /* Delete, and a re-created topic is a new incarnation. */
  PS3_OK(femu_ps_registry_delete_topic(reg, ps2_s(PS3_T), &err));
  PS3_FAILS(femu_ps_registry_delete_topic(reg, ps2_s(PS3_T), &err), FEMU_PS_NOT_FOUND,
            "topic " PS3_T " not found");
  CHECK(!femu_ps_registry_topic_exists(reg, ps2_s(PS3_T)) && femu_ps_registry_topic_count(reg) == 4U);
  CHECK(ps3_topics_are(reg, "p", "projects/p/topics/a-0,projects/p/topics/t9-0"));
  PS3_OK(ps3_create_topic(reg, PS3_T, &err));
  PS3_OK(femu_ps_registry_get_topic(reg, ps2_s(PS3_T), &got, &err));
  CHECK(got.incarnation == 6U && got.label_count == 0U);
  /* `clear` keeps the incarnation counter moving forward. */
  femu_ps_registry_clear(reg);
  CHECK(femu_ps_registry_topic_count(reg) == 0U && ps3_topics_are(reg, "p", ""));
  PS3_OK(ps3_create_topic(reg, PS3_T, &err));
  PS3_OK(femu_ps_registry_get_topic(reg, ps2_s(PS3_T), &got, &err));
  CHECK(got.incarnation == 7U);
  femu_ps_registry_free(reg);
  femu_ps_registry_free(NULL);
}

/* --- Subscriptions --- */

static FEMU_TEST_NOINLINE void test_ps_3_subscriptions(void) {
  femu_ps_registry_t *reg = femu_ps_registry_new();
  CHECK(reg != NULL);
  PS3_OK(ps3_create_topic(reg, PS3_T, &err));
  PS3_OK(ps3_create_topic(reg, "projects/p/topics/dead", &err));
  femu_ps_attr_t labels[2] = {{ps2_s("b"), ps2_s("2")}, {ps2_s("a"), ps2_s("1")}};
  femu_ps_attr_t push_attrs[2] = {{ps2_s("x-goog-version"), ps2_s("v1")}, {ps2_s("k"), ps2_s("v")}};
  femu_ps_subscription_config_t c = ps3_config(PS3_S, PS3_T);
  c.ack_deadline_seconds = 1U;
  c.labels = labels;
  c.label_count = 2U;
  c.has_expiration_policy = true;
  c.has_expiration_ttl = true;
  c.expiration_ttl = ps3_nanos(86400500000000LL);
  c.retain_acked_messages = true;
  c.has_message_retention = true;
  c.message_retention = ps3_secs(600);
  c.enable_message_ordering = true;
  c.filter = ps2_s("attributes.kind = \"a\"");
  c.has_dead_letter_policy = true;
  c.dead_letter_topic = ps2_s("projects/p/topics/dead");
  c.max_delivery_attempts = 7U;
  c.has_retry_policy = true;
  c.retry_minimum_backoff = ps3_secs(1);
  c.retry_maximum_backoff = ps3_secs(2);
  c.push_endpoint = ps2_s("https://example.com/push");
  c.push_attributes = push_attrs;
  c.push_attribute_count = 2U;
  PS3_OK(femu_ps_registry_create_subscription(reg, &c, &err));

  femu_ps_subscription_config_t got;
  PS3_OK(femu_ps_registry_get_subscription(reg, ps2_s(PS3_S), &got, &err));
  CHECK(ps2_slice_is(got.name, PS3_S) && ps2_slice_is(got.topic, PS3_T) && got.ack_deadline_seconds == 1U);
  CHECK(got.label_count == 2U && ps2_slice_is(got.labels[0].key, "a") && ps2_slice_is(got.labels[1].value, "2"));
  CHECK(got.has_expiration_policy && got.has_expiration_ttl && got.expiration_ttl.seconds == 86400);
  CHECK(got.expiration_ttl.nanos == 500000000);
  CHECK(got.retain_acked_messages && got.has_message_retention && got.message_retention.seconds == 600);
  CHECK(got.enable_message_ordering && ps2_slice_is(got.filter, "attributes.kind = \"a\""));
  CHECK(got.has_dead_letter_policy && ps2_slice_is(got.dead_letter_topic, "projects/p/topics/dead"));
  CHECK(got.max_delivery_attempts == 7U && got.has_retry_policy);
  CHECK(got.retry_minimum_backoff.seconds == 1 && got.retry_maximum_backoff.seconds == 2);
  CHECK(ps2_slice_is(got.push_endpoint, "https://example.com/push") && got.push_attribute_count == 2U);
  CHECK(ps2_slice_is(got.push_attributes[0].key, "k") && ps2_slice_is(got.push_attributes[1].value, "v1"));
  CHECK(got.name.ptr != c.name.ptr && got.filter.ptr != c.filter.ptr);
  CHECK(ps2_slice_is(femu_ps_registry_reported_topic(reg, ps2_s(PS3_S)), PS3_T));
  CHECK(femu_ps_registry_reported_topic(reg, ps2_s("projects/p/subscriptions/absent")).len == 0U);

  /* The stored filter is the parsed one. */
  const femu_ps_filter_t *filter = femu_ps_registry_subscription_filter(reg, ps2_s(PS3_S));
  CHECK(filter != NULL);
  femu_ps_attr_t match[1] = {{ps2_s("kind"), ps2_s("a")}};
  femu_ps_attr_t miss[1] = {{ps2_s("kind"), ps2_s("b")}};
  CHECK(femu_ps_filter_matches(filter, match, 1U) && !femu_ps_filter_matches(filter, miss, 1U));
  CHECK(femu_ps_registry_subscription_filter(reg, ps2_s("projects/p/subscriptions/absent")) == NULL);
  /* A whitespace-only filter is the always-true filter with an empty source. */
  c = ps3_config("projects/p/subscriptions/blank", PS3_T);
  c.filter = ps2_s("  \t ");
  PS3_OK(femu_ps_registry_create_subscription(reg, &c, &err));
  PS3_OK(femu_ps_registry_get_subscription(reg, ps2_s("projects/p/subscriptions/blank"), &got, &err));
  CHECK(got.filter.len == 0U && !got.has_dead_letter_policy && got.dead_letter_topic.len == 0U);
  CHECK(!got.has_expiration_policy && !got.has_expiration_ttl && got.push_endpoint.len == 0U);
  CHECK(femu_ps_registry_subscription_filter(reg, ps2_s("projects/p/subscriptions/blank")) == NULL);

  /* The order of the refusals of `create_subscription`. */
  c = ps3_config(PS3_S, "projects/p/topics/absent");
  c.ack_deadline_seconds = 0U;
  c.filter = ps2_s("attributes.");
  PS3_FAILS_LIKE(femu_ps_registry_create_subscription(reg, &c, &err), FEMU_PS_INVALID_ARGUMENT, "");
  c.filter = ps2_s("");
  PS3_FAILS(femu_ps_registry_create_subscription(reg, &c, &err), FEMU_PS_INVALID_ARGUMENT,
            "ackDeadlineSeconds must be 1..=600");
  c.ack_deadline_seconds = 10U;
  PS3_FAILS(femu_ps_registry_create_subscription(reg, &c, &err), FEMU_PS_ALREADY_EXISTS,
            "subscription " PS3_S " already exists");
  c.name = ps2_s("projects/p/subscriptions/s2-0");
  PS3_FAILS(femu_ps_registry_create_subscription(reg, &c, &err), FEMU_PS_NOT_FOUND,
            "topic projects/p/topics/absent not found");
  c.topic = ps2_s(PS3_T);
  c.has_dead_letter_policy = true;
  c.dead_letter_topic = ps2_s("projects/p/topics/absent");
  c.max_delivery_attempts = 5U;
  PS3_FAILS(femu_ps_registry_create_subscription(reg, &c, &err), FEMU_PS_NOT_FOUND,
            "dead-letter topic projects/p/topics/absent not found");
  c.dead_letter_topic = ps2_s("not-a-topic");
  PS3_FAILS_LIKE(femu_ps_registry_create_subscription(reg, &c, &err), FEMU_PS_INVALID_ARGUMENT,
                 "Invalid resource name given (name=not-a-topic)");
  /* A dead-letter topic that is switched off is neither parsed nor looked up. */
  c.has_dead_letter_policy = false;
  PS3_OK(femu_ps_registry_create_subscription(reg, &c, &err));
  PS3_OK(femu_ps_registry_get_subscription(reg, ps2_s("projects/p/subscriptions/s2-0"), &got, &err));
  CHECK(!got.has_dead_letter_policy && got.dead_letter_topic.len == 0U);
  CHECK(femu_ps_registry_subscription_count(reg) == 3U);
  /* A subscription may be created on the deleted-topic sentinel. */
  c = ps3_config("projects/p/subscriptions/orphan", FEMU_PS_DELETED_TOPIC);
  PS3_OK(femu_ps_registry_create_subscription(reg, &c, &err));
  CHECK(ps2_slice_is(femu_ps_registry_reported_topic(reg, c.name), FEMU_PS_DELETED_TOPIC));

  CHECK(ps3_subs_are(reg, "p", "projects/p/subscriptions/blank,projects/p/subscriptions/orphan," PS3_S
                               ",projects/p/subscriptions/s2-0"));
  CHECK(ps3_topic_subs_are(reg, PS3_T, "projects/p/subscriptions/blank," PS3_S ",projects/p/subscriptions/s2-0"));
  CHECK(ps3_topic_subs_are(reg, "projects/p/topics/dead", ""));
  CHECK(ps3_topic_subs_are(reg, "projects/p/topics/absent", ""));
  femu_ps_names_t names;
  PS3_OK(femu_ps_registry_push_subscriptions(reg, ps2_s(PS3_T), &names, &err));
  CHECK(ps3_names_are(&names, PS3_S));
  femu_ps_names_free(&names);
  femu_ps_names_free(&names);
  PS3_FAILS_LIKE(femu_ps_registry_push_subscriptions(reg, ps2_s("bad"), &names, &err), FEMU_PS_INVALID_ARGUMENT,
                 "Invalid resource name given (name=bad)");
  CHECK(names.items == NULL && names.count == 0U);
  PS3_FAILS_LIKE(femu_ps_registry_topic_subscriptions(reg, ps2_s("bad"), &names, &err), FEMU_PS_INVALID_ARGUMENT,
                 "Invalid resource name given (name=bad)");
  CHECK(names.items == NULL && names.count == 0U);

  /* Ack deadline: the subscription is looked up before the range is judged. */
  PS3_FAILS(femu_ps_registry_update_ack_deadline(reg, ps2_s("projects/p/subscriptions/absent"), 5U, &err),
            FEMU_PS_NOT_FOUND, "subscription projects/p/subscriptions/absent not found");
  PS3_FAILS(femu_ps_registry_update_ack_deadline(reg, ps2_s(PS3_S), 9U, &err), FEMU_PS_INVALID_ARGUMENT,
            "ackDeadlineSeconds must be 10..=600");
  PS3_FAILS(femu_ps_registry_update_ack_deadline(reg, ps2_s(PS3_S), 601U, &err), FEMU_PS_INVALID_ARGUMENT,
            "ackDeadlineSeconds must be 10..=600");
  PS3_OK(femu_ps_registry_get_subscription(reg, ps2_s(PS3_S), &got, &err));
  CHECK(got.ack_deadline_seconds == 1U);
  PS3_OK(femu_ps_registry_update_ack_deadline(reg, ps2_s(PS3_S), 10U, &err));
  PS3_OK(femu_ps_registry_get_subscription(reg, ps2_s(PS3_S), &got, &err));
  CHECK(got.ack_deadline_seconds == 10U);
  PS3_OK(femu_ps_registry_update_ack_deadline(reg, ps2_s(PS3_S), 600U, &err));
  PS3_OK(femu_ps_registry_get_subscription(reg, ps2_s(PS3_S), &got, &err));
  CHECK(got.ack_deadline_seconds == 600U);

  /* Push config: switching it off and on moves the subscription out of and into the push list. */
  PS3_OK(femu_ps_registry_update_push_config(reg, ps2_s(PS3_S), ps2_s(""), NULL, 0U, &err));
  PS3_OK(femu_ps_registry_push_subscriptions(reg, ps2_s(PS3_T), &names, &err));
  CHECK(names.count == 0U);
  femu_ps_names_free(&names);
  PS3_OK(femu_ps_registry_get_subscription(reg, ps2_s(PS3_S), &got, &err));
  CHECK(got.push_endpoint.len == 0U && got.push_attribute_count == 0U && got.label_count == 2U);
  CHECK(got.max_delivery_attempts == 7U && ps2_slice_is(got.filter, "attributes.kind = \"a\""));
  CHECK(femu_ps_registry_subscription_filter(reg, ps2_s(PS3_S)) != NULL);
  PS3_OK(femu_ps_registry_update_push_config(reg, ps2_s("projects/p/subscriptions/blank"),
                                             ps2_s("http://localhost/x"), push_attrs, 2U, &err));
  PS3_OK(femu_ps_registry_push_subscriptions(reg, ps2_s(PS3_T), &names, &err));
  CHECK(ps3_names_are(&names, "projects/p/subscriptions/blank"));
  femu_ps_names_free(&names);
  PS3_FAILS(femu_ps_registry_update_push_config(reg, ps2_s("projects/p/subscriptions/absent"), ps2_s(""), NULL, 0U,
                                                &err),
            FEMU_PS_NOT_FOUND, "subscription projects/p/subscriptions/absent not found");

  /* The function-owned mark. */
  CHECK(!femu_ps_registry_is_function_subscription(reg, ps2_s(PS3_S)));
  PS3_OK(femu_ps_registry_mark_function_subscription(reg, ps2_s(PS3_S), &err));
  CHECK(femu_ps_registry_is_function_subscription(reg, ps2_s(PS3_S)));
  CHECK(!femu_ps_registry_is_function_subscription(reg, ps2_s("projects/p/subscriptions/blank")));
  CHECK(!femu_ps_registry_is_function_subscription(reg, ps2_s("projects/p/subscriptions/absent")));
  PS3_FAILS(femu_ps_registry_mark_function_subscription(reg, ps2_s("projects/p/subscriptions/absent"), &err),
            FEMU_PS_NOT_FOUND, "subscription projects/p/subscriptions/absent not found");
  /* The mark survives an update. */
  PS3_OK(femu_ps_registry_update_push_config(reg, ps2_s(PS3_S), ps2_s(""), NULL, 0U, &err));
  CHECK(femu_ps_registry_is_function_subscription(reg, ps2_s(PS3_S)));

  PS3_OK(femu_ps_registry_delete_subscription(reg, ps2_s(PS3_S), &err));
  PS3_FAILS(femu_ps_registry_delete_subscription(reg, ps2_s(PS3_S), &err), FEMU_PS_NOT_FOUND,
            "subscription " PS3_S " not found");
  PS3_FAILS(femu_ps_registry_get_subscription(reg, ps2_s(PS3_S), &got, &err), FEMU_PS_NOT_FOUND,
            "subscription " PS3_S " not found");
  CHECK(femu_ps_registry_subscription_count(reg) == 3U);
  CHECK(ps3_topic_subs_are(reg, PS3_T, "projects/p/subscriptions/blank,projects/p/subscriptions/s2-0"));
  /* A re-created subscription starts unmarked. */
  PS3_OK(ps3_create_sub(reg, PS3_S, PS3_T, &err));
  CHECK(!femu_ps_registry_is_function_subscription(reg, ps2_s(PS3_S)));
  femu_ps_registry_free(reg);
}

static FEMU_TEST_NOINLINE void test_ps_3_deleted_topic(void) {
  femu_ps_registry_t *reg = ps3_registry();
  PS3_OK(ps3_create_topic(reg, "projects/p/topics/other", &err));
  PS3_OK(ps3_create_sub(reg, "projects/p/subscriptions/o-0", "projects/p/topics/other", &err));
  femu_ps_subscription_config_t push = ps3_config("projects/p/subscriptions/push", PS3_T);
  push.push_endpoint = ps2_s("https://example.com/p");
  PS3_OK(femu_ps_registry_create_subscription(reg, &push, &err));
  PS3_OK(ps3_create_snapshot(reg, "projects/p/snapshots/snap", PS3_S, 0, &err));

  PS3_OK(femu_ps_registry_delete_topic(reg, ps2_s(PS3_T), &err));
  /* The subscriptions survive, detached. */
  femu_ps_subscription_config_t got;
  PS3_OK(femu_ps_registry_get_subscription(reg, ps2_s(PS3_S), &got, &err));
  CHECK(ps2_slice_is(got.topic, FEMU_PS_DELETED_TOPIC) && ps2_slice_is(got.name, PS3_S));
  CHECK(ps2_slice_is(femu_ps_registry_reported_topic(reg, ps2_s(PS3_S)), FEMU_PS_DELETED_TOPIC));
  PS3_OK(femu_ps_registry_get_subscription(reg, ps2_s("projects/p/subscriptions/o-0"), &got, &err));
  CHECK(ps2_slice_is(got.topic, "projects/p/topics/other"));
  CHECK(ps2_slice_is(femu_ps_registry_reported_topic(reg, got.name), "projects/p/topics/other"));
  CHECK(femu_ps_registry_subscription_count(reg) == 3U);
  CHECK(ps3_topic_subs_are(reg, PS3_T, ""));
  CHECK(ps3_topic_subs_are(reg, "projects/p/topics/other", "projects/p/subscriptions/o-0"));

  /* Re-creating the topic does not re-attach them. */
  PS3_OK(ps3_create_topic(reg, PS3_T, &err));
  CHECK(ps3_topic_subs_are(reg, PS3_T, ""));
  femu_ps_names_t names;
  PS3_OK(femu_ps_registry_push_subscriptions(reg, ps2_s(PS3_T), &names, &err));
  CHECK(names.count == 0U);
  femu_ps_names_free(&names);
  CHECK(ps2_slice_is(femu_ps_registry_reported_topic(reg, ps2_s(PS3_S)), FEMU_PS_DELETED_TOPIC));
  PS3_OK(femu_ps_registry_get_subscription(reg, ps2_s("projects/p/subscriptions/push"), &got, &err));
  CHECK(ps2_slice_is(got.topic, FEMU_PS_DELETED_TOPIC) && ps2_slice_is(got.push_endpoint, "https://example.com/p"));

  /* An update keeps a detached subscription detached. */
  PS3_OK(femu_ps_registry_update_push_config(reg, ps2_s(PS3_S), ps2_s("https://example.com/again"), NULL, 0U, &err));
  PS3_OK(femu_ps_registry_get_subscription(reg, ps2_s(PS3_S), &got, &err));
  CHECK(ps2_slice_is(got.topic, FEMU_PS_DELETED_TOPIC));
  PS3_OK(femu_ps_registry_push_subscriptions(reg, ps2_s(PS3_T), &names, &err));
  CHECK(names.count == 0U);
  femu_ps_names_free(&names);
  femu_ps_subscription_update_t update;
  memset(&update, 0, sizeof(update));
  update.set_ack_deadline = true;
  update.ack_deadline_seconds = 20U;
  PS3_OK(femu_ps_registry_update_subscription(reg, ps2_s(PS3_S), &update, true, &err));
  PS3_OK(femu_ps_registry_get_subscription(reg, ps2_s(PS3_S), &got, &err));
  CHECK(ps2_slice_is(got.topic, FEMU_PS_DELETED_TOPIC) && got.ack_deadline_seconds == 20U);
  CHECK(ps3_topic_subs_are(reg, PS3_T, ""));

  /* A snapshot cannot be taken from a detached subscription; the old snapshot is not of the new incarnation. */
  PS3_FAILS(ps3_create_snapshot(reg, "projects/p/snapshots/late", PS3_S, 0, &err), FEMU_PS_NOT_FOUND,
            "topic " FEMU_PS_DELETED_TOPIC " not found");
  femu_ps_snapshot_t snapshot;
  PS3_OK(femu_ps_registry_get_snapshot(reg, ps2_s("projects/p/snapshots/snap"), 0, &snapshot, &err));
  CHECK(ps2_slice_is(snapshot.topic, PS3_T) && snapshot.topic_incarnation == 1U);
  PS3_OK(femu_ps_registry_list_topic_snapshots(reg, ps2_s(PS3_T), 0, &names, &err));
  CHECK(names.count == 0U);
  femu_ps_names_free(&names);
  /* A new subscription on the new incarnation attaches, and its snapshot is listed. */
  PS3_OK(ps3_create_sub(reg, "projects/p/subscriptions/new", PS3_T, &err));
  CHECK(ps3_topic_subs_are(reg, PS3_T, "projects/p/subscriptions/new"));
  PS3_OK(ps3_create_snapshot(reg, "projects/p/snapshots/snap2", "projects/p/subscriptions/new", 0, &err));
  PS3_OK(femu_ps_registry_list_topic_snapshots(reg, ps2_s(PS3_T), 0, &names, &err));
  CHECK(ps3_names_are(&names, "projects/p/snapshots/snap2"));
  femu_ps_names_free(&names);
  /* A subscription whose configured topic never existed reports the sentinel too. */
  femu_ps_registry_free(reg);
}

static FEMU_TEST_NOINLINE void test_ps_3_update_atomic(void) {
  femu_ps_registry_t *reg = ps3_registry();
  femu_ps_attr_t labels[1] = {{ps2_s("k"), ps2_s("v")}};
  femu_ps_attr_t attrs[1] = {{ps2_s("pk"), ps2_s("pv")}};
  femu_ps_subscription_update_t u;
  memset(&u, 0, sizeof(u));
  /* Values without their `set_*` flag change nothing. */
  u.ack_deadline_seconds = 99U;
  u.labels = labels;
  u.label_count = 1U;
  u.retain_acked_messages = true;
  u.has_message_retention = true;
  u.message_retention = ps3_secs(700);
  u.has_expiration_policy = true;
  u.has_expiration_ttl = true;
  u.expiration_ttl = ps3_secs(86400);
  u.has_retry_policy = true;
  u.retry_minimum_backoff = ps3_secs(3);
  u.retry_maximum_backoff = ps3_secs(4);
  u.has_dead_letter_policy = true;
  u.dead_letter_topic = ps2_s("projects/p/topics/absent");
  u.max_delivery_attempts = 9U;
  u.push_endpoint = ps2_s("https://example.com/u");
  u.push_attributes = attrs;
  u.push_attribute_count = 1U;
  PS3_OK(femu_ps_registry_update_subscription(reg, ps2_s(PS3_S), &u, true, &err));
  femu_ps_subscription_config_t got;
  PS3_OK(femu_ps_registry_get_subscription(reg, ps2_s(PS3_S), &got, &err));
  CHECK(got.ack_deadline_seconds == 10U && got.label_count == 0U && !got.retain_acked_messages);
  CHECK(!got.has_message_retention && !got.has_expiration_policy && !got.has_retry_policy);
  CHECK(!got.has_dead_letter_policy && got.push_endpoint.len == 0U && got.push_attribute_count == 0U);

  /* Every field selected: all are stored. The dead-letter topic need not exist on update. */
  u.set_ack_deadline = u.set_labels = u.set_retain_acked_messages = u.set_message_retention = true;
  u.set_expiration_policy = u.set_retry_policy = u.set_dead_letter_policy = u.set_push_config = true;
  PS3_OK(femu_ps_registry_update_subscription(reg, ps2_s(PS3_S), &u, true, &err));
  PS3_OK(femu_ps_registry_get_subscription(reg, ps2_s(PS3_S), &got, &err));
  CHECK(got.ack_deadline_seconds == 99U && got.label_count == 1U && ps2_slice_is(got.labels[0].value, "v"));
  CHECK(got.retain_acked_messages && got.has_message_retention && got.message_retention.seconds == 700);
  CHECK(got.has_expiration_policy && got.has_expiration_ttl && got.expiration_ttl.seconds == 86400);
  CHECK(got.has_retry_policy && got.retry_minimum_backoff.seconds == 3 && got.retry_maximum_backoff.seconds == 4);
  CHECK(got.has_dead_letter_policy && ps2_slice_is(got.dead_letter_topic, "projects/p/topics/absent"));
  CHECK(got.max_delivery_attempts == 9U && ps2_slice_is(got.push_endpoint, "https://example.com/u"));
  CHECK(got.push_attribute_count == 1U && ps2_slice_is(got.push_attributes[0].key, "pk"));
  CHECK(ps2_slice_is(got.topic, PS3_T) && ps2_slice_is(got.name, PS3_S));
  femu_ps_names_t names;
  PS3_OK(femu_ps_registry_push_subscriptions(reg, ps2_s(PS3_T), &names, &err));
  CHECK(ps3_names_are(&names, PS3_S));
  femu_ps_names_free(&names);

  /* One bad field among good ones: nothing is stored. */
  femu_ps_subscription_update_t bad;
  memset(&bad, 0, sizeof(bad));
  bad.set_ack_deadline = true;
  bad.ack_deadline_seconds = 50U;
  bad.set_labels = true;
  bad.set_retry_policy = true;
  bad.has_retry_policy = true;
  bad.retry_minimum_backoff = ps3_secs(30);
  bad.retry_maximum_backoff = ps3_secs(20);
  PS3_FAILS(femu_ps_registry_update_subscription(reg, ps2_s(PS3_S), &bad, false, &err), FEMU_PS_INVALID_ARGUMENT,
            "The specified maximum_backoff 20s cannot be smaller than minimum_backoff 30s.");
  PS3_OK(femu_ps_registry_get_subscription(reg, ps2_s(PS3_S), &got, &err));
  CHECK(got.ack_deadline_seconds == 99U && got.label_count == 1U && got.retry_minimum_backoff.seconds == 3);

  /* The production checks run only in strict, after the core ones, on the merged candidate. */
  memset(&bad, 0, sizeof(bad));
  bad.set_ack_deadline = true;
  bad.ack_deadline_seconds = 5U;
  PS3_FAILS(femu_ps_registry_update_subscription(reg, ps2_s(PS3_S), &bad, true, &err), FEMU_PS_INVALID_ARGUMENT,
            "Invalid ack deadline given (ack_deadline=5). The ack deadline must be between 10 and 600 seconds.");
  bad.ack_deadline_seconds = 0U;
  PS3_FAILS(femu_ps_registry_update_subscription(reg, ps2_s(PS3_S), &bad, true, &err), FEMU_PS_INVALID_ARGUMENT,
            "ackDeadlineSeconds must be 1..=600");
  /* The stored one-day TTL caps a new retention in strict. */
  memset(&bad, 0, sizeof(bad));
  bad.set_message_retention = true;
  bad.has_message_retention = true;
  bad.message_retention = ps3_secs(86401);
  PS3_FAILS_LIKE(femu_ps_registry_update_subscription(reg, ps2_s(PS3_S), &bad, true, &err), FEMU_PS_INVALID_ARGUMENT,
                 "The subscription's message retention duration (86401 seconds)");
  PS3_OK(femu_ps_registry_get_subscription(reg, ps2_s(PS3_S), &got, &err));
  CHECK(got.message_retention.seconds == 700 && got.ack_deadline_seconds == 99U);
  PS3_OK(femu_ps_registry_update_subscription(reg, ps2_s(PS3_S), &bad, false, &err));
  PS3_OK(femu_ps_registry_get_subscription(reg, ps2_s(PS3_S), &got, &err));
  CHECK(got.message_retention.seconds == 86401);
  bad.set_ack_deadline = true;
  bad.ack_deadline_seconds = 5U;
  bad.set_message_retention = false;
  PS3_OK(femu_ps_registry_update_subscription(reg, ps2_s(PS3_S), &bad, false, &err));
  PS3_OK(femu_ps_registry_get_subscription(reg, ps2_s(PS3_S), &got, &err));
  CHECK(got.ack_deadline_seconds == 5U);

  /* Clearing policies. An expiration policy that is removed forgets its TTL. */
  memset(&u, 0, sizeof(u));
  u.set_expiration_policy = u.set_retry_policy = u.set_dead_letter_policy = true;
  u.set_message_retention = u.set_push_config = u.set_labels = u.set_retain_acked_messages = true;
  u.has_expiration_ttl = true;
  u.expiration_ttl = ps3_secs(5);
  u.push_endpoint = ps2_s("");
  u.dead_letter_topic = ps2_s("not parsed while the policy is off");
  PS3_OK(femu_ps_registry_update_subscription(reg, ps2_s(PS3_S), &u, false, &err));
  PS3_OK(femu_ps_registry_get_subscription(reg, ps2_s(PS3_S), &got, &err));
  CHECK(!got.has_expiration_policy && !got.has_expiration_ttl && !got.has_retry_policy);
  CHECK(!got.has_dead_letter_policy && got.dead_letter_topic.len == 0U && !got.has_message_retention);
  CHECK(got.push_endpoint.len == 0U && got.label_count == 0U && !got.retain_acked_messages);
  PS3_OK(femu_ps_registry_push_subscriptions(reg, ps2_s(PS3_T), &names, &err));
  CHECK(names.count == 0U);
  femu_ps_names_free(&names);

  /* Name errors come first; then a bad dead-letter topic name; then the lookup. */
  memset(&u, 0, sizeof(u));
  u.set_dead_letter_policy = true;
  u.has_dead_letter_policy = true;
  u.dead_letter_topic = ps2_s("nope");
  u.max_delivery_attempts = 5U;
  PS3_FAILS_LIKE(femu_ps_registry_update_subscription(reg, ps2_s("bad"), &u, false, &err), FEMU_PS_INVALID_ARGUMENT,
                 "Invalid resource name given (name=bad)");
  PS3_FAILS_LIKE(femu_ps_registry_update_subscription(reg, ps2_s("projects/p/subscriptions/absent"), &u, false, &err),
                 FEMU_PS_INVALID_ARGUMENT, "Invalid resource name given (name=nope)");
  u.dead_letter_topic = ps2_s("projects/p/topics/dead");
  PS3_FAILS(femu_ps_registry_update_subscription(reg, ps2_s("projects/p/subscriptions/absent"), &u, false, &err),
            FEMU_PS_NOT_FOUND, "subscription projects/p/subscriptions/absent not found");
  u.max_delivery_attempts = 4U;
  PS3_FAILS_LIKE(femu_ps_registry_update_subscription(reg, ps2_s(PS3_S), &u, false, &err), FEMU_PS_INVALID_ARGUMENT,
                 "The value for max_delivery_attempts is too small.");
  femu_ps_registry_free(reg);
}

/* --- Snapshots --- */

#define PS3_HOUR_NANOS 3600000000000LL
#define PS3_WEEK_NANOS 604800000000000LL

static FEMU_TEST_NOINLINE void test_ps_3_snapshots(void) {
  femu_ps_registry_t *reg = ps3_registry();
  femu_ps_attr_t labels[2] = {{ps2_s("z"), ps2_s("1")}, {ps2_s("a"), ps2_s("2")}};
  femu_ps_snapshot_t snap;
  const int64_t t0 = 1000;
  PS3_OK(femu_ps_registry_create_snapshot(reg, ps2_s("projects/p/snapshots/one"), ps2_s(PS3_S), labels, 2U, t0, NULL,
                                          &snap, &err));
  CHECK(ps2_slice_is(snap.name, "projects/p/snapshots/one") && ps2_slice_is(snap.owner_project, "p"));
  CHECK(ps2_slice_is(snap.topic, PS3_T) && snap.topic_incarnation == 1U && snap.created_at_nanos == t0);
  CHECK(snap.expire_at_nanos == t0 + PS3_WEEK_NANOS);
  CHECK(snap.label_count == 2U && ps2_slice_is(snap.labels[0].key, "a") && ps2_slice_is(snap.labels[1].value, "1"));
  femu_ps_snapshot_t got;
  PS3_OK(femu_ps_registry_get_snapshot(reg, ps2_s("projects/p/snapshots/one"), t0, &got, &err));
  CHECK(ps2_slice_is(got.name, "projects/p/snapshots/one") && got.expire_at_nanos == snap.expire_at_nanos);
  CHECK(femu_ps_registry_snapshot_count(reg) == 1U);

  /* Generated names take the next free number in the subscription's project. */
  PS3_OK(femu_ps_registry_create_snapshot(reg, ps2_s(""), ps2_s(PS3_S), NULL, 0U, t0, NULL, &snap, &err));
  CHECK(ps2_slice_is(snap.name, "projects/p/snapshots/snapshot-1") && snap.label_count == 0U);
  PS3_OK(ps3_create_snapshot(reg, "projects/p/snapshots/snapshot-2", PS3_S, t0, &err));
  PS3_OK(femu_ps_registry_create_snapshot(reg, ps2_s(""), ps2_s(PS3_S), NULL, 0U, t0, NULL, &snap, &err));
  CHECK(ps2_slice_is(snap.name, "projects/p/snapshots/snapshot-3"));
  /* A named snapshot does not move the counter. */
  PS3_OK(ps3_create_snapshot(reg, "projects/p/snapshots/named", PS3_S, t0, &err));
  PS3_OK(femu_ps_registry_create_snapshot(reg, ps2_s(""), ps2_s(PS3_S), NULL, 0U, t0, NULL, &snap, &err));
  CHECK(ps2_slice_is(snap.name, "projects/p/snapshots/snapshot-4"));
  CHECK(ps3_snapshots_are(reg, "p", t0,
                          "projects/p/snapshots/named,projects/p/snapshots/one,projects/p/snapshots/snapshot-1,"
                          "projects/p/snapshots/snapshot-2,projects/p/snapshots/snapshot-3,"
                          "projects/p/snapshots/snapshot-4"));
  CHECK(ps3_snapshots_are(reg, "q", t0, ""));
  femu_ps_registry_debug_set_snapshot_counter(reg, UINT64_MAX);
  PS3_FAILS(femu_ps_registry_create_snapshot(reg, ps2_s(""), ps2_s(PS3_S), NULL, 0U, t0, NULL, NULL, &err),
            FEMU_PS_RESOURCE_EXHAUSTED, "snapshot identifier space exhausted");
  femu_ps_registry_debug_set_snapshot_counter(reg, UINT64_MAX - 1U);
  PS3_OK(femu_ps_registry_create_snapshot(reg, ps2_s(""), ps2_s(PS3_S), NULL, 0U, t0, NULL, &snap, &err));
  CHECK(ps2_slice_is(snap.name, "projects/p/snapshots/snapshot-18446744073709551615"));
  PS3_OK(femu_ps_registry_delete_snapshot(reg, snap.name, t0, &err));
  /* A failed numbered creation leaves the counter alone. */
  femu_ps_registry_debug_set_snapshot_counter(reg, 10U);
  femu_ps_snapshot_source_t old = {true, t0 - PS3_WEEK_NANOS};
  PS3_FAILS(femu_ps_registry_create_snapshot(reg, ps2_s(""), ps2_s(PS3_S), NULL, 0U, t0, &old, NULL, &err),
            FEMU_PS_FAILED_PRECONDITION, "snapshot lifetime must be at least 3600 seconds");
  PS3_OK(femu_ps_registry_create_snapshot(reg, ps2_s(""), ps2_s(PS3_S), NULL, 0U, t0, NULL, &snap, &err));
  CHECK(ps2_slice_is(snap.name, "projects/p/snapshots/snapshot-11"));

  /* The order of the refusals. */
  PS3_FAILS_LIKE(ps3_create_snapshot(reg, "bad", "bad-sub", t0, &err), FEMU_PS_INVALID_ARGUMENT,
                 "Invalid resource name given (name=bad-sub)");
  PS3_FAILS(ps3_create_snapshot(reg, "bad", "projects/p/subscriptions/absent", t0, &err), FEMU_PS_NOT_FOUND,
            "subscription projects/p/subscriptions/absent not found");
  PS3_FAILS(ps3_create_snapshot(reg, "bad", PS3_S, t0, &err), FEMU_PS_INVALID_ARGUMENT,
            "snapshot name must be projects/{p}/snapshots/{s}");
  PS3_FAILS(ps3_create_snapshot(reg, "projects/p/snapshot/x", PS3_S, t0, &err), FEMU_PS_INVALID_ARGUMENT,
            "snapshot name must be projects/{p}/snapshots/{s}");
  PS3_FAILS(ps3_create_snapshot(reg, "project/p/snapshots/x-0", PS3_S, t0, &err), FEMU_PS_INVALID_ARGUMENT,
            "snapshot name must be projects/{p}/snapshots/{s}");
  PS3_FAILS(ps3_create_snapshot(reg, "projects/p/snapshots", PS3_S, t0, &err), FEMU_PS_INVALID_ARGUMENT,
            "snapshot name must be projects/{p}/snapshots/{s}");
  PS3_FAILS(ps3_create_snapshot(reg, "projects//snapshots/x-0", PS3_S, t0, &err), FEMU_PS_INVALID_ARGUMENT,
            "project id is empty");
  PS3_FAILS(ps3_create_snapshot(reg, "projects/p/snapshots/googx", PS3_S, t0, &err), FEMU_PS_INVALID_ARGUMENT,
            "snapshot id must not start with the reserved prefix 'goog'");
  PS3_FAILS_LIKE(ps3_create_snapshot(reg, "projects/p/snapshots/", PS3_S, t0, &err), FEMU_PS_INVALID_ARGUMENT, "");
  /* The first `/snapshots/` splits the name, so the rest is the id and must be a valid one. */
  PS3_FAILS_LIKE(ps3_create_snapshot(reg, "projects/p/snapshots/a/snapshots/b-0", PS3_S, t0, &err),
                 FEMU_PS_INVALID_ARGUMENT, "");
  PS3_FAILS(ps3_create_snapshot(reg, "projects/q/snapshots/x-0", PS3_S, t0, &err), FEMU_PS_INVALID_ARGUMENT,
            "snapshot and subscription must belong to the same project");
  PS3_FAILS(ps3_create_snapshot(reg, "projects/p/snapshots/one", PS3_S, t0, &err), FEMU_PS_ALREADY_EXISTS,
            "snapshot projects/p/snapshots/one already exists");
  /* Existence is judged before the lifetime. */
  PS3_FAILS(femu_ps_registry_create_snapshot(reg, ps2_s("projects/p/snapshots/one"), ps2_s(PS3_S), NULL, 0U, t0, &old,
                                             NULL, &err),
            FEMU_PS_ALREADY_EXISTS, "snapshot projects/p/snapshots/one already exists");

  /* Lifetime: seven days less the age of the oldest unacknowledged message, at least an hour. */
  const int64_t now = 10 * PS3_WEEK_NANOS;
  femu_ps_snapshot_source_t source = {true, now - (PS3_WEEK_NANOS - PS3_HOUR_NANOS)};
  PS3_OK(femu_ps_registry_create_snapshot(reg, ps2_s("projects/p/snapshots/hour"), ps2_s(PS3_S), NULL, 0U, now,
                                          &source, &snap, &err));
  CHECK(snap.expire_at_nanos == now + PS3_HOUR_NANOS && snap.created_at_nanos == now);
  source.oldest_unacked_publish_nanos -= 1;
  PS3_FAILS(femu_ps_registry_create_snapshot(reg, ps2_s("projects/p/snapshots/short"), ps2_s(PS3_S), NULL, 0U, now,
                                             &source, NULL, &err),
            FEMU_PS_FAILED_PRECONDITION, "snapshot lifetime must be at least 3600 seconds");
  /* A message from the future has no age; a switched-off source is ignored. */
  source.oldest_unacked_publish_nanos = now + 5;
  PS3_OK(femu_ps_registry_create_snapshot(reg, ps2_s("projects/p/snapshots/future"), ps2_s(PS3_S), NULL, 0U, now,
                                          &source, &snap, &err));
  CHECK(snap.expire_at_nanos == now + PS3_WEEK_NANOS);
  source.oldest_unacked_publish_nanos = now;
  PS3_OK(femu_ps_registry_create_snapshot(reg, ps2_s("projects/p/snapshots/fresh"), ps2_s(PS3_S), NULL, 0U, now,
                                          &source, &snap, &err));
  CHECK(snap.expire_at_nanos == now + PS3_WEEK_NANOS);
  source.oldest_unacked_publish_nanos = now - 1;
  PS3_OK(femu_ps_registry_create_snapshot(reg, ps2_s("projects/p/snapshots/aged"), ps2_s(PS3_S), NULL, 0U, now,
                                          &source, &snap, &err));
  CHECK(snap.expire_at_nanos == now + PS3_WEEK_NANOS - 1);
  source.has_oldest_unacked = false;
  source.oldest_unacked_publish_nanos = 0;
  PS3_OK(femu_ps_registry_create_snapshot(reg, ps2_s("projects/p/snapshots/idle"), ps2_s(PS3_S), NULL, 0U, now,
                                          &source, &snap, &err));
  CHECK(snap.expire_at_nanos == now + PS3_WEEK_NANOS);
  /* Creating at `now` swept the snapshots made at t0, which expired at t0 + 7d. */
  CHECK(femu_ps_registry_snapshot_count(reg) == 5U);
  /* Expiry is exact: alive one nanosecond before, gone at the instant. */
  PS3_OK(femu_ps_registry_get_snapshot(reg, ps2_s("projects/p/snapshots/hour"), now + PS3_HOUR_NANOS - 1, &got, &err));
  CHECK(femu_ps_registry_snapshot_count(reg) == 5U);
  PS3_FAILS(femu_ps_registry_get_snapshot(reg, ps2_s("projects/p/snapshots/hour"), now + PS3_HOUR_NANOS, &got, &err),
            FEMU_PS_NOT_FOUND, "snapshot projects/p/snapshots/hour not found");
  CHECK(femu_ps_registry_snapshot_count(reg) == 4U);
  /* Going back in time does not bring it back; listing, deleting and updating all sweep. */
  CHECK(ps3_snapshots_are(reg, "p", now,
                          "projects/p/snapshots/aged,projects/p/snapshots/fresh,projects/p/snapshots/future,"
                          "projects/p/snapshots/idle"));
  PS3_FAILS(femu_ps_registry_delete_snapshot(reg, ps2_s("projects/p/snapshots/aged"), now + PS3_WEEK_NANOS - 1, &err),
            FEMU_PS_NOT_FOUND, "snapshot projects/p/snapshots/aged not found");
  CHECK(femu_ps_registry_snapshot_count(reg) == 3U);
  PS3_FAILS(femu_ps_registry_update_snapshot(reg, ps2_s("projects/p/snapshots/idle"), NULL, 0U, now + PS3_WEEK_NANOS,
                                             NULL, &err),
            FEMU_PS_NOT_FOUND, "snapshot projects/p/snapshots/idle not found");
  CHECK(femu_ps_registry_snapshot_count(reg) == 0U);
  /* The extremes of the clock neither overflow nor wrap. */
  source.has_oldest_unacked = true;
  source.oldest_unacked_publish_nanos = INT64_MIN;
  PS3_FAILS(femu_ps_registry_create_snapshot(reg, ps2_s("projects/p/snapshots/ancient"), ps2_s(PS3_S), NULL, 0U,
                                             INT64_MAX, &source, NULL, &err),
            FEMU_PS_FAILED_PRECONDITION, "snapshot lifetime must be at least 3600 seconds");
  /* An expired name is free again; creation sweeps before it looks. */
  PS3_OK(ps3_create_snapshot(reg, "projects/p/snapshots/one", PS3_S, 0, &err));
  PS3_OK(ps3_create_snapshot(reg, "projects/p/snapshots/two", PS3_S, 5, &err));
  PS3_OK(ps3_create_snapshot(reg, "projects/p/snapshots/one", PS3_S, PS3_WEEK_NANOS, &err));
  CHECK(femu_ps_registry_snapshot_count(reg) == 2U);
  femu_ps_names_t names;
  PS3_OK(femu_ps_registry_list_topic_snapshots(reg, ps2_s(PS3_T), PS3_WEEK_NANOS + 5, &names, &err));
  CHECK(ps3_names_are(&names, "projects/p/snapshots/one"));
  femu_ps_names_free(&names);
  /* After a deletion the next expiry is recomputed lazily and nothing live is lost. */
  PS3_OK(ps3_create_snapshot(reg, "projects/p/snapshots/three", PS3_S, PS3_WEEK_NANOS + 10, &err));
  PS3_OK(femu_ps_registry_delete_snapshot(reg, ps2_s("projects/p/snapshots/one"), PS3_WEEK_NANOS + 10, &err));
  CHECK(ps3_snapshots_are(reg, "p", 2 * PS3_WEEK_NANOS + 9, "projects/p/snapshots/three"));
  CHECK(ps3_snapshots_are(reg, "p", 2 * PS3_WEEK_NANOS + 10, ""));

  /* Update replaces the labels only. */
  PS3_OK(femu_ps_registry_create_snapshot(reg, ps2_s("projects/p/snapshots/u-0"), ps2_s(PS3_S), labels, 2U, 0, NULL,
                                          NULL, &err));
  femu_ps_attr_t fresh[1] = {{ps2_s("n"), ps2_s("v")}};
  PS3_OK(femu_ps_registry_update_snapshot(reg, ps2_s("projects/p/snapshots/u-0"), fresh, 1U, 1, &snap, &err));
  CHECK(snap.label_count == 1U && ps2_slice_is(snap.labels[0].key, "n") && snap.expire_at_nanos == PS3_WEEK_NANOS);
  CHECK(ps2_slice_is(snap.topic, PS3_T) && ps2_slice_is(snap.owner_project, "p") && snap.created_at_nanos == 0);
  PS3_OK(femu_ps_registry_update_snapshot(reg, ps2_s("projects/p/snapshots/u-0"), NULL, 0U, 1, NULL, &err));
  PS3_OK(femu_ps_registry_get_snapshot(reg, ps2_s("projects/p/snapshots/u-0"), 1, &got, &err));
  CHECK(got.label_count == 0U && ps2_slice_is(got.name, "projects/p/snapshots/u-0"));
  PS3_FAILS(femu_ps_registry_update_snapshot(reg, ps2_s("nope"), NULL, 0U, 1, NULL, &err), FEMU_PS_INVALID_ARGUMENT,
            "snapshot name must be projects/{p}/snapshots/{s}");
  PS3_FAILS(femu_ps_registry_get_snapshot(reg, ps2_s("nope"), 1, &got, &err), FEMU_PS_INVALID_ARGUMENT,
            "snapshot name must be projects/{p}/snapshots/{s}");
  PS3_FAILS(femu_ps_registry_delete_snapshot(reg, ps2_s("nope"), 1, &err), FEMU_PS_INVALID_ARGUMENT,
            "snapshot name must be projects/{p}/snapshots/{s}");
  PS3_FAILS(femu_ps_registry_delete_snapshot(reg, ps2_s("projects/p/snapshots/absent"), 1, &err), FEMU_PS_NOT_FOUND,
            "snapshot projects/p/snapshots/absent not found");

  /* Topic snapshots: a missing topic is NOT_FOUND; deleting the subscription keeps the snapshot. */
  PS3_FAILS(femu_ps_registry_list_topic_snapshots(reg, ps2_s("projects/p/topics/absent"), 1, &names, &err),
            FEMU_PS_NOT_FOUND, "topic projects/p/topics/absent not found");
  CHECK(names.items == NULL && names.count == 0U);
  PS3_FAILS_LIKE(femu_ps_registry_list_topic_snapshots(reg, ps2_s("bad"), 1, &names, &err), FEMU_PS_INVALID_ARGUMENT,
                 "Invalid resource name given (name=bad)");
  PS3_OK(femu_ps_registry_delete_subscription(reg, ps2_s(PS3_S), &err));
  PS3_OK(femu_ps_registry_list_topic_snapshots(reg, ps2_s(PS3_T), 1, &names, &err));
  CHECK(ps3_names_are(&names, "projects/p/snapshots/u-0"));
  femu_ps_names_free(&names);
  /* `clear` drops the snapshots and restarts the numbering. */
  femu_ps_registry_clear(reg);
  CHECK(femu_ps_registry_snapshot_count(reg) == 0U);
  PS3_OK(ps3_create_topic(reg, PS3_T, &err));
  PS3_OK(ps3_create_sub(reg, PS3_S, PS3_T, &err));
  PS3_OK(femu_ps_registry_create_snapshot(reg, ps2_s(""), ps2_s(PS3_S), NULL, 0U, 0, NULL, &snap, &err));
  CHECK(ps2_slice_is(snap.name, "projects/p/snapshots/snapshot-1"));
  /* The expiry saturates at the end of the clock. */
  PS3_OK(femu_ps_registry_create_snapshot(reg, ps2_s("projects/p/snapshots/late"), ps2_s(PS3_S), NULL, 0U,
                                          INT64_MAX - 5, NULL, &snap, &err));
  CHECK(snap.expire_at_nanos == INT64_MAX);
  femu_ps_registry_free(reg);
}

/* --- IAM --- */

static FEMU_TEST_NOINLINE void test_ps_3_iam(void) {
  femu_ps_registry_t *reg = ps3_registry();
  femu_ps_policy_t policy;
  PS3_OK(femu_ps_registry_get_policy(reg, ps2_s(PS3_T), &policy, &err));
  CHECK(!policy.has_version && policy.version == 0U && policy.binding_count == 0U && ps2_slice_is(policy.etag, "AAAB"));
  PS3_OK(femu_ps_registry_get_policy(reg, ps2_s(PS3_S), &policy, &err));
  CHECK(ps2_slice_is(policy.etag, "AAAC") && !policy.has_version);

  femu_slice_t members_a[2] = {ps2_s("user:b@example.com"), ps2_s("user:a@example.com")};
  femu_slice_t members_b[1] = {ps2_s("user:a@example.com")};
  femu_ps_binding_t bindings[3] = {
      {ps2_s("roles/pubsub.viewer"), members_a, 2U},
      {ps2_s("roles/pubsub.editor"), members_b, 1U},
      {ps2_s("roles/pubsub.viewer"), NULL, 0U},
  };
  /* A wrong etag is refused before a bad version, and changes nothing. */
  PS3_FAILS(femu_ps_registry_set_policy(reg, ps2_s(PS3_T), ps2_s("AAAC"), true, 2U, bindings, 3U, &policy, &err),
            FEMU_PS_FAILED_PRECONDITION, "resource policy etag does not match");
  PS3_FAILS(femu_ps_registry_set_policy(reg, ps2_s(PS3_T), ps2_s(""), false, 0U, bindings, 3U, &policy, &err),
            FEMU_PS_FAILED_PRECONDITION, "resource policy etag does not match");
  PS3_FAILS(femu_ps_registry_set_policy(reg, ps2_s(PS3_T), ps2_s("AAA"), false, 0U, bindings, 3U, &policy, &err),
            FEMU_PS_FAILED_PRECONDITION, "resource policy etag does not match");
  PS3_FAILS(femu_ps_registry_set_policy(reg, ps2_s(PS3_T), ps2_s("AAABA"), false, 0U, bindings, 3U, &policy, &err),
            FEMU_PS_FAILED_PRECONDITION, "resource policy etag does not match");
  PS3_FAILS(femu_ps_registry_set_policy(reg, ps2_s(PS3_T), ps2_s("AAAB"), true, 2U, bindings, 3U, &policy, &err),
            FEMU_PS_INVALID_ARGUMENT, "unsupported resource policy version");
  PS3_FAILS(femu_ps_registry_set_policy(reg, ps2_s(PS3_T), ps2_s("AAAB"), true, 4U, bindings, 3U, &policy, &err),
            FEMU_PS_INVALID_ARGUMENT, "unsupported resource policy version");
  PS3_OK(femu_ps_registry_get_policy(reg, ps2_s(PS3_T), &policy, &err));
  CHECK(ps2_slice_is(policy.etag, "AAAB") && policy.binding_count == 0U && !policy.has_version);
  CHECK(!femu_ps_registry_policy_grants(reg, ps2_s(PS3_T), ps2_s("roles/pubsub.viewer"),
                                        ps2_s("user:a@example.com")));

  /* The compare-and-swap: the first writer wins, the second holds a stale etag. */
  femu_ps_policy_t written;
  memset(&written, 0, sizeof(written));
  PS3_OK(femu_ps_registry_set_policy(reg, ps2_s(PS3_T), ps2_s("AAAB"), true, 3U, bindings, 3U, &written, &err));
  CHECK(written.has_version && written.version == 1U && ps2_slice_is(written.etag, "AAABAAAAAAAB"));
  CHECK(written.binding_count == 3U && ps2_slice_is(written.bindings[0].role, "roles/pubsub.viewer"));
  CHECK(written.bindings[0].member_count == 2U && ps2_slice_is(written.bindings[0].members[0], "user:b@example.com"));
  CHECK(ps2_slice_is(written.bindings[0].members[1], "user:a@example.com"));
  CHECK(ps2_slice_is(written.bindings[1].role, "roles/pubsub.editor") && written.bindings[1].member_count == 1U);
  CHECK(ps2_slice_is(written.bindings[2].role, "roles/pubsub.viewer") && written.bindings[2].member_count == 0U);
  CHECK(written.bindings[0].role.ptr != bindings[0].role.ptr);
  PS3_FAILS(femu_ps_registry_set_policy(reg, ps2_s(PS3_T), ps2_s("AAAB"), false, 0U, NULL, 0U, NULL, &err),
            FEMU_PS_FAILED_PRECONDITION, "resource policy etag does not match");
  PS3_OK(femu_ps_registry_get_policy(reg, ps2_s(PS3_T), &policy, &err));
  CHECK(policy.binding_count == 3U && ps2_slice_is(policy.etag, "AAABAAAAAAAB") && policy.version == 1U);

  CHECK(femu_ps_registry_policy_grants(reg, ps2_s(PS3_T), ps2_s("roles/pubsub.viewer"), ps2_s("user:a@example.com")));
  CHECK(femu_ps_registry_policy_grants(reg, ps2_s(PS3_T), ps2_s("roles/pubsub.viewer"), ps2_s("user:b@example.com")));
  CHECK(femu_ps_registry_policy_grants(reg, ps2_s(PS3_T), ps2_s("roles/pubsub.editor"), ps2_s("user:a@example.com")));
  CHECK(!femu_ps_registry_policy_grants(reg, ps2_s(PS3_T), ps2_s("roles/pubsub.editor"),
                                        ps2_s("user:b@example.com")));
  CHECK(!femu_ps_registry_policy_grants(reg, ps2_s(PS3_T), ps2_s("roles/pubsub.admin"), ps2_s("user:a@example.com")));
  CHECK(!femu_ps_registry_policy_grants(reg, ps2_s(PS3_T), ps2_s("roles/pubsub.viewer"), ps2_s("user:a@example.co")));
  CHECK(!femu_ps_registry_policy_grants(reg, ps2_s(PS3_T), ps2_s("roles/pubsub.viewe"), ps2_s("user:a@example.com")));
  /* A grant on the topic is not a grant on the subscription or on an absent resource. */
  CHECK(!femu_ps_registry_policy_grants(reg, ps2_s(PS3_S), ps2_s("roles/pubsub.viewer"),
                                        ps2_s("user:a@example.com")));
  CHECK(!femu_ps_registry_policy_grants(reg, ps2_s("projects/p/topics/absent"), ps2_s("roles/pubsub.viewer"),
                                        ps2_s("user:a@example.com")));

  /* The next write needs the new etag; absent, 0, 1 and 3 are the accepted versions; `out` may be NULL. */
  PS3_OK(femu_ps_registry_set_policy(reg, ps2_s(PS3_T), ps2_s("AAABAAAAAAAB"), false, 9U, NULL, 0U, NULL, &err));
  PS3_OK(femu_ps_registry_get_policy(reg, ps2_s(PS3_T), &policy, &err));
  CHECK(ps2_slice_is(policy.etag, "AAABAAAAAAAC") && policy.binding_count == 0U && policy.has_version);
  CHECK(!femu_ps_registry_policy_grants(reg, ps2_s(PS3_T), ps2_s("roles/pubsub.viewer"),
                                        ps2_s("user:a@example.com")));
  PS3_OK(femu_ps_registry_set_policy(reg, ps2_s(PS3_T), ps2_s("AAABAAAAAAAC"), true, 0U, bindings, 1U, &policy, &err));
  PS3_OK(femu_ps_registry_set_policy(reg, ps2_s(PS3_T), policy.etag, true, 1U, bindings, 1U, &policy, &err));
  CHECK(ps2_slice_is(policy.etag, "AAABAAAAAAAE") && policy.binding_count == 1U);
  /* The subscription's policy is separate. */
  PS3_OK(femu_ps_registry_set_policy(reg, ps2_s(PS3_S), ps2_s("AAAC"), false, 0U, bindings + 1, 1U, &policy, &err));
  CHECK(ps2_slice_is(policy.etag, "AAACAAAAAAAB"));
  CHECK(femu_ps_registry_policy_grants(reg, ps2_s(PS3_S), ps2_s("roles/pubsub.editor"), ps2_s("user:a@example.com")));
  CHECK(!femu_ps_registry_policy_grants(reg, ps2_s(PS3_S), ps2_s("roles/pubsub.viewer"),
                                        ps2_s("user:b@example.com")));

  /* A missing resource; a snapshot has no policy. */
  PS3_FAILS(femu_ps_registry_get_policy(reg, ps2_s("projects/p/topics/absent"), &policy, &err), FEMU_PS_NOT_FOUND,
            "resource projects/p/topics/absent not found");
  PS3_FAILS(femu_ps_registry_set_policy(reg, ps2_s("projects/p/topics/absent"), ps2_s(""), false, 0U, NULL, 0U, NULL,
                                        &err),
            FEMU_PS_NOT_FOUND, "resource projects/p/topics/absent not found");
  PS3_OK(ps3_create_snapshot(reg, "projects/p/snapshots/x-0", PS3_S, 0, &err));
  PS3_FAILS(femu_ps_registry_get_policy(reg, ps2_s("projects/p/snapshots/x-0"), &policy, &err), FEMU_PS_NOT_FOUND,
            "resource projects/p/snapshots/x-0 not found");

  /* A re-created resource starts from a fresh policy with a new incarnation: the old etag is dead. */
  PS3_OK(femu_ps_registry_delete_topic(reg, ps2_s(PS3_T), &err));
  PS3_FAILS(femu_ps_registry_get_policy(reg, ps2_s(PS3_T), &policy, &err), FEMU_PS_NOT_FOUND,
            "resource " PS3_T " not found");
  PS3_OK(ps3_create_topic(reg, PS3_T, &err));
  PS3_OK(femu_ps_registry_get_policy(reg, ps2_s(PS3_T), &policy, &err));
  CHECK(ps2_slice_is(policy.etag, "AAAD") && policy.binding_count == 0U && !policy.has_version);
  PS3_FAILS(femu_ps_registry_set_policy(reg, ps2_s(PS3_T), ps2_s("AAABAAAAAAAE"), false, 0U, NULL, 0U, NULL, &err),
            FEMU_PS_FAILED_PRECONDITION, "resource policy etag does not match");
  PS3_FAILS(femu_ps_registry_set_policy(reg, ps2_s(PS3_T), ps2_s("AAAB"), false, 0U, NULL, 0U, NULL, &err),
            FEMU_PS_FAILED_PRECONDITION, "resource policy etag does not match");
  /* `clear` keeps incarnations moving, so etags of the old world never match. */
  femu_ps_registry_clear(reg);
  PS3_OK(ps3_create_topic(reg, PS3_T, &err));
  PS3_OK(femu_ps_registry_get_policy(reg, ps2_s(PS3_T), &policy, &err));
  CHECK(ps2_slice_is(policy.etag, "AAAE"));

  /* The revision space: the last revision is written, the one after is refused and changes nothing. */
  CHECK(femu_ps_registry_debug_set_policy_revision(reg, ps2_s(PS3_T), 0xfffffffffffeULL));
  CHECK(!femu_ps_registry_debug_set_policy_revision(reg, ps2_s("projects/p/topics/absent"), 1U));
  PS3_OK(femu_ps_registry_set_policy(reg, ps2_s(PS3_T), ps2_s("AAAE"), false, 0U, bindings, 1U, &policy, &err));
  CHECK(ps2_slice_is(policy.etag, "AAAE////////"));
  PS3_FAILS(femu_ps_registry_set_policy(reg, ps2_s(PS3_T), ps2_s("AAAE////////"), false, 0U, NULL, 0U, NULL, &err),
            FEMU_PS_RESOURCE_EXHAUSTED, "resource policy revision space exhausted");
  PS3_OK(femu_ps_registry_get_policy(reg, ps2_s(PS3_T), &policy, &err));
  CHECK(policy.binding_count == 1U && ps2_slice_is(policy.etag, "AAAE////////"));
  /* A bad version is reported before the exhausted revision space. */
  PS3_FAILS(femu_ps_registry_set_policy(reg, ps2_s(PS3_T), ps2_s("AAAE////////"), true, 2U, NULL, 0U, NULL, &err),
            FEMU_PS_INVALID_ARGUMENT, "unsupported resource policy version");
  femu_ps_registry_free(reg);
}

/* --- Limits --- */

static FEMU_TEST_NOINLINE void test_ps_3_limits(void) {
  {
    /* Room for more entries than a table can hold is refused, not wrapped: `count + extra` past SIZE_MAX, and a
     * capacity whose byte size passes SIZE_MAX, both fail like an allocation failure. */
    femu_ps_registry_t *big = femu_ps_registry_new();
    femu_ps_error_t berr;
    memset(&berr, 0, sizeof(berr));
    CHECK(big != NULL && ps3_create_topic(big, PS3_T, &berr));
    CHECK(!femu_ps_registry_debug_reserve_topics(big, SIZE_MAX));
    CHECK(!femu_ps_registry_debug_reserve_topics(big, (size_t)1 << 62));
    CHECK(femu_ps_registry_debug_reserve_topics(big, 100U));
    CHECK(ps3_create_topic(big, "projects/p/topics/u-0", &berr));
    femu_ps_registry_free(big);
  }

  femu_ps_registry_t *reg = femu_ps_registry_new();
  CHECK(reg != NULL);
  char name[64];
  /* Topics: 10,000 across all projects, inserted out of order. */
  for (unsigned i = 0U; i < FEMU_PS_MAX_TOPICS; i++) {
    unsigned k = (i * 7919U) % FEMU_PS_MAX_TOPICS;
    snprintf(name, sizeof(name), "projects/%s/topics/t-%05u", (k & 1U) != 0U ? "p" : "q", k);
    PS3_OK(ps3_create_topic(reg, name, &err));
  }
  CHECK(femu_ps_registry_topic_count(reg) == FEMU_PS_MAX_TOPICS);
  PS3_FAILS(ps3_create_topic(reg, "projects/p/topics/one-more", &err), FEMU_PS_RESOURCE_EXHAUSTED,
            "the maximum of 10000 topics has been reached");
  PS3_FAILS(ps3_create_topic(reg, "projects/other/topics/one-more", &err), FEMU_PS_RESOURCE_EXHAUSTED,
            "the maximum of 10000 topics has been reached");
  /* An existing name is still reported as existing at the limit. */
  PS3_FAILS(ps3_create_topic(reg, "projects/p/topics/t-00001", &err), FEMU_PS_ALREADY_EXISTS,
            "topic projects/p/topics/t-00001 already exists");
  CHECK(femu_ps_registry_topic_count(reg) == FEMU_PS_MAX_TOPICS);
  femu_ps_names_t names;
  CHECK(femu_ps_registry_list_topics(reg, ps2_s("p"), &names));
  CHECK(names.count == FEMU_PS_MAX_TOPICS / 2U);
  CHECK(ps2_slice_is(names.items[0], "projects/p/topics/t-00001"));
  CHECK(ps2_slice_is(names.items[names.count - 1U], "projects/p/topics/t-09999"));
  for (size_t i = 1U; i < names.count; i++) {
    CHECK(names.items[i - 1U].len == names.items[i].len);
    CHECK(memcmp(names.items[i - 1U].ptr, names.items[i].ptr, names.items[i].len) < 0);
  }
  /* A page of the largest size over the full list, and its cursor. */
  femu_ps_page_t page;
  PS3_OK(femu_ps_registry_paginate(reg, ps2_s("projects/p/topics"), names.items, names.count, 1000, ps2_s(""), true,
                                   &page, &err));
  CHECK(page.first == 0U && page.count == 1000U && page.next_page_token.len == FEMU_PS_PAGE_TOKEN_LEN);
  char cursor[FEMU_PS_PAGE_TOKEN_LEN + 1U];
  memcpy(cursor, page.token, sizeof(cursor));
  PS3_OK(femu_ps_registry_paginate(reg, ps2_s("projects/p/topics"), names.items, names.count, 1000, ps2_s(cursor),
                                   true, &page, &err));
  CHECK(page.first == 1000U && page.count == 1000U);
  PS3_OK(femu_ps_registry_paginate(reg, ps2_s("projects/p/topics"), names.items, names.count, 0, ps2_s(""), true,
                                   &page, &err));
  CHECK(page.count == 5000U && page.next_page_token.len == 0U);
  PS3_OK(femu_ps_registry_paginate(reg, ps2_s("projects/p/topics"), names.items, names.count, 0, ps2_s(""), false,
                                   &page, &err));
  CHECK(page.count == 1000U && ps2_slice_is(page.next_page_token, "projects/p/topics/t-02001"));
  femu_ps_names_free(&names);
  /* Deleting one makes room for exactly one. */
  PS3_OK(femu_ps_registry_delete_topic(reg, ps2_s("projects/q/topics/t-00000"), &err));
  PS3_OK(ps3_create_topic(reg, "projects/p/topics/one-more", &err));
  PS3_FAILS(ps3_create_topic(reg, "projects/p/topics/two-more", &err), FEMU_PS_RESOURCE_EXHAUSTED,
            "the maximum of 10000 topics has been reached");

  /* Subscriptions: 10,000. */
  for (unsigned i = 0U; i < FEMU_PS_MAX_SUBSCRIPTIONS; i++) {
    unsigned k = (i * 7919U) % FEMU_PS_MAX_SUBSCRIPTIONS;
    snprintf(name, sizeof(name), "projects/p/subscriptions/s-%05u", k);
    PS3_OK(ps3_create_sub(reg, name, "projects/p/topics/t-00001", &err));
  }
  CHECK(femu_ps_registry_subscription_count(reg) == FEMU_PS_MAX_SUBSCRIPTIONS);
  PS3_FAILS(ps3_create_sub(reg, "projects/p/subscriptions/one-more", "projects/p/topics/t-00001", &err),
            FEMU_PS_RESOURCE_EXHAUSTED, "the maximum of 10000 subscriptions has been reached");
  /* The missing topic is reported before the limit. */
  PS3_FAILS(ps3_create_sub(reg, "projects/p/subscriptions/one-more", "projects/p/topics/absent", &err),
            FEMU_PS_NOT_FOUND, "topic projects/p/topics/absent not found");
  PS3_OK(femu_ps_registry_topic_subscriptions(reg, ps2_s("projects/p/topics/t-00001"), &names, &err));
  CHECK(names.count == FEMU_PS_MAX_SUBSCRIPTIONS);
  femu_ps_names_free(&names);
  PS3_OK(femu_ps_registry_delete_subscription(reg, ps2_s("projects/p/subscriptions/s-09999"), &err));
  PS3_OK(ps3_create_sub(reg, "projects/p/subscriptions/one-more", "projects/p/topics/t-00001", &err));
  CHECK(femu_ps_registry_subscription_count(reg) == FEMU_PS_MAX_SUBSCRIPTIONS);

  /* Snapshots: 10,000; an expired one makes room. */
  PS3_OK(ps3_create_snapshot(reg, "projects/p/snapshots/early", "projects/p/subscriptions/s-00000", 0, &err));
  for (unsigned i = 1U; i < FEMU_PS_MAX_SNAPSHOTS; i++) {
    unsigned k = (i * 7919U) % FEMU_PS_MAX_SNAPSHOTS;
    snprintf(name, sizeof(name), "projects/p/snapshots/n-%05u", k);
    PS3_OK(ps3_create_snapshot(reg, name, "projects/p/subscriptions/s-00000", 100, &err));
  }
  CHECK(femu_ps_registry_snapshot_count(reg) == FEMU_PS_MAX_SNAPSHOTS);
  PS3_FAILS(ps3_create_snapshot(reg, "projects/p/snapshots/one-more", "projects/p/subscriptions/s-00000", 100, &err),
            FEMU_PS_RESOURCE_EXHAUSTED, "the maximum of 10000 snapshots has been reached");
  PS3_FAILS(ps3_create_snapshot(reg, "", "projects/p/subscriptions/s-00000", 100, &err), FEMU_PS_RESOURCE_EXHAUSTED,
            "the maximum of 10000 snapshots has been reached");
  PS3_FAILS(ps3_create_snapshot(reg, "projects/p/snapshots/early", "projects/p/subscriptions/s-00000", 100, &err),
            FEMU_PS_ALREADY_EXISTS, "snapshot projects/p/snapshots/early already exists");
  PS3_OK(ps3_create_snapshot(reg, "projects/p/snapshots/one-more", "projects/p/subscriptions/s-00000", PS3_WEEK_NANOS,
                             &err));
  CHECK(femu_ps_registry_snapshot_count(reg) == FEMU_PS_MAX_SNAPSHOTS);

  /* Policy incarnations: 0xffffff is the last one. A refused creation registers nothing. */
  femu_ps_registry_clear(reg);
  femu_ps_registry_debug_set_policy_incarnation(reg, 0xfffffdU);
  PS3_OK(ps3_create_topic(reg, PS3_T, &err));
  femu_ps_policy_t policy;
  PS3_OK(femu_ps_registry_get_policy(reg, ps2_s(PS3_T), &policy, &err));
  CHECK(ps2_slice_is(policy.etag, "///+"));
  PS3_OK(ps3_create_sub(reg, PS3_S, PS3_T, &err));
  PS3_OK(femu_ps_registry_get_policy(reg, ps2_s(PS3_S), &policy, &err));
  CHECK(ps2_slice_is(policy.etag, "////"));
  PS3_FAILS(ps3_create_topic(reg, "projects/p/topics/t2-0", &err), FEMU_PS_RESOURCE_EXHAUSTED,
            "resource policy incarnation space exhausted");
  PS3_FAILS(ps3_create_sub(reg, "projects/p/subscriptions/s2-0", PS3_T, &err), FEMU_PS_RESOURCE_EXHAUSTED,
            "resource policy incarnation space exhausted");
  CHECK(femu_ps_registry_topic_count(reg) == 1U && femu_ps_registry_subscription_count(reg) == 1U);
  CHECK(!femu_ps_registry_topic_exists(reg, ps2_s("projects/p/topics/t2-0")));
  CHECK(ps3_topic_subs_are(reg, PS3_T, PS3_S));
  /* The refused topic did not consume a topic incarnation. */
  femu_ps_registry_debug_set_policy_incarnation(reg, 5U);
  PS3_OK(ps3_create_topic(reg, "projects/p/topics/t2-0", &err));
  femu_ps_topic_t first;
  femu_ps_topic_t second;
  PS3_OK(femu_ps_registry_get_topic(reg, ps2_s(PS3_T), &first, &err));
  PS3_OK(femu_ps_registry_get_topic(reg, ps2_s("projects/p/topics/t2-0"), &second, &err));
  CHECK(second.incarnation == first.incarnation + 1U);
  femu_ps_registry_free(reg);
}

/* --- Project isolation --- */

typedef struct {
  const char *keep;
  size_t calls;
} ps3_pred_t;

static bool ps3_not_kept(void *ctx, femu_slice_t project) {
  ps3_pred_t *p = ctx;
  p->calls++;
  return !ps2_slice_is(project, p->keep);
}

static bool ps3_never(void *ctx, femu_slice_t project) {
  (void)project;
  ((ps3_pred_t *)ctx)->calls++;
  return false;
}

static FEMU_TEST_NOINLINE void test_ps_3_project_isolation(void) {
  femu_ps_registry_t *reg = femu_ps_registry_new();
  CHECK(reg != NULL);
  /* The same ids in two projects, and a project whose id extends the other's. */
  static const char *const kProjects[3] = {"p", "q", "pp"};
  char topic[64];
  char sub[64];
  char snap[64];
  for (size_t i = 0U; i < 3U; i++) {
    snprintf(topic, sizeof(topic), "projects/%s/topics/t-0", kProjects[i]);
    snprintf(sub, sizeof(sub), "projects/%s/subscriptions/s-0", kProjects[i]);
    snprintf(snap, sizeof(snap), "projects/%s/snapshots/n-0", kProjects[i]);
    PS3_OK(ps3_create_topic(reg, topic, &err));
    PS3_OK(ps3_create_sub(reg, sub, topic, &err));
    PS3_OK(ps3_create_snapshot(reg, snap, sub, 0, &err));
  }
  /* Each project lists only its own resources. */
  CHECK(ps3_topics_are(reg, "p", "projects/p/topics/t-0") && ps3_topics_are(reg, "q", "projects/q/topics/t-0"));
  CHECK(ps3_subs_are(reg, "p", "projects/p/subscriptions/s-0") && ps3_subs_are(reg, "pp", "projects/pp/subscriptions/s-0"));
  CHECK(ps3_snapshots_are(reg, "p", 0, "projects/p/snapshots/n-0"));
  CHECK(ps3_snapshots_are(reg, "q", 0, "projects/q/snapshots/n-0"));
  CHECK(ps3_topic_subs_are(reg, "projects/p/topics/t-0", "projects/p/subscriptions/s-0"));

  /* Changing q's resources leaves p's untouched. */
  PS3_OK(femu_ps_registry_update_ack_deadline(reg, ps2_s("projects/q/subscriptions/s-0"), 77U, &err));
  femu_ps_attr_t label[1] = {{ps2_s("owner"), ps2_s("q")}};
  femu_ps_topic_update_t update;
  memset(&update, 0, sizeof(update));
  update.set_labels = true;
  update.labels = label;
  update.label_count = 1U;
  PS3_OK(femu_ps_registry_update_topic(reg, ps2_s("projects/q/topics/t-0"), &update, true, &err));
  PS3_OK(femu_ps_registry_update_snapshot(reg, ps2_s("projects/q/snapshots/n-0"), label, 1U, 0, NULL, &err));
  femu_ps_policy_t policy;
  PS3_OK(femu_ps_registry_get_policy(reg, ps2_s("projects/q/topics/t-0"), &policy, &err));
  femu_slice_t member[1] = {ps2_s("user:q@example.com")};
  femu_ps_binding_t binding[1] = {{ps2_s("roles/pubsub.admin"), member, 1U}};
  PS3_OK(femu_ps_registry_set_policy(reg, ps2_s("projects/q/topics/t-0"), policy.etag, false, 0U, binding, 1U, NULL,
                                     &err));
  femu_ps_subscription_config_t got;
  femu_ps_topic_t got_topic;
  femu_ps_snapshot_t got_snap;
  PS3_OK(femu_ps_registry_get_subscription(reg, ps2_s("projects/p/subscriptions/s-0"), &got, &err));
  CHECK(got.ack_deadline_seconds == 10U);
  PS3_OK(femu_ps_registry_get_topic(reg, ps2_s("projects/p/topics/t-0"), &got_topic, &err));
  CHECK(got_topic.label_count == 0U);
  PS3_OK(femu_ps_registry_get_snapshot(reg, ps2_s("projects/p/snapshots/n-0"), 0, &got_snap, &err));
  CHECK(got_snap.label_count == 0U && ps2_slice_is(got_snap.owner_project, "p"));
  CHECK(!femu_ps_registry_policy_grants(reg, ps2_s("projects/p/topics/t-0"), ps2_s("roles/pubsub.admin"),
                                        ps2_s("user:q@example.com")));
  CHECK(femu_ps_registry_policy_grants(reg, ps2_s("projects/q/topics/t-0"), ps2_s("roles/pubsub.admin"),
                                       ps2_s("user:q@example.com")));
  /* q's etag does not open p's policy. */
  femu_ps_policy_t q_policy;
  PS3_OK(femu_ps_registry_get_policy(reg, ps2_s("projects/q/topics/t-0"), &q_policy, &err));
  PS3_FAILS(femu_ps_registry_set_policy(reg, ps2_s("projects/p/topics/t-0"), q_policy.etag, false, 0U, binding, 1U, NULL,
                                        &err),
            FEMU_PS_FAILED_PRECONDITION, "resource policy etag does not match");

  /* A snapshot cannot be created in another project than its subscription's, named or not. */
  PS3_FAILS(ps3_create_snapshot(reg, "projects/q/snapshots/stolen", "projects/p/subscriptions/s-0", 0, &err),
            FEMU_PS_INVALID_ARGUMENT, "snapshot and subscription must belong to the same project");
  PS3_FAILS(ps3_create_snapshot(reg, "projects/pp/snapshots/stolen", "projects/p/subscriptions/s-0", 0, &err),
            FEMU_PS_INVALID_ARGUMENT, "snapshot and subscription must belong to the same project");
  CHECK(ps3_snapshots_are(reg, "q", 0, "projects/q/snapshots/n-0"));
  /* A name of p never resolves to q's resource of the same id. */
  PS3_OK(femu_ps_registry_delete_subscription(reg, ps2_s("projects/q/subscriptions/s-0"), &err));
  PS3_FAILS(femu_ps_registry_delete_subscription(reg, ps2_s("projects/q/subscriptions/s-0"), &err), FEMU_PS_NOT_FOUND,
            "subscription projects/q/subscriptions/s-0 not found");
  CHECK(ps3_subs_are(reg, "p", "projects/p/subscriptions/s-0") && ps3_subs_are(reg, "q", ""));
  PS3_OK(femu_ps_registry_delete_snapshot(reg, ps2_s("projects/q/snapshots/n-0"), 0, &err));
  CHECK(ps3_snapshots_are(reg, "p", 0, "projects/p/snapshots/n-0") && ps3_snapshots_are(reg, "q", 0, ""));

  /* A subscription of q on p's topic (the reference allows it) is detached when p is cleared, and survives. */
  PS3_OK(ps3_create_sub(reg, "projects/q/subscriptions/cross", "projects/p/topics/t-0", &err));
  PS3_OK(ps3_create_snapshot(reg, "projects/q/snapshots/cross", "projects/q/subscriptions/cross", 0, &err));
  CHECK(ps3_topic_subs_are(reg, "projects/p/topics/t-0", "projects/p/subscriptions/s-0,projects/q/subscriptions/cross"));
  femu_ps_registry_clear_project(reg, ps2_s("p"));
  CHECK(ps3_topics_are(reg, "p", "") && ps3_subs_are(reg, "p", "") && ps3_snapshots_are(reg, "p", 0, ""));
  CHECK(ps3_topics_are(reg, "q", "projects/q/topics/t-0") && ps3_topics_are(reg, "pp", "projects/pp/topics/t-0"));
  CHECK(ps3_subs_are(reg, "pp", "projects/pp/subscriptions/s-0"));
  CHECK(ps3_subs_are(reg, "q", "projects/q/subscriptions/cross"));
  CHECK(ps3_snapshots_are(reg, "pp", 0, "projects/pp/snapshots/n-0"));
  CHECK(ps3_snapshots_are(reg, "q", 0, "projects/q/snapshots/cross"));
  CHECK(ps2_slice_is(femu_ps_registry_reported_topic(reg, ps2_s("projects/q/subscriptions/cross")),
                     FEMU_PS_DELETED_TOPIC));
  CHECK(femu_ps_registry_topic_count(reg) == 2U && femu_ps_registry_subscription_count(reg) == 2U);
  CHECK(femu_ps_registry_snapshot_count(reg) == 2U);
  /* The public lookup also substitutes the sentinel for missing topics. Verify the underlying attachment itself. */
  femu_ps_sub_ref_t cross, retained;
  CHECK(femu_ps_registry_sub_ref(reg, ps2_s("projects/q/subscriptions/cross"), &cross));
  CHECK(!cross.attached && ps2_slice_is(cross.config->topic, FEMU_PS_DELETED_TOPIC));
  CHECK(femu_ps_registry_sub_ref(reg, ps2_s("projects/pp/subscriptions/s-0"), &retained));
  CHECK(retained.attached && ps2_slice_is(retained.config->topic, "projects/pp/topics/t-0"));
  /* Clearing a project that owns nothing, or the empty project, changes nothing. */
  femu_ps_registry_clear_project(reg, ps2_s("absent"));
  femu_ps_registry_clear_project(reg, ps2_s(""));
  CHECK(femu_ps_registry_topic_count(reg) == 2U && femu_ps_registry_subscription_count(reg) == 2U);

  /* `clear_projects_where` sees the owners of topics, subscriptions, snapshots and cursors. */
  PS3_OK(ps3_create_topic(reg, "projects/only-topic/topics/t-0", &err));
  PS3_OK(ps3_create_sub(reg, "projects/only-sub/subscriptions/s-0", "projects/q/topics/t-0", &err));
  PS3_OK(ps3_create_sub(reg, "projects/snap-owner/subscriptions/s-0", "projects/q/topics/t-0", &err));
  PS3_OK(ps3_create_snapshot(reg, "projects/snap-owner/snapshots/n-0", "projects/snap-owner/subscriptions/s-0", 0, &err));
  PS3_OK(femu_ps_registry_delete_subscription(reg, ps2_s("projects/snap-owner/subscriptions/s-0"), &err));
  femu_slice_t names[2] = {ps2_s("a"), ps2_s("b")};
  femu_ps_page_t page;
  PS3_OK(femu_ps_registry_paginate(reg, ps2_s("projects/only-cursor/topics"), names, 2U, 1, ps2_s(""), true, &page,
                                   &err));
  char cursor[FEMU_PS_PAGE_TOKEN_LEN + 1U];
  memcpy(cursor, page.token, sizeof(cursor));
  PS3_OK(femu_ps_registry_paginate(reg, ps2_s("projects/pp/topics"), names, 2U, 1, ps2_s(""), true, &page, &err));
  ps3_pred_t never = {"", 0U};
  CHECK(femu_ps_registry_clear_projects_where(reg, ps3_never, &never));
  CHECK(never.calls >= 6U && femu_ps_registry_topic_count(reg) == 3U);
  ps3_pred_t keep = {"pp", 0U};
#ifdef FEMU_TEST_ALLOC_COUNTERS
  femu_ps_registry_debug_fail_at(1U);
#endif
  CHECK(femu_ps_registry_clear_projects_where(reg, ps3_not_kept, &keep));
#ifdef FEMU_TEST_ALLOC_COUNTERS
  CHECK(femu_ps_registry_debug_allocs() == 0U);
  femu_ps_registry_debug_fail_at(0U);
#endif
  CHECK(femu_ps_registry_topic_count(reg) == 1U && femu_ps_registry_subscription_count(reg) == 1U);
  CHECK(femu_ps_registry_snapshot_count(reg) == 1U);
  CHECK(ps3_topics_are(reg, "pp", "projects/pp/topics/t-0") && ps3_snapshots_are(reg, "pp", 0, "projects/pp/snapshots/n-0"));
  CHECK(ps3_snapshots_are(reg, "snap-owner", 0, "") && ps3_topics_are(reg, "only-topic", ""));
  CHECK(ps3_subs_are(reg, "only-sub", ""));
  femu_slice_t only_b[1] = {ps2_s("b")};
  PS3_FAILS_LIKE(femu_ps_registry_paginate(reg, ps2_s("projects/only-cursor/topics"), only_b, 1U, 1, ps2_s(cursor),
                                           true, &page, &err),
                 FEMU_PS_INVALID_ARGUMENT, "Invalid page token given (token=");
  PS3_OK(femu_ps_registry_paginate(reg, ps2_s("projects/pp/topics"), only_b, 1U, 1, ps2_s(cursor), true, &page, &err));
  /* Nothing left that matches: the predicate is asked and nothing changes. */
  keep.calls = 0U;
  CHECK(femu_ps_registry_clear_projects_where(reg, ps3_not_kept, &keep));
  CHECK(keep.calls > 0U && femu_ps_registry_topic_count(reg) == 1U);
  femu_ps_registry_free(reg);
}

/* --- Hostile input --- */

static FEMU_TEST_NOINLINE void test_ps_3_hostile_input(void) {
  femu_ps_registry_t *reg = ps3_registry();
  /* Names with NUL, control characters, traversal, wrong collections and empty parts are refused by every entry. */
  static const struct {
    const char *name;
    size_t len;
  } kBad[] = {
      PS3_BYTES(""),
      PS3_BYTES("projects/p/topics/topic\0x"),
      PS3_BYTES("projects/p\0/topics/topic"),
      PS3_BYTES("projects/p/topics/topic\n"),
      PS3_BYTES("projects/p/topics/\x01topic"),
      PS3_BYTES("projects/p/topics/../topic"),
      PS3_BYTES("projects/p/topics/"),
      PS3_BYTES("projects//topics/topic"),
      PS3_BYTES("projects/p/topics/topic/extra"),
      PS3_BYTES("projects/p/topic/topic"),
      PS3_BYTES("PROJECTS/p/topics/topic"),
      PS3_BYTES("projects/p/topics/topic "),
      PS3_BYTES("projects/p/topics/\xff\xfe" "xyz"),
      PS3_BYTES("projects/p/topics/ab"),
  };
  femu_ps_topic_t topic;
  femu_ps_subscription_config_t config;
  femu_ps_names_t names;
  femu_ps_topic_update_t topic_update;
  memset(&topic_update, 0, sizeof(topic_update));
  femu_ps_subscription_update_t sub_update;
  memset(&sub_update, 0, sizeof(sub_update));
  for (size_t i = 0U; i < sizeof(kBad) / sizeof(kBad[0]); i++) {
    femu_slice_t bad = femu_slice_from_bytes((const uint8_t *)kBad[i].name, kBad[i].len);
    memset(&topic, 0, sizeof(topic));
    topic.name = bad;
    topic.kms_key_name = ps2_s("");
    PS3_FAILS_LIKE(femu_ps_registry_create_topic(reg, &topic, &err), FEMU_PS_INVALID_ARGUMENT, "");
    PS3_FAILS_LIKE(femu_ps_registry_get_topic(reg, bad, &topic, &err), FEMU_PS_INVALID_ARGUMENT, "");
    PS3_FAILS_LIKE(femu_ps_registry_update_topic(reg, bad, &topic_update, true, &err), FEMU_PS_INVALID_ARGUMENT, "");
    PS3_FAILS_LIKE(femu_ps_registry_delete_topic(reg, bad, &err), FEMU_PS_INVALID_ARGUMENT, "");
    PS3_FAILS_LIKE(femu_ps_registry_topic_subscriptions(reg, bad, &names, &err), FEMU_PS_INVALID_ARGUMENT, "");
    PS3_FAILS_LIKE(femu_ps_registry_list_topic_snapshots(reg, bad, 0, &names, &err), FEMU_PS_INVALID_ARGUMENT, "");
    CHECK(!femu_ps_registry_topic_exists(reg, bad));
    /* The same bytes as a subscription name, a subscription's topic and a dead-letter topic. */
    config = ps3_config("x", PS3_T);
    config.name = bad;
    PS3_FAILS_LIKE(femu_ps_registry_create_subscription(reg, &config, &err), FEMU_PS_INVALID_ARGUMENT, "");
    config = ps3_config("projects/p/subscriptions/fresh", PS3_T);
    config.topic = bad;
    PS3_FAILS_LIKE(femu_ps_registry_create_subscription(reg, &config, &err), FEMU_PS_INVALID_ARGUMENT, "");
    config.topic = ps2_s(PS3_T);
    config.has_dead_letter_policy = true;
    config.max_delivery_attempts = 5U;
    config.dead_letter_topic = bad;
    PS3_FAILS_LIKE(femu_ps_registry_create_subscription(reg, &config, &err), FEMU_PS_INVALID_ARGUMENT, "");
    PS3_FAILS_LIKE(femu_ps_registry_get_subscription(reg, bad, &config, &err), FEMU_PS_INVALID_ARGUMENT, "");
    PS3_FAILS_LIKE(femu_ps_registry_delete_subscription(reg, bad, &err), FEMU_PS_INVALID_ARGUMENT, "");
    PS3_FAILS_LIKE(femu_ps_registry_update_ack_deadline(reg, bad, 10U, &err), FEMU_PS_INVALID_ARGUMENT, "");
    PS3_FAILS_LIKE(femu_ps_registry_update_push_config(reg, bad, ps2_s(""), NULL, 0U, &err), FEMU_PS_INVALID_ARGUMENT,
                   "");
    PS3_FAILS_LIKE(femu_ps_registry_update_subscription(reg, bad, &sub_update, true, &err), FEMU_PS_INVALID_ARGUMENT,
                   "");
    PS3_FAILS_LIKE(femu_ps_registry_mark_function_subscription(reg, bad, &err), FEMU_PS_INVALID_ARGUMENT, "");
    PS3_FAILS_LIKE(femu_ps_registry_create_snapshot(reg, ps2_s(""), bad, NULL, 0U, 0, NULL, NULL, &err),
                   FEMU_PS_INVALID_ARGUMENT, "");
    femu_ps_policy_t policy;
    PS3_FAILS_LIKE(femu_ps_registry_get_policy(reg, bad, &policy, &err), FEMU_PS_NOT_FOUND, "resource ");
    PS3_FAILS_LIKE(femu_ps_registry_set_policy(reg, bad, ps2_s("AAAB"), false, 0U, NULL, 0U, NULL, &err),
                   FEMU_PS_NOT_FOUND, "resource ");
  }
  static const struct {
    const char *name;
    size_t len;
  } kBadSnapshots[] = {
      PS3_BYTES(""),
      PS3_BYTES("projects/p/snapshots/snap\0x"),
      PS3_BYTES("projects/p\0/snapshots/snap"),
      PS3_BYTES("projects/p/snapshots/snap\r"),
      PS3_BYTES("projects/p/snapshots/../snap"),
      PS3_BYTES("projects/p/snapshots/snap/x"),
      PS3_BYTES("projects/p/x/snapshots/snap"),
      PS3_BYTES("projects/p/subscriptions/sub"),
      PS3_BYTES("projects/p/snapshots/snap "),
      PS3_BYTES("projects/p/snapshots/1snap"),
      PS3_BYTES("projects/p/snapshots/ab"),
  };
  femu_ps_snapshot_t snapshot;
  for (size_t i = 0U; i < sizeof(kBadSnapshots) / sizeof(kBadSnapshots[0]); i++) {
    femu_slice_t bad = femu_slice_from_bytes((const uint8_t *)kBadSnapshots[i].name, kBadSnapshots[i].len);
    if (bad.len != 0U) {
      PS3_FAILS_LIKE(femu_ps_registry_create_snapshot(reg, bad, ps2_s(PS3_S), NULL, 0U, 0, NULL, NULL, &err),
                     FEMU_PS_INVALID_ARGUMENT, "");
    }
    PS3_FAILS_LIKE(femu_ps_registry_get_snapshot(reg, bad, 0, &snapshot, &err), FEMU_PS_INVALID_ARGUMENT, "");
    PS3_FAILS_LIKE(femu_ps_registry_update_snapshot(reg, bad, NULL, 0U, 0, NULL, &err), FEMU_PS_INVALID_ARGUMENT, "");
    PS3_FAILS_LIKE(femu_ps_registry_delete_snapshot(reg, bad, 0, &err), FEMU_PS_INVALID_ARGUMENT, "");
  }
  CHECK(femu_ps_registry_topic_count(reg) == 1U && femu_ps_registry_subscription_count(reg) == 1U);
  CHECK(femu_ps_registry_snapshot_count(reg) == 0U);

  /* Ids at the length limit are accepted; one byte more is refused. */
  static char long_name[400];
  int n = snprintf(long_name, sizeof(long_name), "projects/p/topics/a");
  memset(long_name + n, 'b', 254U);
  long_name[n + 254] = '\0';
  PS3_OK(ps3_create_topic(reg, long_name, &err));
  CHECK(femu_ps_registry_topic_exists(reg, ps2_s(long_name)));
  long_name[n + 254] = 'b';
  long_name[n + 255] = '\0';
  PS3_FAILS_LIKE(ps3_create_topic(reg, long_name, &err), FEMU_PS_INVALID_ARGUMENT, "");
  n = snprintf(long_name, sizeof(long_name), "projects/p/snapshots/a");
  memset(long_name + n, 'b', 254U);
  long_name[n + 254] = '\0';
  PS3_OK(ps3_create_snapshot(reg, long_name, PS3_S, 0, &err));
  long_name[n + 254] = 'b';
  long_name[n + 255] = '\0';
  PS3_FAILS_LIKE(ps3_create_snapshot(reg, long_name, PS3_S, 0, &err), FEMU_PS_INVALID_ARGUMENT, "");

  /* A megabyte of name, token and filter: refused without being stored. */
  size_t huge_len = (size_t)1U << 20;
  uint8_t *huge = malloc(huge_len);
  CHECK(huge != NULL);
  memset(huge, 'a', huge_len);
  memcpy(huge, "projects/p/topics/", 18U);
  femu_slice_t huge_slice = femu_slice_from_bytes(huge, huge_len);
  memset(&topic, 0, sizeof(topic));
  topic.name = huge_slice;
  topic.kms_key_name = ps2_s("");
  PS3_FAILS_LIKE(femu_ps_registry_create_topic(reg, &topic, &err), FEMU_PS_INVALID_ARGUMENT, "");
  PS3_FAILS_LIKE(femu_ps_registry_create_snapshot(reg, huge_slice, ps2_s(PS3_S), NULL, 0U, 0, NULL, NULL, &err),
                 FEMU_PS_INVALID_ARGUMENT, "");
  config = ps3_config("projects/p/subscriptions/huge", PS3_T);
  config.filter = huge_slice;
  PS3_FAILS_LIKE(femu_ps_registry_create_subscription(reg, &config, &err), FEMU_PS_INVALID_ARGUMENT, "");
  femu_slice_t one[1] = {ps2_s("a")};
  femu_ps_page_t page;
  PS3_FAILS_LIKE(femu_ps_registry_paginate(reg, ps2_s("projects/p/topics"), one, 1U, 1, huge_slice, true, &page, &err),
                 FEMU_PS_INVALID_ARGUMENT, "Invalid page token given (token=");
  PS3_OK(femu_ps_registry_paginate(reg, ps2_s("projects/p/topics"), one, 1U, 1, huge_slice, false, &page, &err));
  CHECK(page.first == 1U && page.count == 0U);
  free(huge);
  /* A page token with a NUL or control bytes is an unknown cursor (strict) or just a position (emulator). */
  femu_slice_t nul_token = femu_slice_from_bytes((const uint8_t *)"a\0b", 3U);
  PS3_FAILS_LIKE(femu_ps_registry_paginate(reg, ps2_s("projects/p/topics"), one, 1U, 1, nul_token, true, &page, &err),
                 FEMU_PS_INVALID_ARGUMENT, "Invalid page token given (token=");
  PS3_OK(femu_ps_registry_paginate(reg, ps2_s("projects/p/topics"), one, 1U, 1, nul_token, false, &page, &err));
  CHECK(page.first == 1U);
  /* A 26-byte token of NULs does not match the 26 bytes of a real token. */
  static const uint8_t kZeros[FEMU_PS_PAGE_TOKEN_LEN] = {0};
  PS3_FAILS_LIKE(femu_ps_registry_paginate(reg, ps2_s("projects/p/topics"), one, 1U, 1,
                                           femu_slice_from_bytes(kZeros, sizeof(kZeros)), true, &page, &err),
                 FEMU_PS_INVALID_ARGUMENT, "Invalid page token given (token=");
  /* An etag with a NUL after the right prefix is not the etag. */
  PS3_FAILS(femu_ps_registry_set_policy(reg, ps2_s(PS3_T), femu_slice_from_bytes((const uint8_t *)"AAAB\0", 5U),
                                        false, 0U, NULL, 0U, NULL, &err),
            FEMU_PS_FAILED_PRECONDITION, "resource policy etag does not match");
  /* Role and member bytes are compared exactly, NUL included. */
  femu_slice_t member[1] = {femu_slice_from_bytes((const uint8_t *)"user:a\0b", 8U)};
  femu_ps_binding_t binding[1] = {{ps2_s("roles/x"), member, 1U}};
  PS3_OK(femu_ps_registry_set_policy(reg, ps2_s(PS3_T), ps2_s("AAAB"), false, 0U, binding, 1U, NULL, &err));
  CHECK(femu_ps_registry_policy_grants(reg, ps2_s(PS3_T), ps2_s("roles/x"), member[0]));
  CHECK(!femu_ps_registry_policy_grants(reg, ps2_s(PS3_T), ps2_s("roles/x"), ps2_s("user:a")));
  CHECK(!femu_ps_registry_policy_grants(reg, ps2_s(PS3_T), femu_slice_from_bytes((const uint8_t *)"roles/x\0", 8U),
                                        member[0]));
  femu_ps_registry_free(reg);
}

/* --- Allocation failure --- */

typedef bool (*ps3_op_t)(femu_ps_registry_t *reg, femu_ps_error_t *err);

static bool ps3_op_create_topic(femu_ps_registry_t *reg, femu_ps_error_t *err) {
  femu_ps_attr_t labels[2] = {{ps2_s("b"), ps2_s("2")}, {ps2_s("a"), ps2_s("1")}};
  femu_slice_t regions[1] = {ps2_s("us")};
  femu_ps_topic_t topic;
  memset(&topic, 0, sizeof(topic));
  topic.name = ps2_s("projects/p/topics/fresh");
  topic.labels = labels;
  topic.label_count = 2U;
  topic.has_storage_policy = true;
  topic.allowed_persistence_regions = regions;
  topic.region_count = 1U;
  topic.kms_key_name = ps2_s("k");
  return femu_ps_registry_create_topic(reg, &topic, err);
}

static bool ps3_op_update_topic(femu_ps_registry_t *reg, femu_ps_error_t *err) {
  femu_ps_attr_t labels[1] = {{ps2_s("new"), ps2_s("1")}};
  femu_ps_topic_update_t update;
  memset(&update, 0, sizeof(update));
  update.set_labels = true;
  update.labels = labels;
  update.label_count = 1U;
  return femu_ps_registry_update_topic(reg, ps2_s(PS3_T), &update, true, err);
}

static bool ps3_op_create_sub(femu_ps_registry_t *reg, femu_ps_error_t *err) {
  femu_ps_subscription_config_t c = ps3_config("projects/p/subscriptions/fresh", PS3_T);
  c.filter = ps2_s("attributes:x");
  c.push_endpoint = ps2_s("https://example.com/");
  return femu_ps_registry_create_subscription(reg, &c, err);
}

static bool ps3_op_update_sub(femu_ps_registry_t *reg, femu_ps_error_t *err) {
  femu_ps_subscription_update_t u;
  memset(&u, 0, sizeof(u));
  u.set_ack_deadline = true;
  u.ack_deadline_seconds = 42U;
  u.set_push_config = true;
  u.push_endpoint = ps2_s("https://example.com/new");
  return femu_ps_registry_update_subscription(reg, ps2_s(PS3_S), &u, true, err);
}

static bool ps3_op_update_push(femu_ps_registry_t *reg, femu_ps_error_t *err) {
  return femu_ps_registry_update_push_config(reg, ps2_s(PS3_S), ps2_s("https://example.com/new"), NULL, 0U, err);
}

static bool ps3_op_create_snapshot(femu_ps_registry_t *reg, femu_ps_error_t *err) {
  femu_ps_attr_t labels[1] = {{ps2_s("a"), ps2_s("1")}};
  return femu_ps_registry_create_snapshot(reg, ps2_s(""), ps2_s(PS3_S), labels, 1U, 0, NULL, NULL, err);
}

static bool ps3_op_update_snapshot(femu_ps_registry_t *reg, femu_ps_error_t *err) {
  femu_ps_attr_t labels[1] = {{ps2_s("new"), ps2_s("1")}};
  return femu_ps_registry_update_snapshot(reg, ps2_s("projects/p/snapshots/kept"), labels, 1U, 0, NULL, err);
}

static bool ps3_op_set_policy(femu_ps_registry_t *reg, femu_ps_error_t *err) {
  femu_slice_t member[1] = {ps2_s("user:a@example.com")};
  femu_ps_binding_t binding[1] = {{ps2_s("roles/x"), member, 1U}};
  return femu_ps_registry_set_policy(reg, ps2_s(PS3_T), ps2_s("AAAB"), false, 0U, binding, 1U, NULL, err);
}

static bool ps3_op_paginate(femu_ps_registry_t *reg, femu_ps_error_t *err) {
  femu_slice_t names[2] = {ps2_s("a"), ps2_s("b")};
  femu_ps_page_t page;
  return femu_ps_registry_paginate(reg, ps2_s("projects/p/fresh-list"), names, 2U, 1, ps2_s(""), true, &page, err);
}

static bool ps3_op_paginate_known_context(femu_ps_registry_t *reg, femu_ps_error_t *err) {
  femu_slice_t names[3] = {ps2_s("a"), ps2_s("b"), ps2_s("c")};
  femu_ps_page_t page;
  return femu_ps_registry_paginate(reg, ps2_s("projects/p/topics"), names, 3U, 2, ps2_s(""), true, &page, err);
}

static bool ps3_op_list(femu_ps_registry_t *reg, femu_ps_error_t *err) {
  femu_ps_names_t names;
  bool ok = femu_ps_registry_topic_subscriptions(reg, ps2_s(PS3_T), &names, err) && names.count == 1U;
  femu_ps_names_free(&names);
  if (!ok) return false;
  ok = femu_ps_registry_list_topic_snapshots(reg, ps2_s(PS3_T), 0, &names, err) && names.count == 1U;
  femu_ps_names_free(&names);
  if (!ok) return false;
  ok = femu_ps_registry_push_subscriptions(reg, ps2_s(PS3_T), &names, err);
  femu_ps_names_free(&names);
  return ok;
}

/* A fingerprint of everything observable, to show a failed operation changed nothing. */
static void ps3_fingerprint(femu_ps_registry_t *reg, femu_ps_buf_t *out) {
  femu_ps_names_t names;
  CHECK(femu_ps_registry_list_topics(reg, ps2_s("p"), &names));
  for (size_t i = 0U; i < names.count; i++) {
    femu_ps_topic_t topic;
    PS3_OK(femu_ps_registry_get_topic(reg, names.items[i], &topic, &err));
    femu_ps_buf_slice(out, topic.name);
    femu_ps_buf_u64(out, topic.incarnation);
    for (size_t l = 0U; l < topic.label_count; l++) femu_ps_buf_slice(out, topic.labels[l].key);
    femu_ps_policy_t policy;
    PS3_OK(femu_ps_registry_get_policy(reg, names.items[i], &policy, &err));
    femu_ps_buf_slice(out, policy.etag);
    femu_ps_buf_u64(out, policy.binding_count);
  }
  femu_ps_names_free(&names);
  CHECK(femu_ps_registry_list_subscriptions(reg, ps2_s("p"), &names));
  for (size_t i = 0U; i < names.count; i++) {
    femu_ps_subscription_config_t c;
    PS3_OK(femu_ps_registry_get_subscription(reg, names.items[i], &c, &err));
    femu_ps_buf_slice(out, c.name);
    femu_ps_buf_slice(out, c.topic);
    femu_ps_buf_u64(out, c.ack_deadline_seconds);
    femu_ps_buf_slice(out, c.push_endpoint);
    femu_ps_buf_slice(out, c.filter);
  }
  femu_ps_names_free(&names);
  CHECK(femu_ps_registry_list_snapshots(reg, ps2_s("p"), 0, &names));
  for (size_t i = 0U; i < names.count; i++) {
    femu_ps_snapshot_t s;
    PS3_OK(femu_ps_registry_get_snapshot(reg, names.items[i], 0, &s, &err));
    femu_ps_buf_slice(out, s.name);
    for (size_t l = 0U; l < s.label_count; l++) femu_ps_buf_slice(out, s.labels[l].key);
  }
  femu_ps_names_free(&names);
  /* Whether the cursor of the known context still resolves. */
  femu_slice_t probe[1] = {ps2_s("zz")};
  femu_ps_page_t page;
  char cursor[FEMU_PS_PAGE_TOKEN_LEN + 1U];
  femu_ps_page_token((const uint8_t *)"m", 1U, cursor);
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  femu_ps_buf_u64(out, femu_ps_registry_paginate(reg, ps2_s("projects/p/topics"), probe, 1U, 0, ps2_s(cursor), true,
                                                 &page, &err)
                           ? 1U
                           : 0U);
  femu_ps_error_reset(&err);
  femu_ps_page_token((const uint8_t *)"b", 1U, cursor);
  femu_ps_buf_u64(out, femu_ps_registry_paginate(reg, ps2_s("projects/p/topics"), probe, 1U, 0, ps2_s(cursor), true,
                                                 &page, &err)
                           ? 1U
                           : 0U);
  femu_ps_error_reset(&err);
  femu_ps_page_token((const uint8_t *)"a", 1U, cursor);
  femu_ps_buf_u64(out, femu_ps_registry_paginate(reg, ps2_s("projects/p/fresh-list"), probe, 1U, 0, ps2_s(cursor),
                                                 true, &page, &err)
                           ? 1U
                           : 0U);
  femu_ps_error_reset(&err);
  CHECK(!out->failed);
}

static femu_ps_registry_t *ps3_alloc_fixture(void) {
  femu_ps_registry_t *reg = ps3_registry();
  PS3_OK(ps3_create_snapshot(reg, "projects/p/snapshots/kept", PS3_S, 0, &err));
  femu_slice_t names[2] = {ps2_s("m"), ps2_s("n")};
  femu_ps_page_t page;
  PS3_OK(femu_ps_registry_paginate(reg, ps2_s("projects/p/topics"), names, 2U, 1, ps2_s(""), true, &page, &err));
  return reg;
}

static FEMU_TEST_NOINLINE void test_ps_3_alloc_failure(void) {
  static const struct {
    ps3_op_t op;
    size_t min_allocs;
    bool mutates;
  } kOps[] = {
      {ps3_op_create_topic, 2U, true},   {ps3_op_update_topic, 1U, true},    {ps3_op_create_sub, 2U, true},
      {ps3_op_update_sub, 1U, true},     {ps3_op_update_push, 1U, true},     {ps3_op_create_snapshot, 2U, true},
      {ps3_op_update_snapshot, 1U, true}, {ps3_op_set_policy, 1U, true},     {ps3_op_paginate, 3U, true},
      {ps3_op_paginate_known_context, 1U, true}, {ps3_op_list, 2U, false},
  };
  for (size_t k = 0U; k < sizeof(kOps) / sizeof(kOps[0]); k++) {
    /* How many allocations the operation makes when none fails. */
    femu_ps_registry_t *reg = ps3_alloc_fixture();
    femu_ps_buf_t before;
    femu_ps_buf_init(&before);
    ps3_fingerprint(reg, &before);
    femu_ps_registry_debug_fail_at(0U);
    PS3_OK(kOps[k].op(reg, &err));
    size_t allocs = femu_ps_registry_debug_allocs();
    CHECK(allocs >= kOps[k].min_allocs);
    femu_ps_buf_t after;
    femu_ps_buf_init(&after);
    ps3_fingerprint(reg, &after);
    bool changed = before.len != after.len || memcmp(before.ptr, after.ptr, after.len) != 0;
    if (changed != kOps[k].mutates) fprintf(stderr, "ps3: alloc op %zu\n", k);
    CHECK(changed == kOps[k].mutates);
    femu_ps_buf_free(&after);
    femu_ps_registry_free(reg);

    /* Fail each of them in turn: the operation reports it and leaves the registry as it was. */
    for (size_t fail = 1U; fail <= allocs; fail++) {
      reg = ps3_alloc_fixture();
      femu_ps_registry_debug_fail_at(fail);
      femu_ps_error_t err;
      femu_ps_error_init(&err);
      CHECK(!kOps[k].op(reg, &err));
      femu_ps_registry_debug_fail_at(0U);
      CHECK(ps3_err_is(&err, FEMU_PS_RESOURCE_EXHAUSTED, "out of memory") && err.out_of_memory);
      femu_ps_error_reset(&err);
      femu_ps_buf_t now;
      femu_ps_buf_init(&now);
      ps3_fingerprint(reg, &now);
      CHECK(now.len == before.len && memcmp(now.ptr, before.ptr, now.len) == 0);
      femu_ps_buf_free(&now);
      CHECK(femu_ps_registry_topic_count(reg) == 1U && femu_ps_registry_subscription_count(reg) == 1U);
      CHECK(femu_ps_registry_snapshot_count(reg) == 1U);
      /* The same operation then succeeds: nothing was left half-registered. */
      PS3_OK(kOps[k].op(reg, &err));
      femu_ps_registry_free(reg);
    }
    femu_ps_buf_free(&before);
  }

  /* Deleting, clearing and reading by name never allocate, so they cannot fail half-way. */
  femu_ps_registry_t *reg = ps3_alloc_fixture();
  PS3_OK(ps3_op_set_policy(reg, &err));
  femu_ps_registry_debug_fail_at(0U);
  femu_ps_subscription_config_t config;
  femu_ps_topic_t topic;
  femu_ps_snapshot_t snapshot;
  femu_ps_policy_t policy;
  PS3_OK(femu_ps_registry_get_subscription(reg, ps2_s(PS3_S), &config, &err));
  PS3_OK(femu_ps_registry_get_topic(reg, ps2_s(PS3_T), &topic, &err));
  PS3_OK(femu_ps_registry_get_snapshot(reg, ps2_s("projects/p/snapshots/kept"), 0, &snapshot, &err));
  PS3_OK(femu_ps_registry_get_policy(reg, ps2_s(PS3_T), &policy, &err));
  PS3_OK(femu_ps_registry_update_ack_deadline(reg, ps2_s(PS3_S), 20U, &err));
  PS3_OK(femu_ps_registry_mark_function_subscription(reg, ps2_s(PS3_S), &err));
  PS3_OK(femu_ps_registry_delete_snapshot(reg, ps2_s("projects/p/snapshots/kept"), 0, &err));
  PS3_OK(femu_ps_registry_delete_topic(reg, ps2_s(PS3_T), &err));
  PS3_OK(femu_ps_registry_delete_subscription(reg, ps2_s(PS3_S), &err));
  femu_ps_registry_clear_project(reg, ps2_s("p"));
  femu_ps_registry_clear(reg);
  CHECK(femu_ps_registry_debug_allocs() == 0U);
  femu_ps_registry_free(reg);

  /* Registry creation can fail. Even with the next allocation denied, a project sweep always completes. */
  femu_ps_registry_debug_fail_at(1U);
  CHECK(femu_ps_registry_new() == NULL);
  femu_ps_registry_debug_fail_at(0U);
  reg = ps3_alloc_fixture();
  ps3_pred_t keep = {"none", 0U};
  femu_ps_registry_debug_fail_at(1U);
  CHECK(femu_ps_registry_clear_projects_where(reg, ps3_not_kept, &keep));
  CHECK(femu_ps_registry_debug_allocs() == 0U);
  femu_ps_registry_debug_fail_at(0U);
  CHECK(femu_ps_registry_topic_count(reg) == 0U && femu_ps_registry_subscription_count(reg) == 0U);
  CHECK(femu_ps_registry_snapshot_count(reg) == 0U);
  CHECK(femu_ps_registry_clear_projects_where(reg, ps3_not_kept, &keep));
  CHECK(femu_ps_registry_topic_count(reg) == 0U && femu_ps_registry_subscription_count(reg) == 0U);
  CHECK(femu_ps_registry_snapshot_count(reg) == 0U);
  /* The unary list calls report it as false. */
  PS3_OK(ps3_create_topic(reg, PS3_T, &err));
  femu_ps_names_t names;
  femu_ps_registry_debug_fail_at(1U);
  CHECK(!femu_ps_registry_list_topics(reg, ps2_s("p"), &names));
  femu_ps_registry_debug_fail_at(0U);
  CHECK(names.items == NULL && names.count == 0U);
  femu_ps_registry_free(reg);
}

/* --- Message builders for the conversion tests --- */

static femu_ps_pb_msg_t *ps3_put_duration(femu_ps_pb_msg_t *msg, uint32_t field, int64_t seconds, int32_t nanos) {
  femu_ps_pb_msg_t *duration = femu_ps_pb_mut_sub(&ps2_arena, msg, field);
  CHECK(duration != NULL);
  femu_ps_pb_time_t value = {seconds, nanos};
  femu_ps_pb_time_write(duration, value);
  return duration;
}

static femu_ps_pb_msg_t *ps3_subscription_msg(const char *name, const char *topic) {
  femu_ps_pb_msg_t *sub = femu_ps_pb_new(&ps2_arena, FEMU_PS_PB_DESC_SUBSCRIPTION);
  CHECK(sub != NULL);
  femu_ps_pb_set_str(sub, FEMU_PS_PB_SUBSCRIPTION__NAME, ps2_s(name));
  femu_ps_pb_set_str(sub, FEMU_PS_PB_SUBSCRIPTION__TOPIC, ps2_s(topic));
  return sub;
}

static femu_ps_pb_msg_t *ps3_push_msg(femu_ps_pb_msg_t *sub, const char *endpoint) {
  femu_ps_pb_msg_t *push = femu_ps_pb_mut_sub(&ps2_arena, sub, FEMU_PS_PB_SUBSCRIPTION__PUSH_CONFIG);
  CHECK(push != NULL);
  femu_ps_pb_set_str(push, FEMU_PS_PB_PUSH_CONFIG__PUSH_ENDPOINT, ps2_s(endpoint));
  return push;
}

/* --- PICT: the configuration of CreateSubscription --- */

typedef struct {
  bool ok;
  femu_ps_code_t code;
  const char *prefix;
} ps3_verdict_t;

static ps3_verdict_t ps3_refuse(femu_ps_code_t code, const char *prefix) {
  ps3_verdict_t v = {false, code, prefix};
  return v;
}

static bool ps3_is(const char *value, const char *expected) {
  return strcmp(value, expected) == 0;
}

/* The first check the reference fails for a row, in its order: `subscription_from_proto` (convert.rs:628), the
 * strict half of `subscription_from_proto_with_policy` (605), then `create_subscription` (state.rs:1300). */
static ps3_verdict_t ps3_pict_expected(bool strict, char **c) {
  const char *ack = c[1], *retention = c[2], *expiration = c[3], *dead = c[4], *retry = c[5], *push = c[6];
  const char *labels = c[7];
  if (ps3_is(ack, "negative")) return ps3_refuse(FEMU_PS_INVALID_ARGUMENT, "ackDeadlineSeconds must be positive");
  if (ps3_is(dead, "negative_attempts")) {
    return ps3_refuse(FEMU_PS_INVALID_ARGUMENT, "maxDeliveryAttempts must be positive");
  }
  if (ps3_is(retry, "negative")) {
    return ps3_refuse(FEMU_PS_INVALID_ARGUMENT,
                      "retry policy duration must use non-negative canonical seconds and nanos");
  }
  if (ps3_is(push, "not_a_uri")) {
    return ps3_refuse(FEMU_PS_INVALID_ARGUMENT, "Invalid push endpoint given (endpoint=ftp://example.com/x).");
  }
  if (ps3_is(retention, "negative")) {
    return ps3_refuse(FEMU_PS_INVALID_ARGUMENT, "duration must use non-negative canonical seconds and nanos");
  }
  if (strict) {
    if (ps3_is(push, "http_remote")) {
      return ps3_refuse(FEMU_PS_INVALID_ARGUMENT, "Invalid push endpoint given (endpoint=http://example.com/push).");
    }
    if (ps3_is(push, "bad_version")) {
      return ps3_refuse(FEMU_PS_INVALID_ARGUMENT, "Invalid push endpoint version given in push config (version=v2).");
    }
    if (ps3_is(ack, "one") || ps3_is(ack, "nine") || ps3_is(ack, "over")) {
      return ps3_refuse(FEMU_PS_INVALID_ARGUMENT, "Invalid ack deadline given (ack_deadline=");
    }
    if (ps3_is(labels, "invalid")) {
      return ps3_refuse(FEMU_PS_INVALID_ARGUMENT,
                        "You have passed an invalid argument to the service (argument=Invalid labels:");
    }
    if (ps3_is(expiration, "below_day")) {
      return ps3_refuse(FEMU_PS_INVALID_ARGUMENT, "The value for expiration duration is too small.");
    }
    if (!ps3_is(expiration, "never")) {
      /* In nanoseconds: an omitted retention resolves to the smaller of the TTL and seven days. */
      int64_t ttl = ps3_is(expiration, "day") ? 86400000000000LL : 2678400000000000LL;
      int64_t window = 0;
      if (ps3_is(retention, "below")) window = 599999999999LL;
      if (ps3_is(retention, "min")) window = 600000000000LL;
      if (ps3_is(retention, "day")) window = 86400000000000LL;
      if (ps3_is(retention, "max")) window = 2678400000000000LL;
      if (ps3_is(retention, "over")) window = 2678400000000001LL;
      if (window > ttl) {
        return ps3_refuse(FEMU_PS_INVALID_ARGUMENT, "The subscription's message retention duration ");
      }
    }
  }
  if (ps3_is(ack, "over")) return ps3_refuse(FEMU_PS_INVALID_ARGUMENT, "ackDeadlineSeconds must be 1..=600");
  if (ps3_is(retention, "below") || ps3_is(retention, "over")) {
    return ps3_refuse(FEMU_PS_INVALID_ARGUMENT, "The value for message retention duration is out of bounds.");
  }
  if (ps3_is(dead, "four")) {
    return ps3_refuse(FEMU_PS_INVALID_ARGUMENT, "The value for max_delivery_attempts is too small. You passed 4 ");
  }
  if (ps3_is(dead, "over")) {
    return ps3_refuse(FEMU_PS_INVALID_ARGUMENT, "The value for max_delivery_attempts is too large. You passed 101 ");
  }
  if (ps3_is(retry, "min_over")) {
    return ps3_refuse(FEMU_PS_INVALID_ARGUMENT, "The value for minimum_backoff is out of bounds.");
  }
  if (ps3_is(retry, "max_over")) {
    return ps3_refuse(FEMU_PS_INVALID_ARGUMENT, "The value for maximum_backoff is out of bounds.");
  }
  if (ps3_is(retry, "inverted")) {
    return ps3_refuse(FEMU_PS_INVALID_ARGUMENT,
                      "The specified maximum_backoff 10s cannot be smaller than minimum_backoff 20s.");
  }
  if (ps3_is(dead, "unknown_topic")) {
    return ps3_refuse(FEMU_PS_NOT_FOUND, "dead-letter topic projects/p/topics/missing not found");
  }
  ps3_verdict_t ok = {true, FEMU_PS_INVALID_ARGUMENT, ""};
  return ok;
}

static femu_ps_pb_msg_t *ps3_pict_request(char **c) {
  femu_ps_pb_msg_t *sub = ps3_subscription_msg("projects/p/subscriptions/row", PS3_T);
  static const struct {
    const char *name;
    int64_t value;
  } kAck[] = {{"omitted", 0}, {"negative", -1}, {"one", 1}, {"nine", 9}, {"ten", 10}, {"max", 600}, {"over", 601}};
  bool known = false;
  for (size_t i = 0U; i < sizeof(kAck) / sizeof(kAck[0]); i++) {
    if (ps3_is(c[1], kAck[i].name)) {
      femu_ps_pb_set_i64(sub, FEMU_PS_PB_SUBSCRIPTION__ACK_DEADLINE_SECONDS, kAck[i].value);
      known = true;
    }
  }
  CHECK(known);
  const uint32_t retention = FEMU_PS_PB_SUBSCRIPTION__MESSAGE_RETENTION_DURATION;
  if (ps3_is(c[2], "below")) {
    ps3_put_duration(sub, retention, 599, 999999999);
  } else if (ps3_is(c[2], "min")) {
    ps3_put_duration(sub, retention, 600, 0);
  } else if (ps3_is(c[2], "day")) {
    ps3_put_duration(sub, retention, 86400, 0);
  } else if (ps3_is(c[2], "max")) {
    ps3_put_duration(sub, retention, 2678400, 0);
  } else if (ps3_is(c[2], "over")) {
    ps3_put_duration(sub, retention, 2678400, 1);
  } else if (ps3_is(c[2], "negative")) {
    ps3_put_duration(sub, retention, -1, 0);
  } else {
    CHECK(ps3_is(c[2], "omitted"));
  }
  if (!ps3_is(c[3], "omitted")) {
    femu_ps_pb_msg_t *policy = femu_ps_pb_mut_sub(&ps2_arena, sub, FEMU_PS_PB_SUBSCRIPTION__EXPIRATION_POLICY);
    CHECK(policy != NULL);
    if (ps3_is(c[3], "below_day")) {
      ps3_put_duration(policy, FEMU_PS_PB_EXPIRATION_POLICY__TTL, 86399, 999999999);
    } else if (ps3_is(c[3], "day")) {
      ps3_put_duration(policy, FEMU_PS_PB_EXPIRATION_POLICY__TTL, 86400, 0);
    } else if (ps3_is(c[3], "month")) {
      ps3_put_duration(policy, FEMU_PS_PB_EXPIRATION_POLICY__TTL, 2678400, 0);
    } else {
      CHECK(ps3_is(c[3], "never"));
    }
  }
  if (!ps3_is(c[4], "none")) {
    femu_ps_pb_msg_t *policy = femu_ps_pb_mut_sub(&ps2_arena, sub, FEMU_PS_PB_SUBSCRIPTION__DEAD_LETTER_POLICY);
    CHECK(policy != NULL);
    const char *topic = ps3_is(c[4], "unknown_topic") ? "projects/p/topics/missing" : "projects/p/topics/dead";
    femu_ps_pb_set_str(policy, FEMU_PS_PB_DEAD_LETTER_POLICY__DEAD_LETTER_TOPIC, ps2_s(topic));
    int64_t attempts = 5;
    if (ps3_is(c[4], "default_attempts")) attempts = 0;
    if (ps3_is(c[4], "negative_attempts")) attempts = -1;
    if (ps3_is(c[4], "four")) attempts = 4;
    if (ps3_is(c[4], "hundred")) attempts = 100;
    if (ps3_is(c[4], "over")) attempts = 101;
    CHECK(attempts != 5 || ps3_is(c[4], "five") || ps3_is(c[4], "unknown_topic"));
    femu_ps_pb_set_i64(policy, FEMU_PS_PB_DEAD_LETTER_POLICY__MAX_DELIVERY_ATTEMPTS, attempts);
  }
  if (!ps3_is(c[5], "none")) {
    femu_ps_pb_msg_t *policy = femu_ps_pb_mut_sub(&ps2_arena, sub, FEMU_PS_PB_SUBSCRIPTION__RETRY_POLICY);
    CHECK(policy != NULL);
    const uint32_t min = FEMU_PS_PB_RETRY_POLICY__MINIMUM_BACKOFF;
    const uint32_t max = FEMU_PS_PB_RETRY_POLICY__MAXIMUM_BACKOFF;
    if (ps3_is(c[5], "zero")) {
      ps3_put_duration(policy, min, 0, 0);
      ps3_put_duration(policy, max, 0, 0);
    } else if (ps3_is(c[5], "max")) {
      ps3_put_duration(policy, min, 600, 0);
      ps3_put_duration(policy, max, 600, 0);
    } else if (ps3_is(c[5], "min_over")) {
      ps3_put_duration(policy, min, 600, 1);
    } else if (ps3_is(c[5], "max_over")) {
      ps3_put_duration(policy, max, 601, 0);
    } else if (ps3_is(c[5], "inverted")) {
      ps3_put_duration(policy, min, 20, 0);
      ps3_put_duration(policy, max, 10, 0);
    } else if (ps3_is(c[5], "negative")) {
      ps3_put_duration(policy, min, -1, 0);
    } else {
      CHECK(ps3_is(c[5], "defaults"));
    }
  }
  if (ps3_is(c[6], "https")) {
    ps3_push_msg(sub, "https://example.com/push");
  } else if (ps3_is(c[6], "http_local")) {
    ps3_push_msg(sub, "http://localhost:8080/push");
  } else if (ps3_is(c[6], "http_remote")) {
    ps3_push_msg(sub, "http://example.com/push");
  } else if (ps3_is(c[6], "not_a_uri")) {
    ps3_push_msg(sub, "ftp://example.com/x");
  } else if (ps3_is(c[6], "bad_version")) {
    femu_ps_pb_msg_t *push = ps3_push_msg(sub, "https://example.com/push");
    CHECK(femu_ps_pb_map_put_str(&ps2_arena, push, FEMU_PS_PB_PUSH_CONFIG__ATTRIBUTES, ps2_s("x-goog-version"),
                                 ps2_s("v2")));
  } else {
    CHECK(ps3_is(c[6], "none"));
  }
  if (ps3_is(c[7], "valid")) {
    CHECK(femu_ps_pb_map_put_str(&ps2_arena, sub, FEMU_PS_PB_SUBSCRIPTION__LABELS, ps2_s("env"), ps2_s("prod")));
  } else if (ps3_is(c[7], "invalid")) {
    CHECK(femu_ps_pb_map_put_str(&ps2_arena, sub, FEMU_PS_PB_SUBSCRIPTION__LABELS, ps2_s("A"), ps2_s("value")));
  } else {
    CHECK(ps3_is(c[7], "none"));
  }
  return sub;
}

static FEMU_TEST_NOINLINE void test_ps_3_subscription_pict(void) {
  FILE *fp = fopen("verification/pict/pubsub-subscription-config.tsv", "r");
  CHECK(fp != NULL);
  char line[256];
  CHECK(fgets(line, sizeof(line), fp) != NULL);
  CHECK(strcmp(line, "Profile\tAckDeadline\tRetention\tExpiration\tDeadLetter\tRetry\tPush\tLabels\n") == 0);
  size_t rows = 0U;
  size_t accepted = 0U;
  size_t not_found = 0U;
  while (fgets(line, sizeof(line), fp) != NULL) {
    line[strcspn(line, "\n")] = '\0';
    char *c[9];
    CHECK(ps1_fields(line, c, 9U) == 8U);
    bool strict = ps3_is(c[0], "strict");
    CHECK(strict || ps3_is(c[0], "emulator"));
    ps2_begin();
    femu_ps_registry_t *reg = femu_ps_registry_new();
    CHECK(reg != NULL);
    PS3_OK(ps3_create_topic(reg, PS3_T, &err));
    PS3_OK(ps3_create_topic(reg, "projects/p/topics/dead", &err));
    femu_ps_pb_msg_t *request = ps3_pict_request(c);
    ps3_verdict_t expected = ps3_pict_expected(strict, c);
    femu_ps_subscription_config_t config;
    femu_ps_error_t err;
    femu_ps_error_init(&err);
    bool ok = femu_ps_pb_subscription_read_with_policy(&ps2_arena, request, strict, &config, &err) &&
              femu_ps_registry_create_subscription(reg, &config, &err);
    if (ok != expected.ok) fprintf(stderr, "ps3: pict row %zu [%s]\n", rows + 2U, femu_ps_error_message(&err));
    CHECK(ok == expected.ok);
    if (!ok) {
      CHECK(ps3_err_starts(&err, expected.code, expected.prefix));
      CHECK(femu_ps_registry_subscription_count(reg) == 0U);
      if (expected.code == FEMU_PS_NOT_FOUND) not_found++;
    } else {
      /* What was stored is what the request resolved to. */
      femu_ps_subscription_config_t got;
      PS3_OK(femu_ps_registry_get_subscription(reg, ps2_s("projects/p/subscriptions/row"), &got, &err));
      uint32_t ack = ps3_is(c[1], "one") ? 1U : (ps3_is(c[1], "nine") ? 9U : (ps3_is(c[1], "max") ? 600U : 10U));
      CHECK(got.ack_deadline_seconds == ack);
      CHECK(got.has_message_retention == (strict || !ps3_is(c[2], "omitted")));
      if (ps3_is(c[2], "omitted") && strict) {
        CHECK(got.message_retention.seconds == (ps3_is(c[3], "day") ? 86400 : 604800));
      }
      CHECK(got.has_expiration_policy == !ps3_is(c[3], "omitted"));
      CHECK(got.has_expiration_ttl == (!ps3_is(c[3], "omitted") && !ps3_is(c[3], "never")));
      CHECK(got.has_dead_letter_policy == !ps3_is(c[4], "none"));
      if (got.has_dead_letter_policy) {
        CHECK(got.max_delivery_attempts == (ps3_is(c[4], "hundred") ? 100U : 5U));
      }
      CHECK(got.has_retry_policy == !ps3_is(c[5], "none"));
      if (ps3_is(c[5], "defaults")) {
        CHECK(got.retry_minimum_backoff.seconds == 10 && got.retry_maximum_backoff.seconds == 600);
      }
      CHECK((got.push_endpoint.len != 0U) == !ps3_is(c[6], "none"));
      CHECK(got.label_count == (ps3_is(c[7], "none") ? 0U : 1U));
      /* The response round-trips through the reader. */
      femu_ps_pb_msg_t *response = femu_ps_pb_subscription_of(&ps2_arena, reg, got.name, strict, &err);
      CHECK(response != NULL);
      femu_ps_subscription_config_t again;
      PS3_OK(femu_ps_pb_subscription_read(&ps2_arena, response, &again, &err));
      CHECK(again.ack_deadline_seconds == got.ack_deadline_seconds);
      CHECK(again.has_dead_letter_policy == got.has_dead_letter_policy);
      CHECK(again.max_delivery_attempts == got.max_delivery_attempts);
      CHECK(again.has_retry_policy == got.has_retry_policy && again.label_count == got.label_count);
      CHECK(again.push_endpoint.len == got.push_endpoint.len);
      accepted++;
    }
    femu_ps_error_reset(&err);
    femu_ps_registry_free(reg);
    ps2_end();
    rows++;
  }
  fclose(fp);
  CHECK(rows == 84U);
  CHECK(accepted >= 8U && accepted < rows && not_found >= 1U);
}

/* --- Push endpoints --- */

static FEMU_TEST_NOINLINE void test_ps_3_push_endpoint(void) {
  static const char *const kUris[] = {
      "http://example.com", "https://example.com", "http://example.com/", "HTTP://example.com/a", "HtTpS://h",
      "http://localhost:8080/push?x=1&y=2", "http://127.0.0.1", "http://[::1]:80/p", "http://[::1]",
      "http://user:pw@host/", "http://user@host:1/x", "http://h/a?b?c", "http://h/#frag ment\x01",
      "http://h?q", "http://h#f", "http://h/a\"b{c}|~", "http://h/\xc3\xa9", "http://h:/", "http://h:99999/",
      "http://a.b-c_d~e/", "http://h/%zz", "http://us%65r@h/", "http://[v%61]/", "https://example.com:443/a/b/c",
      "http://h/?", "http://!$&'()*+,;=/", "http://[a]:1", "http://u@[::1]:1/", "http://h/\\x", "http://h/^",
  };
  for (size_t i = 0U; i < sizeof(kUris) / sizeof(kUris[0]); i++) {
    if (!femu_ps_pb_push_endpoint_is_http_uri(ps2_s(kUris[i]))) {
      fprintf(stderr, "ps3: uri [%s]\n", kUris[i]);
      CHECK(false);
    }
  }
  static const char *const kNotUris[] = {
      "", "http", "http:", "http:/", "http://", "https://", "http:///path", "http://?q", "http://#f", "ftp://h/",
      "ws://h/", "//h/", "/path", "example.com", "example.com:80", "mailto:a@b", "http://h/a b", "http://h/<",
      "http://h/>", "http://h/`", "http://h/a?b=c d", "http://h/a\tb", "http://h/a\nb",
      "http://h/\x7f", "http://h /", "http://h\\/", "http://h<", "http://h\"", "http://h{", "http://h|", "http://h^",
      "http://h`", "http://h%41/", "http://a:b:c/", "http://[::1", "http://::1]", "http://[[::1]]", "http://[a]b]/",
      "http://user@/", "http://h@", "http://h:1:2", "http://1:2:3:4:5:6:7:8:9:0@h/", "http://h/?a b", "http://h/?\x01",
      "http://h/?\x7f", "http://\xc3\xa9/", " http://h/", "http ://h/", "httpx://h/", "http//h", "http:h",
      "http://a%/", "http://[::1]%", "http://x[::1]%41/",
  };
  for (size_t i = 0U; i < sizeof(kNotUris) / sizeof(kNotUris[0]); i++) {
    if (femu_ps_pb_push_endpoint_is_http_uri(ps2_s(kNotUris[i]))) {
      fprintf(stderr, "ps3: not a uri [%s]\n", kNotUris[i]);
      CHECK(false);
    }
  }
  /* Eight colons inside userinfo pass; a ninth is refused. A NUL is never a URI character. */
  CHECK(femu_ps_pb_push_endpoint_is_http_uri(ps2_s("http://1:2:3:4:5:6:7:8:9@h/")));
  CHECK(!femu_ps_pb_push_endpoint_is_http_uri(femu_slice_from_bytes((const uint8_t *)"http://h\0/", 10U)));
  CHECK(!femu_ps_pb_push_endpoint_is_http_uri(femu_slice_from_bytes((const uint8_t *)"http://h/\0", 10U)));
  CHECK(!femu_ps_pb_push_endpoint_is_http_uri(femu_slice_from_bytes((const uint8_t *)"http://h/?\0", 11U)));
  /* The length limit of `http::Uri`: 65534 bytes. */
  size_t max = 65534U;
  uint8_t *big = malloc(max + 1U);
  CHECK(big != NULL);
  memset(big, 'a', max + 1U);
  memcpy(big, "https://h/", 10U);
  CHECK(femu_ps_pb_push_endpoint_is_http_uri(femu_slice_from_bytes(big, max)));
  CHECK(!femu_ps_pb_push_endpoint_is_http_uri(femu_slice_from_bytes(big, max + 1U)));
  free(big);

  CHECK(femu_ps_pb_push_endpoint_is_https(ps2_s("https://h")) && femu_ps_pb_push_endpoint_is_https(ps2_s("HTTPS://h")));
  CHECK(!femu_ps_pb_push_endpoint_is_https(ps2_s("http://h")) && !femu_ps_pb_push_endpoint_is_https(ps2_s("https:/")));

  static const char *const kLocal[] = {
      "http://localhost", "http://localhost/", "http://localhost:8080/push", "http://127.0.0.1:1/", "http://[::1]",
      "http://[::1]:65535/x?y", "http://localhost:+80/", "http://localhost:0080", "http://localhost:0",
      "http://localhost/a@b", "http://localhost/?x",
  };
  for (size_t i = 0U; i < sizeof(kLocal) / sizeof(kLocal[0]); i++) {
    if (!femu_ps_pb_push_endpoint_is_local(ps2_s(kLocal[i]))) {
      fprintf(stderr, "ps3: local [%s]\n", kLocal[i]);
      CHECK(false);
    }
  }
  static const char *const kNotLocal[] = {
      "", "http://", "https://localhost/", "HTTP://localhost/", "http://example.com/", "http://127.0.0.2/",
      "http://localhost.evil.com/", "http://evil.com@localhost/", "http://localhost@evil.com/", "http://LOCALHOST/",
      "http://localhost:65536/", "http://localhost:/", "http://localhost:x/", "http://localhost:-1/",
      "http://localhost:8 0/", "http://localhost/a b", "http://localhost/a\tb", "http://localhost/a\rb",
      "http://localhost/a\nb", "http://localhost/#frag", "http://localhost/a#", "http://::1/", "http://[::1",
      "http://[::1]x", "http://[::1]:", "http://[::1]:99999", "http://[::2]/", "http://[localhost]x/",
      "http://127.0.0.1:80:80/", "http:///localhost", "http://0.0.0.0/", "http://127.1/", "http://[::ffff:127.0.0.1]/",
      "http://localhost:++1/", "http://localhost:+/",
      /* Without a slash the query is part of the authority, so the host is not a loopback name. */
      "http://localhost?x#y", "http://localhost?x",
  };
  for (size_t i = 0U; i < sizeof(kNotLocal) / sizeof(kNotLocal[0]); i++) {
    if (femu_ps_pb_push_endpoint_is_local(ps2_s(kNotLocal[i]))) {
      fprintf(stderr, "ps3: not local [%s]\n", kNotLocal[i]);
      CHECK(false);
    }
  }
  /* The reference takes a bracketed host for what is between the brackets. */
  CHECK(femu_ps_pb_push_endpoint_is_local(ps2_s("http://[localhost]/")));
  CHECK(femu_ps_pb_push_endpoint_is_local(ps2_s("http://[127.0.0.1]:8/")));

  /* `push_config_from_proto`. */
  ps2_begin();
  femu_slice_t endpoint;
  const femu_ps_attr_t *attrs;
  size_t attr_count;
  PS3_OK(femu_ps_pb_push_config_read(&ps2_arena, NULL, true, &endpoint, &attrs, &attr_count, &(uint32_t){0}, &err));
  CHECK(endpoint.len == 0U && attrs == NULL && attr_count == 0U);
  for (unsigned reverse = 0; reverse < 2; reverse++) {
    const uint8_t wire[] = {0x0a, 9, 'h', 't', 't', 'p', 's', ':', '/', '/', 'x',
                            reverse ? 0x2a : 0x22, 0, reverse ? 0x22 : 0x2a, 0};
    femu_ps_pb_msg_t *both = ps2_decode(FEMU_PS_PB_DESC_PUSH_CONFIG, wire, sizeof(wire));
    CHECK(both != NULL);
    PS3_FAILS(femu_ps_pb_push_config_read(&ps2_arena, both, true, &endpoint, &attrs, &attr_count, &(uint32_t){0}, &err),
              FEMU_PS_INVALID_ARGUMENT, "pubsubWrapper and noWrapper are mutually exclusive");
  }
  femu_ps_pb_msg_t *push = femu_ps_pb_new(&ps2_arena, FEMU_PS_PB_DESC_PUSH_CONFIG);
  CHECK(push != NULL);
  /* An empty endpoint drops the attributes, and its version attribute is not judged. */
  CHECK(femu_ps_pb_map_put_str(&ps2_arena, push, FEMU_PS_PB_PUSH_CONFIG__ATTRIBUTES, ps2_s("x-goog-version"),
                               ps2_s("v9")));
  PS3_OK(femu_ps_pb_push_config_read(&ps2_arena, push, true, &endpoint, &attrs, &attr_count, &(uint32_t){0}, &err));
  CHECK(endpoint.len == 0U && attr_count == 0U && attrs == NULL);
  femu_ps_pb_set_str(push, FEMU_PS_PB_PUSH_CONFIG__PUSH_ENDPOINT, ps2_s("https://example.com/p"));
  PS3_FAILS(femu_ps_pb_push_config_read(&ps2_arena, push, true, &endpoint, &attrs, &attr_count, &(uint32_t){0}, &err),
            FEMU_PS_INVALID_ARGUMENT, "Invalid push endpoint version given in push config (version=v9).");
  CHECK(endpoint.len == 0U && attr_count == 0U);
  PS3_OK(femu_ps_pb_push_config_read(&ps2_arena, push, false, &endpoint, &attrs, &attr_count, &(uint32_t){0}, &err));
  CHECK(ps2_slice_is(endpoint, "https://example.com/p") && attr_count == 1U && ps2_slice_is(attrs[0].value, "v9"));
  CHECK(femu_ps_pb_map_put_str(&ps2_arena, push, FEMU_PS_PB_PUSH_CONFIG__ATTRIBUTES, ps2_s("x-goog-version"),
                               ps2_s("v1")));
  CHECK(femu_ps_pb_map_put_str(&ps2_arena, push, FEMU_PS_PB_PUSH_CONFIG__ATTRIBUTES, ps2_s("a"), ps2_s("b")));
  femu_ps_pb_normalize(push);
  PS3_OK(femu_ps_pb_push_config_read(&ps2_arena, push, true, &endpoint, &attrs, &attr_count, &(uint32_t){0}, &err));
  CHECK(attr_count == 2U);
  CHECK((ps2_slice_is(attrs[0].key, "a") && ps2_slice_is(attrs[1].key, "x-goog-version")) ||
        (ps2_slice_is(attrs[1].key, "a") && ps2_slice_is(attrs[0].key, "x-goog-version")));
  /* "V1" and "v1 " are not the version. */
  CHECK(femu_ps_pb_map_put_str(&ps2_arena, push, FEMU_PS_PB_PUSH_CONFIG__ATTRIBUTES, ps2_s("x-goog-version"),
                               ps2_s("V1")));
  femu_ps_pb_normalize(push);
  PS3_FAILS(femu_ps_pb_push_config_read(&ps2_arena, push, true, &endpoint, &attrs, &attr_count, &(uint32_t){0}, &err),
            FEMU_PS_INVALID_ARGUMENT, "Invalid push endpoint version given in push config (version=V1).");
  CHECK(femu_ps_pb_map_put_str(&ps2_arena, push, FEMU_PS_PB_PUSH_CONFIG__ATTRIBUTES, ps2_s("x-goog-version"),
                               ps2_s("")));
  femu_ps_pb_normalize(push);
  PS3_FAILS(femu_ps_pb_push_config_read(&ps2_arena, push, true, &endpoint, &attrs, &attr_count, &(uint32_t){0}, &err),
            FEMU_PS_INVALID_ARGUMENT, "Invalid push endpoint version given in push config (version=).");
  /* Strict: plain http only to loopback; the emulator takes any http(s) URI. */
  push = femu_ps_pb_new(&ps2_arena, FEMU_PS_PB_DESC_PUSH_CONFIG);
  femu_ps_pb_set_str(push, FEMU_PS_PB_PUSH_CONFIG__PUSH_ENDPOINT, ps2_s("http://example.com/p"));
  PS3_FAILS(femu_ps_pb_push_config_read(&ps2_arena, push, true, &endpoint, &attrs, &attr_count, &(uint32_t){0}, &err),
            FEMU_PS_INVALID_ARGUMENT,
            "Invalid push endpoint given (endpoint=http://example.com/p). Refer to "
            "https://cloud.google.com/pubsub/subscriber#create for more information.");
  PS3_OK(femu_ps_pb_push_config_read(&ps2_arena, push, false, &endpoint, &attrs, &attr_count, &(uint32_t){0}, &err));
  CHECK(ps2_slice_is(endpoint, "http://example.com/p"));
  femu_ps_pb_set_str(push, FEMU_PS_PB_PUSH_CONFIG__PUSH_ENDPOINT, ps2_s("http://localhost:9/p"));
  PS3_OK(femu_ps_pb_push_config_read(&ps2_arena, push, true, &endpoint, &attrs, &attr_count, &(uint32_t){0}, &err));
  /* An upper-case scheme is an http URI but not the loopback form strict wants. */
  femu_ps_pb_set_str(push, FEMU_PS_PB_PUSH_CONFIG__PUSH_ENDPOINT, ps2_s("HTTP://localhost:9/p"));
  PS3_FAILS_LIKE(femu_ps_pb_push_config_read(&ps2_arena, push, true, &endpoint, &attrs, &attr_count, &(uint32_t){0}, &err),
                 FEMU_PS_INVALID_ARGUMENT, "Invalid push endpoint given (endpoint=HTTP://localhost:9/p).");
  PS3_OK(femu_ps_pb_push_config_read(&ps2_arena, push, false, &endpoint, &attrs, &attr_count, &(uint32_t){0}, &err));
  femu_ps_pb_set_str(push, FEMU_PS_PB_PUSH_CONFIG__PUSH_ENDPOINT, ps2_s("HTTPS://remote.example/p"));
  PS3_OK(femu_ps_pb_push_config_read(&ps2_arena, push, true, &endpoint, &attrs, &attr_count, &(uint32_t){0}, &err));
  /* A loopback URL the stricter parser takes but `http::Uri` refuses stays refused. */
  femu_ps_pb_set_str(push, FEMU_PS_PB_PUSH_CONFIG__PUSH_ENDPOINT, ps2_s("http://localhost/<"));
  PS3_FAILS_LIKE(femu_ps_pb_push_config_read(&ps2_arena, push, true, &endpoint, &attrs, &attr_count, &(uint32_t){0}, &err),
                 FEMU_PS_INVALID_ARGUMENT, "Invalid push endpoint given (endpoint=http://localhost/<).");
  femu_ps_pb_set_str(push, FEMU_PS_PB_PUSH_CONFIG__PUSH_ENDPOINT, ps2_s("javascript:alert(1)"));
  PS3_FAILS_LIKE(femu_ps_pb_push_config_read(&ps2_arena, push, false, &endpoint, &attrs, &attr_count, &(uint32_t){0}, &err),
                 FEMU_PS_INVALID_ARGUMENT, "Invalid push endpoint given (endpoint=javascript:alert(1)).");
  /* A wrapper requires an endpoint. */
  femu_ps_pb_set_str(push, FEMU_PS_PB_PUSH_CONFIG__PUSH_ENDPOINT, ps2_s(""));
  CHECK(femu_ps_pb_mut_sub(&ps2_arena, push, FEMU_PS_PB_PUSH_CONFIG__NO_WRAPPER) != NULL);
  femu_ps_error_t options;
  femu_ps_error_init(&options);
  CHECK(!femu_ps_pb_validate_push_config_options(push, &options));
  femu_ps_error_t read;
  femu_ps_error_init(&read);
  CHECK(!femu_ps_pb_push_config_read(&ps2_arena, push, false, &endpoint, &attrs, &attr_count, &(uint32_t){0}, &read));
  CHECK(read.message_len == options.message_len && memcmp(read.message, options.message, read.message_len) == 0);
  femu_ps_error_reset(&options);
  femu_ps_error_reset(&read);
  ps2_end();
}

/* --- Subscription conversion --- */

static FEMU_TEST_NOINLINE void test_ps_3_subscription_convert(void) {
  ps2_begin();
  femu_ps_subscription_config_t c;
  /* The smallest request: defaults. */
  femu_ps_pb_msg_t *sub = ps3_subscription_msg(PS3_S, PS3_T);
  PS3_OK(femu_ps_pb_subscription_read(&ps2_arena, sub, &c, &err));
  CHECK(ps2_slice_is(c.name, PS3_S) && ps2_slice_is(c.topic, PS3_T) && c.ack_deadline_seconds == 10U);
  CHECK(c.label_count == 0U && !c.has_expiration_policy && !c.has_message_retention && !c.retain_acked_messages);
  CHECK(!c.enable_message_ordering && c.filter.len == 0U && !c.has_dead_letter_policy && !c.has_retry_policy);
  CHECK(c.push_endpoint.len == 0U && c.push_attribute_count == 0U);
  /* Strict resolves the omitted retention to seven days. */
  PS3_OK(femu_ps_pb_subscription_read_with_policy(&ps2_arena, sub, true, &c, &err));
  CHECK(c.has_message_retention && c.message_retention.seconds == 604800 && c.message_retention.nanos == 0);
  PS3_OK(femu_ps_pb_subscription_read_with_policy(&ps2_arena, sub, false, &c, &err));
  CHECK(!c.has_message_retention);

  /* Every field. */
  femu_ps_pb_set_i64(sub, FEMU_PS_PB_SUBSCRIPTION__ACK_DEADLINE_SECONDS, 30);
  femu_ps_pb_set_i64(sub, FEMU_PS_PB_SUBSCRIPTION__RETAIN_ACKED_MESSAGES, 1);
  femu_ps_pb_set_i64(sub, FEMU_PS_PB_SUBSCRIPTION__ENABLE_MESSAGE_ORDERING, 1);
  femu_ps_pb_set_str(sub, FEMU_PS_PB_SUBSCRIPTION__FILTER, ps2_s("attributes:k"));
  ps3_put_duration(sub, FEMU_PS_PB_SUBSCRIPTION__MESSAGE_RETENTION_DURATION, 700, 5);
  femu_ps_pb_msg_t *expiration = femu_ps_pb_mut_sub(&ps2_arena, sub, FEMU_PS_PB_SUBSCRIPTION__EXPIRATION_POLICY);
  ps3_put_duration(expiration, FEMU_PS_PB_EXPIRATION_POLICY__TTL, 90000, 7);
  femu_ps_pb_msg_t *dead = femu_ps_pb_mut_sub(&ps2_arena, sub, FEMU_PS_PB_SUBSCRIPTION__DEAD_LETTER_POLICY);
  femu_ps_pb_set_str(dead, FEMU_PS_PB_DEAD_LETTER_POLICY__DEAD_LETTER_TOPIC, ps2_s("projects/p/topics/dead"));
  femu_ps_pb_set_i64(dead, FEMU_PS_PB_DEAD_LETTER_POLICY__MAX_DELIVERY_ATTEMPTS, 8);
  femu_ps_pb_msg_t *retry = femu_ps_pb_mut_sub(&ps2_arena, sub, FEMU_PS_PB_SUBSCRIPTION__RETRY_POLICY);
  ps3_put_duration(retry, FEMU_PS_PB_RETRY_POLICY__MINIMUM_BACKOFF, 1, 500000000);
  ps3_put_duration(retry, FEMU_PS_PB_RETRY_POLICY__MAXIMUM_BACKOFF, 2, 0);
  femu_ps_pb_msg_t *push = ps3_push_msg(sub, "https://example.com/p");
  CHECK(femu_ps_pb_map_put_str(&ps2_arena, push, FEMU_PS_PB_PUSH_CONFIG__ATTRIBUTES, ps2_s("x-goog-version"),
                               ps2_s("v1")));
  CHECK(femu_ps_pb_map_put_str(&ps2_arena, push, FEMU_PS_PB_PUSH_CONFIG__ATTRIBUTES, ps2_s("k"), ps2_s("v")));
  CHECK(femu_ps_pb_map_put_str(&ps2_arena, sub, FEMU_PS_PB_SUBSCRIPTION__LABELS, ps2_s("env"), ps2_s("prod")));
  PS3_OK(femu_ps_pb_subscription_read_with_policy(&ps2_arena, sub, true, &c, &err));
  CHECK(c.ack_deadline_seconds == 30U && c.retain_acked_messages && c.enable_message_ordering);
  CHECK(ps2_slice_is(c.filter, "attributes:k") && c.message_retention.seconds == 700 && c.message_retention.nanos == 5);
  CHECK(c.has_expiration_policy && c.has_expiration_ttl && c.expiration_ttl.seconds == 90000);
  CHECK(c.expiration_ttl.nanos == 7 && c.has_dead_letter_policy && c.max_delivery_attempts == 8U);
  CHECK(ps2_slice_is(c.dead_letter_topic, "projects/p/topics/dead") && c.has_retry_policy);
  CHECK(c.retry_minimum_backoff.seconds == 1 && c.retry_minimum_backoff.nanos == 500000000);
  CHECK(c.retry_maximum_backoff.seconds == 2 && ps2_slice_is(c.push_endpoint, "https://example.com/p"));
  CHECK(c.push_attribute_count == 2U && c.label_count == 1U && ps2_slice_is(c.labels[0].key, "env"));

  /* `subscription_to_proto`: strict hides the version attribute and reports ACTIVE; the emulator shows what is stored. */
  femu_ps_pb_msg_t *out = femu_ps_pb_subscription_new(&ps2_arena, &c, ps2_s(FEMU_PS_DELETED_TOPIC), true);
  CHECK(out != NULL);
  CHECK(ps2_slice_is(femu_ps_pb_str(out, FEMU_PS_PB_SUBSCRIPTION__NAME), PS3_S));
  CHECK(ps2_slice_is(femu_ps_pb_str(out, FEMU_PS_PB_SUBSCRIPTION__TOPIC), FEMU_PS_DELETED_TOPIC));
  CHECK(femu_ps_pb_i64(out, FEMU_PS_PB_SUBSCRIPTION__ACK_DEADLINE_SECONDS) == 30);
  CHECK(femu_ps_pb_bool(out, FEMU_PS_PB_SUBSCRIPTION__RETAIN_ACKED_MESSAGES));
  CHECK(femu_ps_pb_bool(out, FEMU_PS_PB_SUBSCRIPTION__ENABLE_MESSAGE_ORDERING));
  CHECK(ps2_slice_is(femu_ps_pb_str(out, FEMU_PS_PB_SUBSCRIPTION__FILTER), "attributes:k"));
  CHECK(femu_ps_pb_i64(out, FEMU_PS_PB_SUBSCRIPTION__STATE) == 1);
  const femu_ps_pb_msg_t *d = femu_ps_pb_sub(out, FEMU_PS_PB_SUBSCRIPTION__MESSAGE_RETENTION_DURATION);
  CHECK(d != NULL && femu_ps_pb_i64(d, FEMU_PS_PB_DURATION__SECONDS) == 700);
  CHECK(femu_ps_pb_i64(d, FEMU_PS_PB_DURATION__NANOS) == 5);
  d = femu_ps_pb_sub(femu_ps_pb_sub(out, FEMU_PS_PB_SUBSCRIPTION__EXPIRATION_POLICY), FEMU_PS_PB_EXPIRATION_POLICY__TTL);
  CHECK(d != NULL && femu_ps_pb_i64(d, FEMU_PS_PB_DURATION__SECONDS) == 90000);
  CHECK(femu_ps_pb_i64(d, FEMU_PS_PB_DURATION__NANOS) == 7);
  const femu_ps_pb_msg_t *p = femu_ps_pb_sub(out, FEMU_PS_PB_SUBSCRIPTION__DEAD_LETTER_POLICY);
  CHECK(p != NULL && femu_ps_pb_i64(p, FEMU_PS_PB_DEAD_LETTER_POLICY__MAX_DELIVERY_ATTEMPTS) == 8);
  CHECK(ps2_slice_is(femu_ps_pb_str(p, FEMU_PS_PB_DEAD_LETTER_POLICY__DEAD_LETTER_TOPIC), "projects/p/topics/dead"));
  p = femu_ps_pb_sub(out, FEMU_PS_PB_SUBSCRIPTION__RETRY_POLICY);
  CHECK(p != NULL);
  d = femu_ps_pb_sub(p, FEMU_PS_PB_RETRY_POLICY__MINIMUM_BACKOFF);
  CHECK(femu_ps_pb_i64(d, FEMU_PS_PB_DURATION__SECONDS) == 1 && femu_ps_pb_i64(d, FEMU_PS_PB_DURATION__NANOS) == 500000000);
  d = femu_ps_pb_sub(p, FEMU_PS_PB_RETRY_POLICY__MAXIMUM_BACKOFF);
  CHECK(femu_ps_pb_i64(d, FEMU_PS_PB_DURATION__SECONDS) == 2);
  p = femu_ps_pb_sub(out, FEMU_PS_PB_SUBSCRIPTION__PUSH_CONFIG);
  CHECK(p != NULL && ps2_slice_is(femu_ps_pb_str(p, FEMU_PS_PB_PUSH_CONFIG__PUSH_ENDPOINT), "https://example.com/p"));
  CHECK(femu_ps_pb_count(p, FEMU_PS_PB_PUSH_CONFIG__ATTRIBUTES) == 1U);
  CHECK(femu_ps_pb_map_get(p, FEMU_PS_PB_PUSH_CONFIG__ATTRIBUTES, ps2_s("k")) != NULL);
  CHECK(femu_ps_pb_map_get(p, FEMU_PS_PB_PUSH_CONFIG__ATTRIBUTES, ps2_s("x-goog-version")) == NULL);
  CHECK(femu_ps_pb_count(out, FEMU_PS_PB_SUBSCRIPTION__LABELS) == 1U);
  out = femu_ps_pb_subscription_new(&ps2_arena, &c, ps2_s(PS3_T), false);
  CHECK(out != NULL && femu_ps_pb_i64(out, FEMU_PS_PB_SUBSCRIPTION__STATE) == 0);
  p = femu_ps_pb_sub(out, FEMU_PS_PB_SUBSCRIPTION__PUSH_CONFIG);
  CHECK(p != NULL && femu_ps_pb_count(p, FEMU_PS_PB_PUSH_CONFIG__ATTRIBUTES) == 2U);

  for (uint32_t mode = 1; mode <= 3; mode++) {
    femu_ps_subscription_config_t source = ps3_config(PS3_S, PS3_T), decoded;
    source.push_endpoint = ps2_s("https://example.com/push");
    source.wrapper_mode = mode;
    out = femu_ps_pb_subscription_new(&ps2_arena, &source, source.topic, false);
    PS3_OK(out && femu_ps_pb_subscription_read(&ps2_arena, out, &decoded, &err));
    CHECK(decoded.wrapper_mode == mode);
  }

  /* A pull subscription without options: strict reports the resolved defaults and an empty push config. */
  femu_ps_subscription_config_t plain = ps3_config(PS3_S, PS3_T);
  out = femu_ps_pb_subscription_new(&ps2_arena, &plain, ps2_s(PS3_T), true);
  CHECK(out != NULL);
  d = femu_ps_pb_sub(out, FEMU_PS_PB_SUBSCRIPTION__MESSAGE_RETENTION_DURATION);
  CHECK(d != NULL && femu_ps_pb_i64(d, FEMU_PS_PB_DURATION__SECONDS) == 604800);
  p = femu_ps_pb_sub(out, FEMU_PS_PB_SUBSCRIPTION__EXPIRATION_POLICY);
  CHECK(p != NULL);
  d = femu_ps_pb_sub(p, FEMU_PS_PB_EXPIRATION_POLICY__TTL);
  CHECK(d != NULL && femu_ps_pb_i64(d, FEMU_PS_PB_DURATION__SECONDS) == 2678400);
  p = femu_ps_pb_sub(out, FEMU_PS_PB_SUBSCRIPTION__PUSH_CONFIG);
  CHECK(p != NULL && femu_ps_pb_str(p, FEMU_PS_PB_PUSH_CONFIG__PUSH_ENDPOINT).len == 0U);
  CHECK(femu_ps_pb_sub(out, FEMU_PS_PB_SUBSCRIPTION__DEAD_LETTER_POLICY) == NULL);
  CHECK(femu_ps_pb_sub(out, FEMU_PS_PB_SUBSCRIPTION__RETRY_POLICY) == NULL);
  CHECK(!femu_ps_pb_bool(out, FEMU_PS_PB_SUBSCRIPTION__RETAIN_ACKED_MESSAGES));
  CHECK(!femu_ps_pb_bool(out, FEMU_PS_PB_SUBSCRIPTION__ENABLE_MESSAGE_ORDERING));
  out = femu_ps_pb_subscription_new(&ps2_arena, &plain, ps2_s(PS3_T), false);
  CHECK(out != NULL);
  CHECK(femu_ps_pb_sub(out, FEMU_PS_PB_SUBSCRIPTION__MESSAGE_RETENTION_DURATION) == NULL);
  CHECK(femu_ps_pb_sub(out, FEMU_PS_PB_SUBSCRIPTION__EXPIRATION_POLICY) == NULL);
  CHECK(femu_ps_pb_sub(out, FEMU_PS_PB_SUBSCRIPTION__PUSH_CONFIG) == NULL);
  /* A policy that never expires is reported without a TTL, in both profiles. */
  plain.has_expiration_policy = true;
  out = femu_ps_pb_subscription_new(&ps2_arena, &plain, ps2_s(PS3_T), true);
  p = femu_ps_pb_sub(out, FEMU_PS_PB_SUBSCRIPTION__EXPIRATION_POLICY);
  CHECK(p != NULL && femu_ps_pb_sub(p, FEMU_PS_PB_EXPIRATION_POLICY__TTL) == NULL);
  out = femu_ps_pb_subscription_new(&ps2_arena, &plain, ps2_s(PS3_T), false);
  p = femu_ps_pb_sub(out, FEMU_PS_PB_SUBSCRIPTION__EXPIRATION_POLICY);
  CHECK(p != NULL && femu_ps_pb_sub(p, FEMU_PS_PB_EXPIRATION_POLICY__TTL) == NULL);

  /* The order of the refusals of `subscription_from_proto`: name, topic, ack deadline, filter, dead letter. */
  sub = ps3_subscription_msg("bad-name", "bad-topic");
  femu_ps_pb_set_i64(sub, FEMU_PS_PB_SUBSCRIPTION__ACK_DEADLINE_SECONDS, -5);
  femu_ps_pb_set_str(sub, FEMU_PS_PB_SUBSCRIPTION__FILTER, ps2_s("attributes."));
  PS3_FAILS_LIKE(femu_ps_pb_subscription_read(&ps2_arena, sub, &c, &err), FEMU_PS_INVALID_ARGUMENT,
                 "Invalid resource name given (name=bad-name)");
  femu_ps_pb_set_str(sub, FEMU_PS_PB_SUBSCRIPTION__NAME, ps2_s(PS3_S));
  PS3_FAILS_LIKE(femu_ps_pb_subscription_read(&ps2_arena, sub, &c, &err), FEMU_PS_INVALID_ARGUMENT,
                 "Invalid resource name given (name=bad-topic)");
  femu_ps_pb_set_str(sub, FEMU_PS_PB_SUBSCRIPTION__TOPIC, ps2_s(PS3_T));
  PS3_FAILS(femu_ps_pb_subscription_read(&ps2_arena, sub, &c, &err), FEMU_PS_INVALID_ARGUMENT,
            "ackDeadlineSeconds must be positive");
  femu_ps_pb_set_i64(sub, FEMU_PS_PB_SUBSCRIPTION__ACK_DEADLINE_SECONDS, 2147483647);
  femu_ps_error_t filter_err;
  femu_ps_error_init(&filter_err);
  CHECK(!femu_ps_pb_subscription_read(&ps2_arena, sub, &c, &filter_err));
  CHECK(filter_err.code == FEMU_PS_INVALID_ARGUMENT && filter_err.message_len > 0U);
  CHECK(strstr(femu_ps_error_message(&filter_err), "ackDeadline") == NULL);
  femu_ps_error_reset(&filter_err);
  femu_ps_pb_set_str(sub, FEMU_PS_PB_SUBSCRIPTION__FILTER, ps2_s("   "));
  PS3_OK(femu_ps_pb_subscription_read(&ps2_arena, sub, &c, &err));
  CHECK(c.ack_deadline_seconds == 2147483647U && c.filter.len == 0U);
  /* A dead-letter policy without a topic is no policy, whatever its attempts say. */
  dead = femu_ps_pb_mut_sub(&ps2_arena, sub, FEMU_PS_PB_SUBSCRIPTION__DEAD_LETTER_POLICY);
  femu_ps_pb_set_i64(dead, FEMU_PS_PB_DEAD_LETTER_POLICY__MAX_DELIVERY_ATTEMPTS, -3);
  PS3_OK(femu_ps_pb_subscription_read(&ps2_arena, sub, &c, &err));
  CHECK(!c.has_dead_letter_policy && c.dead_letter_topic.len == 0U);
  femu_ps_pb_set_str(dead, FEMU_PS_PB_DEAD_LETTER_POLICY__DEAD_LETTER_TOPIC, ps2_s("nope"));
  PS3_FAILS_LIKE(femu_ps_pb_subscription_read(&ps2_arena, sub, &c, &err), FEMU_PS_INVALID_ARGUMENT,
                 "Invalid resource name given (name=nope)");
  femu_ps_pb_set_str(dead, FEMU_PS_PB_DEAD_LETTER_POLICY__DEAD_LETTER_TOPIC, ps2_s("projects/p/topics/dead"));
  PS3_FAILS(femu_ps_pb_subscription_read(&ps2_arena, sub, &c, &err), FEMU_PS_INVALID_ARGUMENT,
            "maxDeliveryAttempts must be positive");
  femu_ps_pb_set_i64(dead, FEMU_PS_PB_DEAD_LETTER_POLICY__MAX_DELIVERY_ATTEMPTS, 0);
  PS3_OK(femu_ps_pb_subscription_read(&ps2_arena, sub, &c, &err));
  CHECK(c.has_dead_letter_policy && c.max_delivery_attempts == 5U);
  /* Durations: each kind has its wording; nanos out of range and a negative value are not canonical. */
  retry = femu_ps_pb_mut_sub(&ps2_arena, sub, FEMU_PS_PB_SUBSCRIPTION__RETRY_POLICY);
  ps3_put_duration(retry, FEMU_PS_PB_RETRY_POLICY__MAXIMUM_BACKOFF, 1, 1000000000);
  PS3_FAILS(femu_ps_pb_subscription_read(&ps2_arena, sub, &c, &err), FEMU_PS_INVALID_ARGUMENT,
            "retry policy duration must use non-negative canonical seconds and nanos");
  ps3_put_duration(retry, FEMU_PS_PB_RETRY_POLICY__MAXIMUM_BACKOFF, 5, 0);
  PS3_OK(femu_ps_pb_subscription_read(&ps2_arena, sub, &c, &err));
  CHECK(c.has_retry_policy && c.retry_minimum_backoff.seconds == 10 && c.retry_maximum_backoff.seconds == 5);
  ps3_put_duration(sub, FEMU_PS_PB_SUBSCRIPTION__MESSAGE_RETENTION_DURATION, 0, -1);
  PS3_FAILS(femu_ps_pb_subscription_read(&ps2_arena, sub, &c, &err), FEMU_PS_INVALID_ARGUMENT,
            "duration must use non-negative canonical seconds and nanos");
  ps3_put_duration(sub, FEMU_PS_PB_SUBSCRIPTION__MESSAGE_RETENTION_DURATION, 1, 0);
  expiration = femu_ps_pb_mut_sub(&ps2_arena, sub, FEMU_PS_PB_SUBSCRIPTION__EXPIRATION_POLICY);
  ps3_put_duration(expiration, FEMU_PS_PB_EXPIRATION_POLICY__TTL, -1, 0);
  PS3_FAILS(femu_ps_pb_subscription_read(&ps2_arena, sub, &c, &err), FEMU_PS_INVALID_ARGUMENT,
            "duration must use non-negative canonical seconds and nanos");
  /* A bad push endpoint is reported before a bad retention. */
  ps3_put_duration(sub, FEMU_PS_PB_SUBSCRIPTION__MESSAGE_RETENTION_DURATION, 0, -1);
  ps3_push_msg(sub, "nope");
  PS3_FAILS_LIKE(femu_ps_pb_subscription_read(&ps2_arena, sub, &c, &err), FEMU_PS_INVALID_ARGUMENT,
                 "Invalid push endpoint given (endpoint=nope).");

  /* Strict judges the ack deadline as sent: 0 is the default, 1..9 are refused; the emulator keeps them. */
  sub = ps3_subscription_msg(PS3_S, PS3_T);
  femu_ps_pb_set_i64(sub, FEMU_PS_PB_SUBSCRIPTION__ACK_DEADLINE_SECONDS, 9);
  PS3_FAILS_LIKE(femu_ps_pb_subscription_read_with_policy(&ps2_arena, sub, true, &c, &err), FEMU_PS_INVALID_ARGUMENT,
                 "Invalid ack deadline given (ack_deadline=9)");
  PS3_OK(femu_ps_pb_subscription_read_with_policy(&ps2_arena, sub, false, &c, &err));
  CHECK(c.ack_deadline_seconds == 9U);
  /* Strict caps the default retention by a shorter TTL. */
  femu_ps_pb_set_i64(sub, FEMU_PS_PB_SUBSCRIPTION__ACK_DEADLINE_SECONDS, 0);
  expiration = femu_ps_pb_mut_sub(&ps2_arena, sub, FEMU_PS_PB_SUBSCRIPTION__EXPIRATION_POLICY);
  ps3_put_duration(expiration, FEMU_PS_PB_EXPIRATION_POLICY__TTL, 86400, 1);
  PS3_OK(femu_ps_pb_subscription_read_with_policy(&ps2_arena, sub, true, &c, &err));
  CHECK(c.message_retention.seconds == 86400 && c.message_retention.nanos == 1);
  ps3_put_duration(expiration, FEMU_PS_PB_EXPIRATION_POLICY__TTL, 604800, 0);
  PS3_OK(femu_ps_pb_subscription_read_with_policy(&ps2_arena, sub, true, &c, &err));
  CHECK(c.message_retention.seconds == 604800 && c.message_retention.nanos == 0);
  ps3_put_duration(expiration, FEMU_PS_PB_EXPIRATION_POLICY__TTL, 604800, 1);
  PS3_OK(femu_ps_pb_subscription_read_with_policy(&ps2_arena, sub, true, &c, &err));
  CHECK(c.message_retention.seconds == 604800 && c.message_retention.nanos == 0);
  femu_ps_pb_clear(expiration, FEMU_PS_PB_EXPIRATION_POLICY__TTL);
  PS3_OK(femu_ps_pb_subscription_read_with_policy(&ps2_arena, sub, true, &c, &err));
  CHECK(c.message_retention.seconds == 604800 && c.has_expiration_policy && !c.has_expiration_ttl);

  /* `subscription_of`: the reported topic of a registered subscription. */
  femu_ps_registry_t *reg = ps3_registry();
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  out = femu_ps_pb_subscription_of(&ps2_arena, reg, ps2_s(PS3_S), true, &err);
  CHECK(out != NULL && ps2_slice_is(femu_ps_pb_str(out, FEMU_PS_PB_SUBSCRIPTION__TOPIC), PS3_T));
  PS3_OK(femu_ps_registry_delete_topic(reg, ps2_s(PS3_T), &err));
  out = femu_ps_pb_subscription_of(&ps2_arena, reg, ps2_s(PS3_S), false, &err);
  CHECK(out != NULL && ps2_slice_is(femu_ps_pb_str(out, FEMU_PS_PB_SUBSCRIPTION__TOPIC), FEMU_PS_DELETED_TOPIC));
  CHECK(femu_ps_pb_subscription_of(&ps2_arena, reg, ps2_s("projects/p/subscriptions/absent"), true, &err) == NULL);
  CHECK(ps3_err_is(&err, FEMU_PS_NOT_FOUND, "subscription projects/p/subscriptions/absent not found"));
  femu_ps_error_reset(&err);
  /* An exhausted arena is reported, not dereferenced. */
  femu_arena_t tiny;
  CHECK(femu_arena_init_bounded(&tiny, 64U, 64U));
  CHECK(femu_ps_pb_subscription_of(&tiny, reg, ps2_s(PS3_S), true, &err) == NULL);
  CHECK(ps3_err_is(&err, FEMU_PS_RESOURCE_EXHAUSTED, "out of memory") && err.out_of_memory);
  femu_ps_error_reset(&err);
  femu_arena_destroy(&tiny);
  femu_ps_registry_free(reg);
  ps2_end();
}

/* An `UpdateSubscriptionRequest` as it arrives: the subscription (NULL: absent) and the mask paths (NULL: no mask),
 * put on the wire and decoded. */
static femu_ps_pb_msg_t *ps3_update_request(femu_ps_pb_msg_t *sub, const char *const *paths, size_t count) {
  femu_ps_buf_t wire;
  femu_ps_buf_init(&wire);
  uint8_t varint[10];
  if (sub != NULL) {
    femu_ps_buf_t inner;
    femu_ps_buf_init(&inner);
    femu_ps_pb_normalize(sub);
    CHECK(femu_ps_pb_encode(sub, &inner));
    uint32_t n = femu_ps_pb_varint_put((uint64_t)inner.len, varint);
    femu_ps_buf_bytes(&wire, "\x0a", 1U);
    femu_ps_buf_bytes(&wire, varint, n);
    femu_ps_buf_bytes(&wire, inner.ptr, inner.len);
    femu_ps_buf_free(&inner);
  }
  if (paths != NULL) {
    femu_ps_buf_t mask;
    femu_ps_buf_init(&mask);
    for (size_t i = 0U; i < count; i++) {
      size_t len = strlen(paths[i]);
      CHECK(len < 128U);
      uint8_t head[2] = {0x0aU, (uint8_t)len};
      femu_ps_buf_bytes(&mask, head, 2U);
      femu_ps_buf_bytes(&mask, paths[i], len);
    }
    uint32_t n = femu_ps_pb_varint_put((uint64_t)mask.len, varint);
    femu_ps_buf_bytes(&wire, "\x12", 1U);
    femu_ps_buf_bytes(&wire, varint, n);
    femu_ps_buf_bytes(&wire, mask.ptr, mask.len);
    femu_ps_buf_free(&mask);
  }
  CHECK(!wire.failed);
  /* The decoded message borrows its strings from the bytes, so they live in the arena. */
  uint8_t *stable = femu_arena_alloc(&ps2_arena, wire.len + 1U);
  CHECK(stable != NULL);
  if (wire.len > 0U) memcpy(stable, wire.ptr, wire.len);
  femu_ps_pb_error_t decode_err;
  femu_ps_pb_msg_t *request = femu_ps_pb_decode(&ps2_arena, FEMU_PS_PB_DESC_UPDATE_SUBSCRIPTION_REQUEST, stable,
                                                wire.len, &decode_err);
  CHECK(request != NULL);
  femu_ps_buf_free(&wire);
  return request;
}

static FEMU_TEST_NOINLINE void test_ps_3_subscription_update_read(void) {
  ps2_begin();
  femu_ps_registry_t *reg = ps3_registry();
  femu_slice_t name;
  femu_ps_subscription_update_t u;
  /* Missing parts, in the reference's order. */
  PS3_FAILS(femu_ps_pb_subscription_update_read(&ps2_arena, reg, ps3_update_request(NULL, NULL, 0U), true, &name, &u,
                                                &err),
            FEMU_PS_INVALID_ARGUMENT, "update requires a subscription");
  femu_ps_pb_msg_t *sub = ps3_subscription_msg("bad", PS3_T);
  PS3_FAILS_LIKE(femu_ps_pb_subscription_update_read(&ps2_arena, reg, ps3_update_request(sub, NULL, 0U), true, &name,
                                                     &u, &err),
                 FEMU_PS_INVALID_ARGUMENT, "Invalid resource name given (name=bad)");
  sub = ps3_subscription_msg(PS3_S, "");
  PS3_FAILS(femu_ps_pb_subscription_update_read(&ps2_arena, reg, ps3_update_request(sub, NULL, 0U), true, &name, &u,
                                                &err),
            FEMU_PS_INVALID_ARGUMENT, "update_mask is required");
  /* An empty mask is the empty path, which is not a field. */
  static const char *const kNone[1] = {""};
  femu_ps_error_t empty_path;
  femu_ps_error_init(&empty_path);
  CHECK(!femu_ps_pb_validate_subscription_update_path(ps2_s(""), &empty_path));
  femu_ps_error_t empty_mask;
  femu_ps_error_init(&empty_mask);
  CHECK(!femu_ps_pb_subscription_update_read(&ps2_arena, reg, ps3_update_request(sub, kNone, 0U), true, &name, &u,
                                             &empty_mask));
  CHECK(empty_mask.code == empty_path.code && empty_mask.message_len == empty_path.message_len);
  CHECK(memcmp(empty_mask.message, empty_path.message, empty_path.message_len) == 0);
  femu_ps_error_reset(&empty_path);
  femu_ps_error_reset(&empty_mask);
  static const char *const kUnknown[2] = {"labels", "no_such_field"};
  PS3_FAILS_LIKE(femu_ps_pb_subscription_update_read(&ps2_arena, reg, ps3_update_request(sub, kUnknown, 2U), true,
                                                     &name, &u, &err),
                 FEMU_PS_INVALID_ARGUMENT, "");

  static const char *const sinks[] = {"labels", "bigquery_config", "cloud_storage_config", "bigtable_config", "message_transforms"};
  static const uint32_t configs[][2] = {
      {FEMU_PS_PB_SUBSCRIPTION__BIGQUERY_CONFIG, FEMU_PS_PB_BIG_QUERY_CONFIG__TABLE},
      {FEMU_PS_PB_SUBSCRIPTION__CLOUD_STORAGE_CONFIG, FEMU_PS_PB_CLOUD_STORAGE_CONFIG__BUCKET},
      {FEMU_PS_PB_SUBSCRIPTION__BIGTABLE_CONFIG, FEMU_PS_PB_BIGTABLE_CONFIG__TABLE}};
  for (size_t i = 0; i < sizeof(configs) / sizeof(configs[0]); i++) {
    femu_ps_pb_msg_t *with_sink = ps3_subscription_msg(PS3_S, "");
    femu_ps_pb_msg_t *sink = femu_ps_pb_mut_sub(&ps2_arena, with_sink, configs[i][0]);
    CHECK(sink != NULL);
    PS3_OK(femu_ps_pb_subscription_update_read(&ps2_arena, reg, ps3_update_request(with_sink, sinks, 5U), true, &name, &u, &err));
    CHECK(u.set_labels);
    CHECK(femu_ps_pb_set_str(sink, configs[i][1], ps2_s("t")));
    PS3_OK(femu_ps_pb_subscription_update_read(&ps2_arena, reg, ps3_update_request(with_sink, sinks, 1U), true, &name, &u, &err));
    CHECK(u.set_labels);
    PS3_FAILS_LIKE(femu_ps_pb_subscription_update_read(&ps2_arena, reg, ps3_update_request(with_sink, sinks, 5U), true, &name, &u, &err),
                   FEMU_PS_UNIMPLEMENTED, "subscription sink");
  }

  static const char *const transforms[] = {"message_transforms"};
  femu_ps_pb_msg_t *transformed = ps3_subscription_msg(PS3_S, "");
  CHECK(femu_ps_pb_add_sub(&ps2_arena, transformed, FEMU_PS_PB_SUBSCRIPTION__MESSAGE_TRANSFORMS));
  PS3_OK(femu_ps_pb_subscription_update_read(&ps2_arena, reg, ps3_update_request(transformed, sinks, 1U), true, &name, &u, &err));
  CHECK(u.set_labels);
  PS3_FAILS_LIKE(femu_ps_pb_subscription_update_read(&ps2_arena, reg, ps3_update_request(transformed, transforms, 1U), true, &name, &u, &err),
                 FEMU_PS_UNIMPLEMENTED, "subscription.message_transforms");

  /* Only the selected fields are read: unselected bad values do not matter. */
  femu_ps_pb_set_i64(sub, FEMU_PS_PB_SUBSCRIPTION__ACK_DEADLINE_SECONDS, -1);
  ps3_put_duration(sub, FEMU_PS_PB_SUBSCRIPTION__MESSAGE_RETENTION_DURATION, -1, 0);
  ps3_push_msg(sub, "nope");
  CHECK(femu_ps_pb_map_put_str(&ps2_arena, sub, FEMU_PS_PB_SUBSCRIPTION__LABELS, ps2_s("k"), ps2_s("v")));
  femu_ps_pb_set_i64(sub, FEMU_PS_PB_SUBSCRIPTION__RETAIN_ACKED_MESSAGES, 1);
  static const char *const kLabels[2] = {"labels", "retain_acked_messages"};
  PS3_OK(femu_ps_pb_subscription_update_read(&ps2_arena, reg, ps3_update_request(sub, kLabels, 2U), true, &name, &u,
                                             &err));
  CHECK(ps2_slice_is(name, PS3_S) && u.set_labels && u.label_count == 1U && ps2_slice_is(u.labels[0].key, "k"));
  CHECK(u.set_retain_acked_messages && u.retain_acked_messages);
  CHECK(!u.set_ack_deadline && !u.set_push_config && !u.set_message_retention && !u.set_expiration_policy);
  CHECK(!u.set_retry_policy && !u.set_dead_letter_policy);
  /* Each selected field with a bad value. */
  static const char *const kAck[1] = {"ack_deadline_seconds"};
  PS3_FAILS(femu_ps_pb_subscription_update_read(&ps2_arena, reg, ps3_update_request(sub, kAck, 1U), true, &name, &u,
                                                &err),
            FEMU_PS_INVALID_ARGUMENT, "ackDeadlineSeconds must be positive");
  femu_ps_pb_set_i64(sub, FEMU_PS_PB_SUBSCRIPTION__ACK_DEADLINE_SECONDS, 5);
  PS3_FAILS_LIKE(femu_ps_pb_subscription_update_read(&ps2_arena, reg, ps3_update_request(sub, kAck, 1U), true, &name,
                                                     &u, &err),
                 FEMU_PS_INVALID_ARGUMENT, "Invalid ack deadline given (ack_deadline=5)");
  PS3_OK(femu_ps_pb_subscription_update_read(&ps2_arena, reg, ps3_update_request(sub, kAck, 1U), false, &name, &u,
                                             &err));
  CHECK(u.set_ack_deadline && u.ack_deadline_seconds == 5U && !u.set_labels && !u.set_retain_acked_messages);
  femu_ps_pb_set_i64(sub, FEMU_PS_PB_SUBSCRIPTION__ACK_DEADLINE_SECONDS, 0);
  PS3_OK(femu_ps_pb_subscription_update_read(&ps2_arena, reg, ps3_update_request(sub, kAck, 1U), true, &name, &u,
                                             &err));
  CHECK(u.set_ack_deadline && u.ack_deadline_seconds == 10U);
  static const char *const kPush[1] = {"push_config"};
  PS3_FAILS_LIKE(femu_ps_pb_subscription_update_read(&ps2_arena, reg, ps3_update_request(sub, kPush, 1U), false,
                                                     &name, &u, &err),
                 FEMU_PS_INVALID_ARGUMENT, "Invalid push endpoint given (endpoint=nope).");
  ps3_push_msg(sub, "http://example.com/p");
  PS3_FAILS_LIKE(femu_ps_pb_subscription_update_read(&ps2_arena, reg, ps3_update_request(sub, kPush, 1U), true, &name,
                                                     &u, &err),
                 FEMU_PS_INVALID_ARGUMENT, "Invalid push endpoint given (endpoint=http://example.com/p).");
  PS3_OK(femu_ps_pb_subscription_update_read(&ps2_arena, reg, ps3_update_request(sub, kPush, 1U), false, &name, &u,
                                             &err));
  CHECK(u.set_push_config && ps2_slice_is(u.push_endpoint, "http://example.com/p") && u.push_attribute_count == 0U);
  static const char *const kRetention[2] = {"message_retention_duration", "expiration_policy"};
  PS3_FAILS(femu_ps_pb_subscription_update_read(&ps2_arena, reg, ps3_update_request(sub, kRetention, 2U), true, &name,
                                                &u, &err),
            FEMU_PS_INVALID_ARGUMENT, "duration must use non-negative canonical seconds and nanos");
  ps3_put_duration(sub, FEMU_PS_PB_SUBSCRIPTION__MESSAGE_RETENTION_DURATION, 900, 1);
  PS3_OK(femu_ps_pb_subscription_update_read(&ps2_arena, reg, ps3_update_request(sub, kRetention, 2U), true, &name,
                                             &u, &err));
  CHECK(u.set_message_retention && u.has_message_retention && u.message_retention.seconds == 900);
  CHECK(u.message_retention.nanos == 1 && u.set_expiration_policy && !u.has_expiration_policy && !u.has_expiration_ttl);
  femu_ps_pb_msg_t *expiration = femu_ps_pb_mut_sub(&ps2_arena, sub, FEMU_PS_PB_SUBSCRIPTION__EXPIRATION_POLICY);
  PS3_OK(femu_ps_pb_subscription_update_read(&ps2_arena, reg, ps3_update_request(sub, kRetention + 1, 1U), true, &name,
                                             &u, &err));
  CHECK(u.set_expiration_policy && u.has_expiration_policy && !u.has_expiration_ttl && !u.set_message_retention);
  ps3_put_duration(expiration, FEMU_PS_PB_EXPIRATION_POLICY__TTL, 86400, 3);
  PS3_OK(femu_ps_pb_subscription_update_read(&ps2_arena, reg, ps3_update_request(sub, kRetention + 1, 1U), true, &name,
                                             &u, &err));
  CHECK(u.has_expiration_ttl && u.expiration_ttl.seconds == 86400 && u.expiration_ttl.nanos == 3);
  ps3_put_duration(expiration, FEMU_PS_PB_EXPIRATION_POLICY__TTL, 1, 1000000000);
  PS3_FAILS(femu_ps_pb_subscription_update_read(&ps2_arena, reg, ps3_update_request(sub, kRetention + 1, 1U), true,
                                                &name, &u, &err),
            FEMU_PS_INVALID_ARGUMENT, "duration must use non-negative canonical seconds and nanos");

  /* The policies are parsed only once the subscription is known to exist. */
  static const char *const kPolicies[2] = {"dead_letter_policy", "retry_policy"};
  sub = ps3_subscription_msg("projects/p/subscriptions/absent", "");
  femu_ps_pb_msg_t *dead = femu_ps_pb_mut_sub(&ps2_arena, sub, FEMU_PS_PB_SUBSCRIPTION__DEAD_LETTER_POLICY);
  femu_ps_pb_set_str(dead, FEMU_PS_PB_DEAD_LETTER_POLICY__DEAD_LETTER_TOPIC, ps2_s("nope"));
  PS3_FAILS(femu_ps_pb_subscription_update_read(&ps2_arena, reg, ps3_update_request(sub, kPolicies, 2U), true, &name,
                                                &u, &err),
            FEMU_PS_NOT_FOUND, "subscription projects/p/subscriptions/absent not found");
  femu_ps_pb_set_str(sub, FEMU_PS_PB_SUBSCRIPTION__NAME, ps2_s(PS3_S));
  PS3_FAILS_LIKE(femu_ps_pb_subscription_update_read(&ps2_arena, reg, ps3_update_request(sub, kPolicies, 2U), true,
                                                     &name, &u, &err),
                 FEMU_PS_INVALID_ARGUMENT, "Invalid resource name given (name=nope)");
  femu_ps_pb_set_str(dead, FEMU_PS_PB_DEAD_LETTER_POLICY__DEAD_LETTER_TOPIC, ps2_s("projects/p/topics/dead"));
  femu_ps_pb_set_i64(dead, FEMU_PS_PB_DEAD_LETTER_POLICY__MAX_DELIVERY_ATTEMPTS, -1);
  PS3_FAILS(femu_ps_pb_subscription_update_read(&ps2_arena, reg, ps3_update_request(sub, kPolicies, 2U), true, &name,
                                                &u, &err),
            FEMU_PS_INVALID_ARGUMENT, "maxDeliveryAttempts must be positive");
  femu_ps_pb_set_i64(dead, FEMU_PS_PB_DEAD_LETTER_POLICY__MAX_DELIVERY_ATTEMPTS, 0);
  femu_ps_pb_msg_t *retry = femu_ps_pb_mut_sub(&ps2_arena, sub, FEMU_PS_PB_SUBSCRIPTION__RETRY_POLICY);
  ps3_put_duration(retry, FEMU_PS_PB_RETRY_POLICY__MINIMUM_BACKOFF, 0, -1);
  PS3_FAILS(femu_ps_pb_subscription_update_read(&ps2_arena, reg, ps3_update_request(sub, kPolicies, 2U), true, &name,
                                                &u, &err),
            FEMU_PS_INVALID_ARGUMENT, "retry policy duration must use non-negative canonical seconds and nanos");
  /* Only the dead-letter policy selected: the bad retry policy is not read. */
  PS3_OK(femu_ps_pb_subscription_update_read(&ps2_arena, reg, ps3_update_request(sub, kPolicies, 1U), true, &name, &u,
                                             &err));
  CHECK(u.set_dead_letter_policy && u.has_dead_letter_policy && u.max_delivery_attempts == 5U);
  CHECK(ps2_slice_is(u.dead_letter_topic, "projects/p/topics/dead") && !u.set_retry_policy && !u.has_retry_policy);
  ps3_put_duration(retry, FEMU_PS_PB_RETRY_POLICY__MINIMUM_BACKOFF, 7, 0);
  PS3_OK(femu_ps_pb_subscription_update_read(&ps2_arena, reg, ps3_update_request(sub, kPolicies + 1, 1U), true, &name,
                                             &u, &err));
  CHECK(u.set_retry_policy && u.has_retry_policy && u.retry_minimum_backoff.seconds == 7);
  CHECK(u.retry_maximum_backoff.seconds == 600 && !u.set_dead_letter_policy && !u.has_dead_letter_policy);
  /* Selected but absent policies clear them. */
  sub = ps3_subscription_msg(PS3_S, "");
  PS3_OK(femu_ps_pb_subscription_update_read(&ps2_arena, reg, ps3_update_request(sub, kPolicies, 2U), true, &name, &u,
                                             &err));
  CHECK(u.set_dead_letter_policy && !u.has_dead_letter_policy && u.set_retry_policy && !u.has_retry_policy);

  /* The parsed update applies to the registry. */
  PS3_OK(femu_ps_registry_update_subscription(reg, name, &u, true, &err));
  femu_ps_registry_free(reg);
  ps2_end();
}

/* --- Ack ids --- */

static FEMU_TEST_NOINLINE void test_ps_3_ack_token(void) {
  static const char kZero[] =
      "AAAAAAAAAAAAfJR95WBMU6hc6HixLghFUD08cn38xDb4HpBsScqAKKD-5GcVlzwaSN84YeFl9wzwwIxbrTOz_Zig4FZ5AW_vQIEzUEXOK-HoYYd"
      "KEZzn05BC20XdaqLEOCMvP6k4XrbgA4M5dQYaqIjk1zRB09aaMMUrLg2hkovYpX8o2W9NfYCG0yOlPQlvKGcm";
  static const char kZeroRest[] =
      "AAAAAAAAAACAfJR95WBMU6hc6HixLghFUD08cn38xDb4HpBsScqAKKD-5GcVlzwaSN84YeFl9wzwwIxbrTOz_Zig4FZ5AW_vQIEzUEXOK-HoYYd"
      "KEZzn05BC20XdaqLEOCMvP6k4XrbgA4M5dQYaqIjk1zRB09aaMMUrLg2hkovYpX8o2W9NfYCG0yOlPQlvKGc";
  static const char kSeed[] =
      "ASNFZ4mrze_v5zswncydwqmC3yYr31Hncz-AHcHJJoW9WJQUl7Pq7Md0aW7lKs_PwRAte_OFjOpb0xJwmRdzClX3xmovaSdvrxqcHT1i-nDpv7A"
      "Ui22-cbNAZyphX0B3fWUrR3dBNHKHiQ4whbvpfQErwi5TM618m9a1BTmFUnwV8lkUjwcF_W8dfG7dkdj-KbkR";
  static const char kSeedRest[] =
      "ASNFZ4mrze9v5zswncydwqmC3yYr31Hncz-AHcHJJoW9WJQUl7Pq7Md0aW7lKs_PwRAte_OFjOpb0xJwmRdzClX3xmovaSdvrxqcHT1i-nDpv7A"
      "Ui22-cbNAZyphX0B3fWUrR3dBNHKHiQ4whbvpfQErwi5TM618m9a1BTmFUnwV8lkUjwcF_W8dfG7dkdj-Kbk";
  static const char kMax[] =
      "____________g2uCGp-zrFejF4dO0fe6r8LDjYIDO8kH4W-TtjV_118BG5jqaMPltyDHnh6aCPMPP3OkUsxMAmdfH6mG_pAQv37Mr7ox1B4Xnni"
      "17mMYLG-9JLoilV07x9zQwFbHoUkf_HzGivnlV3cbKMu-LCllzzrU0fJebXQnWoDXJpCygn95LNxawvaQ15jZ";
  char wire[FEMU_PS_ACK_WIRE_LEN + 1U];
  CHECK(femu_ps_ack_token_encode(0U, false, wire) == FEMU_PS_ACK_WIRE_LEN && strcmp(wire, kZero) == 0);
  CHECK(femu_ps_ack_token_encode(0U, true, wire) == FEMU_PS_ACK_REST_WIRE_LEN && strcmp(wire, kZeroRest) == 0);
  CHECK(femu_ps_ack_token_encode(0x0123456789abcdefULL, false, wire) == 196U && strcmp(wire, kSeed) == 0);
  CHECK(femu_ps_ack_token_encode(0x0123456789abcdefULL, true, wire) == 195U && strcmp(wire, kSeedRest) == 0);
  CHECK(femu_ps_ack_token_encode(UINT64_MAX, false, wire) == 196U && strcmp(wire, kMax) == 0);

  char internal[FEMU_PS_ACK_INTERNAL_LEN + 1U];
  CHECK(femu_ps_ack_token_decode(ps2_s(kZero), internal) && strcmp(internal, "ack-0000000000000000") == 0);
  CHECK(femu_ps_ack_token_decode(ps2_s(kZeroRest), internal) && strcmp(internal, "ack-0000000000000000") == 0);
  CHECK(femu_ps_ack_token_decode(ps2_s(kSeed), internal) && strcmp(internal, "ack-0123456789abcdef") == 0);
  CHECK(femu_ps_ack_token_decode(ps2_s(kSeedRest), internal) && strcmp(internal, "ack-0123456789abcdef") == 0);
  CHECK(femu_ps_ack_token_decode(ps2_s(kMax), internal) && strcmp(internal, "ack-ffffffffffffffff") == 0);

  /* Any single changed character, a cut or an extension is not an id this server issued. */
  char forged[FEMU_PS_ACK_WIRE_LEN + 2U];
  for (size_t i = 0U; i < FEMU_PS_ACK_WIRE_LEN; i++) {
    memcpy(forged, kSeed, FEMU_PS_ACK_WIRE_LEN + 1U);
    forged[i] = forged[i] == 'A' ? 'B' : 'A';
    CHECK(!femu_ps_ack_token_decode(ps2_s(forged), internal));
  }
  for (size_t i = 0U; i < FEMU_PS_ACK_REST_WIRE_LEN; i++) {
    memcpy(forged, kSeedRest, FEMU_PS_ACK_REST_WIRE_LEN + 1U);
    forged[i] = forged[i] == '_' ? '-' : '_';
    CHECK(!femu_ps_ack_token_decode(ps2_s(forged), internal));
  }
  /* A gRPC id cut to the REST length is not a REST id (the flipped bit). */
  CHECK(!femu_ps_ack_token_decode(femu_slice_from_bytes((const uint8_t *)kSeed, FEMU_PS_ACK_REST_WIRE_LEN), internal));
  CHECK(!femu_ps_ack_token_decode(femu_slice_from_bytes((const uint8_t *)kSeed, 194U), internal));
  CHECK(!femu_ps_ack_token_decode(femu_slice_from_bytes((const uint8_t *)kSeed, 10U), internal));
  CHECK(!femu_ps_ack_token_decode(ps2_s(""), internal));
  memcpy(forged, kSeed, FEMU_PS_ACK_WIRE_LEN);
  forged[FEMU_PS_ACK_WIRE_LEN] = 'A';
  CHECK(!femu_ps_ack_token_decode(femu_slice_from_bytes((const uint8_t *)forged, FEMU_PS_ACK_WIRE_LEN + 1U),
                                  internal));
  /* Bytes outside the alphabet in the seed part, padding and NULs. */
  static const char kOutside[] = {'=', '+', '/', ' ', '\0', '\n', '\x80'};
  for (size_t k = 0U; k < sizeof(kOutside); k++) {
    for (size_t i = 0U; i < 12U; i++) {
      memcpy(forged, kZero, FEMU_PS_ACK_WIRE_LEN);
      forged[i] = kOutside[k];
      CHECK(!femu_ps_ack_token_decode(femu_slice_from_bytes((const uint8_t *)forged, FEMU_PS_ACK_WIRE_LEN),
                                      internal));
    }
  }
  /* The low two bits of the eleventh character belong to the next byte: both must agree. */
  memcpy(forged, kZero, FEMU_PS_ACK_WIRE_LEN + 1U);
  forged[10] = 'B';
  CHECK(!femu_ps_ack_token_decode(ps2_s(forged), internal));

  /* Seeds of broker ids. */
  uint64_t seed = 1U;
  CHECK(femu_ps_ack_token_seed(ps2_s("ack-0000000000000000"), &seed) && seed == 0U);
  CHECK(femu_ps_ack_token_seed(ps2_s("ack-ffffffffffffffff"), &seed) && seed == UINT64_MAX);
  CHECK(femu_ps_ack_token_seed(ps2_s("ack-FFFFFFFFFFFFFFFF"), &seed) && seed == UINT64_MAX);
  CHECK(femu_ps_ack_token_seed(ps2_s("ack-1"), &seed) && seed == 1U);
  CHECK(femu_ps_ack_token_seed(ps2_s("ack-+aB9"), &seed) && seed == 0xab9U);
  CHECK(femu_ps_ack_token_seed(ps2_s("ack-00000000000000000001"), &seed) && seed == 1U);
  CHECK(femu_ps_ack_token_seed(ps2_s("ack-0123456789abcdef"), &seed) && seed == 0x0123456789abcdefULL);
  seed = 7U;
  CHECK(!femu_ps_ack_token_seed(ps2_s("ack-10000000000000000"), &seed) && seed == 7U);
  CHECK(!femu_ps_ack_token_seed(ps2_s("ack-"), &seed) && !femu_ps_ack_token_seed(ps2_s("ack-+"), &seed));
  CHECK(!femu_ps_ack_token_seed(ps2_s("ack--1"), &seed) && !femu_ps_ack_token_seed(ps2_s("ack-g"), &seed));
  CHECK(!femu_ps_ack_token_seed(ps2_s("ack-1 "), &seed) && !femu_ps_ack_token_seed(ps2_s("ack-++1"), &seed));
  CHECK(!femu_ps_ack_token_seed(ps2_s("ack-0x1"), &seed) && !femu_ps_ack_token_seed(ps2_s("ACK-1"), &seed));
  CHECK(!femu_ps_ack_token_seed(ps2_s("ack"), &seed) && !femu_ps_ack_token_seed(ps2_s(""), &seed));
  CHECK(!femu_ps_ack_token_seed(ps2_s("xack-1"), &seed) && !femu_ps_ack_token_seed(ps2_s("ack-/"), &seed));
  CHECK(!femu_ps_ack_token_seed(ps2_s("ack-:"), &seed) && !femu_ps_ack_token_seed(ps2_s("ack-@"), &seed));
  CHECK(!femu_ps_ack_token_seed(ps2_s("ack-G"), &seed) && !femu_ps_ack_token_seed(ps2_s("ack-`"), &seed));
  CHECK(!femu_ps_ack_token_seed(femu_slice_from_bytes((const uint8_t *)"ack-1\0", 6U), &seed));

  /* `wire`: the emulator shows broker ids; strict wraps the ones it can and passes the others through. */
  femu_ps_buf_t out;
  femu_ps_buf_init(&out);
  femu_ps_ack_token_wire(ps2_s("ack-0123456789abcdef"), false, false, &out);
  CHECK(out.len == 20U && memcmp(out.ptr, "ack-0123456789abcdef", 20U) == 0);
  out.len = 0U;
  femu_ps_ack_token_wire(ps2_s("ack-0123456789abcdef"), true, false, &out);
  CHECK(out.len == 196U && memcmp(out.ptr, kSeed, 196U) == 0);
  out.len = 0U;
  femu_ps_ack_token_wire(ps2_s("ack-0123456789abcdef"), true, true, &out);
  CHECK(out.len == 195U && memcmp(out.ptr, kSeedRest, 195U) == 0);
  out.len = 0U;
  femu_ps_ack_token_wire(ps2_s("custom-id"), true, false, &out);
  CHECK(out.len == 9U && memcmp(out.ptr, "custom-id", 9U) == 0);
  out.len = 0U;
  femu_ps_ack_token_wire(ps2_s(""), true, true, &out);
  CHECK(out.len == 0U && !out.failed);
  femu_ps_buf_free(&out);
  /* Round trip over a spread of seeds, both forms. */
  uint64_t x = 0x9e3779b97f4a7c15ULL;
  for (size_t i = 0U; i < 200U; i++) {
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    char want[FEMU_PS_ACK_INTERNAL_LEN + 1U];
    snprintf(want, sizeof(want), "ack-%016llx", (unsigned long long)x);
    size_t n = femu_ps_ack_token_encode(x, (i & 1U) != 0U, wire);
    CHECK(n == ((i & 1U) != 0U ? 195U : 196U));
    CHECK(femu_ps_ack_token_decode(femu_slice_from_bytes((const uint8_t *)wire, n), internal));
    CHECK(strcmp(internal, want) == 0);
  }
}

/* --- Requests --- */

static FEMU_TEST_NOINLINE void test_ps_3_delivery_requests(void) {
  ps2_begin();
  femu_ps_registry_t *reg = ps3_registry();
  femu_ps_subscription_config_t push_config = ps3_config("projects/p/subscriptions/push", PS3_T);
  push_config.push_endpoint = ps2_s("https://example.com/p");
  push_config.enable_message_ordering = true;
  PS3_OK(femu_ps_registry_create_subscription(reg, &push_config, &err));
  char wire_a[FEMU_PS_ACK_WIRE_LEN + 1U];
  char wire_b[FEMU_PS_ACK_WIRE_LEN + 1U];
  femu_ps_ack_token_encode(0xaU, false, wire_a);
  femu_ps_ack_token_encode(0xbU, true, wire_b);

  /* Pull. */
  femu_ps_pb_pull_t pull;
  femu_ps_pb_msg_t *request = femu_ps_pb_new(&ps2_arena, FEMU_PS_PB_DESC_PULL_REQUEST);
  femu_ps_pb_set_str(request, FEMU_PS_PB_PULL_REQUEST__SUBSCRIPTION, ps2_s("bad"));
  PS3_FAILS_LIKE(femu_ps_pb_pull_request_read(reg, request, true, &pull, &err), FEMU_PS_INVALID_ARGUMENT,
                 "Invalid resource name given (name=bad)");
  femu_ps_pb_set_str(request, FEMU_PS_PB_PULL_REQUEST__SUBSCRIPTION, ps2_s("projects/p/subscriptions/absent"));
  PS3_FAILS(femu_ps_pb_pull_request_read(reg, request, true, &pull, &err), FEMU_PS_NOT_FOUND,
            "subscription projects/p/subscriptions/absent not found");
  PS3_FAILS(femu_ps_pb_pull_request_read(reg, request, false, &pull, &err), FEMU_PS_NOT_FOUND,
            "subscription projects/p/subscriptions/absent not found");
  femu_ps_pb_set_str(request, FEMU_PS_PB_PULL_REQUEST__SUBSCRIPTION, ps2_s("projects/p/subscriptions/push"));
  PS3_FAILS(femu_ps_pb_pull_request_read(reg, request, true, &pull, &err), FEMU_PS_FAILED_PRECONDITION,
            "This method is not supported for this subscription type.");
  PS3_OK(femu_ps_pb_pull_request_read(reg, request, false, &pull, &err));
  CHECK(pull.max_messages == 0U && !pull.return_immediately);
  femu_ps_pb_set_str(request, FEMU_PS_PB_PULL_REQUEST__SUBSCRIPTION, ps2_s(PS3_S));
  PS3_FAILS(femu_ps_pb_pull_request_read(reg, request, true, &pull, &err), FEMU_PS_INVALID_ARGUMENT,
            "You have passed an invalid argument to the service (argument=max_messages).");
  femu_ps_pb_set_i64(request, FEMU_PS_PB_PULL_REQUEST__MAX_MESSAGES, -1);
  PS3_FAILS(femu_ps_pb_pull_request_read(reg, request, true, &pull, &err), FEMU_PS_INVALID_ARGUMENT,
            "You have passed an invalid argument to the service (argument=max_messages).");
  PS3_OK(femu_ps_pb_pull_request_read(reg, request, false, &pull, &err));
  CHECK(pull.max_messages == 0U);
  femu_ps_pb_set_i64(request, FEMU_PS_PB_PULL_REQUEST__MAX_MESSAGES, 1);
  femu_ps_pb_set_i64(request, FEMU_PS_PB_PULL_REQUEST__RETURN_IMMEDIATELY, 1);
  PS3_OK(femu_ps_pb_pull_request_read(reg, request, true, &pull, &err));
  CHECK(pull.max_messages == 1U && pull.return_immediately && ps2_slice_is(pull.subscription, PS3_S));
  femu_ps_pb_set_i64(request, FEMU_PS_PB_PULL_REQUEST__MAX_MESSAGES, 2147483647);
  PS3_OK(femu_ps_pb_pull_request_read(reg, request, true, &pull, &err));
  CHECK(pull.max_messages == 2147483647U);

  /* Acknowledge. */
  femu_ps_pb_ack_t ack;
  request = femu_ps_pb_new(&ps2_arena, FEMU_PS_PB_DESC_ACKNOWLEDGE_REQUEST);
  femu_ps_pb_set_str(request, FEMU_PS_PB_ACKNOWLEDGE_REQUEST__SUBSCRIPTION, ps2_s("bad"));
  PS3_FAILS_LIKE(femu_ps_pb_acknowledge_request_read(&ps2_arena, request, true, &ack, &err), FEMU_PS_INVALID_ARGUMENT,
                 "Invalid resource name given (name=bad)");
  femu_ps_pb_set_str(request, FEMU_PS_PB_ACKNOWLEDGE_REQUEST__SUBSCRIPTION, ps2_s(PS3_S));
  PS3_FAILS(femu_ps_pb_acknowledge_request_read(&ps2_arena, request, true, &ack, &err), FEMU_PS_INVALID_ARGUMENT,
            "You have not specified an ack ID in the request.");
  PS3_OK(femu_ps_pb_acknowledge_request_read(&ps2_arena, request, false, &ack, &err));
  CHECK(ack.ack_id_count == 0U && ack.ack_ids == NULL && ps2_slice_is(ack.subscription, PS3_S));
  CHECK(femu_ps_pb_add_str(&ps2_arena, request, FEMU_PS_PB_ACKNOWLEDGE_REQUEST__ACK_IDS, ps2_s(wire_a)));
  CHECK(femu_ps_pb_add_str(&ps2_arena, request, FEMU_PS_PB_ACKNOWLEDGE_REQUEST__ACK_IDS, ps2_s(wire_b)));
  PS3_OK(femu_ps_pb_acknowledge_request_read(&ps2_arena, request, true, &ack, &err));
  CHECK(ack.ack_id_count == 2U && ps2_slice_is(ack.ack_ids[0], "ack-000000000000000a"));
  CHECK(ps2_slice_is(ack.ack_ids[1], "ack-000000000000000b"));
  /* The emulator takes the ids as they are. */
  PS3_OK(femu_ps_pb_acknowledge_request_read(&ps2_arena, request, false, &ack, &err));
  CHECK(ack.ack_id_count == 2U && ps2_slice_is(ack.ack_ids[0], wire_a) && ps2_slice_is(ack.ack_ids[1], wire_b));
  /* A broker id, or anything else not issued, is refused in strict with the id echoed. */
  CHECK(femu_ps_pb_add_str(&ps2_arena, request, FEMU_PS_PB_ACKNOWLEDGE_REQUEST__ACK_IDS,
                           ps2_s("ack-000000000000000a")));
  PS3_FAILS(femu_ps_pb_acknowledge_request_read(&ps2_arena, request, true, &ack, &err), FEMU_PS_INVALID_ARGUMENT,
            "You have passed an invalid ack ID to the service (ack_id=ack-000000000000000a).");
  CHECK(ack.ack_id_count == 0U && ack.ack_ids == NULL);
  PS3_OK(femu_ps_pb_acknowledge_request_read(&ps2_arena, request, false, &ack, &err));
  CHECK(ack.ack_id_count == 3U && ps2_slice_is(ack.ack_ids[2], "ack-000000000000000a"));
  request = femu_ps_pb_new(&ps2_arena, FEMU_PS_PB_DESC_ACKNOWLEDGE_REQUEST);
  femu_ps_pb_set_str(request, FEMU_PS_PB_ACKNOWLEDGE_REQUEST__SUBSCRIPTION, ps2_s(PS3_S));
  CHECK(femu_ps_pb_add_str(&ps2_arena, request, FEMU_PS_PB_ACKNOWLEDGE_REQUEST__ACK_IDS, ps2_s("")));
  PS3_FAILS(femu_ps_pb_acknowledge_request_read(&ps2_arena, request, true, &ack, &err), FEMU_PS_INVALID_ARGUMENT,
            "You have passed an invalid ack ID to the service (ack_id=).");

  /* ModifyAckDeadline: strict judges the ids, then the deadline; the emulator only refuses a negative deadline. */
  request = femu_ps_pb_new(&ps2_arena, FEMU_PS_PB_DESC_MODIFY_ACK_DEADLINE_REQUEST);
  femu_ps_pb_set_str(request, FEMU_PS_PB_MODIFY_ACK_DEADLINE_REQUEST__SUBSCRIPTION, ps2_s("bad"));
  femu_ps_pb_set_i64(request, FEMU_PS_PB_MODIFY_ACK_DEADLINE_REQUEST__ACK_DEADLINE_SECONDS, -1);
  PS3_FAILS_LIKE(femu_ps_pb_modify_ack_deadline_request_read(&ps2_arena, request, false, &ack, &err),
                 FEMU_PS_INVALID_ARGUMENT, "Invalid resource name given (name=bad)");
  femu_ps_pb_set_str(request, FEMU_PS_PB_MODIFY_ACK_DEADLINE_REQUEST__SUBSCRIPTION, ps2_s(PS3_S));
  PS3_FAILS(femu_ps_pb_modify_ack_deadline_request_read(&ps2_arena, request, true, &ack, &err),
            FEMU_PS_INVALID_ARGUMENT, "You have not specified an ack ID in the request.");
  PS3_FAILS(femu_ps_pb_modify_ack_deadline_request_read(&ps2_arena, request, false, &ack, &err),
            FEMU_PS_INVALID_ARGUMENT, "ackDeadlineSeconds must be non-negative");
  CHECK(femu_ps_pb_add_str(&ps2_arena, request, FEMU_PS_PB_MODIFY_ACK_DEADLINE_REQUEST__ACK_IDS, ps2_s(wire_a)));
  PS3_FAILS(femu_ps_pb_modify_ack_deadline_request_read(&ps2_arena, request, true, &ack, &err),
            FEMU_PS_INVALID_ARGUMENT,
            "Invalid ack deadline given (ack_deadline=-1). The ack deadline must be between 0 and 600 seconds.");
  femu_ps_pb_set_i64(request, FEMU_PS_PB_MODIFY_ACK_DEADLINE_REQUEST__ACK_DEADLINE_SECONDS, 601);
  PS3_FAILS(femu_ps_pb_modify_ack_deadline_request_read(&ps2_arena, request, true, &ack, &err),
            FEMU_PS_INVALID_ARGUMENT,
            "Invalid ack deadline given (ack_deadline=601). The ack deadline must be between 0 and 600 seconds.");
  PS3_OK(femu_ps_pb_modify_ack_deadline_request_read(&ps2_arena, request, false, &ack, &err));
  CHECK(ack.ack_deadline_seconds == 601U && ack.ack_id_count == 1U && ps2_slice_is(ack.ack_ids[0], wire_a));
  femu_ps_pb_set_i64(request, FEMU_PS_PB_MODIFY_ACK_DEADLINE_REQUEST__ACK_DEADLINE_SECONDS, 600);
  PS3_OK(femu_ps_pb_modify_ack_deadline_request_read(&ps2_arena, request, true, &ack, &err));
  CHECK(ack.ack_deadline_seconds == 600U && ps2_slice_is(ack.ack_ids[0], "ack-000000000000000a"));
  femu_ps_pb_set_i64(request, FEMU_PS_PB_MODIFY_ACK_DEADLINE_REQUEST__ACK_DEADLINE_SECONDS, 0);
  PS3_OK(femu_ps_pb_modify_ack_deadline_request_read(&ps2_arena, request, true, &ack, &err));
  CHECK(ack.ack_deadline_seconds == 0U && ack.ack_id_count == 1U);
  PS3_OK(femu_ps_pb_modify_ack_deadline_request_read(&ps2_arena, request, false, &ack, &err));
  CHECK(ack.ack_deadline_seconds == 0U);
  /* A forged id is reported before a bad deadline. */
  femu_ps_pb_set_i64(request, FEMU_PS_PB_MODIFY_ACK_DEADLINE_REQUEST__ACK_DEADLINE_SECONDS, 9999);
  CHECK(femu_ps_pb_add_str(&ps2_arena, request, FEMU_PS_PB_MODIFY_ACK_DEADLINE_REQUEST__ACK_IDS, ps2_s("forged")));
  PS3_FAILS(femu_ps_pb_modify_ack_deadline_request_read(&ps2_arena, request, true, &ack, &err),
            FEMU_PS_INVALID_ARGUMENT, "You have passed an invalid ack ID to the service (ack_id=forged).");

  /* StreamingPull opener. */
  femu_ps_pb_stream_open_t open;
  request = femu_ps_pb_new(&ps2_arena, FEMU_PS_PB_DESC_STREAMING_PULL_REQUEST);
  femu_ps_pb_set_str(request, FEMU_PS_PB_STREAMING_PULL_REQUEST__SUBSCRIPTION, ps2_s("bad"));
  PS3_FAILS_LIKE(femu_ps_pb_streaming_pull_open_read(reg, request, false, &open, &err), FEMU_PS_INVALID_ARGUMENT,
                 "Invalid resource name given (name=bad)");
  femu_ps_pb_set_str(request, FEMU_PS_PB_STREAMING_PULL_REQUEST__SUBSCRIPTION,
                     ps2_s("projects/p/subscriptions/absent"));
  PS3_FAILS(femu_ps_pb_streaming_pull_open_read(reg, request, true, &open, &err), FEMU_PS_NOT_FOUND,
            "subscription projects/p/subscriptions/absent not found");
  PS3_OK(femu_ps_pb_streaming_pull_open_read(reg, request, false, &open, &err));
  CHECK(!open.has_properties && !open.refuse_without_deadline && !open.has_message_limit && open.message_limit == 0U);
  femu_ps_pb_set_str(request, FEMU_PS_PB_STREAMING_PULL_REQUEST__SUBSCRIPTION, ps2_s(PS3_S));
  femu_ps_pb_set_i64(request, FEMU_PS_PB_STREAMING_PULL_REQUEST__MAX_OUTSTANDING_MESSAGES, 7);
  PS3_OK(femu_ps_pb_streaming_pull_open_read(reg, request, true, &open, &err));
  CHECK(open.has_properties && !open.message_ordering_enabled && open.refuse_without_deadline);
  CHECK(open.has_message_limit && open.message_limit == 7U && ps2_slice_is(open.subscription, PS3_S));
  PS3_OK(femu_ps_pb_streaming_pull_open_read(reg, request, false, &open, &err));
  CHECK(!open.has_message_limit && !open.refuse_without_deadline && !open.has_properties);
  femu_ps_pb_set_str(request, FEMU_PS_PB_STREAMING_PULL_REQUEST__SUBSCRIPTION, ps2_s("projects/p/subscriptions/push"));
  femu_ps_pb_set_i64(request, FEMU_PS_PB_STREAMING_PULL_REQUEST__STREAM_ACK_DEADLINE_SECONDS, 5);
  femu_ps_pb_set_i64(request, FEMU_PS_PB_STREAMING_PULL_REQUEST__MAX_OUTSTANDING_MESSAGES, 0);
  PS3_OK(femu_ps_pb_streaming_pull_open_read(reg, request, true, &open, &err));
  CHECK(open.has_properties && open.message_ordering_enabled && !open.refuse_without_deadline && !open.has_message_limit);
  PS3_OK(femu_ps_pb_streaming_pull_open_read(reg, request, false, &open, &err));
  CHECK(open.has_properties);
  CHECK(open.message_ordering_enabled && !open.refuse_without_deadline && !open.has_message_limit);
  femu_ps_pb_set_i64(request, FEMU_PS_PB_STREAMING_PULL_REQUEST__MAX_OUTSTANDING_MESSAGES, -1);
  femu_ps_pb_set_i64(request, FEMU_PS_PB_STREAMING_PULL_REQUEST__STREAM_ACK_DEADLINE_SECONDS, -1);
  PS3_OK(femu_ps_pb_streaming_pull_open_read(reg, request, true, &open, &err));
  CHECK(!open.has_message_limit && open.message_limit == 0U && !open.refuse_without_deadline);
  CHECK(strlen(FEMU_PS_PB_STREAM_NO_DEADLINE_MESSAGE) == 109U);
  CHECK(strstr(FEMU_PS_PB_STREAM_NO_DEADLINE_MESSAGE, "[code=e8c0]") != NULL);

  /* StreamingPull frames. */
  femu_ps_pb_stream_frame_t frame;
  request = femu_ps_pb_new(&ps2_arena, FEMU_PS_PB_DESC_STREAMING_PULL_REQUEST);
  PS3_OK(femu_ps_pb_streaming_pull_frame_read(&ps2_arena, request, true, &frame, &err));
  CHECK(frame.lease_seconds == 0U && frame.ack_id_count == 0U && frame.modify_count == 0U);
  CHECK(frame.ack_ids == NULL && frame.modify_seconds == NULL);
  femu_ps_pb_set_i64(request, FEMU_PS_PB_STREAMING_PULL_REQUEST__STREAM_ACK_DEADLINE_SECONDS, 5);
  CHECK(femu_ps_pb_add_str(&ps2_arena, request, FEMU_PS_PB_STREAMING_PULL_REQUEST__ACK_IDS, ps2_s(wire_a)));
  CHECK(femu_ps_pb_add_str(&ps2_arena, request, FEMU_PS_PB_STREAMING_PULL_REQUEST__ACK_IDS, ps2_s("unknown")));
  CHECK(femu_ps_pb_add_str(&ps2_arena, request, FEMU_PS_PB_STREAMING_PULL_REQUEST__MODIFY_DEADLINE_ACK_IDS,
                           ps2_s(wire_b)));
  PS3_FAILS(femu_ps_pb_streaming_pull_frame_read(&ps2_arena, request, true, &frame, &err), FEMU_PS_INVALID_ARGUMENT,
            "Invalid arguments provided: the number of ack ids to modify must be equal to the number of ack "
            "deadlines.");
  /* The emulator zips: an id without a deadline is dropped. */
  PS3_OK(femu_ps_pb_streaming_pull_frame_read(&ps2_arena, request, false, &frame, &err));
  CHECK(frame.modify_count == 0U && frame.ack_id_count == 2U && ps2_slice_is(frame.ack_ids[0], wire_a));
  CHECK(frame.lease_seconds == 10U);
  CHECK(femu_ps_pb_add_i64(&ps2_arena, request, FEMU_PS_PB_STREAMING_PULL_REQUEST__MODIFY_DEADLINE_SECONDS, 601));
  PS3_FAILS(femu_ps_pb_streaming_pull_frame_read(&ps2_arena, request, true, &frame, &err), FEMU_PS_INVALID_ARGUMENT,
            "Invalid ack deadline given (ack_deadline=601). The ack deadline must be between 0 and 600 seconds.");
  PS3_OK(femu_ps_pb_streaming_pull_frame_read(&ps2_arena, request, false, &frame, &err));
  CHECK(frame.modify_count == 1U && frame.modify_seconds[0] == 601U && ps2_slice_is(frame.modify_ack_ids[0], wire_b));
  CHECK(femu_ps_pb_add_i64(&ps2_arena, request, FEMU_PS_PB_STREAMING_PULL_REQUEST__MODIFY_DEADLINE_SECONDS, -4));
  PS3_OK(femu_ps_pb_streaming_pull_frame_read(&ps2_arena, request, false, &frame, &err));
  CHECK(frame.modify_count == 1U && frame.modify_seconds[0] == 601U);
  CHECK(femu_ps_pb_add_str(&ps2_arena, request, FEMU_PS_PB_STREAMING_PULL_REQUEST__MODIFY_DEADLINE_ACK_IDS,
                           ps2_s("raw")));
  PS3_OK(femu_ps_pb_streaming_pull_frame_read(&ps2_arena, request, false, &frame, &err));
  CHECK(frame.modify_count == 2U && frame.modify_seconds[1] == 0U && ps2_slice_is(frame.modify_ack_ids[1], "raw"));
  /* Strict: equal counts and deadlines in range; ids it issued are decoded, others pass through. */
  request = femu_ps_pb_new(&ps2_arena, FEMU_PS_PB_DESC_STREAMING_PULL_REQUEST);
  femu_ps_pb_set_i64(request, FEMU_PS_PB_STREAMING_PULL_REQUEST__STREAM_ACK_DEADLINE_SECONDS, 700);
  CHECK(femu_ps_pb_add_str(&ps2_arena, request, FEMU_PS_PB_STREAMING_PULL_REQUEST__ACK_IDS, ps2_s(wire_a)));
  CHECK(femu_ps_pb_add_str(&ps2_arena, request, FEMU_PS_PB_STREAMING_PULL_REQUEST__ACK_IDS, ps2_s("unknown")));
  CHECK(femu_ps_pb_add_str(&ps2_arena, request, FEMU_PS_PB_STREAMING_PULL_REQUEST__MODIFY_DEADLINE_ACK_IDS,
                           ps2_s(wire_b)));
  CHECK(femu_ps_pb_add_str(&ps2_arena, request, FEMU_PS_PB_STREAMING_PULL_REQUEST__MODIFY_DEADLINE_ACK_IDS,
                           ps2_s("raw")));
  CHECK(femu_ps_pb_add_i64(&ps2_arena, request, FEMU_PS_PB_STREAMING_PULL_REQUEST__MODIFY_DEADLINE_SECONDS, 0));
  CHECK(femu_ps_pb_add_i64(&ps2_arena, request, FEMU_PS_PB_STREAMING_PULL_REQUEST__MODIFY_DEADLINE_SECONDS, 600));
  PS3_OK(femu_ps_pb_streaming_pull_frame_read(&ps2_arena, request, true, &frame, &err));
  CHECK(frame.lease_seconds == 600U && frame.ack_id_count == 2U && frame.modify_count == 2U);
  CHECK(ps2_slice_is(frame.ack_ids[0], "ack-000000000000000a") && ps2_slice_is(frame.ack_ids[1], "unknown"));
  CHECK(ps2_slice_is(frame.modify_ack_ids[0], "ack-000000000000000b") && ps2_slice_is(frame.modify_ack_ids[1], "raw"));
  CHECK(frame.modify_seconds[0] == 0U && frame.modify_seconds[1] == 600U);
  CHECK(femu_ps_pb_add_i64(&ps2_arena, request, FEMU_PS_PB_STREAMING_PULL_REQUEST__MODIFY_DEADLINE_SECONDS, 1));
  PS3_FAILS_LIKE(femu_ps_pb_streaming_pull_frame_read(&ps2_arena, request, true, &frame, &err),
                 FEMU_PS_INVALID_ARGUMENT, "Invalid arguments provided: the number of ack ids to modify");

  /* Seek. */
  femu_ps_pb_seek_t seek;
  request = femu_ps_pb_new(&ps2_arena, FEMU_PS_PB_DESC_SEEK_REQUEST);
  femu_ps_pb_set_str(request, FEMU_PS_PB_SEEK_REQUEST__SUBSCRIPTION, ps2_s("bad"));
  PS3_FAILS_LIKE(femu_ps_pb_seek_request_read(request, true, &seek, &err), FEMU_PS_INVALID_ARGUMENT,
                 "Invalid resource name given (name=bad)");
  femu_ps_pb_set_str(request, FEMU_PS_PB_SEEK_REQUEST__SUBSCRIPTION, ps2_s(PS3_S));
  PS3_FAILS(femu_ps_pb_seek_request_read(request, true, &seek, &err), FEMU_PS_INVALID_ARGUMENT,
            "No target was specified in the SeekRequest. Must specify either a time or a snapshot.");
  PS3_FAILS(femu_ps_pb_seek_request_read(request, false, &seek, &err), FEMU_PS_INVALID_ARGUMENT,
            "seek requires a time or a snapshot");
  femu_ps_pb_set_str(request, FEMU_PS_PB_SEEK_REQUEST__SNAPSHOT, ps2_s("projects/p/snapshots/n-0"));
  PS3_OK(femu_ps_pb_seek_request_read(request, true, &seek, &err));
  CHECK(seek.to_snapshot && ps2_slice_is(seek.snapshot, "projects/p/snapshots/n-0"));
  CHECK(ps2_slice_is(seek.subscription, PS3_S));
  /* An empty snapshot name is still the snapshot target (the name is judged by the registry). */
  femu_ps_pb_set_str(request, FEMU_PS_PB_SEEK_REQUEST__SNAPSHOT, ps2_s(""));
  PS3_OK(femu_ps_pb_seek_request_read(request, false, &seek, &err));
  CHECK(seek.to_snapshot && seek.snapshot.len == 0U);
  request = femu_ps_pb_new(&ps2_arena, FEMU_PS_PB_DESC_SEEK_REQUEST);
  femu_ps_pb_set_str(request, FEMU_PS_PB_SEEK_REQUEST__SUBSCRIPTION, ps2_s(PS3_S));
  femu_ps_pb_msg_t *time = femu_ps_pb_mut_sub(&ps2_arena, request, FEMU_PS_PB_SEEK_REQUEST__TIME);
  femu_ps_pb_time_t when = {1700000000, 5};
  femu_ps_pb_time_write(time, when);
  PS3_OK(femu_ps_pb_seek_request_read(request, true, &seek, &err));
  CHECK(!seek.to_snapshot && seek.time.seconds == 1700000000 && seek.time.nanos == 5 && seek.snapshot.len == 0U);

  /* UpdateSnapshot. */
  femu_slice_t name;
  const femu_ps_attr_t *labels;
  size_t label_count;
  request = femu_ps_pb_new(&ps2_arena, FEMU_PS_PB_DESC_UPDATE_SNAPSHOT_REQUEST);
  PS3_FAILS(femu_ps_pb_update_snapshot_request_read(&ps2_arena, request, &name, &labels, &label_count, &err),
            FEMU_PS_INVALID_ARGUMENT, "update requires a snapshot");
  femu_ps_pb_msg_t *snapshot = femu_ps_pb_mut_sub(&ps2_arena, request, FEMU_PS_PB_UPDATE_SNAPSHOT_REQUEST__SNAPSHOT);
  femu_ps_pb_set_str(snapshot, FEMU_PS_PB_SNAPSHOT__NAME, ps2_s("projects/p/snapshots/n-0"));
  CHECK(femu_ps_pb_map_put_str(&ps2_arena, snapshot, FEMU_PS_PB_SNAPSHOT__LABELS, ps2_s("k"), ps2_s("v")));
  PS3_FAILS(femu_ps_pb_update_snapshot_request_read(&ps2_arena, request, &name, &labels, &label_count, &err),
            FEMU_PS_INVALID_ARGUMENT, "update requires a non-empty update mask");
  femu_ps_pb_msg_t *mask = femu_ps_pb_mut_sub(&ps2_arena, request, FEMU_PS_PB_UPDATE_SNAPSHOT_REQUEST__UPDATE_MASK);
  PS3_FAILS(femu_ps_pb_update_snapshot_request_read(&ps2_arena, request, &name, &labels, &label_count, &err),
            FEMU_PS_INVALID_ARGUMENT, "only the labels field can be updated");
  CHECK(femu_ps_pb_add_str(&ps2_arena, mask, FEMU_PS_PB_FIELD_MASK__PATHS, ps2_s("labels")));
  PS3_OK(femu_ps_pb_update_snapshot_request_read(&ps2_arena, request, &name, &labels, &label_count, &err));
  CHECK(ps2_slice_is(name, "projects/p/snapshots/n-0") && label_count == 1U && ps2_slice_is(labels[0].value, "v"));
  CHECK(femu_ps_pb_add_str(&ps2_arena, mask, FEMU_PS_PB_FIELD_MASK__PATHS, ps2_s("labels.k")));
  PS3_OK(femu_ps_pb_update_snapshot_request_read(&ps2_arena, request, &name, &labels, &label_count, &err));
  static const char *const kBadPaths[] = {"expire_time", "label", "labelsx", "labels_", "Labels", "", "name", "topic"};
  for (size_t i = 0U; i < sizeof(kBadPaths) / sizeof(kBadPaths[0]); i++) {
    femu_ps_pb_clear(mask, FEMU_PS_PB_FIELD_MASK__PATHS);
    CHECK(femu_ps_pb_add_str(&ps2_arena, mask, FEMU_PS_PB_FIELD_MASK__PATHS, ps2_s("labels")));
    CHECK(femu_ps_pb_add_str(&ps2_arena, mask, FEMU_PS_PB_FIELD_MASK__PATHS, ps2_s(kBadPaths[i])));
    PS3_FAILS(femu_ps_pb_update_snapshot_request_read(&ps2_arena, request, &name, &labels, &label_count, &err),
              FEMU_PS_INVALID_ARGUMENT, "only the labels field can be updated");
    CHECK(name.len == 0U && label_count == 0U && labels == NULL);
  }

  /* `snapshot_creation_error`: strict turns the reserved-prefix diagnostic into an invalid resource name. */
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  CHECK(!ps3_create_snapshot(reg, "projects/p/snapshots/googx", PS3_S, 0, &err));
  femu_ps_pb_snapshot_creation_error(ps2_s("projects/p/snapshots/googx"), false, &err);
  CHECK(ps3_err_is(&err, FEMU_PS_INVALID_ARGUMENT, "snapshot id must not start with the reserved prefix 'goog'"));
  femu_ps_pb_snapshot_creation_error(ps2_s("projects/p/snapshots/googx"), true, &err);
  CHECK(ps3_err_is(&err, FEMU_PS_INVALID_ARGUMENT,
                   "Invalid resource name given (name=projects/p/snapshots/googx). Refer to "
                   "https://cloud.google.com/pubsub/docs/pubsub-basics#resource_names for more information."));
  femu_ps_error_reset(&err);
  /* Any other error is left as it is. */
  CHECK(!ps3_create_snapshot(reg, "projects/q/snapshots/x-0", PS3_S, 0, &err));
  femu_ps_pb_snapshot_creation_error(ps2_s("projects/q/snapshots/x-0"), true, &err);
  CHECK(ps3_err_is(&err, FEMU_PS_INVALID_ARGUMENT, "snapshot and subscription must belong to the same project"));
  femu_ps_error_reset(&err);
  femu_ps_pb_snapshot_creation_error(ps2_s("x"), true, &err);
  CHECK(err.message == NULL);
  femu_ps_registry_free(reg);
  ps2_end();
}

/* --- Responses --- */

static FEMU_TEST_NOINLINE void test_ps_3_delivery_responses(void) {
  ps2_begin();
  femu_ps_attr_t attrs[1] = {{ps2_s("k"), ps2_s("v")}};
  femu_ps_message_t first;
  memset(&first, 0, sizeof(first));
  first.data = ps2_s("payload");
  first.attrs = attrs;
  first.attr_count = 1U;
  first.ordering_key = ps2_s("key");
  femu_ps_message_t second;
  memset(&second, 0, sizeof(second));
  second.data = ps2_s("");
  second.ordering_key = ps2_s("");
  femu_ps_pb_received_t received[2] = {
      {ps2_s("ack-0123456789abcdef"), &first, ps2_s("7"), 1700000000000000005LL, 3U},
      {ps2_s("opaque"), &second, ps2_s("8"), 0, 4000000000U},
  };
  char wire[FEMU_PS_ACK_WIRE_LEN + 1U];
  femu_ps_ack_token_encode(0x0123456789abcdefULL, false, wire);

  /* Strict with a dead-letter policy: opaque ack ids and the attempt. */
  femu_ps_pb_msg_t *response = femu_ps_pb_pull_response_new(&ps2_arena, received, 2U, true, true);
  CHECK(response != NULL && femu_ps_pb_count(response, FEMU_PS_PB_PULL_RESPONSE__RECEIVED_MESSAGES) == 2U);
  const femu_ps_pb_msg_t *r = femu_ps_pb_item_sub(response, FEMU_PS_PB_PULL_RESPONSE__RECEIVED_MESSAGES, 0U);
  CHECK(ps2_slice_is(femu_ps_pb_str(r, FEMU_PS_PB_RECEIVED_MESSAGE__ACK_ID), wire));
  CHECK(femu_ps_pb_i64(r, FEMU_PS_PB_RECEIVED_MESSAGE__DELIVERY_ATTEMPT) == 3);
  const femu_ps_pb_msg_t *m = femu_ps_pb_sub(r, FEMU_PS_PB_RECEIVED_MESSAGE__MESSAGE);
  CHECK(m != NULL && ps2_slice_is(femu_ps_pb_str(m, FEMU_PS_PB_PUBSUB_MESSAGE__DATA), "payload"));
  CHECK(ps2_slice_is(femu_ps_pb_str(m, FEMU_PS_PB_PUBSUB_MESSAGE__MESSAGE_ID), "7"));
  CHECK(ps2_slice_is(femu_ps_pb_str(m, FEMU_PS_PB_PUBSUB_MESSAGE__ORDERING_KEY), "key"));
  CHECK(femu_ps_pb_count(m, FEMU_PS_PB_PUBSUB_MESSAGE__ATTRIBUTES) == 1U);
  const femu_ps_pb_entry_t *entry = femu_ps_pb_map_get(m, FEMU_PS_PB_PUBSUB_MESSAGE__ATTRIBUTES, ps2_s("k"));
  CHECK(entry != NULL && ps2_slice_is(entry->value.bytes, "v"));
  const femu_ps_pb_msg_t *t = femu_ps_pb_sub(m, FEMU_PS_PB_PUBSUB_MESSAGE__PUBLISH_TIME);
  CHECK(t != NULL && femu_ps_pb_i64(t, FEMU_PS_PB_TIMESTAMP__SECONDS) == 1700000000);
  CHECK(femu_ps_pb_i64(t, FEMU_PS_PB_TIMESTAMP__NANOS) == 5);
  r = femu_ps_pb_item_sub(response, FEMU_PS_PB_PULL_RESPONSE__RECEIVED_MESSAGES, 1U);
  CHECK(ps2_slice_is(femu_ps_pb_str(r, FEMU_PS_PB_RECEIVED_MESSAGE__ACK_ID), "opaque"));
  /* An attempt count beyond int32 saturates rather than going negative. */
  CHECK(femu_ps_pb_i64(r, FEMU_PS_PB_RECEIVED_MESSAGE__DELIVERY_ATTEMPT) == 2147483647);
  m = femu_ps_pb_sub(r, FEMU_PS_PB_RECEIVED_MESSAGE__MESSAGE);
  CHECK(m != NULL && femu_ps_pb_str(m, FEMU_PS_PB_PUBSUB_MESSAGE__DATA).len == 0U);
  CHECK(ps2_slice_is(femu_ps_pb_str(m, FEMU_PS_PB_PUBSUB_MESSAGE__MESSAGE_ID), "8"));
  CHECK(femu_ps_pb_count(m, FEMU_PS_PB_PUBSUB_MESSAGE__ATTRIBUTES) == 0U);

  /* The emulator shows broker ids; without a dead-letter policy the attempt is not reported. */
  response = femu_ps_pb_pull_response_new(&ps2_arena, received, 2U, false, false);
  CHECK(response != NULL);
  r = femu_ps_pb_item_sub(response, FEMU_PS_PB_PULL_RESPONSE__RECEIVED_MESSAGES, 0U);
  CHECK(ps2_slice_is(femu_ps_pb_str(r, FEMU_PS_PB_RECEIVED_MESSAGE__ACK_ID), "ack-0123456789abcdef"));
  CHECK(femu_ps_pb_i64(r, FEMU_PS_PB_RECEIVED_MESSAGE__DELIVERY_ATTEMPT) == 0);
  response = femu_ps_pb_pull_response_new(&ps2_arena, received, 1U, true, false);
  r = femu_ps_pb_item_sub(response, FEMU_PS_PB_PULL_RESPONSE__RECEIVED_MESSAGES, 0U);
  CHECK(femu_ps_pb_i64(r, FEMU_PS_PB_RECEIVED_MESSAGE__DELIVERY_ATTEMPT) == 3);
  CHECK(femu_ps_pb_count(response, FEMU_PS_PB_PULL_RESPONSE__RECEIVED_MESSAGES) == 1U);
  /* An empty pull is an empty message on the wire. */
  response = femu_ps_pb_pull_response_new(&ps2_arena, NULL, 0U, true, true);
  CHECK(response != NULL && femu_ps_pb_count(response, FEMU_PS_PB_PULL_RESPONSE__RECEIVED_MESSAGES) == 0U);
  femu_ps_buf_t bytes;
  femu_ps_buf_init(&bytes);
  CHECK(femu_ps_pb_encode(response, &bytes) && bytes.len == 0U);
  femu_ps_buf_free(&bytes);

  /* StreamingPull: the same messages, and in strict the subscription properties. */
  response = femu_ps_pb_streaming_pull_response_new(&ps2_arena, received, 2U, true, true, true, true);
  CHECK(response != NULL);
  CHECK(femu_ps_pb_count(response, FEMU_PS_PB_STREAMING_PULL_RESPONSE__RECEIVED_MESSAGES) == 2U);
  r = femu_ps_pb_item_sub(response, FEMU_PS_PB_STREAMING_PULL_RESPONSE__RECEIVED_MESSAGES, 0U);
  CHECK(ps2_slice_is(femu_ps_pb_str(r, FEMU_PS_PB_RECEIVED_MESSAGE__ACK_ID), wire));
  const femu_ps_pb_msg_t *properties =
      femu_ps_pb_sub(response, FEMU_PS_PB_STREAMING_PULL_RESPONSE__SUBSCRIPTION_PROPERTIES);
  CHECK(properties != NULL);
  CHECK(femu_ps_pb_bool(properties,
                        FEMU_PS_PB_STREAMING_PULL_RESPONSE_SUBSCRIPTION_PROPERTIES__MESSAGE_ORDERING_ENABLED));
  CHECK(!femu_ps_pb_bool(properties,
                         FEMU_PS_PB_STREAMING_PULL_RESPONSE_SUBSCRIPTION_PROPERTIES__EXACTLY_ONCE_DELIVERY_ENABLED));
  response = femu_ps_pb_streaming_pull_response_new(&ps2_arena, received, 1U, false, true, true, false);
  properties = femu_ps_pb_sub(response, FEMU_PS_PB_STREAMING_PULL_RESPONSE__SUBSCRIPTION_PROPERTIES);
  CHECK(properties != NULL);
  CHECK(!femu_ps_pb_bool(properties,
                         FEMU_PS_PB_STREAMING_PULL_RESPONSE_SUBSCRIPTION_PROPERTIES__MESSAGE_ORDERING_ENABLED));
  r = femu_ps_pb_item_sub(response, FEMU_PS_PB_STREAMING_PULL_RESPONSE__RECEIVED_MESSAGES, 0U);
  CHECK(femu_ps_pb_i64(r, FEMU_PS_PB_RECEIVED_MESSAGE__DELIVERY_ATTEMPT) == 0);
  response = femu_ps_pb_streaming_pull_response_new(&ps2_arena, received, 1U, false, false, false, true);
  CHECK(response != NULL);
  CHECK(femu_ps_pb_sub(response, FEMU_PS_PB_STREAMING_PULL_RESPONSE__SUBSCRIPTION_PROPERTIES) == NULL);
  CHECK(femu_ps_pb_sub(response, FEMU_PS_PB_STREAMING_PULL_RESPONSE__ACKNOWLEDGE_CONFIRMATION) == NULL);

  /* An exhausted arena gives NULL at every size, never a partial response. */
  size_t refused = 0U;
  for (size_t cap = 16U; cap <= 4096U; cap += 48U) {
    femu_arena_t tiny;
    CHECK(femu_arena_init_bounded(&tiny, cap, cap));
    femu_ps_pb_msg_t *small = femu_ps_pb_pull_response_new(&tiny, received, 2U, true, true);
    if (small == NULL) {
      refused++;
    } else {
      CHECK(femu_ps_pb_count(small, FEMU_PS_PB_PULL_RESPONSE__RECEIVED_MESSAGES) == 2U);
    }
    femu_ps_pb_msg_t *stream = femu_ps_pb_streaming_pull_response_new(&tiny, received, 2U, true, true, true, true);
    if (stream != NULL) {
      CHECK(femu_ps_pb_sub(stream, FEMU_PS_PB_STREAMING_PULL_RESPONSE__SUBSCRIPTION_PROPERTIES) != NULL);
    }
    femu_arena_destroy(&tiny);
  }
  CHECK(refused > 0U);
  ps2_end();
}

/* --- Boundaries the mutation run found unobserved --- */

static bool ps3_same_error(const femu_ps_error_t *a, const femu_ps_error_t *b) {
  bool ok = a->code == b->code && a->message != NULL && b->message != NULL && a->message_len == b->message_len &&
            memcmp(a->message, b->message, a->message_len) == 0;
  if (!ok) fprintf(stderr, "ps3: [%s] differs from [%s]\n", femu_ps_error_message(a), femu_ps_error_message(b));
  return ok;
}

/* The production check of a subscription with these labels fails with the error of the label `bad_key` alone. */
static void ps3_labels_fail_like(const femu_ps_attr_t *labels, size_t count, const char *bad_key) {
  femu_ps_subscription_config_t c = ps3_config(PS3_S, PS3_T);
  c.labels = labels;
  c.label_count = count;
  femu_ps_error_t got, want;
  femu_ps_error_init(&got);
  femu_ps_error_init(&want);
  CHECK(!femu_ps_subscription_config_validate_production(&c, &got));
  CHECK(!femu_ps_label_validate(ps2_s(bad_key), ps2_s("v"), &want));
  CHECK(ps3_same_error(&got, &want));
  femu_ps_error_reset(&got);
  femu_ps_error_reset(&want);
}

static FEMU_TEST_NOINLINE void test_ps_3_mutation_gaps(void) {
  /* A negative duration with a one-nanosecond part: -1s + 1ns and -2s + 999999999ns. */
  femu_ps_duration_t almost_minus_one = {-1, 1};
  femu_ps_duration_t past_minus_one = {-2, 999999999};
  CHECK(ps3_human_is(almost_minus_one, "-0.999999999s"));
  CHECK(ps3_human_is(past_minus_one, "-1.000000001s"));

  /* Labels are checked in key order whatever order they arrive in (the reference walks a BTreeMap). */
  femu_ps_attr_t two_bad[2] = {{ps2_s("z!"), ps2_s("v")}, {ps2_s("a!"), ps2_s("v")}};
  ps3_labels_fail_like(two_bad, 2U, "a!");
  femu_ps_attr_t two_bad_sorted[2] = {{ps2_s("a!"), ps2_s("v")}, {ps2_s("z!"), ps2_s("v")}};
  ps3_labels_fail_like(two_bad_sorted, 2U, "a!");
  femu_ps_attr_t last_bad[3] = {{ps2_s("m"), ps2_s("v")}, {ps2_s("a"), ps2_s("v")}, {ps2_s("z!"), ps2_s("v")}};
  ps3_labels_fail_like(last_bad, 3U, "z!");
  femu_ps_attr_t middle_bad[4] = {
      {ps2_s("z"), ps2_s("v")}, {ps2_s("m!"), ps2_s("v")}, {ps2_s("a"), ps2_s("v")}, {ps2_s("n!"), ps2_s("v")}};
  ps3_labels_fail_like(middle_bad, 4U, "m!");
  femu_ps_attr_t unsorted_good[3] = {{ps2_s("m"), ps2_s("v")}, {ps2_s("a"), ps2_s("v")}, {ps2_s("z"), ps2_s("v")}};
  femu_ps_subscription_config_t good = ps3_config(PS3_S, PS3_T);
  good.labels = unsorted_good;
  good.label_count = 3U;
  PS3_OK(femu_ps_subscription_config_validate_production(&good, &err));

  /* Two input bytes make three characters, and the byte after them is not read. */
  uint8_t two[3] = {0x01U, 0x02U, 0xffU};
  char text[8];
  CHECK(femu_ps_base64_nopad(two, 2U, false, text) == 3U && strcmp(text, "AQI") == 0);
  uint8_t *exact = malloc(2U);
  CHECK(exact != NULL);
  exact[0] = 0xfbU;
  exact[1] = 0xffU;
  CHECK(femu_ps_base64_nopad(exact, 2U, true, text) == 3U && strcmp(text, "-_8") == 0);
  CHECK(femu_ps_base64_nopad(exact, 2U, false, text) == 3U && strcmp(text, "+/8") == 0);
  free(exact);

  /* Four cursors fill a context's first allocation; looking up a fifth, unknown one stays inside it. */
  femu_ps_registry_t *reg = ps3_registry();
  femu_slice_t ctx = ps2_s("projects/p/topics");
  femu_slice_t names[6] = {ps2_s("a"), ps2_s("b"), ps2_s("c"), ps2_s("d"), ps2_s("e"), ps2_s("f")};
  femu_ps_page_t page;
  char cursor[FEMU_PS_PAGE_TOKEN_LEN + 1U];
  cursor[0] = '\0';
  for (int i = 0; i < 4; i++) {
    PS3_OK(femu_ps_registry_paginate(reg, ctx, names, 6U, 1, ps2_s(cursor), true, &page, &err));
    CHECK(page.first == (size_t)i && page.count == 1U && page.next_page_token.len == FEMU_PS_PAGE_TOKEN_LEN);
    memcpy(cursor, page.token, sizeof(cursor));
  }
  char unknown[FEMU_PS_PAGE_TOKEN_LEN + 1U];
  femu_ps_page_token((const uint8_t *)"never-listed", 12U, unknown);
  PS3_FAILS_LIKE(femu_ps_registry_paginate(reg, ctx, names, 6U, 1, ps2_s(unknown), true, &page, &err),
                 FEMU_PS_INVALID_ARGUMENT, "Invalid page token given (token=");
  /* The fifth cursor needs more room; when that allocation fails the page is refused and the four stay known. */
  for (size_t fail = 1U; fail <= 2U; fail++) {
    femu_ps_registry_debug_fail_at(fail);
    femu_ps_error_t oom;
    femu_ps_error_init(&oom);
    bool ok = femu_ps_registry_paginate(reg, ctx, names, 6U, 1, ps2_s(cursor), true, &page, &oom);
    femu_ps_registry_debug_fail_at(0U);
    CHECK(!ok && oom.code == FEMU_PS_RESOURCE_EXHAUSTED);
    femu_ps_error_reset(&oom);
  }
  femu_slice_t fewer[2] = {ps2_s("e"), ps2_s("f")};
  PS3_OK(femu_ps_registry_paginate(reg, ctx, fewer, 2U, 1, ps2_s(cursor), true, &page, &err));
  CHECK(page.first == 0U && page.count == 1U);
  PS3_OK(femu_ps_registry_paginate(reg, ctx, names, 6U, 1, ps2_s(cursor), true, &page, &err));
  CHECK(page.first == 4U && page.count == 1U);

  /* A context that is exactly `{topic}/` or `projects/{project}/` belongs to that topic or project. */
  femu_slice_t topic_ctx = ps2_s(PS3_T "/");
  femu_slice_t project_ctx = ps2_s("projects/q/");
  femu_slice_t deleted[2] = {ps2_s("c"), ps2_s("d")};
  char topic_cursor[FEMU_PS_PAGE_TOKEN_LEN + 1U];
  PS3_OK(femu_ps_registry_paginate(reg, topic_ctx, names, 6U, 2, ps2_s(""), true, &page, &err));
  memcpy(topic_cursor, page.token, sizeof(topic_cursor));
  PS3_OK(femu_ps_registry_paginate(reg, project_ctx, names, 6U, 2, ps2_s(""), true, &page, &err));
  PS3_OK(femu_ps_registry_paginate(reg, topic_ctx, deleted, 2U, 2, ps2_s(topic_cursor), true, &page, &err));
  PS3_OK(femu_ps_registry_paginate(reg, project_ctx, deleted, 2U, 2, ps2_s(topic_cursor), true, &page, &err));
  PS3_OK(femu_ps_registry_delete_topic(reg, ps2_s(PS3_T), &err));
  femu_ps_registry_clear_project(reg, ps2_s("q"));
  PS3_FAILS_LIKE(femu_ps_registry_paginate(reg, topic_ctx, deleted, 2U, 2, ps2_s(topic_cursor), true, &page, &err),
                 FEMU_PS_INVALID_ARGUMENT, "Invalid page token given (token=");
  PS3_FAILS_LIKE(femu_ps_registry_paginate(reg, project_ctx, deleted, 2U, 2, ps2_s(topic_cursor), true, &page, &err),
                 FEMU_PS_INVALID_ARGUMENT, "Invalid page token given (token=");
  femu_ps_registry_free(reg);

  /* A snapshot name that ends at `/snapshots/` has the shape and an empty id; one cut short has not the shape. */
  reg = ps3_registry();
  femu_ps_snapshot_t snap;
  femu_ps_error_t got, want;
  femu_ps_error_init(&got);
  femu_ps_error_init(&want);
  CHECK(!femu_ps_registry_get_snapshot(reg, ps2_s("projects/p/snapshots/"), 0, &snap, &got));
  CHECK(!femu_ps_validate_resource_id(ps2_s(""), "snapshot", &want));
  CHECK(ps3_same_error(&got, &want));
  femu_ps_error_reset(&got);
  femu_ps_error_reset(&want);
  PS3_FAILS(femu_ps_registry_get_snapshot(reg, ps2_s("projects/p/snapshots"), 0, &snap, &err),
            FEMU_PS_INVALID_ARGUMENT, "snapshot name must be projects/{p}/snapshots/{s}");
  /* The prefix check does not read past a name shorter than the prefix (the buffer ends with the name). */
  char *shorter = malloc(8U);
  CHECK(shorter != NULL);
  memcpy(shorter, "projects", 8U);
  PS3_FAILS(femu_ps_registry_get_snapshot(reg, femu_slice_from_bytes((const uint8_t *)shorter, 8U), 0, &snap, &err),
            FEMU_PS_INVALID_ARGUMENT, "snapshot name must be projects/{p}/snapshots/{s}");
  free(shorter);

  /* A snapshot is there one nanosecond before its expiry and gone at it. */
  const int64_t week = FEMU_PS_SNAPSHOT_TTL_SECONDS * 1000000000LL;
  const int64_t t0 = 1000;
  PS3_OK(ps3_create_snapshot(reg, "projects/p/snapshots/n-0", PS3_S, t0, &err));
  PS3_OK(femu_ps_registry_get_snapshot(reg, ps2_s("projects/p/snapshots/n-0"), t0 + week - 1, &snap, &err));
  CHECK(snap.expire_at_nanos == t0 + week);
  PS3_FAILS(femu_ps_registry_get_snapshot(reg, ps2_s("projects/p/snapshots/n-0"), t0 + week, &snap, &err),
            FEMU_PS_NOT_FOUND, "snapshot projects/p/snapshots/n-0 not found");

  /* The earliest expiry is tracked to the nanosecond: a later snapshot that expires one nanosecond before an earlier
   * one (its oldest unacknowledged message is that much older) goes first. */
  PS3_OK(ps3_create_snapshot(reg, "projects/p/snapshots/n-1", PS3_S, t0, &err));
  femu_ps_snapshot_source_t older = {true, t0 - 1};
  PS3_OK(femu_ps_registry_create_snapshot(reg, ps2_s("projects/p/snapshots/n-2"), ps2_s(PS3_S), NULL, 0U, t0, &older,
                                          &snap, &err));
  CHECK(snap.expire_at_nanos == t0 + week - 1);
  CHECK(ps3_snapshots_are(reg, "p", t0 + week - 2, "projects/p/snapshots/n-1,projects/p/snapshots/n-2"));
  CHECK(ps3_snapshots_are(reg, "p", t0 + week - 1, "projects/p/snapshots/n-1"));
  CHECK(ps3_snapshots_are(reg, "p", t0 + week, ""));

  /* At the end of the clock the expiry saturates exactly where the sum would pass INT64_MAX. */
  static const int64_t kBack[3] = {1, 0, -1};
  static const char *const kNames[3] = {"projects/p/snapshots/e-0", "projects/p/snapshots/e-1",
                                        "projects/p/snapshots/e-2"};
  for (size_t i = 0U; i < 3U; i++) {
    int64_t now = INT64_MAX - week - kBack[i];
    PS3_OK(femu_ps_registry_create_snapshot(reg, ps2_s(kNames[i]), ps2_s(PS3_S), NULL, 0U, now, NULL, &snap, &err));
    CHECK(snap.created_at_nanos == now);
    CHECK(snap.expire_at_nanos == (kBack[i] > 0 ? INT64_MAX - 1 : INT64_MAX));
  }
  femu_ps_registry_free(reg);
}

/* --- Boundaries of the message layer the mutation run found unobserved --- */

static FEMU_TEST_NOINLINE void test_ps_3_delivery_boundaries(void) {
  ps2_begin();
  /* Every class of authority character at both ends of its range, and the bytes next to the path and query ranges. */
  static const char *const kUris[] = {
      "http://azAZ09/",       "http://a-z.A-Z_0~9/",  "http://h/\x80",       "http://h/\x80\x81?\x80",
      "http://h/$",           "http://h/;",           "http://h/%",          "http://h/:",
      "http://h/@",           "http://h/_",           "http://h/A",          "http://h/Z",
      "http://h/a",           "http://h/z",           "http://h/|",          "http://h/~",
      "http://h/?$",          "http://h/?;",          "http://h/??",         "http://h/?~",
      "http://h/?@",          "http://h/?=",          "http://h/?!",         "https://h/_?_",
  };
  for (size_t i = 0U; i < sizeof(kUris) / sizeof(kUris[0]); i++) {
    if (!femu_ps_pb_push_endpoint_is_http_uri(ps2_s(kUris[i]))) fprintf(stderr, "ps3: not a uri [%s]\n", kUris[i]);
    CHECK(femu_ps_pb_push_endpoint_is_http_uri(ps2_s(kUris[i])));
  }
  static const char *const kNotUris[] = {
      "http://h/?<",   "http://h/?>",  "http://h/?\x7f", "http://h/<",    "http://h/>",    "http://h/`",
      "http://h/\x7f", "http://h/ ",   "http://@/",      "http://@",      "http://u@/",    "http:/xh/",
      "https:/xh/",    "http:x/h/",    "https:x/h/",     "http//h/",      "httpx://h/",    "http://h/?\"",
  };
  for (size_t i = 0U; i < sizeof(kNotUris) / sizeof(kNotUris[0]); i++) {
    if (femu_ps_pb_push_endpoint_is_http_uri(ps2_s(kNotUris[i]))) fprintf(stderr, "ps3: a uri [%s]\n", kNotUris[i]);
    CHECK(!femu_ps_pb_push_endpoint_is_http_uri(ps2_s(kNotUris[i])));
  }
  /* A port is digits only: the characters around `0`..`9` are not part of one. */
  CHECK(femu_ps_pb_push_endpoint_is_local(ps2_s("http://[::1]:80/")));
  CHECK(femu_ps_pb_push_endpoint_is_local(ps2_s("http://[::1]:09/")));
  CHECK(!femu_ps_pb_push_endpoint_is_local(ps2_s("http://[::1]:8:0/")));
  CHECK(!femu_ps_pb_push_endpoint_is_local(ps2_s("http://[::1]:8:/")));
  CHECK(!femu_ps_pb_push_endpoint_is_local(ps2_s("http://[::1]::/")));
  CHECK(!femu_ps_pb_push_endpoint_is_local(ps2_s("http://[::1]:8.0/")));

  /* Hex digits of an ack id: both ends of each range. */
  uint64_t seed = 0U;
  CHECK(femu_ps_ack_token_seed(ps2_s("ack-A"), &seed) && seed == 10U);
  CHECK(femu_ps_ack_token_seed(ps2_s("ack-F"), &seed) && seed == 15U);
  CHECK(femu_ps_ack_token_seed(ps2_s("ack-a"), &seed) && seed == 10U);
  CHECK(femu_ps_ack_token_seed(ps2_s("ack-f"), &seed) && seed == 15U);
  CHECK(femu_ps_ack_token_seed(ps2_s("ack-09"), &seed) && seed == 9U);
  CHECK(femu_ps_ack_token_seed(ps2_s("ack-+A0"), &seed) && seed == 160U);

  /* A count one past int32 does not fit the wire: the reference writes the default (10 seconds, 5 attempts). */
  femu_ps_subscription_config_t c = ps3_config(PS3_S, PS3_T);
  c.ack_deadline_seconds = 2147483648U;
  c.has_dead_letter_policy = true;
  c.dead_letter_topic = ps2_s("projects/p/topics/dead");
  c.max_delivery_attempts = 2147483648U;
  femu_ps_pb_msg_t *sub = femu_ps_pb_subscription_new(&ps2_arena, &c, ps2_s(PS3_T), false);
  CHECK(sub != NULL && femu_ps_pb_i64(sub, FEMU_PS_PB_SUBSCRIPTION__ACK_DEADLINE_SECONDS) == 10);
  const femu_ps_pb_msg_t *dead = femu_ps_pb_sub(sub, FEMU_PS_PB_SUBSCRIPTION__DEAD_LETTER_POLICY);
  CHECK(dead != NULL && femu_ps_pb_i64(dead, FEMU_PS_PB_DEAD_LETTER_POLICY__MAX_DELIVERY_ATTEMPTS) == 5);
  c.ack_deadline_seconds = 2147483647U;
  c.max_delivery_attempts = 2147483647U;
  sub = femu_ps_pb_subscription_new(&ps2_arena, &c, ps2_s(PS3_T), false);
  CHECK(sub != NULL && femu_ps_pb_i64(sub, FEMU_PS_PB_SUBSCRIPTION__ACK_DEADLINE_SECONDS) == 2147483647);
  dead = femu_ps_pb_sub(sub, FEMU_PS_PB_SUBSCRIPTION__DEAD_LETTER_POLICY);
  CHECK(dead != NULL && femu_ps_pb_i64(dead, FEMU_PS_PB_DEAD_LETTER_POLICY__MAX_DELIVERY_ATTEMPTS) == 2147483647);
  femu_ps_message_t message;
  memset(&message, 0, sizeof(message));
  message.data = ps2_s("d");
  message.ordering_key = ps2_s("");
  /* A one-byte broker id is shown as it is by the emulator. */
  femu_ps_pb_received_t received[2] = {
      {ps2_s("x"), &message, ps2_s("1"), 0, 2147483648U},
      {ps2_s("yz"), &message, ps2_s("2"), 0, 2147483646U},
  };
  femu_ps_pb_msg_t *response = femu_ps_pb_pull_response_new(&ps2_arena, received, 2U, true, false);
  CHECK(response != NULL);
  const femu_ps_pb_msg_t *r = femu_ps_pb_item_sub(response, FEMU_PS_PB_PULL_RESPONSE__RECEIVED_MESSAGES, 0U);
  CHECK(ps2_slice_is(femu_ps_pb_str(r, FEMU_PS_PB_RECEIVED_MESSAGE__ACK_ID), "x"));
  CHECK(femu_ps_pb_i64(r, FEMU_PS_PB_RECEIVED_MESSAGE__DELIVERY_ATTEMPT) == 2147483647);
  r = femu_ps_pb_item_sub(response, FEMU_PS_PB_PULL_RESPONSE__RECEIVED_MESSAGES, 1U);
  CHECK(ps2_slice_is(femu_ps_pb_str(r, FEMU_PS_PB_RECEIVED_MESSAGE__ACK_ID), "yz"));
  CHECK(femu_ps_pb_i64(r, FEMU_PS_PB_RECEIVED_MESSAGE__DELIVERY_ATTEMPT) == 2147483646);

  /* A strict stream with a limit of one message has a limit. */
  femu_ps_registry_t *reg = ps3_registry();
  femu_ps_pb_stream_open_t open;
  femu_ps_pb_msg_t *request = femu_ps_pb_new(&ps2_arena, FEMU_PS_PB_DESC_STREAMING_PULL_REQUEST);
  femu_ps_pb_set_str(request, FEMU_PS_PB_STREAMING_PULL_REQUEST__SUBSCRIPTION, ps2_s(PS3_S));
  femu_ps_pb_set_i64(request, FEMU_PS_PB_STREAMING_PULL_REQUEST__STREAM_ACK_DEADLINE_SECONDS, 10);
  femu_ps_pb_set_i64(request, FEMU_PS_PB_STREAMING_PULL_REQUEST__MAX_OUTSTANDING_MESSAGES, 1);
  PS3_OK(femu_ps_pb_streaming_pull_open_read(reg, request, true, &open, &err));
  CHECK(open.has_message_limit && open.message_limit == 1U);

  /* The emulator reads a deadline of -1 as 0, like every negative one. */
  femu_ps_pb_stream_frame_t frame;
  request = femu_ps_pb_new(&ps2_arena, FEMU_PS_PB_DESC_STREAMING_PULL_REQUEST);
  CHECK(femu_ps_pb_add_str(&ps2_arena, request, FEMU_PS_PB_STREAMING_PULL_REQUEST__MODIFY_DEADLINE_ACK_IDS,
                           ps2_s("one")));
  CHECK(femu_ps_pb_add_str(&ps2_arena, request, FEMU_PS_PB_STREAMING_PULL_REQUEST__MODIFY_DEADLINE_ACK_IDS,
                           ps2_s("two")));
  CHECK(femu_ps_pb_add_i64(&ps2_arena, request, FEMU_PS_PB_STREAMING_PULL_REQUEST__MODIFY_DEADLINE_SECONDS, -1));
  CHECK(femu_ps_pb_add_i64(&ps2_arena, request, FEMU_PS_PB_STREAMING_PULL_REQUEST__MODIFY_DEADLINE_SECONDS, 0));
  PS3_OK(femu_ps_pb_streaming_pull_frame_read(&ps2_arena, request, false, &frame, &err));
  CHECK(frame.modify_count == 2U && frame.modify_seconds[0] == 0U && frame.modify_seconds[1] == 0U);
  PS3_FAILS(femu_ps_pb_streaming_pull_frame_read(&ps2_arena, request, true, &frame, &err), FEMU_PS_INVALID_ARGUMENT,
            "Invalid ack deadline given (ack_deadline=-1). The ack deadline must be between 0 and 600 seconds.");

  /* `labels.` alone is a labels path (the reference tests the prefix). */
  femu_slice_t name;
  const femu_ps_attr_t *labels = NULL;
  size_t label_count = 0U;
  request = femu_ps_pb_new(&ps2_arena, FEMU_PS_PB_DESC_UPDATE_SNAPSHOT_REQUEST);
  femu_ps_pb_msg_t *snapshot = femu_ps_pb_mut_sub(&ps2_arena, request, FEMU_PS_PB_UPDATE_SNAPSHOT_REQUEST__SNAPSHOT);
  CHECK(snapshot != NULL);
  femu_ps_pb_set_str(snapshot, FEMU_PS_PB_SNAPSHOT__NAME, ps2_s("projects/p/snapshots/n-0"));
  femu_ps_pb_msg_t *mask = femu_ps_pb_mut_sub(&ps2_arena, request, FEMU_PS_PB_UPDATE_SNAPSHOT_REQUEST__UPDATE_MASK);
  CHECK(mask != NULL && femu_ps_pb_add_str(&ps2_arena, mask, FEMU_PS_PB_FIELD_MASK__PATHS, ps2_s("labels.")));
  PS3_OK(femu_ps_pb_update_snapshot_request_read(&ps2_arena, request, &name, &labels, &label_count, &err));
  CHECK(ps2_slice_is(name, "projects/p/snapshots/n-0") && label_count == 0U);
  femu_ps_pb_clear(mask, FEMU_PS_PB_FIELD_MASK__PATHS);
  CHECK(femu_ps_pb_add_str(&ps2_arena, mask, FEMU_PS_PB_FIELD_MASK__PATHS, ps2_s("labelsX")));
  PS3_FAILS(femu_ps_pb_update_snapshot_request_read(&ps2_arena, request, &name, &labels, &label_count, &err),
            FEMU_PS_INVALID_ARGUMENT, "only the labels field can be updated");
  femu_ps_registry_free(reg);

  /* A label that sorts right after a shorter one it extends is still checked when the labels arrive unsorted. */
  femu_ps_attr_t extends[3] = {{ps2_s("b"), ps2_s("v")}, {ps2_s("a"), ps2_s("v")}, {ps2_s("a!"), ps2_s("v")}};
  ps3_labels_fail_like(extends, 3U, "a!");
  ps2_end();
}
