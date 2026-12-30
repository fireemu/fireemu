/* PS-1: Pub/Sub resource names, message bounds, labels and subscription filters (fireemu_core_pubsub name.rs,
   message.rs, configuration.rs, label_value.rs, filter.rs). test/test_main.c includes this file; each suite here is
   listed in FEMU_TEST_SUITES_PS_1 and in test/suites/120-ps-1.suite. The Lean corpora under test/data/pubsub are
   byte-for-byte copies of the reference's crates/fireemu-core-pubsub/tests/fixtures. */

#include "femu_ps_error.h"
#include "femu_ps_filter.h"
#include "femu_ps_label.h"
#include "femu_ps_message.h"
#include "femu_ps_name.h"
#include "femu_ps_options.h"

#define FEMU_TEST_SUITES_PS_1(X)        \
  X(test_ps_1_names_lean_corpus)        \
  X(test_ps_1_filter_lean_corpus)       \
  X(test_ps_1_names_edges)              \
  X(test_ps_1_message_limits)           \
  X(test_ps_1_message_diagnostics)      \
  X(test_ps_1_filter_errors)            \
  X(test_ps_1_filter_eval)              \
  X(test_ps_1_filter_pict)              \
  X(test_ps_1_labels)                   \
  X(test_ps_1_label_tables)             \
  X(test_ps_1_debug_escape)             \
  X(test_ps_1_boundaries)

/* --- Shared helpers --- */

static femu_slice_t ps1_s(const char *s) {
  return femu_slice_from_bytes((const uint8_t *)s, strlen(s));
}

static femu_slice_t ps1_b(const void *p, size_t n) {
  return femu_slice_from_bytes((const uint8_t *)p, n);
}

static bool ps1_msg_is(const femu_ps_error_t *err, const char *expected) {
  size_t n = strlen(expected);
  bool ok = err->code == FEMU_PS_INVALID_ARGUMENT && err->message != NULL && err->message_len == n &&
            memcmp(err->message, expected, n) == 0;
  if (!ok) {
    fprintf(stderr, "ps1: expected message [%s]\n          got [%.*s] (code %s)\n", expected, (int)err->message_len,
            femu_ps_error_message(err), femu_ps_code_name(err->code));
  }
  return ok;
}

/* Converts the corpus form (decimal code points joined by ',', "-" for empty) into UTF-8. */
static size_t ps1_code_points(const char *text, uint8_t *out, size_t cap) {
  if (strcmp(text, "-") == 0) return 0U;
  femu_ps_buf_t b;
  femu_ps_buf_init(&b);
  const char *at = text;
  while (*at != '\0') {
    char *end = NULL;
    unsigned long c = strtoul(at, &end, 10);
    CHECK(end != at && c <= 0x10FFFFUL);
    femu_ps_buf_scalar(&b, (uint32_t)c);
    at = *end == ',' ? end + 1 : end;
  }
  CHECK(!b.failed && b.len <= cap);
  if (b.len > 0U) memcpy(out, b.ptr, b.len);
  size_t n = b.len;
  femu_ps_buf_free(&b);
  return n;
}

/* Splits a corpus row at tabs (in place). */
static size_t ps1_fields(char *line, char **fields, size_t max) {
  size_t n = 0U;
  char *at = line;
  while (n < max) {
    fields[n++] = at;
    char *tab = strchr(at, '\t');
    if (tab == NULL) break;
    *tab = '\0';
    at = tab + 1;
  }
  return n;
}

/* Opens a corpus, checks its "# <count>" header and returns the count. */
static FILE *ps1_open_corpus(const char *path, size_t expected_rows) {
  FILE *fp = fopen(path, "r");
  CHECK(fp != NULL);
  char header[64];
  CHECK(fgets(header, sizeof(header), fp) != NULL);
  CHECK(strncmp(header, "# ", 2U) == 0);
  CHECK((size_t)strtoul(header + 2, NULL, 10) == expected_rows);
  return fp;
}

static void ps1_check_validity(bool ok, const femu_ps_error_t *err, const char *expected) {
  if (strcmp(expected, "-") == 0) {
    CHECK(ok);
  } else {
    CHECK(!ok);
    CHECK(ps1_msg_is(err, expected));
  }
}

static void ps1_invalid_resource(char *out, size_t cap, femu_slice_t full) {
  int n = snprintf(out, cap,
                   "Invalid resource name given (name=%.*s). Refer to "
                   "https://cloud.google.com/pubsub/docs/pubsub-basics#resource_names for more information.",
                   (int)full.len, (const char *)full.ptr);
  CHECK(n > 0 && (size_t)n < cap);
}

static void ps1_check_full(const char *kind, femu_slice_t full, const char *expected) {
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  femu_ps_name_t name;
  bool topic = strcmp(kind, "topic") == 0;
  CHECK(topic || strcmp(kind, "subscription") == 0);
  bool ok = topic ? femu_ps_topic_name_parse(full, &name, &err) : femu_ps_subscription_name_parse(full, &name, &err);
  if (strcmp(expected, "yes") == 0) {
    CHECK(ok);
    char back[2048];
    size_t n = femu_ps_name_format(&name, topic ? "topics" : "subscriptions", back, sizeof(back));
    CHECK(n == full.len && memcmp(back, full.ptr, n) == 0);
  } else {
    CHECK(strcmp(expected, "no") == 0);
    CHECK(!ok);
    char want[4096];
    ps1_invalid_resource(want, sizeof(want), full);
    CHECK(ps1_msg_is(&err, want));
  }
  femu_ps_error_reset(&err);
}

/* --- Lean corpora --- */

static FEMU_TEST_NOINLINE void test_ps_1_names_lean_corpus(void) {
  FILE *fp = ps1_open_corpus("test/data/pubsub/lean-pubsub-names.corpus", 177U);
  char *line = NULL;
  size_t cap = 0U;
  size_t rows = 0U;
  size_t parts = 0U;
  size_t wires = 0U;
  static uint8_t project[2048];
  static uint8_t id[2048];
  static uint8_t full[4096];
  while (getline(&line, &cap, fp) > 0) {
    line[strcspn(line, "\n")] = '\0';
    char *f[10];
    size_t nf = ps1_fields(line, f, 10U);
    femu_ps_error_t err;
    femu_ps_error_init(&err);
    if (nf == 9U && strcmp(f[0], "parts") == 0) {
      size_t pn = ps1_code_points(f[4], project, sizeof(project));
      size_t in = ps1_code_points(f[5], id, sizeof(id));
      ps1_check_validity(femu_ps_validate_project(ps1_b(project, pn), &err), &err, f[6]);
      femu_ps_error_reset(&err);
      ps1_check_validity(femu_ps_validate_resource_id(ps1_b(id, in), f[1], &err), &err, f[7]);
      femu_ps_error_reset(&err);
      if (strcmp(f[1], "snapshot") != 0) {
        int n = snprintf((char *)full, sizeof(full), "projects/%.*s/%ss/%.*s", (int)pn, (const char *)project, f[1],
                         (int)in, (const char *)id);
        CHECK(n > 0 && (size_t)n < sizeof(full));
        ps1_check_full(f[1], ps1_b(full, (size_t)n), f[8]);
      }
      parts++;
    } else {
      CHECK(nf == 4U && strcmp(f[0], "wire") == 0);
      size_t wn = ps1_code_points(f[2], full, sizeof(full));
      ps1_check_full(f[1], ps1_b(full, wn), f[3]);
      wires++;
    }
    rows++;
  }
  free(line);
  fclose(fp);
  CHECK(rows == 177U && parts == 168U && wires == 9U);
}

static const char *ps1_attribute(const char *category, bool *present) {
  *present = true;
  if (strcmp(category, "absent") == 0) {
    *present = false;
    return "";
  }
  if (strcmp(category, "empty") == 0) return "";
  if (strcmp(category, "blue") == 0) return "blue";
  if (strcmp(category, "prefix") == 0) return "blue-1";
  if (strcmp(category, "case") == 0) return "Blue";
  if (strcmp(category, "unicode") == 0) return "\xE6\x97\xA5\xE6\x9C\xAC";
  CHECK(strcmp(category, "quoted") == 0);
  return "a\"b\\c";
}

static FEMU_TEST_NOINLINE void test_ps_1_filter_lean_corpus(void) {
  FILE *fp = ps1_open_corpus("test/data/pubsub/lean-pubsub-filter.corpus", 741U);
  char *line = NULL;
  size_t cap = 0U;
  size_t rows = 0U;
  size_t matched_yes = 0U;
  size_t refused = 0U;
  static uint8_t wire[4096];
  femu_ps_filter_t *filter = malloc(sizeof(*filter));
  CHECK(filter != NULL);
  while (getline(&line, &cap, fp) > 0) {
    line[strcspn(line, "\n")] = '\0';
    char *f[6];
    CHECK(ps1_fields(line, f, 6U) == 5U);
    size_t wn = ps1_code_points(f[4], wire, sizeof(wire));
    femu_ps_error_t err;
    femu_ps_error_init(&err);
    bool ok = femu_ps_filter_parse(filter, wire, wn, &err);
    rows++;
    /* DOC-D03/D04 supersede the 49 mixed-case, ungrouped mixed-precedence Lean expectations. */
    if (strcmp(f[2], "mixed-precedence") == 0 || strcmp(f[3], "invalid") == 0 || strcmp(f[3], "size") == 0) {
      CHECK(!ok && err.code == FEMU_PS_INVALID_ARGUMENT);
      if (strcmp(f[3], "size") == 0) CHECK(ps1_msg_is(&err, "filter exceeds 256 bytes"));
      femu_ps_error_reset(&err);
      refused++;
      continue;
    }
    CHECK(ok);
    bool lp = false;
    bool rp = false;
    const char *lv = ps1_attribute(f[0], &lp);
    const char *rv = ps1_attribute(f[1], &rp);
    femu_ps_attr_t attrs[2];
    size_t count = 0U;
    if (lp) attrs[count++] = (femu_ps_attr_t){ps1_s("a"), ps1_s(lv)};
    if (rp) attrs[count++] = (femu_ps_attr_t){ps1_s("b.with.dot"), ps1_s(rv)};
    /* as_str: the wire text, or "" when it trims to nothing. */
    bool blank = true;
    for (size_t i = 0U; i < wn; i++) blank = blank && (wire[i] == ' ' || wire[i] == '\t' || wire[i] == '\n');
    femu_slice_t src = femu_ps_filter_source(filter);
    CHECK(blank ? src.len == 0U : (src.len == wn && memcmp(src.ptr, wire, wn) == 0));
    bool expect_yes = strcmp(f[3], "yes") == 0;
    CHECK(expect_yes || strcmp(f[3], "no") == 0);
    if (femu_ps_filter_matches(filter, attrs, count) != expect_yes) {
      fprintf(stderr, "ps1 filter row %zu: %s %s %s expected %s\n", rows, f[0], f[1], f[2], f[3]);
      CHECK(false);
    }
    matched_yes += expect_yes ? 1U : 0U;
  }
  free(line);
  free(filter);
  fclose(fp);
  CHECK(rows == 741U && refused == 52U && matched_yes == 352U);
}

/* --- Names --- */

static FEMU_TEST_NOINLINE void test_ps_1_names_edges(void) {
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  /* Project IDs: NUL, C0 and C1 controls (reported at the character's first byte), DEL, slash, bounds, UTF-8. */
  CHECK(!femu_ps_validate_project(ps1_b("a\0b", 3U), &err));
  CHECK(ps1_msg_is(&err, "project id has a control character at byte 1"));
  CHECK(!femu_ps_validate_project(ps1_s("ab\x1f"), &err));
  CHECK(ps1_msg_is(&err, "project id has a control character at byte 2"));
  CHECK(!femu_ps_validate_project(ps1_s("\x7f"), &err));
  CHECK(ps1_msg_is(&err, "project id has a control character at byte 0"));
  CHECK(!femu_ps_validate_project(ps1_s("\xc3\xa9\xc2\x9f"), &err));
  CHECK(ps1_msg_is(&err, "project id has a control character at byte 2"));
  CHECK(femu_ps_validate_project(ps1_s("\xc2\xa0\xc3\xa9 x"), &err)); /* U+00A0 and space are not Cc */
  CHECK(!femu_ps_validate_project(ps1_s("a/b\x01"), &err));
  CHECK(ps1_msg_is(&err, "project id must not contain '/'"));
  CHECK(!femu_ps_validate_project(ps1_s("ab\xc3"), &err));
  CHECK(ps1_msg_is(&err, "project id is not valid UTF-8"));
  CHECK(!femu_ps_validate_project(ps1_s("\xed\xa0\x80"), &err)); /* a surrogate */
  CHECK(ps1_msg_is(&err, "project id is not valid UTF-8"));
  char big[300];
  memset(big, 'p', sizeof(big));
  CHECK(femu_ps_validate_project(ps1_b(big, 255U), &err));
  CHECK(!femu_ps_validate_project(ps1_b(big, 256U), &err));
  CHECK(ps1_msg_is(&err, "project id exceeds 255 bytes"));
  CHECK(!femu_ps_validate_project(ps1_b(big, 0U), &err));
  CHECK(ps1_msg_is(&err, "project id is empty"));

  /* Resource IDs: bounds 3 and 255, NUL / control / non-ASCII / slash / space, and the order of the checks. */
  memset(big, 'a', sizeof(big));
  CHECK(femu_ps_validate_resource_id(ps1_b(big, 3U), "topic", &err));
  CHECK(femu_ps_validate_resource_id(ps1_b(big, 255U), "topic", &err));
  CHECK(!femu_ps_validate_resource_id(ps1_b(big, 256U), "topic", &err));
  CHECK(ps1_msg_is(&err, "topic id must be 3..=255 characters"));
  CHECK(!femu_ps_validate_resource_id(ps1_b("ab", 2U), "subscription", &err));
  CHECK(ps1_msg_is(&err, "subscription id must be 3..=255 characters"));
  CHECK(!femu_ps_validate_resource_id(ps1_b("ab\0", 3U), "topic", &err));
  CHECK(ps1_msg_is(&err, "topic id has an invalid character at byte 2; allowed: letters, digits and . _ ~ % + -"));
  CHECK(!femu_ps_validate_resource_id(ps1_s("ord\x07" "ers"), "topic", &err));
  CHECK(ps1_msg_is(&err, "topic id has an invalid character at byte 3; allowed: letters, digits and . _ ~ % + -"));
  CHECK(!femu_ps_validate_resource_id(ps1_s("ab/c"), "topic", &err));
  CHECK(ps1_msg_is(&err, "topic id has an invalid character at byte 2; allowed: letters, digits and . _ ~ % + -"));
  CHECK(!femu_ps_validate_resource_id(ps1_s("a b"), "topic", &err));
  CHECK(!femu_ps_validate_resource_id(ps1_s("_ab"), "topic", &err));
  CHECK(ps1_msg_is(&err, "topic id must start with a letter"));
  CHECK(!femu_ps_validate_resource_id(ps1_s("\xc3\xa9" "ab"), "topic", &err));
  CHECK(ps1_msg_is(&err, "topic id must start with a letter"));
  CHECK(!femu_ps_validate_resource_id(ps1_s("goog"), "snapshot", &err));
  CHECK(ps1_msg_is(&err, "snapshot id must not start with the reserved prefix 'goog'"));
  CHECK(!femu_ps_validate_resource_id(ps1_s("goog-x"), "other", &err));
  CHECK(ps1_msg_is(&err, "other id must not start with the reserved prefix 'goog'"));
  CHECK(!femu_ps_validate_resource_id(ps1_s("goo!"), "topic", &err)); /* the alphabet is checked before the prefix */
  CHECK(ps1_msg_is(&err, "topic id has an invalid character at byte 3; allowed: letters, digits and . _ ~ % + -"));
  CHECK(femu_ps_validate_resource_id(ps1_s("goo"), "topic", &err));
  CHECK(femu_ps_validate_resource_id(ps1_s("Goog"), "topic", &err));
  CHECK(femu_ps_validate_resource_id(ps1_s("gooG"), "topic", &err));
  CHECK(femu_ps_validate_resource_id(ps1_s("zA0._~%+-Z"), "topic", &err));
  CHECK(!femu_ps_validate_resource_id(ps1_s("ab@"), "topic", &err));
  CHECK(!femu_ps_validate_resource_id(ps1_s("ab["), "topic", &err));
  CHECK(!femu_ps_validate_resource_id(ps1_s("ab`"), "topic", &err));
  CHECK(!femu_ps_validate_resource_id(ps1_s("ab{"), "topic", &err));
  CHECK(!femu_ps_validate_resource_id(ps1_s("ab/"), "topic", &err));
  CHECK(!femu_ps_validate_resource_id(ps1_s("ab:"), "topic", &err));
  CHECK(!femu_ps_validate_resource_id(ps1_s("@ab"), "topic", &err));
  CHECK(!femu_ps_validate_resource_id(ps1_s("[ab"), "topic", &err));
  CHECK(!femu_ps_validate_resource_id(ps1_s("`ab"), "topic", &err));
  CHECK(!femu_ps_validate_resource_id(ps1_s("{ab"), "topic", &err));

  /* Full names: shapes, sentinel, formatting. */
  femu_ps_name_t name;
  CHECK(femu_ps_topic_name_parse(ps1_s("projects/demo-app/topics/orders"), &name, &err));
  CHECK(name.project.len == 8U && memcmp(name.project.ptr, "demo-app", 8U) == 0 && !name.deleted_sentinel);
  CHECK(name.id.len == 6U && memcmp(name.id.ptr, "orders", 6U) == 0);
  CHECK(femu_ps_topic_name_parse(ps1_s("_deleted-topic_"), &name, &err));
  CHECK(name.deleted_sentinel && name.project.len == 0U);
  char text[128];
  CHECK(femu_ps_name_format(&name, "topics", text, sizeof(text)) == 15U && strcmp(text, "_deleted-topic_") == 0);
  CHECK(!femu_ps_subscription_name_parse(ps1_s("_deleted-topic_"), &name, &err));
  CHECK(!femu_ps_topic_name_parse(ps1_s("_deleted-topic_x"), &name, &err));
  static const char *bad[] = {"",
                              "projects/",
                              "projects/p",
                              "projects/p/",
                              "projects/p/topics",
                              "projects/p/topics/",
                              "projects//topics/abc",
                              "projects/p/topics/abc/",
                              "projects/p/topicsabc",
                              "projects/p/topic/abc",
                              "Projects/p/topics/abc",
                              "projects/p/topics/a\001bc",
                              "/projects/p/topics/abc"};
  for (size_t i = 0U; i < sizeof(bad) / sizeof(bad[0]); i++) {
    CHECK(!femu_ps_topic_name_parse(ps1_s(bad[i]), &name, &err));
    char want[512];
    ps1_invalid_resource(want, sizeof(want), ps1_s(bad[i]));
    CHECK(ps1_msg_is(&err, want));
  }
  /* A NUL inside the project is echoed verbatim, like the reference's `format!`. */
  static const char nul_full[] = "projects/a\0b/topics/abc";
  CHECK(!femu_ps_topic_name_parse(ps1_b(nul_full, sizeof(nul_full) - 1U), &name, &err));
  CHECK(err.message_len == 34U + sizeof(nul_full) - 1U +
                              strlen("). Refer to https://cloud.google.com/pubsub/docs/pubsub-basics#resource_names for "
                                     "more information.") &&
        err.message[34 + 10] == '\0');
  /* Bytes that are not UTF-8 are shown as U+FFFD (the reference cannot receive them). */
  CHECK(!femu_ps_topic_name_parse(ps1_s("projects/a\xff/topics/abc"), &name, &err));
  CHECK(strstr(femu_ps_error_message(&err), "(name=projects/a\xef\xbf\xbd/topics/abc)") != NULL);
  CHECK(femu_ps_subscription_name_parse(ps1_s("projects/p/subscriptions/s-1"), &name, &err));
  CHECK(femu_ps_name_format(&name, "subscriptions", text, sizeof(text)) == 28U);
  CHECK(strcmp(text, "projects/p/subscriptions/s-1") == 0);
  CHECK(femu_ps_name_format(&name, "subscriptions", text, 28U) == 0U && text[0] == '\0');
  CHECK(femu_ps_name_format(&name, "subscriptions", text, 29U) == 28U);
  femu_slice_t p;
  femu_slice_t id;
  CHECK(femu_ps_name_split(ps1_s("projects/p/snapshots/snap"), "snapshots", &p, &id));
  CHECK(p.len == 1U && id.len == 4U && memcmp(id.ptr, "snap", 4U) == 0);
  CHECK(!femu_ps_name_split(ps1_s("projects/p/snapshots"), "snapshots", &p, &id));
  /* new(): the refusal names the full name built from the parts. */
  CHECK(femu_ps_topic_name_new(ps1_s("demo"), ps1_s("abc"), &name, &err));
  CHECK(name.id.len == 3U && !name.deleted_sentinel);
  CHECK(!femu_ps_topic_name_new(ps1_s("demo"), ps1_s("ab"), &name, &err));
  CHECK(ps1_msg_is(&err, "Invalid resource name given (name=projects/demo/topics/ab). Refer to "
                         "https://cloud.google.com/pubsub/docs/pubsub-basics#resource_names for more information."));
  CHECK(!femu_ps_subscription_name_new(ps1_s("de/mo"), ps1_s("abc"), &name, &err));
  CHECK(ps1_msg_is(&err, "Invalid resource name given (name=projects/de/mo/subscriptions/abc). Refer to "
                         "https://cloud.google.com/pubsub/docs/pubsub-basics#resource_names for more information."));
  CHECK(femu_ps_subscription_name_new(ps1_s("demo"), ps1_s("sub"), &name, &err));
  /* The error helpers. */
  femu_ps_error_reset(&err);
  CHECK(err.code == FEMU_PS_OK && err.message == NULL && strcmp(femu_ps_error_message(&err), "") == 0);
  CHECK(strcmp(femu_ps_code_name(FEMU_PS_NOT_FOUND), "NOT_FOUND") == 0);
  CHECK(strcmp(femu_ps_code_name(FEMU_PS_ALREADY_EXISTS), "ALREADY_EXISTS") == 0);
  CHECK(strcmp(femu_ps_code_name(FEMU_PS_FAILED_PRECONDITION), "FAILED_PRECONDITION") == 0);
  CHECK(strcmp(femu_ps_code_name(FEMU_PS_RESOURCE_EXHAUSTED), "RESOURCE_EXHAUSTED") == 0);
  CHECK(strcmp(femu_ps_code_name(FEMU_PS_UNIMPLEMENTED), "UNIMPLEMENTED") == 0);
  CHECK(strcmp(femu_ps_code_name(FEMU_PS_OK), "OK") == 0);
  CHECK(strcmp(femu_ps_code_name(FEMU_PS_INVALID_ARGUMENT), "INVALID_ARGUMENT") == 0);
  CHECK(!femu_ps_fail(NULL, FEMU_PS_NOT_FOUND, "x"));
  CHECK(!femu_ps_fail(&err, FEMU_PS_NOT_FOUND, "first"));
  CHECK(!femu_ps_fail(&err, FEMU_PS_ALREADY_EXISTS, "second"));
  CHECK(err.code == FEMU_PS_ALREADY_EXISTS && strcmp(err.message, "second") == 0 && err.message_len == 6U);
  femu_ps_buf_t b;
  femu_ps_buf_init(&b);
  for (int i = 0; i < 100; i++) femu_ps_buf_str(&b, "0123456789");
  femu_ps_buf_u64(&b, 18446744073709551615ULL);
  femu_ps_buf_u64(&b, 0U);
  CHECK(!b.failed && b.len == 1021U && memcmp(b.ptr + 1000, "184467440737095516150", 21U) == 0);
  CHECK(!femu_ps_fail_buf(&err, FEMU_PS_RESOURCE_EXHAUSTED, &b));
  CHECK(b.ptr == NULL && err.message_len == 1021U && err.code == FEMU_PS_RESOURCE_EXHAUSTED);
  femu_ps_buf_init(&b);
  b.failed = true;
  femu_ps_buf_str(&b, "lost");
  CHECK(b.ptr == NULL);
  CHECK(!femu_ps_fail_buf(&err, FEMU_PS_INVALID_ARGUMENT, &b));
  CHECK(err.out_of_memory && err.message == NULL && err.code == FEMU_PS_INVALID_ARGUMENT);
  femu_ps_error_reset(&err);
}

/* --- Messages --- */

static bool ps1_msg_ok(const femu_ps_message_t *m) {
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  bool ok = femu_ps_message_validate(m, false, FEMU_PS_USER_PUBLISH, &err);
  CHECK(ok == (err.code == FEMU_PS_OK));
  femu_ps_error_reset(&err);
  return ok;
}

static FEMU_TEST_NOINLINE void test_ps_1_message_limits(void) {
  static uint8_t big[10000002];
  memset(big, 'x', sizeof(big));
  femu_ps_message_t m = {ps1_s("x"), NULL, 0U, ps1_s(""), 0U};
  CHECK(ps1_msg_ok(&m));
  m.data = ps1_b(big, 10000000U);
  CHECK(ps1_msg_ok(&m));
  m.data = ps1_b(big, 10000001U);
  CHECK(!ps1_msg_ok(&m));
  /* Key, value and ordering key bounds (the reference's proptest bounds 256 / 1024 / 1024). */
  femu_ps_attr_t a = {ps1_b(big, 256U), ps1_b(big, 1024U)};
  m.data = ps1_s("x");
  m.attrs = &a;
  m.attr_count = 1U;
  CHECK(ps1_msg_ok(&m));
  a.key.len = 257U;
  CHECK(!ps1_msg_ok(&m));
  a.key.len = 1U;
  a.value.len = 1025U;
  CHECK(!ps1_msg_ok(&m));
  a.value.len = 0U;
  CHECK(ps1_msg_ok(&m));
  m.ordering_key = ps1_b(big, 1024U);
  CHECK(ps1_msg_ok(&m));
  m.ordering_key.len = 1025U;
  CHECK(!ps1_msg_ok(&m));
  m.ordering_key.len = 0U;
  /* Attributes only (no data) is a message; 100 attributes are allowed, 101 are not. */
  static femu_ps_attr_t many[101];
  static char keys[101][8];
  for (size_t i = 0U; i < 101U; i++) {
    snprintf(keys[i], sizeof(keys[i]), "key%zu", i);
    many[i] = (femu_ps_attr_t){ps1_s(keys[i]), ps1_s("v")};
  }
  m.data = ps1_s("");
  m.attrs = many;
  m.attr_count = 100U;
  CHECK(ps1_msg_ok(&m));
  m.attr_count = 101U;
  CHECK(!ps1_msg_ok(&m));
  /* Total size: data plus every key and value, compared with 10,000,000. */
  femu_ps_attr_t two[2] = {{ps1_s("k"), ps1_b(big, 1000U)}, {ps1_s("j"), ps1_b(big, 1000U)}};
  m.attrs = two;
  m.attr_count = 2U;
  m.data = ps1_b(big, 10000000U - 2002U);
  CHECK(ps1_msg_ok(&m));
  m.data.len++;
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  CHECK(!femu_ps_message_validate(&m, false, FEMU_PS_USER_PUBLISH, &err));
  CHECK(ps1_msg_is(&err, "message total size exceeds 10000000 bytes"));
  femu_ps_error_reset(&err);
}

static FEMU_TEST_NOINLINE void test_ps_1_message_diagnostics(void) {
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  femu_ps_message_t m = {ps1_s(""), NULL, 0U, ps1_s(""), 0U};
  CHECK(!femu_ps_message_validate(&m, false, FEMU_PS_USER_PUBLISH, &err));
  CHECK(ps1_msg_is(&err, "One or more messages in the publish request is empty. Each message must contain either "
                         "non-empty data, or at least one attribute."));
  static uint8_t big[10000001];
  memset(big, 'a', sizeof(big));
  m.data = ps1_b(big, sizeof(big));
  CHECK(!femu_ps_message_validate(&m, false, FEMU_PS_USER_PUBLISH, &err));
  CHECK(ps1_msg_is(&err, "message data exceeds 10000000 bytes"));
  static femu_ps_attr_t many[101];
  for (size_t i = 0U; i < 101U; i++) many[i] = (femu_ps_attr_t){ps1_s("k"), ps1_s("")};
  m.data = ps1_s("x");
  m.attrs = many;
  m.attr_count = 101U;
  CHECK(!femu_ps_message_validate(&m, false, FEMU_PS_USER_PUBLISH, &err));
  CHECK(ps1_msg_is(&err, "There are too many attributes in the request. The request contains 101 attributes, but the "
                         "maximum allowed is 100. Refer to https://cloud.google.com/pubsub/quotas for more information."));
  femu_ps_attr_t a = {ps1_s(""), ps1_s("v")};
  m.attrs = &a;
  m.attr_count = 1U;
  CHECK(!femu_ps_message_validate(&m, false, FEMU_PS_USER_PUBLISH, &err));
  CHECK(ps1_msg_is(&err, "The request contains an attribute key that is not valid (key=). Attribute keys must be "
                         "non-empty and must not begin with 'goog' (case-insensitive)."));
  a.key = ps1_s("goog_probe");
  CHECK(!femu_ps_message_validate(&m, false, FEMU_PS_USER_PUBLISH, &err));
  CHECK(ps1_msg_is(&err, "The request contains an attribute key that is not valid (key=goog_probe). Attribute keys "
                         "must be non-empty and must not begin with 'goog' (case-insensitive)."));
  a.key = ps1_s("Goog");
  CHECK(femu_ps_message_validate(&m, false, FEMU_PS_USER_PUBLISH, &err)); /* the reference's check is case-sensitive despite the wording */
  a.key = ps1_s("goo");
  CHECK(femu_ps_message_validate(&m, false, FEMU_PS_USER_PUBLISH, &err));
  /* The oversized key is shown with Rust's `{:?}`. */
  char key[300];
  memset(key, 'k', sizeof(key));
  key[0] = '"';
  key[1] = '\n';
  a.key = ps1_b(key, 257U);
  CHECK(!femu_ps_message_validate(&m, false, FEMU_PS_USER_PUBLISH, &err));
  char want[1024];
  snprintf(want, sizeof(want),
           "The attribute \"\\\"\\n%.*s\" in the request has a key that is too large. The size is 257 bytes, but the "
           "maximum allowed is 256. Refer to https://cloud.google.com/pubsub/quotas for more information.",
           255, key + 2);
  CHECK(ps1_msg_is(&err, want));
  a.key = ps1_s("k\t\xe2\x80\x8b");
  a.value = ps1_b(big, 1025U);
  CHECK(!femu_ps_message_validate(&m, false, FEMU_PS_USER_PUBLISH, &err));
  CHECK(ps1_msg_is(&err, "The attribute \"k\\t\\u{200b}\" in the request has a value that is too large. The size is "
                         "1025 bytes, but the maximum allowed is 1024. Refer to https://cloud.google.com/pubsub/quotas "
                         "for more information."));
  /* NUL in a key or a value (the local hardening). */
  a.key = ps1_b("a\0b", 3U);
  a.value = ps1_s("v");
  CHECK(!femu_ps_message_validate(&m, false, FEMU_PS_USER_PUBLISH, &err));
  CHECK(ps1_msg_is(&err, "attribute key \"a\\0b\" contains a NUL byte"));
  a.key = ps1_s("k");
  a.value = ps1_b("\0", 1U);
  CHECK(!femu_ps_message_validate(&m, false, FEMU_PS_USER_PUBLISH, &err));
  CHECK(ps1_msg_is(&err, "attribute value for \"k\" contains a NUL byte"));
  /* Other control characters are kept (the reference refuses only NUL). */
  a.value = ps1_s("\x01\x1b[31m\x7f");
  CHECK(femu_ps_message_validate(&m, false, FEMU_PS_USER_PUBLISH, &err));
  /* Ordering key. */
  a.value = ps1_s("v");
  m.ordering_key = ps1_b(big, 1025U);
  CHECK(!femu_ps_message_validate(&m, false, FEMU_PS_USER_PUBLISH, &err));
  CHECK(ps1_msg_is(&err, "An ordering key in the request is too long. The length is 1025 characters, but the maximum "
                         "allowed is 1024. Refer to https://cloud.google.com/pubsub/quotas for more information."));
  m.ordering_key = ps1_b("o\0", 2U);
  CHECK(!femu_ps_message_validate(&m, false, FEMU_PS_USER_PUBLISH, &err));
  CHECK(ps1_msg_is(&err, "ordering key contains a NUL byte"));
  m.ordering_key = ps1_s("o\xc3");
  CHECK(!femu_ps_message_validate(&m, false, FEMU_PS_USER_PUBLISH, &err));
  CHECK(ps1_msg_is(&err, "ordering key is not valid UTF-8"));
  m.ordering_key = ps1_s("");
  /* Bytes that are not UTF-8 in keys and values. */
  a.key = ps1_s("k\xff");
  CHECK(!femu_ps_message_validate(&m, false, FEMU_PS_USER_PUBLISH, &err));
  CHECK(ps1_msg_is(&err, "attribute key is not valid UTF-8"));
  a.key = ps1_s("k");
  a.value = ps1_s("\xc0\x80");
  CHECK(!femu_ps_message_validate(&m, false, FEMU_PS_USER_PUBLISH, &err));
  CHECK(ps1_msg_is(&err, "attribute value is not valid UTF-8"));
  /* The first refusal in key byte order wins, whatever the order the attributes came in. */
  femu_ps_attr_t three[3] = {{ps1_s("zz"), ps1_b("\0", 1U)}, {ps1_s("googA"), ps1_s("v")}, {ps1_s("b"), ps1_s("ok")}};
  m.attrs = three;
  m.attr_count = 3U;
  CHECK(!femu_ps_message_validate(&m, false, FEMU_PS_USER_PUBLISH, &err));
  CHECK(strstr(femu_ps_error_message(&err), "(key=googA)") != NULL);
  femu_ps_attr_t pre[3] = {{ps1_s("ab"), ps1_b("\0", 1U)}, {ps1_s("a"), ps1_b("\0", 1U)}, {ps1_s("b"), ps1_s("ok")}};
  m.attrs = pre;
  CHECK(!femu_ps_message_validate(&m, false, FEMU_PS_USER_PUBLISH, &err));
  CHECK(ps1_msg_is(&err, "attribute value for \"a\" contains a NUL byte"));
  femu_ps_attr_t hi[2] = {{ps1_s("\xc3\xa9"), ps1_b("\0", 1U)}, {ps1_s("z"), ps1_b("\0", 1U)}};
  m.attrs = hi;
  m.attr_count = 2U;
  CHECK(!femu_ps_message_validate(&m, false, FEMU_PS_USER_PUBLISH, &err));
  CHECK(ps1_msg_is(&err, "attribute value for \"z\" contains a NUL byte"));
  /* Attribute lookup. */
  CHECK(femu_ps_attr_find(three, 3U, ps1_s("b")) == &three[2]);
  CHECK(femu_ps_attr_find(three, 3U, ps1_s("z")) == NULL);
  CHECK(femu_ps_attr_find(three, 3U, ps1_s("zzz")) == NULL);
  CHECK(femu_ps_attr_find(three, 3U, ps1_s("")) == NULL);
  femu_ps_error_reset(&err);
}

/* --- Filters --- */

static bool ps1_filter_fails(const char *src, const char *expected) {
  femu_ps_filter_t *f = malloc(sizeof(*f));
  CHECK(f != NULL);
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  bool ok = femu_ps_filter_parse(f, (const uint8_t *)src, strlen(src), &err);
  bool result = !ok && (expected == NULL ? err.code == FEMU_PS_INVALID_ARGUMENT : ps1_msg_is(&err, expected));
  if (!result) fprintf(stderr, "ps1 filter [%s]\n", src);
  if (!ok) CHECK(f->node_count == 0U && femu_ps_filter_source(f).len == 0U);
  femu_ps_error_reset(&err);
  free(f);
  return result;
}

static FEMU_TEST_NOINLINE void test_ps_1_filter_errors(void) {
  static const char kTerm[] = "expected a filter term (attributes..., hasPrefix(...), NOT, '(')";
  /* The recorded production diagnostic and the column/line arithmetic (columns count characters). */
  CHECK(ps1_filter_fails("attributes.color ==", "Invalid filter expression: failed to parse (syntax error at line 1, "
                                                 "column 19, token '=')."));
  CHECK(ps1_filter_fails("attributes.color  ==\"x\"", "Invalid filter expression: failed to parse (syntax error at "
                                                        "line 1, column 20, token '=')."));
  CHECK(ps1_filter_fails("attributes.\"\xe6\x97\xa5\" ==", "Invalid filter expression: failed to parse (syntax error "
                                                           "at line 1, column 17, token '=')."));
  CHECK(ps1_filter_fails("attributes:a OR\n\r\nattributes.b ==", "Invalid filter expression: failed to parse (syntax "
                                                                   "error at line 3, column 15, token '=')."));
  CHECK(ps1_filter_fails("hasPrefix(attributes.a, =)", "Invalid filter expression: failed to parse (syntax error at "
                                                         "line 1, column 25, token '=')."));
  /* Lexer refusals. */
  CHECK(ps1_filter_fails("!", "'!' must be part of '!='"));
  CHECK(ps1_filter_fails("attributes.a !x", "'!' must be part of '!='"));
  CHECK(ps1_filter_fails("attributes.a = \"x\" && attributes:b", "unexpected character in filter at byte 19"));
  CHECK(ps1_filter_fails("\x0b" "attributes:a", "unexpected character in filter at byte 0"));
  CHECK(ps1_filter_fails("attributes:a\x01", "unexpected character in filter at byte 12"));
  CHECK(ps1_filter_fails("1attributes:a", "unexpected character in filter at byte 0"));
  CHECK(ps1_filter_fails("attributes:\xe6\x97\xa5", "unexpected character in filter at byte 11"));
  CHECK(ps1_filter_fails("\xe3\x80\x80" "attributes:a", "unexpected character in filter at byte 0"));
  CHECK(ps1_filter_fails("attributes.a = \"x", "unterminated string in filter"));
  CHECK(ps1_filter_fails("attributes.a = \"x\\", "dangling escape in filter string"));
  CHECK(ps1_filter_fails("attributes.a = \"\\n\"", "invalid escape '\\n' in filter string"));
  CHECK(ps1_filter_fails("attributes.a = \"\\\xc3\xa6\"", "invalid escape '\\\xc3\x83' in filter string"));
  CHECK(ps1_filter_fails("attributes.a = \"x\" !", "'!' must be part of '!='")); /* lexing finishes first */
  /* Parser refusals. */
  CHECK(ps1_filter_fails("attributes.", "expected an attribute key"));
  CHECK(ps1_filter_fails("attributes.attributes = \"x\"", "expected an attribute key"));
  CHECK(ps1_filter_fails("attributes.a =", "expected a quoted string"));
  CHECK(ps1_filter_fails("attributes.a = order", "expected a quoted string"));
  CHECK(ps1_filter_fails("attributes.a", "expected '=' or '!=' after attributes.key"));
  CHECK(ps1_filter_fails("attributes.a : \"x\"", "expected '=' or '!=' after attributes.key"));
  CHECK(ps1_filter_fails("attributes", "expected ':' or '.' after 'attributes'"));
  CHECK(ps1_filter_fails("attributes = \"x\"", "expected ':' or '.' after 'attributes'"));
  CHECK(ps1_filter_fails("hasPrefix", "expected LParen in filter"));
  CHECK(ps1_filter_fails("hasPrefix(", "expected Attributes in filter"));
  CHECK(ps1_filter_fails("hasPrefix(attributes:a, \"x\")", "expected Dot in filter"));
  CHECK(ps1_filter_fails("hasPrefix(attributes.a)", "expected Comma in filter"));
  CHECK(ps1_filter_fails("hasPrefix(attributes.a, \"x\"", "expected RParen in filter"));
  CHECK(ps1_filter_fails("hasPrefix(attributes.a, \"x\",)", "expected RParen in filter"));
  CHECK(ps1_filter_fails("hasprefix(attributes.a, \"x\")", kTerm));
  CHECK(ps1_filter_fails("ATTRIBUTES:a", kTerm));
  CHECK(ps1_filter_fails("attributes.a = \"x\" AND", kTerm));
  CHECK(ps1_filter_fails("NOT", kTerm));
  CHECK(ps1_filter_fails("()", kTerm));
  CHECK(ps1_filter_fails("(attributes:a", "expected ')' in filter"));
  CHECK(ps1_filter_fails("(attributes:a attributes:b", "expected ')' in filter"));
  CHECK(ps1_filter_fails("attributes:a attributes:b", "unexpected trailing tokens in filter"));
  CHECK(ps1_filter_fails("attributes:a)", "unexpected trailing tokens in filter"));
  CHECK(ps1_filter_fails("attributes:a ANDattributes:b", "unexpected trailing tokens in filter"));
  /* Size and nesting: 256 bytes pass, 257 are refused before anything else; 64 levels pass, 65 do not. */
  char buf[1100];
  memset(buf, ' ', 256U);
  memcpy(buf, "attributes:a", 12U);
  femu_ps_filter_t *f = malloc(sizeof(*f));
  CHECK(f != NULL);
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  CHECK(femu_ps_filter_parse(f, (const uint8_t *)buf, 256U, &err));
  CHECK(!femu_ps_filter_parse(f, (const uint8_t *)buf, 257U, &err));
  CHECK(ps1_msg_is(&err, "filter exceeds 256 bytes"));
  buf[0] = '!';
  CHECK(!femu_ps_filter_parse(f, (const uint8_t *)buf, 257U, &err));
  CHECK(ps1_msg_is(&err, "filter exceeds 256 bytes"));
  for (size_t depth = 63U; depth <= 66U; depth++) {
    size_t n = 0U;
    for (size_t i = 0U; i < depth; i++) buf[n++] = '(';
    memcpy(buf + n, "attributes:a", 12U);
    n += 12U;
    for (size_t i = 0U; i < depth; i++) buf[n++] = ')';
    bool ok = femu_ps_filter_parse(f, (const uint8_t *)buf, n, &err);
    CHECK(ok == (depth <= 64U));
    if (!ok) CHECK(ps1_msg_is(&err, "filter nests too deeply"));
  }
  /* NOT and '(' share the depth budget. */
  size_t n = 0U;
  for (size_t i = 0U; i < 32U; i++) {
    memcpy(buf + n, "NOT(", 4U);
    n += 4U;
  }
  buf[n++] = '(';
  memcpy(buf + n, "attributes:a", 12U);
  n += 12U;
  for (size_t i = 0U; i < 33U; i++) buf[n++] = ')';
  CHECK(!femu_ps_filter_parse(f, (const uint8_t *)buf, n, &err));
  CHECK(ps1_msg_is(&err, "filter nests too deeply"));
  CHECK(femu_ps_filter_parse(f, (const uint8_t *)buf + 1, n - 2U, &err) == false); /* "OT(" is not a term */
  /* A deep run of '(' or NOT longer than the cap is refused by size, never recursed into. */
  memset(buf, '(', sizeof(buf));
  CHECK(!femu_ps_filter_parse(f, (const uint8_t *)buf, sizeof(buf), &err));
  CHECK(ps1_msg_is(&err, "filter exceeds 256 bytes"));
  memset(buf, '(', 256U);
  CHECK(!femu_ps_filter_parse(f, (const uint8_t *)buf, 256U, &err));
  CHECK(ps1_msg_is(&err, "filter nests too deeply"));
  for (size_t i = 0U; i + 4U <= 256U; i += 4U) memcpy(buf + i, "NOT ", 4U);
  CHECK(!femu_ps_filter_parse(f, (const uint8_t *)buf, 256U, &err));
  CHECK(ps1_msg_is(&err, kTerm));
  for (size_t i = 0U; i + 4U <= 260U; i += 4U) memcpy(buf + i, "NOT ", 4U);
  CHECK(!femu_ps_filter_parse(f, (const uint8_t *)buf, 260U, &err));
  CHECK(ps1_msg_is(&err, "filter exceeds 256 bytes"));
  /* UTF-8: refused locally (a proto string never carries these bytes). */
  CHECK(!femu_ps_filter_parse(f, (const uint8_t *)"attributes.a = \"\xff\"", 19U, &err));
  CHECK(ps1_msg_is(&err, "invalid UTF-8 in filter"));
  /* Whitespace-only filters (Rust's `trim` is Unicode-aware) are the always-true filter with an empty source. */
  static const char *blanks[] = {"", " ", "\t\n\r ", "\x0b\x0c", "\xc2\x85", "\xc2\xa0", "\xe1\x9a\x80",
                                 "\xe2\x80\x80\xe2\x80\x8a", "\xe2\x80\xa8\xe2\x80\xa9", "\xe2\x80\xaf",
                                 "\xe2\x81\x9f", "\xe3\x80\x80"};
  for (size_t i = 0U; i < sizeof(blanks) / sizeof(blanks[0]); i++) {
    CHECK(femu_ps_filter_parse(f, (const uint8_t *)blanks[i], strlen(blanks[i]), &err));
    CHECK(f->node_count == 0U && femu_ps_filter_source(f).len == 0U);
    CHECK(femu_ps_filter_matches(f, NULL, 0U));
  }
  static const char *not_blank[] = {"\xe2\x80\x8b", "\xe2\x80\x8b ", "\xc2\x84", "\xe2\x80\x8a\xe2\x80\x8b",
                                    "\xe1\x9a\x81", "\xe2\x81\xa0", "\xe3\x80\x81", "\xe2\x80\xb0"};
  for (size_t i = 0U; i < sizeof(not_blank) / sizeof(not_blank[0]); i++) {
    CHECK(!femu_ps_filter_parse(f, (const uint8_t *)not_blank[i], strlen(not_blank[i]), &err));
  }
  femu_ps_error_reset(&err);
  free(f);
}

static bool ps1_eval(const char *src, const femu_ps_attr_t *attrs, size_t count) {
  femu_ps_filter_t *f = malloc(sizeof(*f));
  CHECK(f != NULL);
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  if (!femu_ps_filter_parse(f, (const uint8_t *)src, strlen(src), &err)) {
    fprintf(stderr, "ps1 filter [%s]: %s\n", src, femu_ps_error_message(&err));
    CHECK(false);
  }
  femu_slice_t s = femu_ps_filter_source(f);
  CHECK(s.len == strlen(src) && memcmp(s.ptr, src, s.len) == 0);
  bool r = femu_ps_filter_matches(f, attrs, count);
  femu_ps_error_reset(&err);
  free(f);
  return r;
}

static FEMU_TEST_NOINLINE void test_ps_1_filter_eval(void) {
  femu_ps_attr_t order[2] = {{ps1_s("type"), ps1_s("order")}, {ps1_s("region"), ps1_s("eu-west1")}};
  femu_ps_attr_t refund[1] = {{ps1_s("type"), ps1_s("refund")}};
  CHECK(ps1_eval("attributes.type = \"order\"", order, 2U));
  CHECK(!ps1_eval("attributes.type = \"order\"", refund, 1U));
  CHECK(!ps1_eval("attributes.type = \"order\"", NULL, 0U));
  CHECK(!ps1_eval("attributes.type = \"orde\"", order, 2U));
  CHECK(!ps1_eval("attributes.type = \"orders\"", order, 2U));
  CHECK(ps1_eval("attributes.type != \"order\"", NULL, 0U));
  CHECK(ps1_eval("attributes.type != \"order\"", refund, 1U));
  CHECK(!ps1_eval("attributes.type != \"order\"", order, 2U));
  CHECK(ps1_eval("attributes:type", refund, 1U));
  CHECK(!ps1_eval("attributes:region", refund, 1U));
  CHECK(ps1_eval("hasPrefix(attributes.region, \"eu-\")", order, 2U));
  CHECK(ps1_eval("hasPrefix(attributes.region, \"eu-west1\")", order, 2U));
  CHECK(!ps1_eval("hasPrefix(attributes.region, \"eu-west10\")", order, 2U));
  CHECK(!ps1_eval("hasPrefix(attributes.region, \"EU-\")", order, 2U));
  CHECK(ps1_eval("hasPrefix(attributes.region, \"\")", order, 2U));
  CHECK(!ps1_eval("hasPrefix(attributes.region, \"\")", refund, 1U));
  CHECK(!ps1_eval("hasPrefix(attributes.type, \"x\")", refund, 1U));
  /* 2026-12-30-pubsub-filter-syntax-and-topic-retention-seek.json requires explicit grouping. */
  femu_ps_attr_t ab[2] = {{ps1_s("a"), ps1_s("1")}, {ps1_s("b"), ps1_s("2")}};
  femu_ps_attr_t c[1] = {{ps1_s("c"), ps1_s("3")}};
  femu_ps_attr_t a_only[1] = {{ps1_s("a"), ps1_s("1")}};
  static const char kPrec[] = "(attributes.a = \"1\" AND attributes.b = \"2\") OR attributes.c = \"3\"";
  CHECK(ps1_eval(kPrec, ab, 2U));
  CHECK(ps1_eval(kPrec, c, 1U));
  CHECK(!ps1_eval(kPrec, a_only, 1U));
  static const char kPrec2[] = "attributes:c OR (attributes:a AND attributes:b)";
  CHECK(ps1_eval(kPrec2, c, 1U));
  CHECK(!ps1_eval(kPrec2, a_only, 1U));
  CHECK(ps1_eval(kPrec2, ab, 2U));
  CHECK(ps1_eval("NOT attributes:b AND attributes:a", a_only, 1U));
  CHECK(!ps1_eval("NOT (attributes:b AND attributes:a)", ab, 2U));
  CHECK(ps1_eval("NOT (attributes:b AND attributes:a)", a_only, 1U));
  CHECK(ps1_eval("NOT NOT attributes:a", a_only, 1U));
  CHECK(!ps1_eval("NOT NOT attributes:a", c, 1U));
  CHECK(ps1_eval("attributes.a = \"1\" AND (attributes.b = \"2\" OR attributes.c = \"3\")", ab, 2U));
  CHECK(!ps1_eval("attributes.a = \"1\" AND (attributes.b = \"2\" OR attributes.c = \"3\")", c, 1U));
  CHECK(!ps1_eval("attributes:a AND attributes:b AND attributes:c", ab, 2U));
  CHECK(ps1_eval("attributes:x OR attributes:y OR attributes:b", ab, 2U));
  CHECK(ps1_filter_fails("not attributes:z", NULL));
  CHECK(ps1_filter_fails("attributes:z and attributes:a", NULL));
  CHECK(ps1_filter_fails("attributes:z or attributes:a", NULL));
  CHECK(ps1_filter_fails("nOt attributes:z", NULL));
  CHECK(ps1_eval("-attributes:b", a_only, 1U));
  CHECK(!ps1_eval("-(attributes:a OR attributes:b)", ab, 2U));
  CHECK(ps1_eval("attributes.a = \"\\u00e9\\x41\"", (femu_ps_attr_t[]){{ps1_s("a"), ps1_s("éA")}}, 1U));
  CHECK(ps1_filter_fails("attributes.a = \"\\x4\"", NULL));
  CHECK(ps1_filter_fails("attributes.a = \"\\uD800\"", NULL));
  CHECK(ps1_filter_fails("attributes.a = \"\\x00\"", NULL));
  CHECK(ps1_filter_fails("attributes.a = \"\\u0000\"", NULL));
  for (unsigned row = 0; row < 8U; row++) {
    char expr[96];
    snprintf(expr, sizeof(expr), "%sattributes:a %s attributes:b%s %s attributes:c", row & 4 ? "(" : "",
             row & 1 ? "AND" : "OR", row & 4 ? ")" : "", row & 2 ? "AND" : "OR");
    if (row == 1 || row == 2) CHECK(ps1_filter_fails(expr, NULL));
    else CHECK(ps1_eval(expr, ab, 2U) == !(row & 2));
  }
  femu_ps_attr_t odd[1] = {{ps1_s("_k~%+-9"), ps1_s("v")}};
  CHECK(ps1_eval("attributes:_k~%+-9", odd, 1U));
  CHECK(ps1_eval("attributes:and", (femu_ps_attr_t[]){{ps1_s("and"), ps1_s("")}}, 1U));
  /* Quoted keys (dots), escapes, Unicode, a NUL inside a string literal, empty values. */
  femu_ps_attr_t lang[1] = {{ps1_s("iana.org/lang"), ps1_s("en")}};
  CHECK(ps1_eval("attributes.\"iana.org/lang\" = \"en\"", lang, 1U));
  CHECK(ps1_eval("attributes:\"iana.org/lang\"", lang, 1U));
  femu_ps_attr_t q[1] = {{ps1_s("k"), ps1_s("a\"b\\c")}};
  CHECK(ps1_eval("attributes.k = \"a\\\"b\\\\c\"", q, 1U));
  CHECK(!ps1_eval("attributes.k = \"a\\\"b\\\\\"", q, 1U));
  femu_ps_attr_t uni[1] = {{ps1_s("k"), ps1_s("\xe6\x97\xa5\xe6\x9c\xac")}};
  CHECK(ps1_eval("hasPrefix(attributes.k, \"\xe6\x97\xa5\")", uni, 1U));
  CHECK(ps1_eval("attributes.k != \"\x01\"", uni, 1U));
  femu_ps_attr_t empty[1] = {{ps1_s("k"), ps1_s("")}};
  CHECK(ps1_eval("attributes.k = \"\"", empty, 1U));
  CHECK(!ps1_eval("attributes.k = \"\"", uni, 1U));
  CHECK(ps1_eval("attributes.k != \"\"", uni, 1U));
  CHECK(!ps1_eval("attributes.k != \"\"", empty, 1U));
  CHECK(ps1_eval("attributes.\"\" = \"\"", (femu_ps_attr_t[]){{ps1_s(""), ps1_s("")}}, 1U));
  femu_ps_filter_t *f = malloc(sizeof(*f));
  CHECK(f != NULL);
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  static const char kNul[] = "attributes.k = \"a\0b\"";
  CHECK(femu_ps_filter_parse(f, (const uint8_t *)kNul, sizeof(kNul) - 1U, &err));
  femu_ps_attr_t nul[1] = {{ps1_s("k"), ps1_b("a\0b", 3U)}};
  CHECK(femu_ps_filter_matches(f, nul, 1U));
  CHECK(!femu_ps_filter_matches(f, q, 1U));
  /* Whitespace inside the source is kept verbatim. */
  CHECK(ps1_eval("\t attributes:a \r\n", a_only, 1U));
  CHECK(ps1_eval("(attributes:a)OR(attributes:b)", a_only, 1U));
  CHECK(ps1_eval("attributes.a=\"1\"", a_only, 1U));
  CHECK(ps1_eval("attributes.a!=\"2\"", a_only, 1U));
  /* The always-true filter. */
  femu_ps_filter_init_always(f);
  CHECK(femu_ps_filter_matches(f, NULL, 0U) && femu_ps_filter_source(f).len == 0U);
  /* The longest filter that fits: a 256-byte chain of terms. */
  char chain[257];
  size_t n = 0U;
  memcpy(chain, "attributes:a", 12U);
  n = 12U;
  while (n + 16U <= 256U) {
    memcpy(chain + n, " OR attributes:b", 16U);
    n += 16U;
  }
  CHECK(femu_ps_filter_parse(f, (const uint8_t *)chain, n, &err));
  CHECK(f->node_count == 31U);
  CHECK(femu_ps_filter_matches(f, c, 0U) == false);
  CHECK(femu_ps_filter_matches(f, &ab[1], 1U));
  femu_ps_error_reset(&err);
  free(f);
}

/* The PICT table (verification/pict/pubsub-filter.pict): term x wrapper x key form x keyword case x value x spacing.
 * The expected verdict comes from the grammar's meaning, computed here independently of the parser. */
static bool ps1_term_truth(const char *term, bool present, const char *value) {
  if (strcmp(term, "exists") == 0) return present;
  if (strcmp(term, "eq") == 0) return present && strcmp(value, "blue") == 0;
  if (strcmp(term, "ne") == 0) return !present || strcmp(value, "blue") != 0;
  if (strcmp(term, "prefix") == 0) return present && strncmp(value, "blue", 4U) == 0;
  CHECK(strcmp(term, "empty_prefix") == 0);
  return present;
}

static FEMU_TEST_NOINLINE void test_ps_1_filter_pict(void) {
  FILE *fp = fopen("verification/pict/pubsub-filter.tsv", "r");
  CHECK(fp != NULL);
  char line[512];
  CHECK(fgets(line, sizeof(line), fp) != NULL);
  CHECK(strcmp(line, "Term\tWrap\tKeyForm\tKeywordCase\tValue\tSpacing\n") == 0);
  femu_ps_filter_t *f = malloc(sizeof(*f));
  CHECK(f != NULL);
  size_t rows = 0U;
  while (fgets(line, sizeof(line), fp) != NULL) {
    line[strcspn(line, "\n")] = '\0';
    char *c[7];
    CHECK(ps1_fields(line, c, 7U) == 6U);
    const char *term = c[0];
    const char *wrap = c[1];
    const char *form = c[2];
    const char *kcase = c[3];
    const char *value_class = c[4];
    const char *spacing = c[5];
    const char *key = strcmp(form, "ident") == 0 ? "color" : (strcmp(form, "quoted") == 0 ? "\"color\"" : "\"c.olor\"");
    const char *attr_key = strcmp(form, "quoted_dot") == 0 ? "c.olor" : "color";
    const char *sp = strcmp(spacing, "single") == 0 ? " " : (strcmp(spacing, "multi") == 0 ? " \t\r\n " : "");
    const char *ksp = strcmp(spacing, "multi") == 0 ? "\n\t" : " "; /* keywords always need a separator */
    char t[160];
    if (strcmp(term, "exists") == 0) snprintf(t, sizeof(t), "attributes:%s", key);
    else if (strcmp(term, "eq") == 0) snprintf(t, sizeof(t), "attributes.%s%s=%s\"blue\"", key, sp, sp);
    else if (strcmp(term, "ne") == 0) snprintf(t, sizeof(t), "attributes.%s%s!=%s\"blue\"", key, sp, sp);
    else if (strcmp(term, "prefix") == 0) snprintf(t, sizeof(t), "hasPrefix(%sattributes.%s,%s\"blue\"%s)", sp, key, sp, sp);
    else snprintf(t, sizeof(t), "hasPrefix(attributes.%s,%s\"\")", key, sp);
    const char *not_kw = strcmp(kcase, "upper") == 0 ? "NOT" : (strcmp(kcase, "lower") == 0 ? "not" : "nOt");
    const char *and_kw = strcmp(kcase, "upper") == 0 ? "AND" : (strcmp(kcase, "lower") == 0 ? "and" : "aNd");
    const char *or_kw = strcmp(kcase, "upper") == 0 ? "OR" : (strcmp(kcase, "lower") == 0 ? "or" : "Or");
    bool present = strcmp(value_class, "absent") != 0;
    const char *value = strcmp(value_class, "empty") == 0     ? ""
                        : strcmp(value_class, "equal") == 0   ? "blue"
                        : strcmp(value_class, "prefix_of") == 0 ? "blue-1"
                        : strcmp(value_class, "case_diff") == 0 ? "Blue"
                        : strcmp(value_class, "unicode") == 0 ? "\xe6\x97\xa5\xe6\x9c\xac"
                        : strcmp(value_class, "quoted_chars") == 0 ? "a\"b\\c"
                                                                   : "";
    bool base = ps1_term_truth(term, present, value);
    char src[400];
    bool expected = base;
    if (strcmp(wrap, "none") == 0) {
      snprintf(src, sizeof(src), "%s", t);
    } else if (strcmp(wrap, "not") == 0) {
      snprintf(src, sizeof(src), "%s%s%s", not_kw, ksp, t);
      expected = !base;
    } else if (strcmp(wrap, "paren") == 0) {
      snprintf(src, sizeof(src), "(%s%s%s)", sp, t, sp);
    } else if (strcmp(wrap, "not_paren") == 0) {
      snprintf(src, sizeof(src), "%s%s(%s)", not_kw, sp, t);
      expected = !base;
    } else if (strcmp(wrap, "and_true") == 0) {
      snprintf(src, sizeof(src), "%s%s%s%sattributes:other", t, ksp, and_kw, ksp);
    } else {
      CHECK(strcmp(wrap, "or_false") == 0);
      snprintf(src, sizeof(src), "attributes:missing%s%s%s%s", ksp, or_kw, ksp, t);
    }
    if (strcmp(kcase, "upper") != 0 && strcmp(wrap, "none") != 0 && strcmp(wrap, "paren") != 0) {
      CHECK(ps1_filter_fails(src, NULL));
      rows++;
      continue;
    }
    femu_ps_attr_t attrs[2];
    size_t count = 0U;
    attrs[count++] = (femu_ps_attr_t){ps1_s("other"), ps1_s("x")};
    if (present) attrs[count++] = (femu_ps_attr_t){ps1_s(attr_key), ps1_s(value)};
    femu_ps_error_t err;
    femu_ps_error_init(&err);
    if (!femu_ps_filter_parse(f, (const uint8_t *)src, strlen(src), &err)) {
      fprintf(stderr, "ps1 pict row %zu [%s]: %s\n", rows + 1U, src, femu_ps_error_message(&err));
      CHECK(false);
    }
    if (femu_ps_filter_matches(f, attrs, count) != expected) {
      fprintf(stderr, "ps1 pict row %zu [%s] expected %d\n", rows + 1U, src, expected);
      CHECK(false);
    }
    rows++;
  }
  fclose(fp);
  free(f);
  CHECK(rows >= 40U);
}

/* --- Labels --- */

static bool ps1_label_fails(const char *key, const char *value, const char *expected) {
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  bool ok = femu_ps_label_validate(ps1_s(key), ps1_s(value), &err);
  bool r = !ok && (expected == NULL || ps1_msg_is(&err, expected));
  femu_ps_error_reset(&err);
  return r;
}

static bool ps1_label_ok(const char *key, const char *value) {
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  bool ok = femu_ps_label_validate(ps1_s(key), ps1_s(value), &err);
  if (!ok) fprintf(stderr, "ps1 label [%s]=[%s]: %s\n", key, value, femu_ps_error_message(&err));
  femu_ps_error_reset(&err);
  return ok;
}

static FEMU_TEST_NOINLINE void test_ps_1_labels(void) {
  char want[1024];
  /* First character must be Ll or Lo: Lt, Lm, Nl, Mn, Lu, digits, '_' and the empty key are refused. */
  static const char *firsts[] = {"\xc7\x85", "\xca\xb0", "\xe1\x9b\xae", "\xcd\x85", "A", "0", "_", ""};
  for (size_t i = 0U; i < sizeof(firsts) / sizeof(firsts[0]); i++) {
    char key[16];
    snprintf(key, sizeof(key), "%sab", firsts[i]);
    const char *first = firsts[i][0] != '\0' ? firsts[i] : "a";
    snprintf(want, sizeof(want),
             "You have passed an invalid argument to the service (argument=Invalid labels: Invalid field \"labels\"; "
             "key \"%s\" does not conform to regular expression \"[\\p{Ll}\\p{Lo}][\\p{Ll}\\p{Lo}\\p{N}_-]{0,62}\"; "
             "first character \"%s\" is not a non-uppercased letter (Unicode character class Ll or Lo)).",
             key, first);
    if (firsts[i][0] == '\0') continue; /* "ab" is a valid key; the empty key is checked below */
    CHECK(ps1_label_fails(key, "", want));
  }
  CHECK(ps1_label_fails("", "", "You have passed an invalid argument to the service (argument=Invalid labels: Invalid "
                                "field \"labels\"; key \"\" does not conform to regular expression "
                                "\"[\\p{Ll}\\p{Lo}][\\p{Ll}\\p{Lo}\\p{N}_-]{0,62}\"; first character \"\" is not a "
                                "non-uppercased letter (Unicode character class Ll or Lo))."));
  /* Key body: Ll Lo N _ - only; length counts scalars (63 pass, 64 fail, before the body check). */
  CHECK(ps1_label_fails("a\xc7\x85", "", "Invalid label key: a\xc7\x85."));
  CHECK(ps1_label_fails("a.b", "", "Invalid label key: a.b."));
  CHECK(ps1_label_fails("aB", "", "Invalid label key: aB."));
  CHECK(ps1_label_ok("a\xe1\x9b\xae", ""));
  CHECK(ps1_label_ok("\xc3\xa9\xe4\xb8\xad\xd9\xa1\xe2\x85\xa0\xc2\xb2_-", ""));
  char key[300];
  key[0] = 'a';
  for (size_t i = 1U; i < 63U; i++) key[i] = 'a';
  key[63] = '\0';
  CHECK(ps1_label_ok(key, ""));
  memcpy(key + 63, "\xcd\x85", 3U);
  snprintf(want, sizeof(want),
           "You have passed an invalid argument to the service (argument=Invalid labels: Invalid field \"labels\"; key "
           "\"%s\" exceeds maximum character length 63 with a length of 64).",
           key);
  CHECK(ps1_label_fails(key, "", want));
  /* Values: 63 scalars pass, 64 fail; the first invalid scalar and its scalar position are reported. */
  char value[300];
  value[0] = '\0';
  for (size_t i = 0U; i < 63U; i++) strcat(value, "\xc3\xa9");
  CHECK(ps1_label_ok("env", value));
  strcat(value, "\xc3\xa9");
  snprintf(want, sizeof(want),
           "You have passed an invalid argument to the service (argument=Invalid labels: Invalid field \"labels.env\"; "
           "value \"%s\" exceeds maximum value length 63 with a length of 64).",
           value);
  CHECK(ps1_label_fails("env", value, want));
  CHECK(ps1_label_fails("env", "e\xcc\x81",
                        "You have passed an invalid argument to the service (argument=Invalid labels: Invalid field "
                        "\"labels.env\"; value \"e\xcc\x81\" does not conform to regular expression "
                        "\"[\\p{Ll}\\p{Lo}\\p{N}_-]{0,63}\"; character \"\xcc\x81\" at position 1 is not a "
                        "non-uppercased letter (Unicode character class Ll or Lo), digit, hyphen, or underscore)."));
  CHECK(ps1_label_fails("env", "\xc3\xa9\xe4\xb8\xad" "A", NULL));
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  CHECK(!femu_ps_label_validate(ps1_s("env"), ps1_s("\xc3\xa9\xe4\xb8\xad" "Ab"), &err));
  CHECK(strstr(femu_ps_error_message(&err), "character \"A\" at position 2 is not") != NULL);
  static const char *ok_values[] = {"", "\xc3\xa9", "\xe4\xb8\xad", "\xd9\xa1", "\xe2\x85\xa0", "\xc2\xb2", "_-", "0"};
  for (size_t i = 0U; i < sizeof(ok_values) / sizeof(ok_values[0]); i++) CHECK(ps1_label_ok("env", ok_values[i]));
  static const char *bad_values[] = {"A", "\xc7\x85", "\xca\xb0", "\xcd\x85", "e\xcc\x81", " ", ".", "\x01"};
  for (size_t i = 0U; i < sizeof(bad_values) / sizeof(bad_values[0]); i++) {
    CHECK(ps1_label_fails("env", bad_values[i], NULL));
  }
  CHECK(!femu_ps_label_validate(ps1_b("e\0", 2U), ps1_s(""), &err));
  CHECK(err.code == FEMU_PS_INVALID_ARGUMENT && err.message_len == 22U && memcmp(err.message, "Invalid label key: e\0.", 22U) == 0);
  CHECK(!femu_ps_label_validate(ps1_s("env"), ps1_b("\0", 1U), &err));
  CHECK(!femu_ps_label_validate(ps1_s("env"), ps1_s("\xff"), &err));
  CHECK(ps1_msg_is(&err, "label is not valid UTF-8"));
  CHECK(!femu_ps_label_validate(ps1_s("e\xc3"), ps1_s(""), &err));
  CHECK(ps1_msg_is(&err, "label is not valid UTF-8"));
  /* Exact bounds from the reference: (63, 63) ok, (64, 0) and (1, 64) refused. */
  memset(key, 'a', 64U);
  memset(value, 'b', 64U);
  CHECK(femu_ps_label_validate(ps1_b(key, 63U), ps1_b(value, 63U), &err));
  CHECK(!femu_ps_label_validate(ps1_b(key, 64U), ps1_b(value, 0U), &err));
  CHECK(!femu_ps_label_validate(ps1_b(key, 1U), ps1_b(value, 64U), &err));
  /* The profile gate: strict validates, the emulator admits anything. */
  femu_ps_options_t strict;
  femu_ps_options_t emulator;
  femu_ps_options_init(&strict, true);
  femu_ps_options_init(&emulator, false);
  CHECK(strict.enforce_labels && !emulator.enforce_labels);
  CHECK(!femu_ps_label_admit(&strict, ps1_s("Env"), ps1_s("x"), &err));
  CHECK(err.code == FEMU_PS_INVALID_ARGUMENT);
  femu_ps_error_reset(&err);
  CHECK(femu_ps_label_admit(&emulator, ps1_s("Env"), ps1_b("\0", 1U), &err));
  CHECK(err.code == FEMU_PS_OK);
  CHECK(femu_ps_label_admit(&strict, ps1_s("env"), ps1_s("prod-1"), &err));
  femu_ps_error_reset(&err);
}

static FEMU_TEST_NOINLINE void test_ps_1_label_tables(void) {
  /* Boundary scalars of the reference's `boundary_scalars_are_classified`, plus the table ends and the surrogates. */
  static const struct {
    uint32_t c;
    bool letter;
    bool letter_or_number;
  } cases[] = {{0x0U, false, false},     {'/', false, false},      {'0', false, true},       {'9', false, true},
               {'a', true, true},        {'z', true, true},        {'A', false, false},      {0x10FFFFU, false, false},
               {0x1FBF9U, false, true},  {0xAAU, true, true},      {0xB2U, false, true},     {0xDFU, true, true},
               {0xF7U, false, false},    {0x1C5U, false, false},   {0x2B0U, false, false},   {0x345U, false, false},
               {0x16EEU, false, true},   {0x4E2DU, true, true},    {0x661U, false, true},    {0x2160U, false, true},
               {0xD800U, false, false},  {0xDFFFU, false, false},  {0x31350U, true, true},   {0x323AFU, true, true},
               {0x323B0U, false, false}, {0x3134AU, true, true},   {0x3134BU, false, false}, {0x2FA1DU, true, true}};
  for (size_t i = 0U; i < sizeof(cases) / sizeof(cases[0]); i++) {
    CHECK(femu_ps_is_lowercase_or_other_letter(cases[i].c) == cases[i].letter);
    CHECK(femu_ps_is_lowercase_other_letter_or_number(cases[i].c) == cases[i].letter_or_number);
  }
  CHECK(femu_ps_is_label_value_char('_') && femu_ps_is_label_value_char('-'));
  CHECK(!femu_ps_is_label_value_char('.') && !femu_ps_is_label_value_char('A') && !femu_ps_is_label_value_char(' '));
  /* The tables are sorted, disjoint and merged; every range end is a member and its neighbours are not. */
  const uint32_t *firsts[3] = {femu_ps_letter_first, femu_ps_letter_or_number_first, femu_ps_debug_escape_first};
  const uint32_t *lasts[3] = {femu_ps_letter_last, femu_ps_letter_or_number_last, femu_ps_debug_escape_last};
  const uint32_t counts[3] = {femu_ps_letter_count, femu_ps_letter_or_number_count, femu_ps_debug_escape_count};
  CHECK(counts[0] > 100U && counts[1] > counts[0] && counts[2] > 100U);
  for (size_t t = 0U; t < 3U; t++) {
    for (uint32_t i = 0U; i < counts[t]; i++) {
      CHECK(firsts[t][i] <= lasts[t][i] && lasts[t][i] <= 0x10FFFFU);
      if (i + 1U < counts[t]) CHECK(lasts[t][i] + 1U < firsts[t][i + 1U]);
      CHECK(femu_ps_ranges_contain(firsts[t], lasts[t], counts[t], firsts[t][i]));
      CHECK(femu_ps_ranges_contain(firsts[t], lasts[t], counts[t], lasts[t][i]));
      CHECK(!femu_ps_ranges_contain(firsts[t], lasts[t], counts[t], lasts[t][i] + 1U));
      if (firsts[t][i] > 0U) CHECK(!femu_ps_ranges_contain(firsts[t], lasts[t], counts[t], firsts[t][i] - 1U));
    }
  }
  CHECK(!femu_ps_ranges_contain(femu_ps_letter_first, femu_ps_letter_last, 0U, 'a'));
  /* Ll + Lo is a subset of Ll + Lo + N. */
  for (uint32_t c = 0U; c <= 0x10FFFFU; c += 7U) {
    if (femu_ps_is_lowercase_or_other_letter(c)) CHECK(femu_ps_is_lowercase_other_letter_or_number(c));
  }
}

static bool ps1_debug_is(const char *text, size_t len, const char *expected) {
  femu_ps_buf_t b;
  femu_ps_buf_init(&b);
  femu_ps_buf_debug_str(&b, (const uint8_t *)text, len);
  bool ok = !b.failed && b.len == strlen(expected) && memcmp(b.ptr, expected, b.len) == 0;
  if (!ok) fprintf(stderr, "ps1 debug: got [%.*s] want [%s]\n", (int)b.len, b.ptr != NULL ? b.ptr : "", expected);
  femu_ps_buf_free(&b);
  return ok;
}

static FEMU_TEST_NOINLINE void test_ps_1_debug_escape(void) {
  CHECK(ps1_debug_is("", 0U, "\"\""));
  CHECK(ps1_debug_is("plain key", 9U, "\"plain key\""));
  CHECK(ps1_debug_is("\"\\\n\t\r\0'", 7U, "\"\\\"\\\\\\n\\t\\r\\0'\""));
  CHECK(ps1_debug_is("\x01\x1f\x7f", 3U, "\"\\u{1}\\u{1f}\\u{7f}\""));
  CHECK(ps1_debug_is("\xc2\x80\xc2\x9f\xc2\xa0\xc2\xad", 8U, "\"\\u{80}\\u{9f}\\u{a0}\\u{ad}\""));
  CHECK(ps1_debug_is("\xc3\xa9\xe6\x97\xa5\xf0\x9f\x94\xa5", 9U, "\"\xc3\xa9\xe6\x97\xa5\xf0\x9f\x94\xa5\""));
  CHECK(ps1_debug_is("e\xcc\x81", 3U, "\"e\\u{301}\"")); /* a grapheme extender */
  CHECK(ps1_debug_is("\xe2\x80\x8b\xe2\x80\xae\xef\xbb\xbf", 9U, "\"\\u{200b}\\u{202e}\\u{feff}\""));
  CHECK(ps1_debug_is("\xef\xbe\x9e\xef\xbe\x9f", 6U, "\"\xef\xbe\x9e\xef\xbe\x9f\"")); /* U+FF9E/F stay */
  CHECK(ps1_debug_is("\xee\x80\x80\xf4\x8f\xbf\xbf", 7U, "\"\\u{e000}\\u{10ffff}\""));
  CHECK(ps1_debug_is("\xe3\x80\x80", 3U, "\"\\u{3000}\""));
  CHECK(ps1_debug_is("a\xff" "b", 3U, "\"a\\u{fffd}b\"")); /* local: never copy a stray byte */
  CHECK(femu_ps_debug_escapes_scalar(0x378U) && !femu_ps_debug_escapes_scalar('a'));
  /* The scalar encoder covers every length. */
  femu_ps_buf_t b;
  femu_ps_buf_init(&b);
  femu_ps_buf_scalar(&b, 0x7FU);
  femu_ps_buf_scalar(&b, 0x80U);
  femu_ps_buf_scalar(&b, 0x7FFU);
  femu_ps_buf_scalar(&b, 0x800U);
  femu_ps_buf_scalar(&b, 0xFFFFU);
  femu_ps_buf_scalar(&b, 0x10000U);
  femu_ps_buf_scalar(&b, 0x10FFFFU);
  CHECK(b.len == 1U + 2U + 2U + 3U + 3U + 4U + 4U);
  CHECK(memcmp(b.ptr, "\x7f\xc2\x80\xdf\xbf\xe0\xa0\x80\xef\xbf\xbf\xf0\x90\x80\x80\xf4\x8f\xbf\xbf", b.len) == 0);
  size_t step = 0U;
  CHECK(femu_ps_utf8_scalar_at((const uint8_t *)b.ptr, b.len, 1U, &step) == 0x80U && step == 2U);
  CHECK(femu_ps_utf8_scalar_at((const uint8_t *)b.ptr, b.len, 3U, &step) == 0x7FFU && step == 2U);
  CHECK(femu_ps_utf8_scalar_at((const uint8_t *)b.ptr, b.len, 5U, &step) == 0x800U && step == 3U);
  CHECK(femu_ps_utf8_scalar_at((const uint8_t *)b.ptr, b.len, 8U, &step) == 0xFFFFU && step == 3U);
  CHECK(femu_ps_utf8_scalar_at((const uint8_t *)b.ptr, b.len, 11U, &step) == 0x10000U && step == 4U);
  CHECK(femu_ps_utf8_scalar_at((const uint8_t *)b.ptr, b.len, 15U, &step) == 0x10FFFFU && step == 4U);
  CHECK(femu_ps_utf8_scalar_at((const uint8_t *)b.ptr, b.len, 0U, &step) == 0x7FU && step == 1U);
  CHECK(femu_ps_utf8_scalar_at((const uint8_t *)"\xff", 1U, 0U, &step) == 0xFFU && step == 0U);
  femu_ps_buf_free(&b);
}

/* --- Boundaries found by mutation testing --- */

/* A heap copy of exactly `n` bytes (no terminator), so ASan reports a read one past the input. */
static uint8_t *ps1_exact(const char *s, size_t n) {
  uint8_t *p = malloc(n > 0U ? n : 1U);
  if (p != NULL && n > 0U) memcpy(p, s, n);
  return p;
}

static bool ps1_ref_alnum(unsigned b) {
  return (b >= '0' && b <= '9') || (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z');
}

static bool ps1_ref_alpha(unsigned b) {
  return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z');
}

static FEMU_TEST_NOINLINE void test_ps_1_boundaries(void) {
  /* Byte classes against the reference definitions (name.rs `is_id_byte`, filter.rs `is_ident_start` /
   * `is_ident_byte`), over every byte; the ID shape through its entry point. */
  femu_ps_error_t err;
  femu_ps_error_init(&err);
  for (unsigned b = 0U; b < 256U; b++) {
    bool id_byte = ps1_ref_alnum(b) || b == '.' || b == '_' || b == '~' || b == '%' || b == '+' || b == '-';
    CHECK(femu_ps_is_id_byte((uint8_t)b) == id_byte);
    CHECK(femu_ps_filter_is_ident_start((uint8_t)b) == (ps1_ref_alpha(b) || b == '_'));
    CHECK(femu_ps_filter_is_ident_byte((uint8_t)b) ==
          (ps1_ref_alnum(b) || b == '_' || b == '-' || b == '~' || b == '%' || b == '+'));
    bool ident = ps1_ref_alnum(b) || b == '_' || b == '-' || b == '~' || b == '%' || b == '+';
    uint8_t scan[] = {':', 'x', 'y', (uint8_t)b, 'z', ':'};
    for (size_t at = 0U; at <= sizeof scan; at++) {
      size_t end = at == 0U || at >= 5U ? at : !ident && at <= 3U ? 3U : 5U;
      CHECK(femu_ps_filter_ident_end(scan, sizeof scan, at) == end);
    }
    CHECK(femu_ps_filter_ident_end(scan, 4U, 1U) == (ident ? 4U : 3U));
    uint8_t id[3] = {'a', 'b', (uint8_t)b};
    size_t bad_at = 9U;
    CHECK(femu_ps_id_shape(id, 3U, &bad_at) == (id_byte ? FEMU_PS_ID_OK : FEMU_PS_ID_BAD_BYTE));
    uint8_t first[3] = {(uint8_t)b, 'b', 'c'};
    CHECK(femu_ps_id_shape(first, 3U, &bad_at) == (ps1_ref_alpha(b) ? FEMU_PS_ID_OK : FEMU_PS_ID_BAD_FIRST));
  }
  CHECK(femu_ps_validate_project(ps1_s("a~b"), &err));
  CHECK(!femu_ps_validate_project(ps1_s("a\x7f"), &err));
  femu_ps_error_reset(&err);

  /* "goo" is a valid ID; the `goog` check must not read a fourth byte. */
  uint8_t *goo = ps1_exact("goo", 3U);
  CHECK(goo != NULL && femu_ps_validate_resource_id(ps1_b(goo, 3U), "topic", &err));
  free(goo);

  /* Name splitting at its length boundaries. */
  femu_slice_t project, id;
  uint8_t *pre = ps1_exact("projects", 8U);
  CHECK(pre != NULL && !femu_ps_name_split(ps1_b(pre, 8U), "topics", &project, &id));
  free(pre);
  CHECK(!femu_ps_name_split(ps1_s("projects/"), "topics", &project, &id));
  CHECK(!femu_ps_name_split(ps1_s("projects/a"), "topics", &project, &id));
  CHECK(!femu_ps_name_split(ps1_s("projects//topics/abc"), "topics", &project, &id));
  CHECK(!femu_ps_name_split(ps1_s("projects/p/topics/"), "topics", &project, &id));
  CHECK(!femu_ps_name_split(ps1_s("projects/p/topics"), "topics", &project, &id));
  CHECK(femu_ps_name_split(ps1_s("projects/p/topics/x"), "topics", &project, &id));
  CHECK(project.len == 1U && id.len == 1U && id.ptr[0] == 'x');

  /* Formatting into a buffer that is too small writes only the terminator, and nothing when there is no room. */
  femu_ps_name_t name;
  CHECK(femu_ps_topic_name_parse(ps1_s("projects/p/topics/abc"), &name, &err));
  char out[4] = {'#', '#', '#', '#'};
  CHECK(femu_ps_name_format(&name, "topics", out, 0U) == 0U && out[0] == '#');
  CHECK(femu_ps_name_format(&name, "topics", out, 1U) == 0U && out[0] == '\0' && out[1] == '#');

  /* Attributes are reported in key byte order, a key that is a prefix of another first. */
  femu_ps_attr_t two[2] = {{ps1_s("googx"), ps1_s("")}, {ps1_s("goog"), ps1_s("")}};
  femu_ps_message_t m = {ps1_s("x"), two, 2U, ps1_s(""), 0U};
  CHECK(!femu_ps_message_validate(&m, false, FEMU_PS_USER_PUBLISH, &err));
  CHECK(ps1_msg_is(&err, "The request contains an attribute key that is not valid (key=goog). Attribute keys must "
                         "be non-empty and must not begin with 'goog' (case-insensitive)."));
  static char big_value[1026];
  memset(big_value, 'v', 1025U);
  femu_ps_attr_t single[2] = {{ps1_s("b"), ps1_s(big_value)}, {ps1_s("a"), ps1_s(big_value)}};
  m.attrs = single;
  CHECK(!femu_ps_message_validate(&m, false, FEMU_PS_USER_PUBLISH, &err));
  CHECK(ps1_msg_is(&err, "The attribute \"a\" in the request has a value that is too large. The size is 1025 bytes, "
                         "but the maximum allowed is 1024. Refer to https://cloud.google.com/pubsub/quotas for more "
                         "information."));
  femu_ps_error_reset(&err);
  uint8_t *goo_key = ps1_exact("goo", 3U);
  femu_ps_attr_t one = {ps1_b(goo_key, 3U), ps1_s("v")};
  m.attrs = &one;
  m.attr_count = 1U;
  CHECK(goo_key != NULL && femu_ps_message_validate(&m, false, FEMU_PS_USER_PUBLISH, &err));
  free(goo_key);

  /* Labels: a one-character key is valid. */
  CHECK(femu_ps_label_validate(ps1_s("a"), ps1_s(""), &err));

  /* Filters: inputs that end exactly where a lookahead would read past them. */
  femu_ps_filter_t *f = malloc(sizeof(*f));
  CHECK(f != NULL);
  static const char *const tails[] = {"attributes:abc", "attributes.a = \"\\", "attributes.a = \"x", "attributes.a !"};
  for (size_t i = 0U; f != NULL && i < sizeof(tails) / sizeof(tails[0]); i++) {
    size_t n = strlen(tails[i]);
    uint8_t *src = ps1_exact(tails[i], n);
    CHECK(src != NULL);
    bool ok = femu_ps_filter_parse(f, src, n, &err);
    CHECK(ok == (i == 0U));
    if (i == 1U) CHECK(ps1_msg_is(&err, "dangling escape in filter string"));
    if (i == 3U) CHECK(ps1_msg_is(&err, "'!' must be part of '!='"));
    free(src);
    femu_ps_error_reset(&err);
  }
  if (f != NULL) {
    /* `!=` as the last two bytes is recognised as the operator. */
    CHECK(!femu_ps_filter_parse(f, (const uint8_t *)"attributes.a !=", 15U, &err));
    CHECK(err.message != NULL && strstr(err.message, "'!' must be part") == NULL);
    femu_ps_error_reset(&err);
    /* A keyword differs from a same-length word in its last letter. */
    CHECK(!femu_ps_filter_parse(f, (const uint8_t *)"attributes:a ANY attributes:b", 29U, &err));
    femu_ps_error_reset(&err);
    CHECK(!femu_ps_filter_parse(f, (const uint8_t *)"attributes:a OX attributes:b", 28U, &err));
    femu_ps_error_reset(&err);
    CHECK(!femu_ps_filter_parse(f, (const uint8_t *)"NOX attributes:a", 16U, &err));
    femu_ps_error_reset(&err);
    /* Characters next to the Unicode White_Space ranges are not blank, so the filter is not always-true. */
    static const char *const near_blank[] = {"\x08", "\x0e", "\xe1\xbf\xbf"};
    for (size_t i = 0U; i < 3U; i++) {
      CHECK(!femu_ps_filter_parse(f, (const uint8_t *)near_blank[i], strlen(near_blank[i]), &err));
      femu_ps_error_reset(&err);
    }
    static const char *const blank[] = {"\x09", "\x0d", "\xe2\x80\x80", "\xe2\x80\x8a"};
    for (size_t i = 0U; i < 4U; i++) {
      CHECK(femu_ps_filter_parse(f, (const uint8_t *)blank[i], strlen(blank[i]), &err) && f->node_count == 0U);
    }
    free(f);
  }
  femu_ps_error_reset(&err);
}
