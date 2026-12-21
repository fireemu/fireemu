/* Inputs at the scale of MiB read in time linear in their size: a TOML document, CEL rules, a Pub/Sub REST query
   and a push endpoint's reply that arrives a few bytes at a time. Proofs of the readers say nothing about running
   time, so these time a size and four times that size and refuse a ratio near the quadratic 16. Each time is the
   fastest of several runs of the thread's CPU time, the two sizes taking turns, so a busy machine (the suites run side
   by side) slows both sides alike. test/test_main.c includes this file after test_ps_7.inc (for ps7_service and ps7_call); each suite here is listed in FEMU_TEST_SUITES_LINEAR_INPUTS and in
   test/suites/127-linear-inputs.suite. */

#include "femu_ps_push.h"
#include "femu_ps_backoff_table.h"

#define FEMU_TEST_SUITES_LINEAR_INPUTS(X) \
  X(test_linear_toml_document)            \
  X(test_linear_cel_source)               \
  X(test_linear_ps_rest_query)            \
  X(test_linear_ps_push_reply)           \
  X(test_linear_ps_push_backoffs)

typedef struct {
  char *ptr;
  size_t len, cap;
} lin_text_t;

static void lin_put(lin_text_t *t, const char *s) {
  size_t n = strlen(s);
  if (t->len + n + 1U > t->cap) {
    size_t cap = t->cap == 0U ? 4096U : t->cap;
    while (cap < t->len + n + 1U) cap *= 2U;
    char *grown = (char *)realloc(t->ptr, cap);
    CHECK(grown != NULL);
    t->ptr = grown;
    t->cap = cap;
  }
  memcpy(t->ptr + t->len, s, n + 1U);
  t->len += n;
}

static double lin_now(void) {
  struct timespec ts;
  CHECK(clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts) == 0);
  return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

/* Linear: four times the input takes at most eight times as long (quadratic takes sixteen). The millisecond lets
 * times too short to measure pass. */
static void lin_check_linear(const char *what, double (*run)(size_t), size_t size) {
  double small = 1e30, big = 1e30;
  for (int i = 0; i < 7; i++) {
    double t = run(size);
    if (t < small) small = t;
    t = run(4U * size);
    if (t < big) big = t;
  }
  if (!(big <= 8.0 * small + 0.001)) {
    fprintf(stderr, "linear inputs: %s took %.4f s for %zu bytes and %.4f s for %zu\n", what, small, size, big, 4U * size);
  }
  CHECK(big <= 8.0 * small + 0.001);
}

/* --- TOML --- */

static const char *lin_toml_shape;

static double lin_toml_run(size_t size) {
  lin_text_t doc = {0};
  char line[96];
  for (size_t i = 0U; doc.len < size; i++) {
    if (strcmp(lin_toml_shape, "keys") == 0) snprintf(line, sizeof(line), "k%zu = %zu\n", i, i);
    else if (strcmp(lin_toml_shape, "tables") == 0) snprintf(line, sizeof(line), "[t%zu]\nx = 1\n", i);
    else if (strcmp(lin_toml_shape, "dotted") == 0) snprintf(line, sizeof(line), "a.b%zu = 1\n", i);
    else if (strcmp(lin_toml_shape, "rows") == 0) snprintf(line, sizeof(line), "[[a]]\nx = %zu\n", i);
    else snprintf(line, sizeof(line), "s%zu = \"ab\\u0041\\n\" # c\n", i);
    lin_put(&doc, line);
  }
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 1U << 20));
  femu_toml_result_t result;
  double start = lin_now();
  femu_toml_status_t status = femu_toml_parse(femu_slice_from_bytes((const uint8_t *)doc.ptr, doc.len), &arena, &result);
  double took = lin_now() - start;
  CHECK(status == FEMU_TOML_OK);
  femu_arena_destroy(&arena);
  free(doc.ptr);
  return took;
}

static FEMU_TEST_NOINLINE void test_linear_toml_document(void) {
  /* Each key was once looked up among all its table's earlier keys: 1 MiB of keys took 7 s. */
  const char *shapes[] = {"keys", "tables", "dotted", "rows", "strings"};
  for (size_t i = 0U; i < sizeof(shapes) / sizeof(shapes[0]); i++) {
    lin_toml_shape = shapes[i];
    lin_check_linear(shapes[i], lin_toml_run, 512U * 1024U);
  }
}

/* --- CEL --- */

static const char *lin_cel_shape;

static double lin_cel_run(size_t size) {
  lin_text_t src = {0};
  lin_put(&src, "rules_version = '2';\nservice cloud.firestore {\n  match /databases/{database}/documents {\n"
                "    match /p/{id} {\n      allow get: if true;\n");
  char line[128];
  for (size_t i = 0U; src.len + 64U < size; i++) {
    if (strcmp(lin_cel_shape, "functions") == 0) snprintf(line, sizeof(line), "function f%zu(){return f%zu();}\n", i, i + 1U);
    else if (strcmp(lin_cel_shape, "strings") == 0) snprintf(line, sizeof(line), "allow get:if'a'<'b';\n");
    else if (strcmp(lin_cel_shape, "matches") == 0) snprintf(line, sizeof(line), "match /c%zu/{d}{allow read:if d=='x';}\n", i);
    else snprintf(line, sizeof(line), "allow list: if request.auth != null && resource.data.x == 'y%zu';\n", i);
    lin_put(&src, line);
  }
  lin_put(&src, "    }\n  }\n}\n");
  CHECK(src.len < FEMU_CEL_MAX_SOURCE_BYTES);
  femu_cel_ruleset_t *rules = NULL;
  uint32_t line_no = 0U, col = 0U;
  double start = lin_now();
  femu_cel_err_t err = femu_cel_compile(femu_slice_from_bytes((const uint8_t *)src.ptr, src.len), &rules, &line_no, &col);
  double took = lin_now() - start;
  CHECK(err == FEMU_CEL_OK);
  femu_cel_destroy(rules);
  free(src.ptr);
  return took;
}

static FEMU_TEST_NOINLINE void test_linear_cel_source(void) {
  /* Rules are below 256 KiB. Functions were once found by walking all functions and the call graph was a square
   * matrix; string constants were deduplicated by walking all constants; each string literal's decoding buffer was
   * sized by the rest of the source (visible as time under ASan, whose allocator touches what it hands out). */
  const char *shapes[] = {"functions", "strings", "matches", "conditions"};
  for (size_t i = 0U; i < sizeof(shapes) / sizeof(shapes[0]); i++) {
    lin_cel_shape = shapes[i];
    lin_check_linear(shapes[i], lin_cel_run, 64U * 1024U - 1024U);
  }
}

/* --- Pub/Sub REST query --- */

static double lin_rest_run(size_t size) {
  lin_text_t target = {0};
  lin_put(&target, "/v1/projects/demo-app/topics?");
  while (target.len < size) lin_put(&target, "pageSize=%31&x=%41b+c&");
  lin_put(&target, "pageToken=");
  femu_ps_service_t svc;
  ps7_service(&svc, true, NULL);
  femu_ps_rest_reply_t reply;
  femu_ps_rest_reply_init(&reply);
  double start = lin_now();
  ps7_call(&svc, "GET", femu_slice_from_bytes((const uint8_t *)target.ptr, target.len), NULL, 0U,
           femu_slice_from_cstr(""), &reply);
  double took = lin_now() - start;
  CHECK(reply.status == 200U);
  femu_ps_rest_reply_free(&reply);
  femu_ps_service_destroy(&svc);
  free(target.ptr);
  return took;
}

static double lin_query_decode_run(size_t size) {
  lin_text_t raw = {0};
  while (raw.len < size) lin_put(&raw, "%41b+c");
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 1U << 16));
  femu_slice_t out;
  double start = lin_now();
  bool ok = femu_ps_decode_query(&arena, femu_slice_from_bytes((const uint8_t *)raw.ptr, raw.len), &out);
  double took = lin_now() - start;
  CHECK(ok && out.len == raw.len / 6U * 4U);
  femu_arena_destroy(&arena);
  free(raw.ptr);
  return took;
}

static FEMU_TEST_NOINLINE void test_linear_ps_rest_query(void) {
  lin_check_linear("REST query", lin_rest_run, 1024U * 1024U);
  lin_check_linear("query decoding", lin_query_decode_run, 1024U * 1024U);
}

/* --- Pub/Sub push reply --- */

static const char *lin_push_shape;

/* The pusher's pattern: after each arrival of 16 bytes, the reply read on from where it was. */
static double lin_push_run(size_t size) {
  lin_text_t reply = {0};
  if (strcmp(lin_push_shape, "headers") == 0) {
    lin_put(&reply, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n");
    while (reply.len < size) lin_put(&reply, "X-A: b\r\n");
    lin_put(&reply, "\r\n");
  } else {
    lin_put(&reply, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n");
    while (reply.len < size) lin_put(&reply, "1\r\na\r\n");
    lin_put(&reply, "0\r\n\r\n");
  }
  femu_ps_push_cursor_t cursor = {0};
  uint16_t status = 0U;
  const char *why = NULL;
  femu_ps_push_response_t r = FEMU_PS_PUSH_RESPONSE_MORE;
  double start = lin_now();
  for (size_t got = 16U; r == FEMU_PS_PUSH_RESPONSE_MORE; got += 16U) {
    size_t len = got < reply.len ? got : reply.len;
    r = femu_ps_push_response_resume(&cursor, (const uint8_t *)reply.ptr, len, false, &status, &why);
    if (len == reply.len) break;
  }
  double took = lin_now() - start;
  CHECK(r == FEMU_PS_PUSH_RESPONSE_DONE && status == 200U);
  free(reply.ptr);
  return took;
}

static FEMU_TEST_NOINLINE void test_linear_ps_push_reply(void) {
  /* The whole reply was once read again after each arrival. The pusher refuses replies over 256 KiB. */
  lin_push_shape = "headers";
  lin_check_linear("push reply headers", lin_push_run, FEMU_PS_PUSH_MAX_RESPONSE_BYTES / 4U - 64U);
  lin_push_shape = "chunked";
  lin_check_linear("push reply chunks", lin_push_run, FEMU_PS_PUSH_MAX_RESPONSE_BYTES / 4U - 64U);
}

/* --- Pub/Sub push backoffs --- */

/* The pusher's scan: every push subscription's backoff looked up once, with as many subscriptions failing. The table
 * is built in name order, as the registry lists subscriptions, so building it costs no moves. */
static double lin_backoff_run(size_t count) {
  femu_ps_backoff_table_t table = {0};
  char name[64];
  for (size_t i = 0U; i < count; i++) {
    snprintf(name, sizeof(name), "projects/p/subscriptions/s%09zu", i);
    size_t at = 0U;
    CHECK(!femu_ps_backoff_find(&table, femu_slice_from_cstr(name), &at) && at == table.count);
    CHECK(femu_ps_backoff_insert(&table, at, femu_slice_from_cstr(name), i) != NULL);
  }
  size_t found = 0U;
  double start = lin_now();
  for (size_t i = 0U; i < count; i++) {
    snprintf(name, sizeof(name), "projects/p/subscriptions/s%09zu", i);
    size_t at = 0U;
    if (femu_ps_backoff_find(&table, femu_slice_from_cstr(name), &at) && table.items[at].generation == i) found++;
  }
  double took = lin_now() - start;
  CHECK(found == count);
  femu_ps_backoff_table_free(&table);
  return took;
}

static FEMU_TEST_NOINLINE void test_linear_ps_push_backoffs(void) {
  /* Each lookup once walked every backoff. Binary search makes a scan n log n, which passes the ratio. */
  lin_check_linear("push backoff lookups", lin_backoff_run, 4096U);
}
