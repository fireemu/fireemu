/* Auth inputs read in time linear in their size. Proofs say nothing about running time, so these time a size and four
   times that size and refuse a ratio near the quadratic 16. Each time is the fastest of several runs of the thread's
   CPU time, the two sizes taking turns, so a busy machine slows both sides alike. test/test_main.c includes this file
   after test_mut_auth.inc (for mauth_t); each suite here is listed in FEMU_TEST_SUITES_AUTH_LINEAR and in
   test/suites/131-auth-linear-inputs.suite. */

#define FEMU_TEST_SUITES_AUTH_LINEAR(X) X(test_auth_linear_lookup_accounts)

static double alin_now(void) {
  struct timespec ts;
  CHECK(clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts) == 0);
  return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

/* Linear: four times the input takes at most eight times as long (quadratic takes sixteen). */
static void alin_check_linear(const char *what, double (*run)(size_t), size_t size) {
  double small = 1e30, big = 1e30;
  for (int i = 0; i < 5; i++) {
    double t = run(size);
    if (t < small) small = t;
    t = run(4U * size);
    if (t < big) big = t;
  }
  if (!(big <= 8.0 * small + 0.001)) {
    fprintf(stderr, "auth linear inputs: %s took %.4f s for %zu and %.4f s for %zu\n", what, small, size, big, 4U * size);
  }
  CHECK(big <= 8.0 * small + 0.001);
}

/* --- Admin accounts:lookup naming many accounts ---
 * Every account found is checked against those already reported, so that one named twice is reported once. The
 * check once walked the list of reported accounts for each one found. */

#define ALIN_LOOKUP_ACCOUNTS 10000U

static char *alin_lookup_body;

static void alin_seed_accounts(mauth_t *m, size_t count) {
  size_t cap = 64U + 32U * 1000U;
  char *body = (char *)malloc(cap);
  CHECK(body != NULL);
  for (size_t at = 0U; at < count; at += 1000U) {
    size_t len = (size_t)snprintf(body, cap, "{\"users\":[");
    for (size_t i = at; i < at + 1000U && i < count; i++) {
      len += (size_t)snprintf(body + len, cap - len, "%s{\"localId\":\"u%07zu\"}", i == at ? "" : ",", i);
    }
    (void)snprintf(body + len, cap - len, "]}");
    CHECK(mauth_req(m, true, "POST", "/v1/projects/p1/accounts:batchCreate", body) == 200U);
    CHECK(!mauth_has(m, "\"error\""));
  }
  free(body);
}

/* One lookup of the first `count` accounts, each named once; the CPU time of the request. */
static double alin_lookup_run(size_t count) {
  mauth_t *m = &g_mauth;
  size_t cap = 64U + 12U * count;
  char *body = (char *)malloc(cap);
  CHECK(body != NULL);
  size_t len = (size_t)snprintf(body, cap, "{\"localId\":[");
  for (size_t i = 0U; i < count; i++) len += (size_t)snprintf(body + len, cap - len, "%s\"u%07zu\"", i == 0U ? "" : ",", i);
  (void)snprintf(body + len, cap - len, "]}");
  free(alin_lookup_body);
  alin_lookup_body = body;

  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 1024U * 1024U));
  femu_http_header_t admin_h = {femu_slice_from_cstr("Authorization"), femu_slice_from_cstr("Bearer owner")};
  femu_http1_req_t req;
  memset(&req, 0, sizeof(req));
  req.method = femu_slice_from_cstr("POST");
  req.path_raw = femu_slice_from_cstr("/v1/projects/p1/accounts:lookup");
  req.query_raw = femu_slice_from_cstr("");
  req.headers[0] = admin_h;
  req.header_count = 1U;
  req.body = femu_slice_from_cstr(body);
  const char *rsn = NULL, *ct = NULL;
  femu_http_header_t xh[12];
  size_t xhc = 0U;
  uint16_t status = 0U;
  femu_slice_t rb = femu_slice_from_bytes(NULL, 0U);
  double t0 = alin_now();
  CHECK(femu_services_dispatch_http1(&m->svc, &req, femu_slice_from_cstr("p1"), m->now, &arena, &status, &rsn, &ct, xh,
                                     &xhc, &rb));
  double t = alin_now() - t0;
  CHECK(status == 200U);
  /* Every account once: the last one named is in the answer, and no account appears twice. */
  char last[16];
  (void)snprintf(last, sizeof(last), "\"u%07zu\"", count - 1U);
  CHECK(rb.len > 0U && memmem(rb.ptr, rb.len, last, strlen(last)) != NULL);
  const uint8_t *first = (const uint8_t *)memmem(rb.ptr, rb.len, "\"u0000000\"", 10U);
  CHECK(first != NULL);
  CHECK(memmem(first + 10U, rb.len - (size_t)(first + 10U - rb.ptr), "\"u0000000\"", 10U) == NULL);
  femu_arena_destroy(&arena);
  return t;
}

static void test_auth_linear_lookup_accounts(void) {
  mauth_t *m = mauth_open();
  alin_seed_accounts(m, 4U * ALIN_LOOKUP_ACCOUNTS);
  alin_check_linear("accounts:lookup by localId", alin_lookup_run, ALIN_LOOKUP_ACCOUNTS);
  free(alin_lookup_body);
  alin_lookup_body = NULL;
  mauth_close(m);
}
