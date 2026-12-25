/* The strict Auth body bound covers Auth's routes only. Auth answers before Firestore REST on the shared port, and a
   bound applied before any route matched turned every Firestore write over 256 KiB into Auth's 413 (main 491da13).
   The bound is 16 MiB, so that the 1000 users the Admin SDK sends in one importUsers fit. Suites: FEMU_TEST_SUITES_AUTH_BODY_SCOPE and
   test/suites/66-auth-body-scope.suite. */

#define FEMU_TEST_SUITES_AUTH_BODY_SCOPE(X) X(test_auth_body_scope_firestore_write)

/* A body of `len` bytes: `{"fields":{"s":{"stringValue":"aaa..."}}}`, or the same shape for an Auth route. */
static const char *abs_body(sac_env_t *e, const char *head, const char *tail, size_t len) {
  size_t h = strlen(head), t = strlen(tail);
  char *body = (char *)femu_arena_alloc(&e->arena, len + 1U);
  CHECK(body != NULL && len > h + t);
  memcpy(body, head, h);
  memset(body + h, 'a', len - h - t);
  memcpy(body + len - t, tail, t);
  body[len] = '\0';
  return body;
}

static FEMU_TEST_NOINLINE void test_auth_body_scope_firestore_write(void) {
  static const char kOver[] = "{\"error\":{\"code\":413,\"message\":\"PAYLOAD_TOO_LARGE\"}}";
  const size_t big = 256U * 1024U + 1U;
  for (int profile = 0; profile < 2; profile++) {
    sac_env_t e;
    sat_open(&e, profile == 0 ? SAC_EXACT : SAC_STRICT);
    /* Firestore: a document field of 256 KiB is written (owner, so Rules do not decide). */
    const char *doc = abs_body(&e, "{\"fields\":{\"s\":{\"stringValue\":\"", "\"}}}", big);
    uint16_t st = sac_owner(&e, "PATCH", "/v1/projects/p1/databases/(default)/documents/big/one", "", doc);
    CHECK(st == 200U);
    CHECK(!sac_body_is(&e, kOver));
    CHECK(sac_owner(&e, "GET", "/v1/projects/p1/databases/(default)/documents/big/one", "", "") == 200U);
    CHECK(e.c.body.len > 256U * 1024U);
    /* `:commit` takes the same body. */
    const char *commit = abs_body(&e, "{\"writes\":[{\"update\":{\"name\":\"projects/p1/databases/(default)/documents/big/two\","
                                      "\"fields\":{\"s\":{\"stringValue\":\"",
                                  "\"}}}}]}", big);
    CHECK(sac_owner(&e, "POST", "/v1/projects/p1/databases/(default)/documents:commit", "", commit) == 200U);
    /* Auth's routes keep the bound, under each of its hosts and without one. */
    static const char *const kAuth[] = {"/identitytoolkit.googleapis.com/v1/projects/p1/accounts:batchCreate",
                                        "/www.googleapis.com/identitytoolkit/v3/relyingparty/signupNewUser",
                                        "/securetoken.googleapis.com/v1/token",
                                        "/emulator/v1/projects/p1/accounts",
                                        "/v1/projects/p1/accounts:batchCreate"};
    const char *over = abs_body(&e, "{\"users\":[{\"localId\":\"", "\"}]}", FEMU_AUTH_MAX_BODY_BYTES + 1U);
    for (size_t i = 0U; i < sizeof(kAuth) / sizeof(kAuth[0]); i++) {
      CHECK(sac_owner_post(&e, kAuth[i], over) == 413U && sac_body_is(&e, kOver));
    }
    /* A Firestore body of that size is not given Auth's answer. */
    (void)sac_owner(&e, "POST", "/v1/projects/p1/databases/(default)/documents:commit", "", over);
    CHECK(!sac_body_is(&e, kOver));
    sac_close(&e);
  }
}
