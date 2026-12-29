/* The `WebChannel` transport of Firestore's `Listen` and `Write` streams (native/services/femu_fs_webchannel.c).
   Reference: `crates/fireemu-adapter-grpc/src/webchannel.rs` with its unit tests, `tests/webchannel.rs`,
   `tests/webchannel_form_decode.rs`, `serve.rs` `channel_call`, and the production recording of
   `conformance/src/firestore-probe/webchannel-request-bytes.mjs` (R10 `writes/limits/webchannel-request-bytes/<size>`).
   test/test_main.c includes this file; each suite is listed in FEMU_TEST_SUITES_FS_WEBCHANNEL and in
   test/suites/49w-fs-webchannel.suite. */

#include "femu_fs_webchannel.h"

#define FEMU_TEST_SUITES_FS_WEBCHANNEL(X) \
  X(test_fs_webchannel_form_decode) \
  X(test_fs_webchannel_framing) \
  X(test_fs_webchannel_handshake) \
  X(test_fs_webchannel_session_identity) \
  X(test_fs_webchannel_unknown_session) \
  X(test_fs_webchannel_terminate) \
  X(test_fs_webchannel_isolation) \
  X(test_fs_webchannel_forward_and_maps) \
  X(test_fs_webchannel_backchannel) \
  X(test_fs_webchannel_session_limits) \
  X(test_fs_webchannel_idle_purge) \
  X(test_fs_webchannel_error_envelope) \
  X(test_fs_webchannel_terminal_delivery) \
  X(test_fs_webchannel_outbound_bounds) \
  X(test_fs_webchannel_batch_and_wait) \
  X(test_fs_webchannel_map_edges) \
  X(test_fs_webchannel_input_bounds) \
  X(test_fs_webchannel_sid_collision) \
  X(test_fs_webchannel_server_live) \
  X(test_fs_webchannel_pict_rows) \
  X(test_fs_webchannel_server_body_limits) \
  X(test_fs_webchannel_body_refusal_pict) \
  X(test_shared_storage_response_cap) \
  X(test_fs_http_body_refusal_pict) \
  X(test_fs_webchannel_resume_pict) \
  X(test_fs_webchannel_resume_public) \
  X(test_fs_webchannel_listen_document_public) \
  X(test_fs_webchannel_listen_appcheck) \
  X(test_fs_webchannel_listen_reset) \
  X(test_fs_webchannel_listen_read_time) \
  X(test_fs_webchannel_resume_reentrant) \
  X(test_fs_webchannel_reentrant_budget)

/* --- Fixtures --- */

/* A deterministic entropy source: `0x10, 0x11, ...` with the draw number in the last two bytes, so no two draws
 * repeat; or a failing one. */
typedef struct {
  uint16_t draw;
  bool fail;
} fswc_random_t;

static bool fswc_random(void *ctx, uint8_t *out, size_t len) {
  fswc_random_t *r = (fswc_random_t *)ctx;
  if (r->fail) return false;
  for (size_t i = 0U; i < len; i++) out[i] = (uint8_t)(0x10U + i);
  if (len >= 2U) {
    out[len - 2U] = (uint8_t)(r->draw >> 8);
    out[len - 1U] = (uint8_t)r->draw;
  }
  r->draw++;
  return true;
}

/* What the hub answered on held back channels. */
typedef struct {
  size_t count;
  void *conn[16];
  uint16_t status[16];
  char body[16][1024];
  size_t body_len[16]; /* the whole body's length (`body` keeps its first 1023 bytes) */
  bool completed;
  bool keep_alive[16];
} fswc_sent_t;

static void fswc_send(void *ctx, void *conn, uint64_t conn_gen, femu_slice_t origin, bool keep_alive,
                      const femu_wc_reply_t *reply) {
  (void)conn_gen;
  (void)origin;
  fswc_sent_t *s = (fswc_sent_t *)ctx;
  CHECK(s->count < 16U);
  size_t i = s->count++;
  s->completed = reply->action == FEMU_WC_REPLY_FULL;
  s->conn[i] = conn;
  s->status[i] = reply->status;
  s->keep_alive[i] = keep_alive;
  s->body_len[i] = reply->body.len;
  size_t n = reply->body.len < sizeof(s->body[i]) - 1U ? reply->body.len : sizeof(s->body[i]) - 1U;
  if (n > 0U) memcpy(s->body[i], reply->body.ptr, n);
  s->body[i][n] = '\0';
}

/* A stream that records each delivered map and answers `["echo",<map>]`, or fails on a map holding `"fail"`. */
typedef struct {
  size_t count;
  char maps[32][128];
  size_t closed;
  /* What the session handed to the stream at the last map: its kind, project and authorization. */
  femu_wc_kind_t kind;
  char project[64];
  char authorization[64];
  /* The refusal of a `"fail"` map: INVALID_ARGUMENT "refused by the test stream" unless set. */
  uint32_t fail_code;
  const char *fail_message;
  /* `quiet`: no echo is pushed; `last` is the session of the last map (for direct pushes). */
  bool quiet;
  femu_wc_session_t *last;
} fswc_stream_t;

static void fswc_copy_slice(char *dst, size_t cap, femu_slice_t s) {
  size_t n = s.len < cap - 1U ? s.len : cap - 1U;
  if (n > 0U) memcpy(dst, s.ptr, n);
  dst[n] = '\0';
}

static bool fswc_deliver(void *ctx, femu_wc_hub_t *hub, femu_wc_session_t *s, femu_slice_t json, uint64_t now_ms,
                         uint32_t *code, const char **message) {
  fswc_stream_t *st = (fswc_stream_t *)ctx;
  st->kind = femu_wc_session_kind(s);
  fswc_copy_slice(st->project, sizeof(st->project), femu_wc_session_project(s));
  fswc_copy_slice(st->authorization, sizeof(st->authorization), femu_wc_session_authorization(s));
  /* The stream's own state survives between maps of one session. */
  if (femu_wc_session_stream_state(s) != NULL) CHECK(femu_wc_session_stream_state(s) == (void *)st);
  femu_wc_session_set_stream_state(s, st);
  if (st->count < 32U) {
    size_t n = json.len < 127U ? json.len : 127U;
    memcpy(st->maps[st->count], json.ptr, n);
    st->maps[st->count][n] = '\0';
  }
  st->count++;
  if (json.len >= 6U && memmem(json.ptr, json.len, "\"fail\"", 6U) != NULL) {
    *code = st->fail_message != NULL ? st->fail_code : FEMU_GRPC_INVALID_ARGUMENT;
    *message = st->fail_message != NULL ? st->fail_message : "refused by the test stream";
    return false;
  }
  st->last = s;
  if (st->quiet) return true;
  char payload[192];
  int n = snprintf(payload, sizeof(payload), "[\"echo\",%.*s]", (int)json.len, (const char *)json.ptr);
  CHECK(n > 0 && (size_t)n < sizeof(payload));
  (void)femu_wc_session_push(hub, s, femu_slice_from_bytes((const uint8_t *)payload, (size_t)n), now_ms);
  return true;
}

static void fswc_closed(void *ctx, femu_wc_session_t *s) {
  (void)s;
  ((fswc_stream_t *)ctx)->closed++;
}

typedef struct {
  femu_wc_hub_t *hub;
  fswc_random_t random;
  fswc_sent_t sent;
  fswc_stream_t stream;
  femu_wc_stream_ops_t ops;
  femu_arena_t arena;
  femu_wc_reply_t reply;
  uint64_t now;
} fswc_t;

static void fswc_open(fswc_t *t, bool strict, bool with_stream) {
  memset(t, 0, sizeof(*t));
  t->ops.deliver = fswc_deliver;
  t->ops.closed = fswc_closed;
  t->ops.ctx = &t->stream;
  t->hub = femu_wc_hub_create(strict, fswc_send, &t->sent, fswc_random, &t->random, with_stream ? &t->ops : NULL);
  CHECK(t->hub != NULL);
  CHECK(femu_arena_init(&t->arena, 4096U));
  t->now = 1000U;
}

static void fswc_close(fswc_t *t) {
  femu_wc_hub_destroy(t->hub);
  femu_arena_destroy(&t->arena);
}

/* Sends one request; the reply is in `t->reply` (and its body NUL-terminated in `t->arena`). */
static void fswc_req(fswc_t *t, femu_wc_kind_t kind, const char *method, const char *query, const char *body,
                     const char *origin, void *conn) {
  femu_wc_request_t r;
  memset(&r, 0, sizeof(r));
  r.kind = kind;
  r.method = femu_slice_from_cstr(method);
  r.query = femu_slice_from_cstr(query);
  r.body = femu_slice_from_cstr(body != NULL ? body : "");
  r.origin = femu_slice_from_cstr(origin != NULL ? origin : "");
  femu_wc_handle(t->hub, &r, t->now, conn, 7U, true, &t->arena, &t->reply);
}

static bool fswc_body_is(const fswc_t *t, const char *expected) {
  return femu_slice_eq(t->reply.body, femu_slice_from_cstr(expected));
}

static bool fswc_body_has(const fswc_t *t, const char *needle) {
  return t->reply.body.len > 0U && memmem(t->reply.body.ptr, t->reply.body.len, needle, strlen(needle)) != NULL;
}

#define FSWC_DB "database=projects%2Fdemo-wc%2Fdatabases%2F(default)&VER=8"

/* Opens a session of `kind` and copies its SID into `sid` (33 bytes). */
static void fswc_handshake(fswc_t *t, femu_wc_kind_t kind, const char *body, const char *origin, char *sid) {
  fswc_req(t, kind, "POST", FSWC_DB "&RID=1&CVER=22", body, origin, NULL);
  CHECK(t->reply.action == FEMU_WC_REPLY_FULL && t->reply.status == 200U);
  CHECK(t->reply.session_id.len > 0U && t->reply.session_id.len < 33U);
  memcpy(sid, t->reply.session_id.ptr, t->reply.session_id.len);
  sid[t->reply.session_id.len] = '\0';
}

static void fswc_forward(fswc_t *t, femu_wc_kind_t kind, const char *sid, const char *aid, const char *body,
                         const char *origin) {
  char q[512];
  snprintf(q, sizeof(q), "%s" "&RID=2&SID=%s%s%s", FSWC_DB, sid, aid != NULL ? "&AID=" : "", aid != NULL ? aid : "");
  fswc_req(t, kind, "POST", q, body, origin, NULL);
}

static void fswc_back(fswc_t *t, femu_wc_kind_t kind, const char *sid, const char *rest, void *conn) {
  char q[512];
  snprintf(q, sizeof(q), "%s" "&RID=rpc&SID=%s&TYPE=xmlhttp%s", FSWC_DB, sid, rest);
  fswc_req(t, kind, "GET", q, NULL, NULL, conn);
}

/* --- The codec (`webchannel_form_decode.rs`, `webchannel.rs` 1515-1555) --- */

static bool fswc_get_is(const char *form, const char *key, const char *expected) {
  femu_arena_t a;
  CHECK(femu_arena_init(&a, 256U));
  femu_slice_t v;
  bool found = femu_wc_form_get(femu_slice_from_cstr(form), key, &a, &v);
  bool ok = expected == NULL ? !found : (found && femu_slice_eq(v, femu_slice_from_cstr(expected)));
  femu_arena_destroy(&a);
  return ok;
}

static FEMU_TEST_NOINLINE void test_fs_webchannel_form_decode(void) {
  /* a_signed_escape_stays_literal_in_a_webchannel_form */
  CHECK(fswc_get_is("v=%+f", "v", "% f"));
  CHECK(fswc_get_is("v=%+0A", "v", "% 0A"));
  CHECK(fswc_get_is("v=%zz", "v", "%zz"));
  CHECK(fswc_get_is("v=%", "v", "%"));
  CHECK(fswc_get_is("v=%4", "v", "%4"));
  CHECK(fswc_get_is("v=%FF", "v", "\xEF\xBF\xBD"));
  CHECK(fswc_get_is("v=a%2Bb+c", "v", "a+b c"));
  /* a_channel_query_with_a_signed_escape_keeps_it_literal */
  static const char kQuery[] = "VER=8&database=projects%2Fdemo-app&token=ab%+fcd&k%+1=v";
  CHECK(fswc_get_is(kQuery, "VER", "8"));
  CHECK(fswc_get_is(kQuery, "database", "projects/demo-app"));
  CHECK(fswc_get_is(kQuery, "token", "ab% fcd"));
  CHECK(fswc_get_is(kQuery, "k% 1", "v"));
  /* parse_form: empty pairs skipped, a pair without `=` has the empty value, the last duplicate wins, keys decoded. */
  CHECK(fswc_get_is("&&a=1&&", "a", "1"));
  CHECK(fswc_get_is("flag", "flag", ""));
  CHECK(fswc_get_is("a=1&a=2", "a", "2"));
  CHECK(fswc_get_is("a=1&%61=3", "a", "3"));
  CHECK(fswc_get_is("a=1&b=2", "c", NULL));
  CHECK(fswc_get_is("", "a", NULL));
  CHECK(fswc_get_is("a=x=y", "a", "x=y"));
  CHECK(fswc_get_is("=v", "", "v"));
  /* NUL and control characters are data, never terminators. */
  {
    femu_arena_t a;
    CHECK(femu_arena_init(&a, 64U));
    femu_slice_t v;
    CHECK(femu_wc_form_get(femu_slice_from_cstr("a=%00b%0A"), "a", &a, &v));
    CHECK(v.len == 3U && v.ptr[0] == 0U && v.ptr[1] == 'b' && v.ptr[2] == '\n');
    static const uint8_t kRawNul[] = {'a', '=', 0U, 'x', '&', 'b', '=', '1'};
    CHECK(femu_wc_form_get(femu_slice_from_bytes(kRawNul, sizeof(kRawNul)), "a", &a, &v));
    CHECK(v.len == 2U && v.ptr[0] == 0U && v.ptr[1] == 'x');
    CHECK(femu_wc_form_get(femu_slice_from_bytes(kRawNul, sizeof(kRawNul)), "b", &a, &v) && v.len == 1U);
    femu_arena_destroy(&a);
  }
  /* The exact channel paths only. */
  bool listen = false;
  CHECK(femu_wc_channel_path(femu_slice_from_cstr("/google.firestore.v1.Firestore/Listen/channel"), &listen) && listen);
  CHECK(femu_wc_channel_path(femu_slice_from_cstr("/google.firestore.v1.Firestore/Write/channel"), &listen) && !listen);
  CHECK(!femu_wc_channel_path(femu_slice_from_cstr("/google.firestore.v1.Firestore/Write/channel/"), &listen));
  CHECK(!femu_wc_channel_path(femu_slice_from_cstr("/google.firestore.v1.Firestore/Commit/channel"), &listen));
  CHECK(!femu_wc_channel_path(femu_slice_from_cstr("/google.firestore.v1.Firestore/Listen/channe"), &listen));
}

static FEMU_TEST_NOINLINE void test_fs_webchannel_framing(void) {
  /* utf8_counting_matches_utf16_for_each_scalar_width */
  CHECK(femu_wc_utf16_units((const uint8_t *)"abc", 3U) == 3U);
  CHECK(femu_wc_utf16_units((const uint8_t *)"\xC3\xA9", 2U) == 1U);
  CHECK(femu_wc_utf16_units((const uint8_t *)"\xE3\x81\x82", 3U) == 1U);
  CHECK(femu_wc_utf16_units((const uint8_t *)"\xF0\x9F\x98\x80", 4U) == 2U);
  CHECK(femu_wc_utf16_units((const uint8_t *)"a\xF0\x9F\x98\x80\xC3\xA9", 7U) == 4U);
  CHECK(femu_wc_utf16_units(NULL, 0U) == 0U);
  /* U+FFFD (lead byte 0xEF, the last three-byte lead) is one unit; U+10000 (lead 0xF0) is two. */
  CHECK(femu_wc_utf16_units((const uint8_t *)"\xEF\xBF\xBD", 3U) == 1U);
  CHECK(femu_wc_utf16_units((const uint8_t *)"\xF0\x90\x80\x80", 4U) == 2U);
  CHECK(femu_wc_decimal_digits(0U) == 1U && femu_wc_decimal_digits(9U) == 1U && femu_wc_decimal_digits(10U) == 2U);
  CHECK(femu_wc_decimal_digits(99U) == 2U && femu_wc_decimal_digits(100U) == 3U);
  CHECK(femu_wc_decimal_digits(UINT64_MAX) == 20U);
  uint64_t v = 0U;
  CHECK(femu_wc_parse_u64(femu_slice_from_cstr("0"), &v) && v == 0U);
  CHECK(femu_wc_parse_u64(femu_slice_from_cstr("+5"), &v) && v == 5U);
  CHECK(femu_wc_parse_u64(femu_slice_from_cstr("007"), &v) && v == 7U);
  CHECK(femu_wc_parse_u64(femu_slice_from_cstr("18446744073709551615"), &v) && v == UINT64_MAX);
  CHECK(!femu_wc_parse_u64(femu_slice_from_cstr("18446744073709551616"), &v));
  CHECK(!femu_wc_parse_u64(femu_slice_from_cstr(""), &v));
  CHECK(!femu_wc_parse_u64(femu_slice_from_cstr("+"), &v));
  CHECK(!femu_wc_parse_u64(femu_slice_from_cstr("-1"), &v));
  CHECK(!femu_wc_parse_u64(femu_slice_from_cstr(" 1"), &v));
  CHECK(!femu_wc_parse_u64(femu_slice_from_cstr("1a"), &v));
  CHECK(!femu_wc_parse_u64(femu_slice_from_cstr("++1"), &v));
  /* The characters next to the digits are not digits. */
  CHECK(!femu_wc_parse_u64(femu_slice_from_cstr("/"), &v) && !femu_wc_parse_u64(femu_slice_from_cstr(":"), &v));
  CHECK(!femu_wc_parse_u64(femu_slice_from_cstr("1/"), &v) && !femu_wc_parse_u64(femu_slice_from_cstr("1:"), &v));
  CHECK(femu_wc_parse_u64(femu_slice_from_cstr("09"), &v) && v == 9U);
  femu_arena_t a;
  CHECK(femu_arena_init(&a, 64U));
  femu_slice_t f;
  CHECK(femu_wc_frame(femu_slice_from_cstr("[0,1,0]"), &a, &f) && femu_slice_eq(f, femu_slice_from_cstr("7\n[0,1,0]")));
  CHECK(femu_wc_frame(femu_slice_from_cstr("\"\xF0\x9F\x98\x80\""), &a, &f) &&
        femu_slice_eq(f, femu_slice_from_cstr("4\n\"\xF0\x9F\x98\x80\"")));
  CHECK(femu_wc_frame(femu_slice_from_cstr(""), &a, &f) && femu_slice_eq(f, femu_slice_from_cstr("0\n")));
  femu_arena_destroy(&a);
  CHECK(strlen(femu_wc_strict_unknown_session_body) == 400U);
  CHECK(strncmp(femu_wc_strict_unknown_session_body, "<!DOCTYPE html>", 15U) == 0);
  CHECK(strcmp(femu_wc_emulator_unknown_session_body, "Error: Unknown SID") == 0);
}

/* --- The handshake (`webchannel.rs` 1948-2061, `tests/webchannel.rs` 2459) --- */

static FEMU_TEST_NOINLINE void test_fs_webchannel_handshake(void) {
  static const char kOpen[] = "count=1&ofs=0&req0___data__=%7B%22database%22%3A%22projects%2Fdemo-wc%22%7D";
  for (int strict = 0; strict < 2; strict++) {
    for (int kind = 0; kind < 2; kind++) {
      fswc_t t;
      fswc_open(&t, strict != 0, true);
      fswc_req(&t, (femu_wc_kind_t)kind, "POST", FSWC_DB "&RID=1&CVER=22&X-HTTP-Session-Id=gsessionid", kOpen, NULL,
               NULL);
      CHECK(t.reply.action == FEMU_WC_REPLY_FULL && t.reply.status == 200U);
      CHECK(strcmp(t.reply.content_type, "text/plain; charset=utf-8") == 0);
      /* strict Listen: 22 base64url characters of 128 bits; otherwise 32 hexadecimal digits. */
      bool b64 = strict != 0 && kind == FEMU_WC_LISTEN;
      char expected_sid[40];
      if (b64) {
        uint8_t raw[16];
        for (size_t i = 0U; i < 14U; i++) raw[i] = (uint8_t)(0x10U + i);
        raw[14] = 0U;
        raw[15] = 0U;
        femu_slice_t enc;
        CHECK(femu_base64url_encode(femu_slice_from_bytes(raw, 16U), &t.arena, &enc) == FEMU_CRYPTO_OK);
        CHECK(enc.len == 22U);
        memcpy(expected_sid, enc.ptr, 22U);
        expected_sid[22] = '\0';
      } else {
        strcpy(expected_sid, "101112131415161718191a1b1c1d0000");
      }
      CHECK(femu_slice_eq(t.reply.session_id, femu_slice_from_cstr(expected_sid)));
      char frame[128], inner[96];
      snprintf(inner, sizeof(inner), "[[0,[\"c\",\"%s\",\"\",8,%d,30000]]]", expected_sid, b64 ? 15 : 12);
      snprintf(frame, sizeof(frame), "%zu\n%s", strlen(inner), inner);
      CHECK(fswc_body_is(&t, frame));
      /* The first message rides along with the handshake. */
      CHECK(t.stream.count == 1U && strcmp(t.stream.maps[0], "{\"database\":\"projects/demo-wc\"}") == 0);
      CHECK(femu_wc_session_count(t.hub) == 1U);
      fswc_close(&t);
      CHECK(t.stream.closed == 1U);
    }
  }
  /* a_failed_entropy_draw_refuses_the_session_instead_of_weakening_it */
  {
    fswc_t t;
    fswc_open(&t, true, true);
    t.random.fail = true;
    fswc_req(&t, FEMU_WC_WRITE, "POST", FSWC_DB "&RID=1", kOpen, NULL, NULL);
    CHECK(t.reply.status == 500U && t.reply.session_id.len == 0U);
    CHECK(femu_wc_session_count(t.hub) == 0U && t.stream.count == 0U);
    fswc_close(&t);
  }
  /* A malformed first map: the session is removed and the error chunk answered (HTTP 400, JSON). */
  {
    fswc_t t;
    fswc_open(&t, true, true);
    fswc_req(&t, FEMU_WC_WRITE, "POST", FSWC_DB "&RID=1", "count=1&ofs=0&req0___data__=not-json", NULL, NULL);
    CHECK(t.reply.status == 400U && strcmp(t.reply.content_type, "application/json; charset=utf-8") == 0);
    CHECK(fswc_body_has(&t, "\"status\":\"INVALID_ARGUMENT\"") && fswc_body_has(&t, "invalid message JSON: expected ident at line 1 column 2"));
    CHECK(femu_wc_session_count(t.hub) == 0U && t.stream.closed == 1U);
    fswc_close(&t);
  }
  /* Without a stream implementation the stream ends at its first map with UNIMPLEMENTED, delivered as array 1; the
   * session itself opened. */
  {
    fswc_t t;
    fswc_open(&t, true, false);
    char sid[40];
    fswc_handshake(&t, FEMU_WC_WRITE, kOpen, NULL, sid);
    fswc_back(&t, FEMU_WC_WRITE, sid, "&AID=0&CI=1", (void *)&t);
    CHECK(t.reply.action == FEMU_WC_REPLY_FULL && t.reply.status == 200U);
    CHECK(fswc_body_has(&t, "[[1,[{\"error\":{\"code\":501,") && fswc_body_has(&t, "\"status\":\"UNIMPLEMENTED\""));
    fswc_close(&t);
  }
  /* An over-long `Origin` or `Authorization` cannot be bound to a session. */
  {
    fswc_t t;
    fswc_open(&t, true, true);
    char origin[300];
    memset(origin, 'a', sizeof(origin));
    memcpy(origin, "http://localhost:", 17U);
    origin[299] = '\0';
    fswc_req(&t, FEMU_WC_WRITE, "POST", FSWC_DB "&RID=1", kOpen, origin, NULL);
    CHECK(t.reply.status == 400U && femu_wc_session_count(t.hub) == 0U);
    fswc_close(&t);
  }
}

/* --- What a session carries to its stream: kind, project and the init headers' authorization (1560-1588; the
 * streams of slices 2-3 judge the token from it exactly as the gRPC path does). --- */

/* A handshake with an `Authorization` HTTP header; the stream fixture records what the session hands over. */
static void fswc_open_with(fswc_t *t, femu_wc_kind_t kind, const char *query, const char *body, const char *origin,
                           const char *authorization) {
  femu_wc_request_t r;
  memset(&r, 0, sizeof(r));
  r.kind = kind;
  r.method = femu_slice_from_cstr("POST");
  r.query = femu_slice_from_cstr(query);
  r.body = femu_slice_from_cstr(body);
  r.origin = femu_slice_from_cstr(origin != NULL ? origin : "");
  r.authorization = femu_slice_from_cstr(authorization != NULL ? authorization : "");
  femu_wc_handle(t->hub, &r, t->now, NULL, 7U, true, &t->arena, &t->reply);
}

static FEMU_TEST_NOINLINE void test_fs_webchannel_session_identity(void) {
  static const char kMap[] = "count=1&ofs=0&req0___data__=%7B%7D";
  fswc_t t;
  fswc_open(&t, true, true);
  /* The HTTP header alone. */
  fswc_open_with(&t, FEMU_WC_LISTEN, FSWC_DB "&RID=1", kMap, NULL, "Bearer from-http");
  CHECK(t.reply.status == 200U && t.stream.kind == FEMU_WC_LISTEN);
  CHECK(strcmp(t.stream.project, "demo-wc") == 0 && strcmp(t.stream.authorization, "Bearer from-http") == 0);
  /* The body's `headers` block wins over the HTTP header; the name is case-insensitive, the value trimmed, and the
   * last line of the block wins. */
  fswc_open_with(&t, FEMU_WC_WRITE, FSWC_DB "&RID=1",
                 "headers=X-Other%3A1%0D%0AAUTHORIZATION%3A%20Bearer%20first%0D%0Aauthorization%3A%09Bearer%20body%20"
                 "%0D%0A&count=1&ofs=0&req0___data__=%7B%7D",
                 NULL, "Bearer from-http");
  CHECK(t.reply.status == 200U && t.stream.kind == FEMU_WC_WRITE);
  CHECK(strcmp(t.stream.authorization, "Bearer body") == 0);
  /* `$httpHeaders` in the query wins over both. */
  fswc_open_with(&t, FEMU_WC_WRITE, FSWC_DB "&RID=1&%24httpHeaders=Authorization%3ABearer%20query%0D%0A",
                 "headers=Authorization%3ABearer%20body&count=1&ofs=0&req0___data__=%7B%7D", NULL, "Bearer from-http");
  CHECK(t.reply.status == 200U && strcmp(t.stream.authorization, "Bearer query") == 0);
  /* A block without an authorization line leaves the HTTP header. */
  fswc_open_with(&t, FEMU_WC_WRITE, FSWC_DB "&RID=1", "headers=X-Other%3A1&count=1&ofs=0&req0___data__=%7B%7D", NULL,
                 "Bearer from-http");
  CHECK(t.reply.status == 200U && strcmp(t.stream.authorization, "Bearer from-http") == 0);
  /* Trimming is Rust's `trim` (space, tab, LF, VT, FF, CR) on both sides of the name and the value; the value keeps
   * everything after the first `:` and a lone CR or LF does not end a line. */
  fswc_open_with(&t, FEMU_WC_WRITE, FSWC_DB "&RID=1",
                 "headers=%0B%0C%20Authorization%0A%09%3A%0D%0B%0C%20Bearer%20a%3Ab%0A%09%0C&count=1&ofs=0&"
                 "req0___data__=%7B%7D",
                 NULL, "Bearer from-http");
  CHECK(t.reply.status == 200U && strcmp(t.stream.authorization, "Bearer a:b") == 0);
  /* A header line without `:`, and names that only start or end like `authorization`, are not it. */
  fswc_open_with(&t, FEMU_WC_WRITE, FSWC_DB "&RID=1",
                 "headers=authorization%0D%0Ax-authorization%3A1%0D%0Aauthorizations%3A2%0D%0A%3Aauthorization&count=1&"
                 "ofs=0&req0___data__=%7B%7D",
                 NULL, "Bearer from-http");
  CHECK(t.reply.status == 200U && strcmp(t.stream.authorization, "Bearer from-http") == 0);
  /* An empty value still replaces the HTTP header (the client sent it). */
  fswc_open_with(&t, FEMU_WC_WRITE, FSWC_DB "&RID=1", "headers=Authorization%3A%20&count=1&ofs=0&req0___data__=%7B%7D",
                 NULL, "Bearer from-http");
  CHECK(t.reply.status == 200U && strcmp(t.stream.authorization, "") == 0);
  /* The query block without an authorization line leaves the body's. */
  fswc_open_with(&t, FEMU_WC_WRITE, FSWC_DB "&RID=1&%24httpHeaders=X-Other%3A1",
                 "headers=Authorization%3ABearer%20body&count=1&ofs=0&req0___data__=%7B%7D", NULL, "Bearer from-http");
  CHECK(t.reply.status == 200U && strcmp(t.stream.authorization, "Bearer body") == 0);
  /* A database outside `projects/` names no project. */
  fswc_open_with(&t, FEMU_WC_WRITE, "database=elsewhere&VER=8&RID=1", kMap, NULL, NULL);
  CHECK(t.reply.status == 200U && strcmp(t.stream.project, "") == 0 && strcmp(t.stream.authorization, "") == 0);
  fswc_open_with(&t, FEMU_WC_WRITE, "database=projects%2Fonly&VER=8&RID=1", kMap, NULL, NULL);
  CHECK(t.reply.status == 200U && strcmp(t.stream.project, "only") == 0);
  CHECK(femu_wc_session_count(t.hub) == 10U);
  /* The bounds: an authorization of exactly 8192 bytes and an origin of exactly 256 open; one more byte does not. */
  char *big = malloc(FEMU_WC_MAX_AUTHORIZATION_BYTES + 2U);
  CHECK(big != NULL);
  memset(big, 'a', FEMU_WC_MAX_AUTHORIZATION_BYTES + 1U);
  big[FEMU_WC_MAX_AUTHORIZATION_BYTES] = '\0';
  fswc_open_with(&t, FEMU_WC_WRITE, FSWC_DB "&RID=1", kMap, NULL, big);
  CHECK(t.reply.status == 200U && femu_wc_session_count(t.hub) == 11U);
  big[FEMU_WC_MAX_AUTHORIZATION_BYTES] = 'a';
  big[FEMU_WC_MAX_AUTHORIZATION_BYTES + 1U] = '\0';
  fswc_open_with(&t, FEMU_WC_WRITE, FSWC_DB "&RID=1", kMap, NULL, big);
  CHECK(t.reply.status == 400U && femu_wc_session_count(t.hub) == 11U);
  free(big);
  char origin[FEMU_WC_MAX_ORIGIN_BYTES + 2U];
  memset(origin, 'o', sizeof(origin));
  origin[FEMU_WC_MAX_ORIGIN_BYTES] = '\0';
  fswc_open_with(&t, FEMU_WC_WRITE, FSWC_DB "&RID=1", kMap, origin, NULL);
  CHECK(t.reply.status == 200U && femu_wc_session_count(t.hub) == 12U);
  origin[FEMU_WC_MAX_ORIGIN_BYTES] = 'o';
  origin[FEMU_WC_MAX_ORIGIN_BYTES + 1U] = '\0';
  fswc_open_with(&t, FEMU_WC_WRITE, FSWC_DB "&RID=1", kMap, origin, NULL);
  CHECK(t.reply.status == 400U && femu_wc_session_count(t.hub) == 12U);
  fswc_close(&t);
}

/* --- Unknown sessions and terminate (`tests/webchannel.rs` 2281, 2432) --- */

static FEMU_TEST_NOINLINE void test_fs_webchannel_unknown_session(void) {
  for (int strict = 0; strict < 2; strict++) {
    fswc_t t;
    fswc_open(&t, strict != 0, true);
    static const char *const kSids[] = {"missing-fireemu-byte-probe", "%00", "a%0Ab", ""};
    for (size_t i = 0U; i < 4U; i++) {
      char q[512];
      snprintf(q, sizeof(q), "%s" "&RID=1&SID=%s&AID=0", FSWC_DB, kSids[i]);
      fswc_req(&t, FEMU_WC_WRITE, "POST", q, "count=0", NULL, NULL);
      if (kSids[i][0] == '\0') {
        /* An empty SID is no SID: a handshake. */
        CHECK(t.reply.status == 200U);
        continue;
      }
      CHECK(t.reply.status == 400U);
      if (strict != 0) {
        CHECK(fswc_body_is(&t, femu_wc_strict_unknown_session_body));
        CHECK(strcmp(t.reply.content_type, "text/html; charset=UTF-8") == 0);
      } else {
        CHECK(fswc_body_is(&t, "Error: Unknown SID"));
        CHECK(strcmp(t.reply.content_type, "text/plain; charset=utf-8") == 0);
      }
      /* A back channel for it is answered the same way. */
      snprintf(q, sizeof(q), "%s" "&RID=rpc&SID=%s&AID=0&TYPE=xmlhttp", FSWC_DB, kSids[i]);
      fswc_req(&t, FEMU_WC_WRITE, "GET", q, NULL, NULL, (void *)&t);
      CHECK(t.reply.action == FEMU_WC_REPLY_FULL && t.reply.status == 400U);
    }
    /* `SID=null` is no SID either. */
    fswc_req(&t, FEMU_WC_WRITE, "POST", FSWC_DB "&RID=1&SID=null", "count=0", NULL, NULL);
    CHECK(t.reply.status == 200U && t.reply.session_id.len > 0U);
    /* A GET without a session and a method the channel does not take. */
    fswc_req(&t, FEMU_WC_WRITE, "GET", FSWC_DB "&RID=rpc", NULL, NULL, NULL);
    CHECK(t.reply.status == 400U && fswc_body_is(&t, "unsupported channel request"));
    fswc_req(&t, FEMU_WC_WRITE, "PUT", FSWC_DB "&SID=x", NULL, NULL, NULL);
    CHECK(t.reply.status == 400U && fswc_body_is(&t, "unsupported channel request"));
    fswc_close(&t);
  }
}

static FEMU_TEST_NOINLINE void test_fs_webchannel_terminate(void) {
  for (int strict = 0; strict < 2; strict++) {
    fswc_t t;
    fswc_open(&t, strict != 0, true);
    /* terminating_an_unknown_session_follows_the_profile */
    fswc_req(&t, FEMU_WC_WRITE, "POST", FSWC_DB "&RID=2&SID=missing-fireemu-terminate-probe&TYPE=terminate", "", NULL,
             NULL);
    if (strict != 0) {
      CHECK(t.reply.status == 400U && fswc_body_is(&t, femu_wc_strict_unknown_session_body));
    } else {
      CHECK(t.reply.status == 200U && fswc_body_is(&t, ""));
    }
    /* A terminate without a SID is answered 200 empty in both profiles. */
    fswc_req(&t, FEMU_WC_WRITE, "GET", FSWC_DB "&TYPE=terminate", NULL, NULL, NULL);
    CHECK(t.reply.status == 200U && fswc_body_is(&t, ""));
    /* A live session: GET (the image request of an unloading page) ends it; the stream is closed once. */
    char sid[40];
    fswc_handshake(&t, FEMU_WC_WRITE, "count=0", NULL, sid);
    char q[512];
    snprintf(q, sizeof(q), "%s" "&RID=4&SID=%s&AID=0&gsessionid=%s&TYPE=terminate", FSWC_DB, sid, sid);
    fswc_req(&t, FEMU_WC_WRITE, "GET", q, NULL, NULL, NULL);
    CHECK(t.reply.status == 200U && fswc_body_is(&t, ""));
    CHECK(femu_wc_session_count(t.hub) == 0U && t.stream.closed == 1U);
    /* The ended session is unknown afterwards: writing to it is refused. */
    fswc_forward(&t, FEMU_WC_WRITE, sid, "0", "count=1&ofs=1&req0___data__=%7B%7D", NULL);
    CHECK(t.reply.status == 400U && t.stream.count == 0U);
    fswc_req(&t, FEMU_WC_WRITE, "POST", q, "", NULL, NULL);
    CHECK(t.reply.status == (strict != 0 ? 400U : 200U));
    fswc_close(&t);
    CHECK(t.stream.closed == 1U);
  }
}

/* A session answers only the stream kind and `Origin` that opened it (`webchannel.rs` 1686-1689): a SID presented on
 * the other channel or from another page reads and writes nothing, and the owner keeps the session. */
static FEMU_TEST_NOINLINE void test_fs_webchannel_isolation(void) {
  fswc_t t;
  fswc_open(&t, true, true);
  char sid[40];
  fswc_handshake(&t, FEMU_WC_WRITE, "count=1&ofs=0&req0___data__=%7B%22a%22%3A1%7D", "http://localhost:5000", sid);
  CHECK(t.stream.count == 1U);
  /* The other kind. */
  fswc_forward(&t, FEMU_WC_LISTEN, sid, "0", "count=1&ofs=1&req0___data__=%7B%22b%22%3A2%7D", "http://localhost:5000");
  CHECK(t.reply.status == 400U && fswc_body_is(&t, femu_wc_strict_unknown_session_body));
  fswc_back(&t, FEMU_WC_LISTEN, sid, "&AID=0&CI=1", (void *)&t);
  CHECK(t.reply.status == 400U);
  /* Another origin, and no origin. */
  fswc_forward(&t, FEMU_WC_WRITE, sid, "0", "count=1&ofs=1&req0___data__=%7B%22b%22%3A2%7D", "http://localhost:5001");
  CHECK(t.reply.status == 400U);
  fswc_forward(&t, FEMU_WC_WRITE, sid, "0", "count=1&ofs=1&req0___data__=%7B%22b%22%3A2%7D", NULL);
  CHECK(t.reply.status == 400U);
  /* A terminate from elsewhere does not end it. */
  char q[512];
  snprintf(q, sizeof(q), "%s" "&SID=%s&TYPE=terminate", FSWC_DB, sid);
  fswc_req(&t, FEMU_WC_LISTEN, "POST", q, "", "http://localhost:5000", NULL);
  CHECK(t.reply.status == 400U && femu_wc_session_count(t.hub) == 1U);
  fswc_req(&t, FEMU_WC_WRITE, "POST", q, "", "http://127.0.0.1:5000", NULL);
  CHECK(t.reply.status == 400U && femu_wc_session_count(t.hub) == 1U);
  CHECK(t.stream.count == 1U);
  /* A SID that differs in one character, or is a prefix, is another session. */
  char near[40];
  strcpy(near, sid);
  near[0] = near[0] == 'a' ? 'b' : 'a';
  fswc_forward(&t, FEMU_WC_WRITE, near, "0", "count=0", "http://localhost:5000");
  CHECK(t.reply.status == 400U);
  near[0] = sid[0];
  near[strlen(near) - 1U] = '\0';
  fswc_forward(&t, FEMU_WC_WRITE, near, "0", "count=0", "http://localhost:5000");
  CHECK(t.reply.status == 400U);
  /* The owner still reaches it. */
  fswc_forward(&t, FEMU_WC_WRITE, sid, "0", "count=1&ofs=1&req0___data__=%7B%22b%22%3A2%7D", "http://localhost:5000");
  CHECK(t.reply.status == 200U && t.stream.count == 2U);
  fswc_close(&t);
}

/* --- The forward channel (`webchannel.rs` 2063-2090, 2410-2552; `tests/webchannel.rs` 1213, 2323) --- */

static FEMU_TEST_NOINLINE void test_fs_webchannel_forward_and_maps(void) {
  fswc_t t;
  fswc_open(&t, true, true);
  char sid[40];
  fswc_handshake(&t, FEMU_WC_WRITE, "count=1&ofs=0&req0___data__=%5B0%5D", NULL, sid);
  CHECK(t.stream.count == 1U);
  /* The answer: no back channel, the last array id (the echo of map 0), 0. */
  fswc_forward(&t, FEMU_WC_WRITE, sid, NULL, "count=0", NULL);
  CHECK(t.reply.status == 200U && fswc_body_is(&t, "7\n[0,1,0]"));
  /* A retried map is ignored; maps arrive in map-id order whatever order the requests carry them in. */
  fswc_forward(&t, FEMU_WC_WRITE, sid, NULL, "count=1&ofs=0&req0___data__=%5B0%5D", NULL);
  CHECK(t.reply.status == 200U && t.stream.count == 1U);
  fswc_forward(&t, FEMU_WC_WRITE, sid, NULL, "count=2&ofs=2&req0___data__=%5B2%5D&req1___data__=%5B3%5D", NULL);
  CHECK(t.reply.status == 200U && t.stream.count == 1U);
  fswc_forward(&t, FEMU_WC_WRITE, sid, NULL, "count=1&ofs=1&req0___data__=%5B1%5D", NULL);
  CHECK(t.reply.status == 200U && t.stream.count == 4U);
  CHECK(strcmp(t.stream.maps[1], "[1]") == 0 && strcmp(t.stream.maps[2], "[2]") == 0 &&
        strcmp(t.stream.maps[3], "[3]") == 0);
  CHECK(fswc_body_is(&t, "7\n[0,4,0]"));
  /* A map the count does not cover, a missing index and a non-canonical index are not maps. */
  fswc_forward(&t, FEMU_WC_WRITE, sid, NULL,
               "count=2&ofs=4&req0___data__=%5B4%5D&req2___data__=%5B6%5D&req01___data__=%5B5%5D", NULL);
  CHECK(t.reply.status == 200U && t.stream.count == 5U);
  /* count: over 1000 is refused, exactly 1000 is not; a count that is not a number is 0. */
  fswc_forward(&t, FEMU_WC_WRITE, sid, NULL, "count=1001&ofs=5", NULL);
  CHECK(t.reply.status == 400U && fswc_body_has(&t, "too many maps in one request"));
  fswc_forward(&t, FEMU_WC_WRITE, sid, NULL, "count=1000&ofs=5", NULL);
  CHECK(t.reply.status == 200U);
  fswc_forward(&t, FEMU_WC_WRITE, sid, NULL, "count=x&ofs=5&req0___data__=%5B5%5D", NULL);
  CHECK(t.reply.status == 200U && t.stream.count == 5U);
  /* A map id 1000 ahead of the next expected one is buffered; 1001 ahead is refused. */
  fswc_forward(&t, FEMU_WC_WRITE, sid, NULL, "count=1&ofs=1006&req0___data__=%5B1006%5D", NULL);
  CHECK(t.reply.status == 400U && fswc_body_has(&t, "forward channel map id too far ahead"));
  fswc_forward(&t, FEMU_WC_WRITE, sid, NULL, "count=1&ofs=1005&req0___data__=%5B1005%5D", NULL);
  CHECK(t.reply.status == 200U && t.stream.count == 5U);
  /* a_malformed_forward_map_remains_an_http_transport_error: nothing after it is delivered. */
  fswc_forward(&t, FEMU_WC_WRITE, sid, NULL, "count=2&ofs=5&req0___data__=not-json&req1___data__=%5B6%5D", NULL);
  CHECK(t.reply.status == 400U && fswc_body_has(&t, "invalid message JSON") && t.stream.count == 5U);
  /* Control characters inside a JSON string are malformed JSON, refused the same way. */
  fswc_forward(&t, FEMU_WC_WRITE, sid, NULL, "count=1&ofs=5&req0___data__=%22a%00b%22", NULL);
  CHECK(t.reply.status == 400U && t.stream.count == 5U);
  fswc_close(&t);
}

/* The out-of-order bound at its edge, with a fresh session for each case. */
static void fswc_map_bound_case(size_t limit, const char *first, int expected_status, size_t expected_delivered) {
  fswc_t t;
  char sid[40];
  fswc_open(&t, true, true);
  femu_wc_hub_set_map_byte_limit(t.hub, limit);
  fswc_handshake(&t, FEMU_WC_WRITE, "count=0", NULL, sid);
  fswc_forward(&t, FEMU_WC_WRITE, sid, NULL, first, NULL);
  CHECK(t.reply.status == (uint16_t)expected_status && t.stream.count == expected_delivered);
  fswc_close(&t);
}

/* --- The back channel (`webchannel.rs` 2092-2170, 2307-2405) --- */

static FEMU_TEST_NOINLINE void test_fs_webchannel_backchannel(void) {
  /* out_of_order_forward_maps_are_bounded_per_session (`admit_buffered_maps`): `[11]` and `[2]` behind gap 0 are 7
   * bytes, which a bound of 7 keeps and a bound of 6 refuses; the request that fills the gap is not refused for the
   * bytes it releases. */
  fswc_map_bound_case(7U, "count=2&ofs=1&req0___data__=%5B11%5D&req1___data__=%5B2%5D", 200, 0U);
  fswc_map_bound_case(6U, "count=2&ofs=1&req0___data__=%5B11%5D&req1___data__=%5B2%5D", 400, 0U);
  /* Filling the gap drains everything: nothing stays buffered, so the bound is not in the way. */
  fswc_map_bound_case(1U, "count=3&ofs=0&req0___data__=%5B0%5D&req1___data__=%5B11%5D&req2___data__=%5B2%5D", 200, 3U);

  fswc_t t;
  fswc_open(&t, true, true);
  char sid[40];
  int conn_a = 0, conn_b = 0;
  fswc_handshake(&t, FEMU_WC_WRITE, "count=2&ofs=0&req0___data__=%5B0%5D&req1___data__=%22%C3%A9%F0%9F%98%80%22", NULL,
                 sid);
  CHECK(t.stream.count == 2U);
  /* Arrays pending: answered now, both in one chunk counted in UTF-16 units. */
  fswc_back(&t, FEMU_WC_WRITE, sid, "&AID=0&CI=0", &conn_a);
  CHECK(t.reply.action == FEMU_WC_REPLY_HOLD && t.reply.streaming && t.reply.status == 200U);
  {
    const char *inner = "[[1,[\"echo\",[0]]],[2,[\"echo\",\"\xC3\xA9\xF0\x9F\x98\x80\"]]]";
    char frame[128];
    snprintf(frame, sizeof(frame), "%zu\n%s", (size_t)femu_wc_utf16_units((const uint8_t *)inner, strlen(inner)), inner);
    CHECK(fswc_body_is(&t, frame));
  }
  femu_wc_conn_closed(t.hub, &conn_a, t.now);
  /* Replay: a back channel that acknowledged only 1 gets 2 again, with the same id. */
  fswc_back(&t, FEMU_WC_WRITE, sid, "&AID=1&CI=1", &conn_a);
  CHECK(t.reply.action == FEMU_WC_REPLY_FULL && fswc_body_has(&t, "\n[[2,"));
  /* The acknowledgement may name only committed arrays. */
  fswc_forward(&t, FEMU_WC_WRITE, sid, "3", "count=0", NULL);
  CHECK(t.reply.status == 400U && fswc_body_has(&t, "AID acknowledges an array that was not committed"));
  fswc_forward(&t, FEMU_WC_WRITE, sid, "2", "count=0", NULL);
  CHECK(t.reply.status == 200U && fswc_body_is(&t, "7\n[0,2,0]"));
  /* Nothing pending: the request is held; the forward answer says a back channel is attached. */
  fswc_back(&t, FEMU_WC_WRITE, sid, "&AID=2&CI=1&TO=5000", &conn_a);
  CHECK(t.reply.action == FEMU_WC_REPLY_HOLD && t.sent.count == 0U);
  fswc_forward(&t, FEMU_WC_WRITE, sid, "2", "count=0", NULL);
  CHECK(fswc_body_is(&t, "7\n[1,2,0]"));
  /* A new array completes the held response at once. */
  fswc_forward(&t, FEMU_WC_WRITE, sid, "2", "count=1&ofs=2&req0___data__=%5B2%5D", NULL);
  CHECK(t.sent.count == 1U && t.sent.conn[0] == &conn_a && t.sent.status[0] == 200U && t.sent.keep_alive[0]);
  CHECK(strstr(t.sent.body[0], "[[3,[\"echo\",[2]]]]") != NULL);
  fswc_forward(&t, FEMU_WC_WRITE, sid, "3", "count=0", NULL);
  CHECK(fswc_body_is(&t, "7\n[0,3,0]"));
  /* A long poll without data ends with a noop after `TO` (bounded to 1..60 s), not before. */
  fswc_back(&t, FEMU_WC_WRITE, sid, "&AID=3&CI=1&TO=5000", &conn_a);
  CHECK(t.reply.action == FEMU_WC_REPLY_HOLD);
  t.now += 4999U;
  femu_wc_tick(t.hub, t.now);
  CHECK(t.sent.count == 1U);
  t.now += 1U;
  femu_wc_tick(t.hub, t.now);
  CHECK(t.sent.count == 2U && strcmp(t.sent.body[1], "14\n[[3,[\"noop\"]]]") == 0);
  fswc_back(&t, FEMU_WC_WRITE, sid, "&AID=3&CI=1&TO=1", &conn_a);
  t.now += 999U;
  femu_wc_tick(t.hub, t.now);
  CHECK(t.sent.count == 2U);
  t.now += 1U;
  femu_wc_tick(t.hub, t.now);
  CHECK(t.sent.count == 3U);
  fswc_back(&t, FEMU_WC_WRITE, sid, "&AID=3&CI=1&TO=999999", &conn_a);
  t.now += 59999U;
  femu_wc_tick(t.hub, t.now);
  CHECK(t.sent.count == 3U);
  t.now += 1U;
  femu_wc_tick(t.hub, t.now);
  CHECK(t.sent.count == 4U);
  /* A streaming back channel (no `CI=1`) waits for the keep-alive. */
  fswc_back(&t, FEMU_WC_WRITE, sid, "&AID=3", &conn_a);
  t.now += FEMU_WC_KEEPALIVE_MS - 1U;
  femu_wc_tick(t.hub, t.now);
  CHECK(t.sent.count == 4U);
  t.now += 1U;
  femu_wc_tick(t.hub, t.now);
  CHECK(t.sent.count == 5U && strcmp(t.sent.body[4], "14\n[[3,[\"noop\"]]]") == 0);
  fswc_forward(&t, FEMU_WC_WRITE, sid, "3", "count=0", NULL);
  CHECK(fswc_body_is(&t, "7\n[1,3,0]"));
  femu_wc_conn_closed(t.hub, &conn_a, t.now);
  /* A newer back channel supersedes the held one: the old response ends empty and can commit nothing. */
  fswc_back(&t, FEMU_WC_WRITE, sid, "&AID=3&CI=1", &conn_a);
  fswc_back(&t, FEMU_WC_WRITE, sid, "&AID=3&CI=1", &conn_b);
  CHECK(t.reply.action == FEMU_WC_REPLY_HOLD);
  CHECK(t.sent.count == 6U && t.sent.conn[5] == &conn_a && t.sent.status[5] == 200U && t.sent.body[5][0] == '\0');
  fswc_forward(&t, FEMU_WC_WRITE, sid, "3", "count=1&ofs=3&req0___data__=%5B3%5D", NULL);
  CHECK(t.sent.count == 7U && t.sent.conn[6] == &conn_b && strstr(t.sent.body[6], "[[4,") != NULL);
  /* A closed connection releases its hold: the next array waits for the next back channel. */
  fswc_back(&t, FEMU_WC_WRITE, sid, "&AID=4&CI=1", &conn_b);
  femu_wc_conn_closed(t.hub, &conn_b, t.now);
  fswc_forward(&t, FEMU_WC_WRITE, sid, "4", "count=1&ofs=4&req0___data__=%5B4%5D", NULL);
  CHECK(t.sent.count == 7U && fswc_body_is(&t, "7\n[0,5,0]"));
  fswc_back(&t, FEMU_WC_WRITE, sid, "&AID=4&CI=1", &conn_a);
  CHECK(t.reply.action == FEMU_WC_REPLY_FULL && fswc_body_has(&t, "[[5,"));
  /* Terminating the session answers a held back channel (empty) and forgets it. */
  fswc_back(&t, FEMU_WC_WRITE, sid, "&AID=5&CI=1", &conn_b);
  char q[512];
  snprintf(q, sizeof(q), "%s" "&SID=%s&TYPE=terminate", FSWC_DB, sid);
  fswc_req(&t, FEMU_WC_WRITE, "POST", q, "", NULL, NULL);
  CHECK(t.sent.count == 8U && t.sent.conn[7] == &conn_b && t.sent.body[7][0] == '\0');
  CHECK(femu_wc_session_count(t.hub) == 0U);
  fswc_close(&t);
  /* Destroying the hub with a held back channel answers nothing and leaks nothing. */
  fswc_open(&t, false, true);
  fswc_handshake(&t, FEMU_WC_LISTEN, "count=0", NULL, sid);
  fswc_back(&t, FEMU_WC_LISTEN, sid, "&AID=0&CI=1", &conn_a);
  CHECK(t.reply.action == FEMU_WC_REPLY_HOLD);
  fswc_close(&t);
  CHECK(t.sent.count == 0U);
}

/* A new page replaces the oldest detached session, never an open back channel. */
static FEMU_TEST_NOINLINE void test_fs_webchannel_session_limits(void) {
  fswc_t t;
  fswc_open(&t, true, true);
  char sid[40], held[40], idle[40];
  int conn = 0;
  fswc_handshake(&t, FEMU_WC_LISTEN, "count=0", NULL, held);
  fswc_back(&t, FEMU_WC_LISTEN, held, "&AID=0", &conn);
  t.stream.quiet = true;
  fswc_handshake(&t, FEMU_WC_WRITE, "count=1&ofs=0&req0___data__=%7B%7D", NULL, idle);
  femu_wc_session_t *oldest = t.stream.last;
  int detached = 0;
  fswc_back(&t, FEMU_WC_WRITE, idle, "&AID=0", &detached);
  CHECK(t.reply.action == FEMU_WC_REPLY_HOLD);
  femu_wc_conn_closed(t.hub, &detached, ++t.now);
  for (size_t i = 2U; i < 800U; i++) {
    t.now++;
    if (i == FEMU_WC_MAX_SESSIONS) {
      fswc_req(&t, FEMU_WC_WRITE, "POST", FSWC_DB "&RID=1", "count=1&ofs=0&req0___data__=not-json", NULL, NULL);
      CHECK(t.reply.status == 400U && femu_wc_session_count(t.hub) == FEMU_WC_MAX_SESSIONS);
      fswc_forward(&t, FEMU_WC_WRITE, idle, NULL, "count=0", NULL);
      CHECK(t.reply.status == 200U);
      CHECK(femu_wc_session_push(t.hub, oldest, femu_slice_from_cstr("[1]"), t.now));
    }
    fswc_handshake(&t, (femu_wc_kind_t)(i % 2U), "count=0", NULL, sid);
    if (i == FEMU_WC_MAX_SESSIONS) {
      fswc_forward(&t, FEMU_WC_WRITE, idle, NULL, "count=0", NULL);
      CHECK(t.reply.status == 400U);
    }
  }
  CHECK(femu_wc_session_count(t.hub) == FEMU_WC_MAX_SESSIONS);
  fswc_forward(&t, FEMU_WC_WRITE, idle, NULL, "count=0", NULL);
  CHECK(t.reply.status == 400U);
  fswc_forward(&t, FEMU_WC_LISTEN, held, NULL, "count=0", NULL);
  CHECK(t.reply.status == 200U);
  /* Ending one frees its place (the last one opened, a Write session: 799 is odd). */
  char q[512];
  snprintf(q, sizeof(q), "%s" "&SID=%s&TYPE=terminate", FSWC_DB, sid);
  fswc_req(&t, FEMU_WC_WRITE, "POST", q, "", NULL, NULL);
  CHECK(t.reply.status == 200U && femu_wc_session_count(t.hub) == FEMU_WC_MAX_SESSIONS - 1U);
  fswc_handshake(&t, FEMU_WC_WRITE, "count=0", NULL, sid);
  fswc_close(&t);
  CHECK(t.stream.closed == 802U);
}

/* `purge_idle`: a session without requests and without a back channel for 120 s is closed; a held back channel keeps
 * it; every request keeps it. */
static FEMU_TEST_NOINLINE void test_fs_webchannel_idle_purge(void) {
  fswc_t t;
  fswc_open(&t, true, true);
  char idle[40], held[40];
  int conn = 0;
  fswc_handshake(&t, FEMU_WC_WRITE, "count=0", NULL, idle);
  fswc_handshake(&t, FEMU_WC_LISTEN, "count=0", NULL, held);
  fswc_back(&t, FEMU_WC_LISTEN, held, "&AID=0", &conn);
  CHECK(t.reply.action == FEMU_WC_REPLY_HOLD);
  t.now += FEMU_WC_SESSION_IDLE_TTL_MS - 1U;
  fswc_forward(&t, FEMU_WC_WRITE, idle, NULL, "count=0", NULL); /* touches it */
  CHECK(t.reply.status == 200U);
  t.now += FEMU_WC_SESSION_IDLE_TTL_MS - 1U;
  femu_wc_tick(t.hub, t.now);
  CHECK(femu_wc_session_count(t.hub) == 2U);
  t.now += 1U;
  femu_wc_tick(t.hub, t.now);
  CHECK(femu_wc_session_count(t.hub) == 1U && t.stream.closed == 1U);
  fswc_forward(&t, FEMU_WC_WRITE, idle, NULL, "count=0", NULL);
  CHECK(t.reply.status == 400U);
  /* The held one (answered by its keep-alives meanwhile) stays while it is attached. */
  CHECK(t.sent.count >= 1U);
  fswc_forward(&t, FEMU_WC_LISTEN, held, NULL, "count=0", NULL);
  CHECK(t.reply.status == 200U);
  /* Once nothing holds it, it goes too. */
  femu_wc_conn_closed(t.hub, &conn, t.now);
  t.now += FEMU_WC_SESSION_IDLE_TTL_MS;
  femu_wc_tick(t.hub, t.now);
  CHECK(femu_wc_session_count(t.hub) == 0U && t.stream.closed == 2U);
  fswc_close(&t);
}

/* A stream's refusal reaches the client as `{"error":{...}}` (2661 `error_chunk`, `google_rpc`): the gRPC code is
 * mapped to its HTTP status and name, an unknown code reads as UNKNOWN, and the message is JSON-escaped (a quote, a
 * backslash and control characters cannot break out of the string). */
static void fswc_fail_case(uint32_t code, const char *message, const char *expected) {
  fswc_t t;
  fswc_open(&t, false, true);
  t.stream.fail_code = code;
  t.stream.fail_message = message;
  char sid[40];
  fswc_handshake(&t, FEMU_WC_WRITE, "count=1&ofs=0&req0___data__=%22fail%22", NULL, sid);
  fswc_back(&t, FEMU_WC_WRITE, sid, "&AID=0&CI=1", &t);
  CHECK(t.reply.action == FEMU_WC_REPLY_FULL && t.reply.status == 200U);
  CHECK(fswc_body_has(&t, expected));
  fswc_close(&t);
}

static FEMU_TEST_NOINLINE void test_fs_webchannel_error_envelope(void) {
  fswc_fail_case(FEMU_GRPC_UNAUTHENTICATED, "no token",
                 "[1,[{\"error\":{\"code\":401,\"message\":\"no token\",\"status\":\"UNAUTHENTICATED\"}}]]");
  fswc_fail_case(FEMU_GRPC_PERMISSION_DENIED, "denied",
                 "[1,[{\"error\":{\"code\":403,\"message\":\"denied\",\"status\":\"PERMISSION_DENIED\"}}]]");
  fswc_fail_case(FEMU_GRPC_NOT_FOUND, "gone", "{\"code\":404,\"message\":\"gone\",\"status\":\"NOT_FOUND\"}");
  fswc_fail_case(FEMU_GRPC_ABORTED, "retry", "{\"code\":409,\"message\":\"retry\",\"status\":\"ABORTED\"}");
  fswc_fail_case(FEMU_GRPC_RESOURCE_EXHAUSTED, "full",
                 "{\"code\":429,\"message\":\"full\",\"status\":\"RESOURCE_EXHAUSTED\"}");
  fswc_fail_case(FEMU_GRPC_UNAVAILABLE, "down", "{\"code\":503,\"message\":\"down\",\"status\":\"UNAVAILABLE\"}");
  fswc_fail_case(4U, "late", "{\"code\":504,\"message\":\"late\",\"status\":\"DEADLINE_EXCEEDED\"}");
  fswc_fail_case(2U, "what", "{\"code\":500,\"message\":\"what\",\"status\":\"UNKNOWN\"}");
  fswc_fail_case(15U, "lost", "{\"code\":500,\"message\":\"lost\",\"status\":\"DATA_LOSS\"}");
  fswc_fail_case(FEMU_GRPC_ALREADY_EXISTS, "dup", "{\"code\":409,\"message\":\"dup\",\"status\":\"ALREADY_EXISTS\"}");
  fswc_fail_case(FEMU_GRPC_OUT_OF_RANGE, "far", "{\"code\":400,\"message\":\"far\",\"status\":\"OUT_OF_RANGE\"}");
  fswc_fail_case(FEMU_GRPC_UNIMPLEMENTED, "no", "{\"code\":501,\"message\":\"no\",\"status\":\"UNIMPLEMENTED\"}");
  fswc_fail_case(FEMU_GRPC_CANCELLED, "stop", "{\"code\":499,\"message\":\"stop\",\"status\":\"CANCELLED\"}");
  fswc_fail_case(FEMU_GRPC_FAILED_PRECONDITION, "pre",
                 "{\"code\":400,\"message\":\"pre\",\"status\":\"FAILED_PRECONDITION\"}");
  fswc_fail_case(FEMU_GRPC_INTERNAL, "oops", "{\"code\":500,\"message\":\"oops\",\"status\":\"INTERNAL\"}");
  fswc_fail_case(16U + 1U, "odd", "{\"code\":500,\"message\":\"odd\",\"status\":\"UNKNOWN\"}");
  fswc_fail_case(FEMU_GRPC_INVALID_ARGUMENT, "\x1f \x7f", "\"message\":\"\\u001f \x7f\"");
  fswc_fail_case(FEMU_GRPC_INVALID_ARGUMENT, "a \"q\" \\ b\n\x01",
                 "\"message\":\"a \\\"q\\\" \\\\ b\\u000a\\u0001\",\"status\":\"INVALID_ARGUMENT\"");
}

/* A stream that ended keeps its last array for delivery: acknowledging it ends the session; unacknowledged, it is
 * dropped after `TERMINAL_DELIVERY_TTL` whatever the requests meanwhile (`webchannel.rs` 1353-1383, 1425-1466). */
static FEMU_TEST_NOINLINE void test_fs_webchannel_terminal_delivery(void) {
  fswc_t t;
  fswc_open(&t, true, true);
  char sid[40];
  int conn = 0;
  fswc_handshake(&t, FEMU_WC_WRITE, "count=2&ofs=0&req0___data__=%5B0%5D&req1___data__=%22fail%22", NULL, sid);
  CHECK(t.stream.count == 2U);
  /* Later maps are not delivered to an ended stream; the forward channel still answers. */
  fswc_forward(&t, FEMU_WC_WRITE, sid, NULL, "count=1&ofs=2&req0___data__=%5B2%5D", NULL);
  CHECK(t.reply.status == 200U && t.stream.count == 2U && fswc_body_is(&t, "7\n[0,2,0]"));
  fswc_back(&t, FEMU_WC_WRITE, sid, "&AID=0&CI=1", &conn);
  CHECK(t.reply.action == FEMU_WC_REPLY_FULL);
  CHECK(fswc_body_has(&t, "[2,[{\"error\":{\"code\":400,\"message\":\"refused by the test stream\","
                          "\"status\":\"INVALID_ARGUMENT\"}}]]"));
  /* Acknowledging the terminal array ends the session. */
  fswc_back(&t, FEMU_WC_WRITE, sid, "&AID=2&CI=1", &conn);
  CHECK(t.reply.action == FEMU_WC_REPLY_FULL && fswc_body_is(&t, "14\n[[2,[\"noop\"]]]"));
  fswc_forward(&t, FEMU_WC_WRITE, sid, NULL, "count=0", NULL);
  CHECK(t.reply.status == 400U && t.stream.closed == 1U);
  CHECK(femu_wc_session_count(t.hub) == 0U);
  /* Unacknowledged: requests do not keep it past the deadline. */
  fswc_handshake(&t, FEMU_WC_WRITE, "count=1&ofs=0&req0___data__=%22fail%22", NULL, sid);
  t.now += FEMU_WC_TERMINAL_DELIVERY_TTL_MS - 1U;
  fswc_forward(&t, FEMU_WC_WRITE, sid, NULL, "count=0", NULL);
  CHECK(t.reply.status == 200U);
  t.now += 1U;
  femu_wc_tick(t.hub, t.now);
  CHECK(femu_wc_session_count(t.hub) == 0U && t.stream.closed == 2U);
  fswc_close(&t);
}

/* --- The bounds of one session and of the hub, each at the limit and one past it (`webchannel.rs` 955 `push`,
 * 1205 `pending_batch_plan_after`, 2092 `backchannel`, 2410-2552 the map buffer, 638 `random_sid`). --- */

/* A session whose stream answers nothing; returns it (the stream fixture saw its first map). */
static femu_wc_session_t *fswc_quiet_session(fswc_t *t, char *sid) {
  t->stream.quiet = true;
  t->stream.last = NULL;
  fswc_handshake(t, FEMU_WC_WRITE, "count=1&ofs=0&req0___data__=%7B%7D", NULL, sid);
  CHECK(t->stream.last != NULL);
  return t->stream.last;
}

/* Pushes array `aid` so that `[<aid>,<payload>]` is exactly `len` bytes. */
static bool fswc_push_len(fswc_t *t, femu_wc_session_t *s, uint64_t aid, size_t len) {
  CHECK(len >= 3U + femu_wc_decimal_digits(aid));
  size_t p = len - 3U - femu_wc_decimal_digits(aid);
  char *buf = malloc(p + 1U);
  CHECK(buf != NULL);
  memset(buf, 'x', p);
  bool ok = femu_wc_session_push(t->hub, s, femu_slice_from_bytes((const uint8_t *)buf, p), t->now);
  free(buf);
  return ok;
}

static FEMU_TEST_NOINLINE void test_fs_webchannel_outbound_bounds(void) {
  const size_t max = FEMU_WC_MAX_OUTBOUND_ARRAY_BYTES;
  char sid[40];
  /* One array: exactly 2 MiB is kept, one byte more ends the stream (and, nothing acknowledged being due, the
   * session, answering its held back channel with a no-op). */
  {
    fswc_t t;
    fswc_open(&t, true, true);
    femu_wc_session_t *s = fswc_quiet_session(&t, sid);
    CHECK(fswc_push_len(&t, s, 1U, max));
    fswc_t u;
    fswc_open(&u, true, true);
    femu_wc_session_t *s2 = fswc_quiet_session(&u, sid);
    int conn = 0;
    fswc_back(&u, FEMU_WC_WRITE, sid, "&AID=0&CI=1", &conn);
    CHECK(u.reply.action == FEMU_WC_REPLY_HOLD);
    CHECK(!fswc_push_len(&u, s2, 1U, max + 1U));
    CHECK(u.sent.count == 1U && u.sent.conn[0] == &conn && strcmp(u.sent.body[0], "14\n[[0,[\"noop\"]]]") == 0);
    CHECK(u.stream.closed == 1U);
    fswc_forward(&u, FEMU_WC_WRITE, sid, NULL, "count=0", NULL); /* the ended session is gone */
    CHECK(u.reply.status == 400U && femu_wc_session_count(u.hub) == 0U);
    fswc_close(&u);
    fswc_close(&t);
  }
  /* A session's unacknowledged bytes: 16 MiB exactly is kept; 16 MiB + 1 is refused. */
  {
    fswc_t t;
    fswc_open(&t, true, true);
    femu_wc_session_t *s = fswc_quiet_session(&t, sid);
    for (uint64_t aid = 1U; aid <= 8U; aid++) CHECK(fswc_push_len(&t, s, aid, max));
    CHECK(!fswc_push_len(&t, s, 9U, 4U));
    CHECK(t.stream.closed == 1U);
    fswc_close(&t);
  }
  {
    fswc_t t;
    fswc_open(&t, true, true);
    femu_wc_session_t *s = fswc_quiet_session(&t, sid);
    for (uint64_t aid = 1U; aid <= 7U; aid++) CHECK(fswc_push_len(&t, s, aid, max));
    CHECK(fswc_push_len(&t, s, 8U, max - 3U));
    CHECK(!fswc_push_len(&t, s, 9U, 4U));
    fswc_close(&t);
  }
  /* Acknowledged arrays free their bytes: with 16 MiB held, committing and acknowledging array 1 makes room for
   * exactly one more array of its size. */
  {
    fswc_t t;
    fswc_open(&t, true, true);
    femu_wc_session_t *s = fswc_quiet_session(&t, sid);
    for (uint64_t aid = 1U; aid <= 8U; aid++) CHECK(fswc_push_len(&t, s, aid, max));
    int conn = 0;
    fswc_back(&t, FEMU_WC_WRITE, sid, "&AID=0&CI=1", &conn);
    CHECK(t.reply.action == FEMU_WC_REPLY_FULL && t.reply.status == 200U); /* commits array 1 only (4 MiB batch) */
    fswc_back(&t, FEMU_WC_WRITE, sid, "&AID=1&CI=1", &conn);
    CHECK(t.reply.action == FEMU_WC_REPLY_FULL && t.reply.status == 200U);
    CHECK(fswc_push_len(&t, s, 9U, max));
    CHECK(!fswc_push_len(&t, s, 10U, 5U)); /* `[10,]`, the smallest array 10 */
    fswc_close(&t);
  }
  /* A session's array count: 4096 are kept, the 4097th is refused. */
  {
    fswc_t t;
    fswc_open(&t, true, true);
    femu_wc_session_t *s = fswc_quiet_session(&t, sid);
    for (size_t i = 0U; i < FEMU_WC_MAX_QUEUED_ARRAYS; i++) {
      CHECK(femu_wc_session_push(t.hub, s, femu_slice_from_cstr("[1]"), t.now));
    }
    CHECK(!femu_wc_session_push(t.hub, s, femu_slice_from_cstr("[1]"), t.now));
    fswc_close(&t);
  }
  /* The hub's unacknowledged bytes across sessions: 64 MiB exactly is kept; 64 MiB + 1 is refused. */
  for (int over = 0; over < 2; over++) {
    fswc_t t;
    fswc_open(&t, true, true);
    for (int k = 0; k < 4; k++) {
      femu_wc_session_t *s = fswc_quiet_session(&t, sid);
      for (uint64_t aid = 1U; aid <= 8U; aid++) {
        bool short_last = over != 0 && k == 3 && aid == 8U;
        CHECK(fswc_push_len(&t, s, aid, short_last ? max - 3U : max));
      }
    }
    /* A fifth session's smallest array (4 bytes) does not fit: at the bound, or with 3 bytes left. */
    femu_wc_session_t *e = fswc_quiet_session(&t, sid);
    CHECK(!fswc_push_len(&t, e, 1U, 4U));
    CHECK(t.stream.closed == 1U);
    fswc_close(&t);
  }
}

static FEMU_TEST_NOINLINE void test_fs_webchannel_batch_and_wait(void) {
  char sid[40];
  {
    fswc_t t;
    fswc_open(&t, true, true);
    femu_wc_session_t *s = fswc_quiet_session(&t, sid);
    CHECK(fswc_push_len(&t, s, 1U, 8192U));
    femu_arena_t saved = t.arena;
    CHECK(femu_arena_init_bounded(&t.arena, 4096U, 4096U));
    fswc_back(&t, FEMU_WC_WRITE, sid, "&AID=0&CI=1", &t);
    CHECK(t.reply.status == 500U);
    femu_arena_destroy(&t.arena);
    t.arena = saved;
    fswc_back(&t, FEMU_WC_WRITE, sid, "&AID=1&CI=1", &t);
    CHECK(t.reply.status == 400U && fswc_body_has(&t, "not committed"));
    fswc_close(&t);
    fswc_open(&t, true, true);
    s = fswc_quiet_session(&t, sid);
    CHECK(femu_wc_session_push(t.hub, s, femu_slice_from_cstr("\"😀漢\""), t.now));
    for (int i = 0; i < 2; i++) {
      if (i) CHECK(femu_wc_session_push(t.hub, s, femu_slice_from_cstr("42"), t.now));
      fswc_back(&t, FEMU_WC_WRITE, sid, "&AID=0&CI=1", &t);
      femu_slice_t expected;
      CHECK(femu_wc_frame(femu_slice_from_cstr(i ? "[[1,\"😀漢\"],[2,42]]" : "[[1,\"😀漢\"]]"), &t.arena, &expected));
      CHECK(femu_slice_eq(t.reply.body, expected));
    }
    fswc_close(&t);
  }
  /* One back-channel response carries at most 4 MiB of framed batch: exactly 4 MiB takes both arrays, one byte more
   * leaves the second for the next response. */
  for (int over = 0; over < 2; over++) {
    fswc_t t;
    fswc_open(&t, true, true);
    femu_wc_session_t *s = fswc_quiet_session(&t, sid);
    CHECK(fswc_push_len(&t, s, 1U, 2097146U));
    CHECK(fswc_push_len(&t, s, 2U, 2097147U + (size_t)over));
    int conn = 0;
    fswc_back(&t, FEMU_WC_WRITE, sid, "&AID=0&CI=1", &conn);
    CHECK(t.reply.action == FEMU_WC_REPLY_FULL);
    if (over == 0) {
      CHECK(t.reply.body.len == FEMU_WC_MAX_BACKCHANNEL_BATCH_BYTES);
      fswc_back(&t, FEMU_WC_WRITE, sid, "&AID=2&CI=1", &conn); /* both were committed */
      CHECK(t.reply.action == FEMU_WC_REPLY_HOLD);
    } else {
      CHECK(t.reply.body.len == 7U + 1U + 2U + 2097146U);
      fswc_back(&t, FEMU_WC_WRITE, sid, "&AID=2&CI=1", &conn); /* array 2 was not committed */
      CHECK(t.reply.status == 400U && fswc_body_has(&t, "AID acknowledges an array that was not committed"));
      fswc_back(&t, FEMU_WC_WRITE, sid, "&AID=1&CI=1", &conn);
      CHECK(t.reply.action == FEMU_WC_REPLY_FULL && t.reply.body.len == 7U + 1U + 2U + 2097148U);
    }
    fswc_close(&t);
  }
  FILE *windows = fopen("verification/pict/wc-window.tsv", "r");
  char row[80];
  CHECK(windows && fgets(row, sizeof row, windows));
  unsigned strict, poll, large, rows = 0;
  while (fscanf(windows, "%u%u%u", &strict, &poll, &large) == 3) {
    fswc_t t;
    fswc_open(&t, strict != 0U, true);
    t.stream.quiet = true;
    fswc_handshake(&t, FEMU_WC_LISTEN, "count=1&ofs=0&req0___data__=%7B%7D", NULL, sid);
    femu_wc_session_t *session = t.stream.last;
    int conn = 0;
    if (large) {
      for (unsigned i = 1; i <= 20; i++) CHECK(fswc_push_len(&t, session, i, 1048576U));
      for (unsigned i = 0; i < 20; i += 3) {
        snprintf(row, sizeof row, "&AID=%u&CI=%u", i, poll);
        fswc_back(&t, FEMU_WC_LISTEN, sid, row, &conn);
        CHECK(t.reply.status == 200U && t.reply.body.len >= (i == 18 ? 2U : 3U) * 1048576U);
      }
    } else {
      bool reconnect = true;
      for (unsigned i = 0; i < 10000; i++) {
        if (reconnect) {
          snprintf(row, sizeof row, "&AID=%u&CI=%u", i, poll);
          fswc_back(&t, FEMU_WC_LISTEN, sid, row, &conn);
          CHECK(t.reply.action == FEMU_WC_REPLY_HOLD);
        }
        t.sent.count = 0;
        CHECK(femu_wc_session_push(t.hub, session, femu_slice_from_cstr("[1]"), t.now));
        snprintf(row, sizeof row, "[[%u,[1]]]", i + 1U);
        CHECK(t.sent.count == 1 && strstr(t.sent.body[0], row));
        reconnect = t.sent.completed;
      }
    }
    fswc_close(&t);
    rows++;
  }
  fclose(windows);
  CHECK(rows == 8U);
  /* A streaming reader must drain the last array on the next tick without a new write. */
  {
    fswc_t t;
    fswc_open(&t, true, true);
    femu_wc_session_t *s = fswc_quiet_session(&t, sid);
    CHECK(fswc_push_len(&t, s, 1U, 2097146U));
    CHECK(fswc_push_len(&t, s, 2U, 2097148U));
    int conn = 0;
    fswc_back(&t, FEMU_WC_WRITE, sid, "&AID=0&CI=0", &conn);
    CHECK(t.reply.action == FEMU_WC_REPLY_HOLD && t.sent.count == 0U);
    femu_wc_tick(t.hub, t.now);
    CHECK(t.sent.count == 1U && strstr(t.sent.body[0], "[[2,") != NULL);
    femu_wc_tick(t.hub, t.now);
    CHECK(t.sent.count == 1U);
    fswc_close(&t);
  }
  /* The long poll's wait (`TO`, in ms) is clamped to 1-60 s; without `CI=1` the keep-alive is 30 s. */
  static const struct {
    const char *rest;
    uint64_t wait;
  } k_waits[] = {
      {"&AID=0&CI=1&TO=0", 1000U},      {"&AID=0&CI=1&TO=5000", 5000U}, {"&AID=0&CI=1&TO=60001", 60000U},
      {"&AID=0&CI=1", 30000U},          {"&AID=0&CI=0&TO=5000", 30000U},
  };
  for (size_t i = 0U; i < sizeof(k_waits) / sizeof(k_waits[0]); i++) {
    fswc_t t;
    fswc_open(&t, true, true);
    (void)fswc_quiet_session(&t, sid);
    int conn = 0;
    uint64_t start = t.now;
    fswc_back(&t, FEMU_WC_WRITE, sid, k_waits[i].rest, &conn);
    CHECK(t.reply.action == FEMU_WC_REPLY_HOLD);
    femu_wc_tick(t.hub, start + k_waits[i].wait - 1U);
    CHECK(t.sent.count == 0U);
    femu_wc_tick(t.hub, start + k_waits[i].wait);
    CHECK(t.sent.count == 1U && strcmp(t.sent.body[0], "14\n[[0,[\"noop\"]]]") == 0);
    fswc_close(&t);
  }
}

static FEMU_TEST_NOINLINE void test_fs_webchannel_map_edges(void) {
  char sid[40];
  /* Only `req<n>___data__` with `n` in decimal without a leading zero names map `ofs + n`. */
  {
    fswc_t t;
    fswc_open(&t, true, true);
    t.stream.quiet = true;
    fswc_handshake(&t, FEMU_WC_WRITE, "count=0", NULL, sid);
    static const char *const k_bad[] = {
        "count=1&ofs=0&req00___data__=%7B%7D", "count=1&ofs=0&req/___data__=%7B%7D",
        "count=1&ofs=0&req:___data__=%7B%7D",  "count=1&ofs=0&req___data__=%7B%7D",
        "count=1&ofs=0&req0___data_=%7B%7D",   "count=1&ofs=0&reqa___data__=%7B%7D",
        "count=1000&ofs=0&req1000___data__=%7B%7D",
    };
    for (size_t i = 0U; i < sizeof(k_bad) / sizeof(k_bad[0]); i++) {
      fswc_forward(&t, FEMU_WC_WRITE, sid, NULL, k_bad[i], NULL);
      CHECK(t.reply.status == 200U && t.stream.count == 0U);
    }
    /* `req100___data__` (three digits) is map `ofs + 100`. */
    const size_t cap = 101U * 32U + 32U;
    char *form = malloc(cap);
    CHECK(form != NULL);
    size_t at = (size_t)snprintf(form, cap, "count=101&ofs=0");
    for (int n = 0; n <= 100; n++) at += (size_t)snprintf(form + at, cap - at, "&req%d___data__=%%5B%d%%5D", n, n);
    fswc_forward(&t, FEMU_WC_WRITE, sid, NULL, form, NULL);
    CHECK(t.reply.status == 200U && t.stream.count == 101U && strcmp(t.stream.maps[31], "[31]") == 0);
    free(form);
    fswc_close(&t);
  }
  /* A malformed map at the expected id stops the drain: when what stays buffered is over the bound, this request's
   * maps are taken back and it is refused for the bytes; otherwise for the JSON (2493-2506). */
  {
    fswc_t t;
    fswc_open(&t, true, true);
    femu_wc_hub_set_map_byte_limit(t.hub, 64U);
    t.stream.quiet = true;
    fswc_handshake(&t, FEMU_WC_WRITE, "count=0", NULL, sid);
    fswc_forward(&t, FEMU_WC_WRITE, sid, NULL,
                 "count=1&ofs=1&req0___data__=xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", NULL); /* 40 bytes, id 1 */
    CHECK(t.reply.status == 200U && t.stream.count == 0U);
    fswc_forward(&t, FEMU_WC_WRITE, sid, NULL, "count=1&ofs=0&req0___data__=yyyyyyyyyyyyyyyyyyyyyyyyyyyyyy", NULL);
    CHECK(t.reply.status == 400U && fswc_body_has(&t, "forward channel buffers too many out-of-order map bytes"));
    /* Map 0 was taken back: a valid one is delivered, then map 1 (not JSON) stops the drain under the bound. */
    fswc_forward(&t, FEMU_WC_WRITE, sid, NULL, "count=1&ofs=0&req0___data__=%7B%7D", NULL);
    CHECK(t.reply.status == 400U && fswc_body_has(&t, "invalid message JSON"));
    CHECK(t.stream.count == 1U && strcmp(t.stream.maps[0], "{}") == 0);
    fswc_close(&t);
  }
}

/* The input bounds: the strict SID's base64 tail, `ofs` at u64's end and one past it, a one-byte map, the buffered
 * map bytes at the bound and one over (on admission and on the rollback), and the head prefilter's partial lines. */
static FEMU_TEST_NOINLINE void test_fs_webchannel_input_bounds(void) {
  char sid[40];
  /* Strict `Listen` SIDs are the 16 bytes in unpadded base64url: the 16th byte makes the last two characters (the
   * fixture's bytes are 0x10..0x1d then the draw number). */
  {
    fswc_t t;
    fswc_open(&t, true, true);
    fswc_handshake(&t, FEMU_WC_LISTEN, "count=0", NULL, sid);
    CHECK(strcmp(sid, "EBESExQVFhcYGRobHB0AAA") == 0);
    fswc_handshake(&t, FEMU_WC_LISTEN, "count=0", NULL, sid);
    CHECK(strcmp(sid, "EBESExQVFhcYGRobHB0AAQ") == 0);
    fswc_handshake(&t, FEMU_WC_WRITE, "count=0", NULL, sid);
    CHECK(strcmp(sid, "101112131415161718191a1b1c1d0002") == 0);
    fswc_close(&t);
  }
  /* `ofs` is a u64: its largest value names a map too far ahead; one more does not parse and counts as 0 (2456
   * `unwrap_or(0)`); `ofs + n` past the end saturates (2468 `saturating_add`). */
  {
    fswc_t t;
    fswc_open(&t, false, true);
    t.stream.quiet = true;
    fswc_handshake(&t, FEMU_WC_WRITE, "count=0", NULL, sid);
    fswc_forward(&t, FEMU_WC_WRITE, sid, NULL, "count=1&ofs=18446744073709551615&req0___data__=%7B%7D", NULL);
    CHECK(t.reply.status == 400U && fswc_body_has(&t, "forward channel map id too far ahead"));
    fswc_forward(&t, FEMU_WC_WRITE, sid, NULL, "count=2&ofs=18446744073709551614&req1___data__=%7B%7D", NULL);
    CHECK(t.reply.status == 400U && fswc_body_has(&t, "forward channel map id too far ahead"));
    CHECK(t.stream.count == 0U);
    fswc_forward(&t, FEMU_WC_WRITE, sid, NULL, "count=1&ofs=18446744073709551616&req0___data__=1", NULL);
    CHECK(t.reply.status == 200U && t.stream.count == 1U && strcmp(t.stream.maps[0], "1") == 0);
    fswc_close(&t);
  }
  /* On admission, the maps at or after the first missing id count against the bound: 64 bytes buffered is kept, 65
   * is refused before anything is stored. */
  for (int over = 0; over < 2; over++) {
    fswc_t t;
    fswc_open(&t, false, true);
    femu_wc_hub_set_map_byte_limit(t.hub, 64U);
    t.stream.quiet = true;
    fswc_handshake(&t, FEMU_WC_WRITE, "count=0", NULL, sid);
    fswc_forward(&t, FEMU_WC_WRITE, sid, NULL,
                 "count=1&ofs=5&req0___data__=xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", NULL);
    CHECK(t.reply.status == 200U); /* 60 bytes held for id 5 */
    fswc_forward(&t, FEMU_WC_WRITE, sid, NULL, over != 0 ? "count=1&ofs=2&req0___data__=yyyyy" : "count=1&ofs=2&req0___data__=yyyy",
                 NULL);
    if (over == 0) {
      CHECK(t.reply.status == 200U);
    } else {
      CHECK(t.reply.status == 400U && fswc_body_has(&t, "forward channel buffers too many out-of-order map bytes"));
    }
    /* What drains does not count: maps 0 and 1 (valid) drain at once whatever their size. */
    fswc_forward(&t, FEMU_WC_WRITE, sid, NULL,
                 "count=2&ofs=0&req0___data__=%5B%22aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa%22%5D"
                 "&req1___data__=%7B%7D",
                 NULL);
    CHECK(t.stream.count == 2U); /* (when kept, the malformed map 2 then stops the drain) */
    CHECK(t.reply.status == (over != 0 ? 200U : 400U));
    fswc_close(&t);
  }
  /* A malformed map stops the drain: what stays buffered at exactly the bound keeps this request's maps (the JSON
   * error); one byte more takes them back (the bytes error). */
  for (int over = 0; over < 2; over++) {
    fswc_t t;
    fswc_open(&t, false, true);
    femu_wc_hub_set_map_byte_limit(t.hub, 64U);
    t.stream.quiet = true;
    fswc_handshake(&t, FEMU_WC_WRITE, "count=0", NULL, sid);
    fswc_forward(&t, FEMU_WC_WRITE, sid, NULL,
                 "count=1&ofs=1&req0___data__=xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", NULL); /* 40 bytes, id 1 */
    CHECK(t.reply.status == 200U);
    fswc_forward(&t, FEMU_WC_WRITE, sid, NULL,
                 over != 0 ? "count=1&ofs=0&req0___data__=yyyyyyyyyyyyyyyyyyyyyyyyy" /* 25 */
                           : "count=1&ofs=0&req0___data__=yyyyyyyyyyyyyyyyyyyyyyyy", /* 24 */
                 NULL);
    CHECK(t.reply.status == 400U);
    CHECK(fswc_body_has(&t, over != 0 ? "forward channel buffers too many out-of-order map bytes" : "invalid message JSON"));
    /* Taken back, map 0 can be sent again; kept, a resend is a duplicate and map 0 still blocks. */
    fswc_forward(&t, FEMU_WC_WRITE, sid, NULL, "count=1&ofs=0&req0___data__=%5B%5D", NULL);
    if (over != 0) {
      CHECK(t.stream.count == 1U && strcmp(t.stream.maps[0], "[]") == 0);
    } else {
      CHECK(t.stream.count == 0U);
    }
    fswc_close(&t);
  }
  /* The head prefilter: a channel path only once its request line reaches `?`, a space or a line end; a method of
   * at most 16 bytes. */
  static const struct {
    const char *head;
    bool channel;
  } k_heads[] = {
      {"POST /google.firestore.v1.Firestore/Write/channel?VER=8", true},
      {"POST /google.firestore.v1.Firestore/Listen/channel HTTP/1.1", true},
      {"POST /google.firestore.v1.Firestore/Write/channel\r\n", true},
      {"POST /google.firestore.v1.Firestore/Write/channel", false}, /* not complete yet */
      {"POST /google.firestore.v1.Firestore/Write/chann", false},
      {"POST", false},
      {"POST ", false},
      {"", false},
      {"ABCDEFGHIJKLMNOP /google.firestore.v1.Firestore/Write/channel?", true},  /* a 16-byte method */
      {"ABCDEFGHIJKLMNOPQ /google.firestore.v1.Firestore/Write/channel?", false}, /* 17 bytes */
      {"POST\r\n/google.firestore.v1.Firestore/Write/channel?", false},
      {"POST /v1/projects/p/databases/(default)/documents:commit?", false},
  };
  for (size_t i = 0U; i < sizeof(k_heads) / sizeof(k_heads[0]); i++) {
    const char *h = k_heads[i].head;
    CHECK(femu_fs_webchannel_is_head((const uint8_t *)h, strlen(h)) == k_heads[i].channel);
  }
}

/* A session id the entropy source repeats is refused rather than shared; the next draw opens a session. */
static FEMU_TEST_NOINLINE void test_fs_webchannel_sid_collision(void) {
  for (int strict = 0; strict < 2; strict++) {
    fswc_t t;
    fswc_open(&t, strict != 0, true);
    char a[40], b[40];
    fswc_handshake(&t, FEMU_WC_LISTEN, "count=0", NULL, a);
    t.random.draw = 0U;
    fswc_req(&t, FEMU_WC_LISTEN, "POST", FSWC_DB "&RID=1", "count=0", NULL, NULL);
    CHECK(t.reply.status == 500U && t.reply.session_id.len == 0U && femu_wc_session_count(t.hub) == 1U);
    /* The same 128 bits as the other kind's id (a different width in strict) do not collide there. */
    t.random.draw = 0U;
    fswc_req(&t, FEMU_WC_WRITE, "POST", FSWC_DB "&RID=1", "count=0", NULL, NULL);
    CHECK(t.reply.status == (strict != 0 ? 200U : 500U));
    fswc_handshake(&t, FEMU_WC_LISTEN, "count=0", NULL, b);
    CHECK(strcmp(a, b) != 0);
    fswc_close(&t);
  }
}

/* --- The PICT table (verification/pict/fs_webchannel.tsv): each request against a session it owns, one it does
 * not (unknown, the other kind, another origin) or one that ended. A request never reaches nor ends a session it
 * does not own, in either profile. --- */

#define FSWC_ORIGIN "http://localhost:5173"
#define FSWC_OTHER_ORIGIN "http://127.0.0.1:5173"

typedef struct {
  bool strict;
  femu_wc_kind_t kind;
  char request[16];
  char session[16];
  char body[16];
} fswc_row_t;

/* `count=1&ofs=0&req0___data__=%7B%7D`, padded to `size` bytes when `size` is larger. */
static char *fswc_row_body(const char *shape, size_t limit) {
  static const char k_small[] = "count=1&ofs=0&req0___data__=%7B%7D";
  size_t size = strcmp(shape, "exact_limit") == 0 ? limit : (strcmp(shape, "small") == 0 ? sizeof(k_small) - 1U : 0U);
  char *b = malloc(size + 1U);
  CHECK(b != NULL);
  if (size > 0U) {
    memcpy(b, k_small, sizeof(k_small) - 1U);
    if (size > sizeof(k_small) - 1U) {
      memcpy(b + sizeof(k_small) - 1U, "&pad=", 5U);
      memset(b + sizeof(k_small) - 1U + 5U, 'a', size - (sizeof(k_small) - 1U + 5U));
    }
  }
  b[size] = '\0';
  return b;
}

static void fswc_run_row(const fswc_row_t *row) {
  fswc_t t;
  fswc_open(&t, row->strict, true);
  bool none = strcmp(row->session, "none") == 0;
  bool live = strcmp(row->session, "live") == 0;
  femu_wc_kind_t owner_kind = row->kind;
  if (strcmp(row->session, "other_kind") == 0) owner_kind = row->kind == FEMU_WC_LISTEN ? FEMU_WC_WRITE : FEMU_WC_LISTEN;
  char sid[40] = "";
  if (!none) {
    fswc_handshake(&t, owner_kind, "count=0", FSWC_ORIGIN, sid);
    if (strcmp(row->session, "ended") == 0) {
      char q[512];
      snprintf(q, sizeof(q), "%s" "&SID=%s&TYPE=terminate", FSWC_DB, sid);
      fswc_req(&t, owner_kind, "POST", q, "", FSWC_ORIGIN, NULL);
      CHECK(t.reply.status == 200U && femu_wc_session_count(t.hub) == 0U);
    }
    if (strcmp(row->session, "unknown") == 0) snprintf(sid, sizeof(sid), "%s", "ffffffffffffffffffffffffffffffff");
  }
  const char *origin = strcmp(row->session, "other_origin") == 0 ? FSWC_OTHER_ORIGIN : FSWC_ORIGIN;
  char *body = fswc_row_body(row->body, femu_wc_max_form_bytes(t.hub));
  size_t sessions = femu_wc_session_count(t.hub);
  size_t delivered = t.stream.count;
  size_t closed = t.stream.closed;
  char q[512];
  if (none) {
    snprintf(q, sizeof(q), "%s" "&RID=2", FSWC_DB);
  } else {
    snprintf(q, sizeof(q), "%s" "&RID=2&SID=%s", FSWC_DB, sid);
  }
  bool foreign = !none && !live;
  if (strcmp(row->request, "handshake") == 0) {
    fswc_req(&t, row->kind, "POST", q, body, origin, NULL);
    CHECK(t.reply.status == 200U && t.reply.session_id.len > 0U);
    CHECK(femu_wc_session_count(t.hub) == sessions + 1U && t.stream.count == delivered + (body[0] != '\0' ? 1U : 0U));
  } else if (strcmp(row->request, "forward") == 0) {
    fswc_req(&t, row->kind, "POST", q, body, origin, NULL);
    if (live) {
      CHECK(t.reply.status == 200U && t.stream.count == delivered + (body[0] != '\0' ? 1U : 0U));
    } else {
      CHECK(t.reply.status == 400U && t.stream.count == delivered);
    }
    CHECK(femu_wc_session_count(t.hub) == sessions);
  } else if (strcmp(row->request, "backchannel") == 0) {
    char bq[600];
    snprintf(bq, sizeof(bq), "%s&TYPE=xmlhttp&CI=1", q);
    fswc_req(&t, row->kind, "GET", bq, NULL, origin, &t);
    if (live) {
      CHECK(t.reply.action == FEMU_WC_REPLY_HOLD);
    } else {
      CHECK(t.reply.action == FEMU_WC_REPLY_FULL && t.reply.status == 400U);
    }
    CHECK(femu_wc_session_count(t.hub) == sessions);
  } else if (strcmp(row->request, "terminate") == 0) {
    char tq[600];
    snprintf(tq, sizeof(tq), "%s&TYPE=terminate", q);
    fswc_req(&t, row->kind, "POST", tq, body, origin, NULL);
    if (foreign && row->strict) {
      CHECK(t.reply.status == 400U && fswc_body_is(&t, femu_wc_strict_unknown_session_body));
    } else {
      CHECK(t.reply.status == 200U && fswc_body_is(&t, ""));
    }
    CHECK(femu_wc_session_count(t.hub) == sessions - (live ? 1U : 0U));
    CHECK(t.stream.closed == closed + (live ? 1U : 0U));
  } else {
    CHECK(strcmp(row->request, "oversized") == 0);
    femu_wc_oversized(t.hub, row->kind, femu_slice_from_cstr(q), femu_slice_from_cstr(origin), &t.arena, &t.reply);
    if (row->strict) {
      CHECK(t.reply.status == 400U && fswc_body_is(&t, femu_wc_strict_unknown_session_body));
      CHECK(femu_wc_session_count(t.hub) == sessions - (live && row->kind == FEMU_WC_WRITE ? 1U : 0U));
    } else {
      CHECK(t.reply.status == 413U && t.reply.body.len == 0U);
      CHECK(femu_wc_session_count(t.hub) == sessions);
    }
  }
  /* A refusal of a foreign SID has the profile's unknown-session answer. */
  if (foreign && strcmp(row->request, "forward") == 0) {
    CHECK(fswc_body_is(&t, row->strict ? femu_wc_strict_unknown_session_body : femu_wc_emulator_unknown_session_body));
  }
  free(body);
  fswc_close(&t);
}

static FEMU_TEST_NOINLINE void test_fs_webchannel_pict_rows(void) {
  FILE *f = fopen("verification/pict/fs_webchannel.tsv", "r");
  CHECK(f != NULL);
  char line[256];
  bool header = true;
  size_t rows = 0U, seeds = 0U;
  while (fgets(line, sizeof(line), f) != NULL) {
    if (header) {
      CHECK(strcmp(line, "Profile\tKind\tRequest\tSession\tBody\n") == 0);
      header = false;
      continue;
    }
    char profile[16], kind[16];
    fswc_row_t row;
    memset(&row, 0, sizeof(row));
    CHECK(sscanf(line, "%15[^\t]\t%15[^\t]\t%15[^\t]\t%15[^\t]\t%15[^\t\n]", profile, kind, row.request, row.session,
                 row.body) == 5);
    row.strict = strcmp(profile, "strict") == 0;
    row.kind = strcmp(kind, "listen") == 0 ? FEMU_WC_LISTEN : FEMU_WC_WRITE;
    /* The seed rows (verification/pict/fs_webchannel.seed.tsv) are in the table. */
    if (row.strict && strcmp(row.request, "oversized") == 0 && strcmp(row.session, "live") == 0) seeds++;
    if (!row.strict && strcmp(row.request, "forward") == 0 && strcmp(row.session, "other_origin") == 0) seeds++;
    fswc_run_row(&row);
    rows++;
  }
  fclose(f);
  CHECK(rows == 30U && seeds >= 2U);
}

/* --- Over the data port: the body bound (`serve.rs` `channel_call`, `Hub::oversized_form`) and the R10 recording
 * (`writes/limits/webchannel-request-bytes/<size>`: strict accepts 12,582,912 bytes and refuses 16,777,216 with its HTML
 * 400, after which the session is gone; the emulator profile accepts 16 MiB and answers one more byte 413). --- */

#ifdef MSG_NOSIGNAL
#define FSWC_SEND_FLAGS MSG_NOSIGNAL
#else
#define FSWC_SEND_FLAGS 0
#endif

/* Sends the form body on an open connection, reads the final response, and closes it. */
static size_t fswc_live_post_body(femu_server_t *srv, int fd, size_t body_len, char *resp, size_t cap) {
#ifdef SO_NOSIGPIPE
  int one = 1;
  CHECK(setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, (socklen_t)sizeof(one)) == 0);
#endif
  static char chunk[65536];
  memset(chunk, 'a', sizeof(chunk));
  size_t sent = 0U;
  size_t got = 0U;
  resp[0] = '\0';
  for (int spin = 0; spin < 200000 && (sent < body_len || got == 0U); spin++) {
    (void)femu_server_step(srv, 0);
    if (sent < body_len) {
      const char *src = chunk;
      size_t n = body_len - sent < sizeof(chunk) ? body_len - sent : sizeof(chunk);
      static const char kPrefix[] = "count=0&pad=";
      if (sent == 0U && body_len >= sizeof(kPrefix) - 1U) {
        memcpy(chunk, kPrefix, sizeof(kPrefix) - 1U);
      }
      ssize_t w = send(fd, src, n, FSWC_SEND_FLAGS);
      if (sent == 0U) memset(chunk, 'a', sizeof(kPrefix) - 1U);
      if (w > 0) sent += (size_t)w;
      if (w < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) sent = body_len; /* the peer closed */
    }
    ssize_t r = read(fd, resp + got, cap - 1U - got);
    if (r > 0) {
      got += (size_t)r;
      resp[got] = '\0';
    }
  }
  /* The rest of the answer. */
  for (int spin = 0; spin < 200; spin++) {
    (void)femu_server_step(srv, 1);
    ssize_t r = read(fd, resp + got, cap - 1U - got);
    if (r > 0) {
      got += (size_t)r;
      resp[got] = '\0';
    } else if (r == 0) {
      break;
    }
    const char *end = strstr(resp, "\r\n\r\n");
    const char *cl = strcasestr(resp, "Content-Length: ");
    if (end != NULL && cl != NULL && cl < end && got >= (size_t)(end + 4 - resp) + strtoul(cl + 16, NULL, 10)) break;
  }
  close(fd);
  (void)femu_server_step(srv, 0);
  return got;
}

static size_t fswc_live_post(femu_server_t *srv, const char *path_query, size_t body_len, char *resp, size_t cap) {
  int fd = m7_connect_loopback(srv->bound_firestore_port);
  char head[512];
  int hn = snprintf(head, sizeof(head),
                    "POST %s HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/x-www-form-urlencoded\r\n"
                    "Content-Length: %zu\r\n\r\n",
                    path_query, body_len);
  CHECK(hn > 0 && (size_t)hn < sizeof(head));
  m7_send_all(srv, fd, head, (size_t)hn);
  return fswc_live_post_body(srv, fd, body_len, resp, cap);
}

static unsigned fswc_live_status(const char *resp) {
  unsigned status = 0U;
  return sscanf(resp, "HTTP/1.1 %u", &status) == 1 ? status : 0U;
}

static const char *fswc_live_body(const char *resp) {
  const char *end = strstr(resp, "\r\n\r\n");
  return end != NULL ? end + 4 : "";
}

#define FSWC_PATH "/google.firestore.v1.Firestore/Write/channel?database=projects%2Fdemo-wc%2Fdatabases%2F(default)&VER=8"

static FEMU_TEST_NOINLINE void test_fs_webchannel_server_body_limits(void) {
  static char resp[65536];
  for (int strict = 1; strict >= 0; strict--) {
    femu_profile_t profile;
    femu_profile_init(&profile);
    if (strict != 0) femu_profile_set(&profile, FEMU_PROFILE_STRICT);
    femu_server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.project_id = "demo-wc";
    cfg.pinned_clock = true;
    cfg.clock_start = femu_i128_from_sec_nanos(1700003000LL, 0U);
    cfg.profile = &profile;
    femu_server_t srv;
    CHECK(femu_server_init(&srv, &cfg));

    /* The handshake of the recording: the Write stream's first message names the database only. */
    static const char kOpen[] =
        "count=1&ofs=0&req0___data__=%7B%22database%22%3A%22projects%2Fdemo-wc%2Fdatabases%2F%28default%29%22%7D";
    int fd = m7_connect_loopback(srv.bound_firestore_port);
    char req[1024];
    int n = snprintf(req, sizeof(req),
                     "POST %s&RID=1&CVER=22&X-HTTP-Session-Id=gsessionid HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                     "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: %zu\r\n\r\n%s",
                     FSWC_PATH, sizeof(kOpen) - 1U, kOpen);
    size_t rl = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n, (uint8_t *)resp,
                                  sizeof(resp));
    close(fd);
    CHECK(rl > 0U && fswc_live_status(resp) == 200U);
    const char *hdr = strcasestr(resp, "X-HTTP-Session-Id: ");
    CHECK(hdr != NULL);
    char sid[40];
    size_t sl = 0U;
    while (sl < 39U && hdr[19 + sl] != '\r') {
      sid[sl] = hdr[19 + sl];
      sl++;
    }
    sid[sl] = '\0';
    CHECK(sl == 32U && strstr(fswc_live_body(resp), "[[0,[\"c\",\"") != NULL);
    CHECK(strcasestr(resp, "Access-Control-Expose-Headers: ") != NULL);

    char pq[512];
    size_t limit = strict != 0 ? FEMU_WC_MAX_FORM_BYTES_STRICT : FEMU_WC_MAX_FORM_BYTES_EMULATOR;
    /* control (13 bytes), then the body at the bound: forward acknowledgements. */
    snprintf(pq, sizeof(pq), "%s" "&RID=2&SID=%s&AID=0&gsessionid=%s", FSWC_PATH, sid, sid);
    fswc_live_post(&srv, pq, 13U, resp, sizeof(resp));
    CHECK(fswc_live_status(resp) == 200U && strstr(fswc_live_body(resp), "\n[0,") != NULL);
    snprintf(pq, sizeof(pq), "%s" "&RID=3&SID=%s&AID=0&gsessionid=%s", FSWC_PATH, sid, sid);
    fswc_live_post(&srv, pq, 11534337U, resp, sizeof(resp));
    CHECK(fswc_live_status(resp) == 200U && strstr(fswc_live_body(resp), "\n[0,") != NULL);
    fswc_live_post(&srv, pq, limit, resp, sizeof(resp));
    CHECK(fswc_live_status(resp) == 200U);
    /* Credentials in a forwarded header block or an unread form must not evict this regular Write SID. */
    if (strict) {
      for (unsigned duplicate = 0; duplicate < 2; ++duplicate) {
        n = snprintf(req, sizeof(req), "POST %s%s%s HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                     "x-fireemu-assertion-token: %s\r\nContent-Type: application/x-www-form-urlencoded\r\n"
                     "Content-Length: %zu\r\n\r\n", pq, duplicate ? "&$httpHeaders=x-fireemu-assertion-token%3A" : "",
                     duplicate ? srv.assertion_token : "", duplicate ? srv.assertion_token : "wrong", limit + 1U);
        fd = m7_connect_loopback(srv.bound_firestore_port);
        m7_send_all(&srv, fd, req, (size_t)n);
        fswc_live_post_body(&srv, fd, limit + 1U, resp, sizeof(resp));
        CHECK(fswc_live_status(resp) == 401U && strstr(fswc_live_body(resp), "UNAUTHENTICATED"));
        fswc_live_post(&srv, pq, 13U, resp, sizeof(resp));
        CHECK(fswc_live_status(resp) == 200U);
      }
      snprintf(req, sizeof(req), "%s&$httpHeaders=x-fireemu-assertion-token%%3A%s", pq, srv.assertion_token);
      fswc_live_post(&srv, req, limit + 1U, resp, sizeof(resp));
      CHECK(fswc_live_status(resp) == 400U);
      fswc_live_post(&srv, pq, 13U, resp, sizeof(resp));
      CHECK(fswc_live_status(resp) == 200U);
      const char *prefix = "count=0&headers=x-fireemu-assertion-token%3Abad&pad=";
      n = snprintf(req, sizeof(req), "POST %s HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/x-www-form-urlencoded\r\n"
                   "Content-Length: %zu\r\n\r\n%s", pq, limit + 1U, prefix);
      fd = m7_connect_loopback(srv.bound_firestore_port);
      m7_send_all(&srv, fd, req, (size_t)n);
      fswc_live_post_body(&srv, fd, limit + 1U - strlen(prefix), resp, sizeof(resp));
      CHECK(fswc_live_status(resp) == 400U);
      fswc_live_post(&srv, pq, 13U, resp, sizeof(resp));
      CHECK(fswc_live_status(resp) == 200U);
    }
    snprintf(req, sizeof(req), "%s&$httpHeaders=X-Goog-Api-Client%%3Afoo", pq);
    fswc_live_post(&srv, req, limit + 1U, resp, sizeof(resp));
    CHECK(fswc_live_status(resp) == (strict ? 400U : 413U));
    CHECK(strcmp(fswc_live_body(resp), strict ? femu_wc_strict_unknown_session_body : "") == 0);
    /* One byte over: strict answers the unknown-session page and ends the session; emulator 413, kept. */
    fswc_live_post(&srv, pq, limit + 1U, resp, sizeof(resp));
    if (strict != 0) {
      CHECK(fswc_live_status(resp) == 400U);
      CHECK(strcmp(fswc_live_body(resp), femu_wc_strict_unknown_session_body) == 0);
    } else {
      CHECK(fswc_live_status(resp) == 413U && strcmp(fswc_live_body(resp), "") == 0);
    }
    /* A body far over the bound is read and discarded, then answered (production answered 33,554,433 bytes). */
    fswc_live_post(&srv, pq, 33554433U, resp, sizeof(resp));
    CHECK(fswc_live_status(resp) == (strict != 0 ? 400U : 413U));
    /* terminate */
    snprintf(pq, sizeof(pq), "%s" "&RID=4&SID=%s&AID=0&gsessionid=%s&TYPE=terminate", FSWC_PATH, sid, sid);
    fswc_live_post(&srv, pq, 0U, resp, sizeof(resp));
    if (strict != 0) {
      CHECK(fswc_live_status(resp) == 400U && strcmp(fswc_live_body(resp), femu_wc_strict_unknown_session_body) == 0);
    } else {
      CHECK(fswc_live_status(resp) == 200U && strcmp(fswc_live_body(resp), "") == 0);
    }
    /* The unknown-session probe of the partial recording, at 10,485,760 and 10,485,761 bytes. */
    fswc_live_post(&srv,
                   "/google.firestore.v1.Firestore/Write/channel?database=projects%2Fdemo-wc%2Fdatabases%2F(default)"
                   "&VER=8&RID=1&SID=missing-fireemu-byte-probe&AID=0",
                   10485761U, resp, sizeof(resp));
    CHECK(fswc_live_status(resp) == 400U);
    if (strict != 0) CHECK(strcmp(fswc_live_body(resp), femu_wc_strict_unknown_session_body) == 0);
    /* A REST route keeps its own bound: the channel's does not widen it. */
    fswc_live_post(&srv, "/v1/projects/demo-wc/databases/(default)/documents:commit", 11534337U, resp, sizeof(resp));
    CHECK(fswc_live_status(resp) == 400U && strstr(resp, "Request payload size exceeds the limit") != NULL);
    femu_server_destroy(&srv);
  }
}

/* Steps the server and reads what arrived on `fd` (appended at `*got`) for at most `spins` steps, or until one whole
 * response (headers and `Content-Length` body) is in when `until_whole`. */
static void fswc_live_read(femu_server_t *srv, int fd, char *resp, size_t cap, size_t *got, int spins, bool until_whole) {
  for (int spin = 0; spin < spins; spin++) {
    (void)femu_server_step(srv, 1);
    ssize_t r = read(fd, resp + *got, cap - 1U - *got);
    if (r > 0) {
      *got += (size_t)r;
      resp[*got] = '\0';
    }
    if (!until_whole) continue;
    const char *end = strstr(resp, "\r\n\r\n");
    const char *cl = strcasestr(resp, "Content-Length: ");
    if (end != NULL && cl != NULL && cl < end && *got >= (size_t)(end + 4 - resp) + strtoul(cl + 16, NULL, 10)) return;
  }
}

/* Steps the server until it holds a connection with `discard` request bytes still to come, or with `discard` 0 a paused
 * back channel. Loopback delivery has no deadline on a loaded machine, so a fixed number of steps cannot stand for it;
 * the caller then checks what is held. */
static void fswc_live_hold(femu_server_t *srv, uint64_t discard) {
  for (int turn = 0; turn < 5000; turn++) {
    (void)femu_server_step(srv, 1);
    for (size_t i = 0U; i < srv->max_conns; i++) {
      const femu_conn_t *c = &srv->conns[i];
      if (c->active && (discard != 0U ? c->wc_discard_remaining == discard : c->paused_webchannel)) return;
    }
  }
}

/* Reads the interim response to `Expect: 100-continue`. */
static void fswc_live_continue(femu_server_t *srv, int fd, char *resp, size_t cap, size_t *got) {
  static const char k_continue[] = "HTTP/1.1 100 Continue\r\n\r\n";
  for (int turn = 0; turn < 5000 && *got < sizeof(k_continue) - 1U; turn++) fswc_live_read(srv, fd, resp, cap, got, 1, false);
  CHECK(*got == sizeof(k_continue) - 1U && strcmp(resp, k_continue) == 0);
}

static void fswc_server_open(femu_server_t *srv, femu_profile_t *profile, bool strict) {
  femu_profile_init(profile);
  if (strict) femu_profile_set(profile, FEMU_PROFILE_STRICT);
  femu_server_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.project_id = "demo-wc";
  cfg.pinned_clock = true;
  cfg.clock_start = femu_i128_from_sec_nanos(1700003000LL, 0U);
  cfg.profile = profile;
  CHECK(femu_server_init(srv, &cfg));
}

/* Sends `text` on a new connection and returns it. */
static int fswc_live_send(femu_server_t *srv, const char *text) {
  int fd = m7_connect_loopback(srv->bound_firestore_port);
  m7_send_all(srv, fd, text, strlen(text));
  return fd;
}

static FEMU_TEST_NOINLINE void test_shared_storage_response_cap(void) {
  femu_server_t srv;
  femu_profile_t profile;
  fswc_server_open(&srv, &profile, true);
  srv.services.profile.storage_max_object_bytes = 20U * 1024U * 1024U;
  srv.services.profile.storage_spill_object_bytes = 8U * 1024U * 1024U;
  int fd = fswc_live_send(&srv, "POST /v0/b/demo-wc.appspot.com/o?name=small HTTP/1.1\r\n"
                              "Host: 127.0.0.1\r\nAuthorization: Bearer owner\r\nContent-Length: 1\r\n\r\nx");
  char response[4096] = {0};
  size_t got = 0U;
  fswc_live_read(&srv, fd, response, sizeof(response), &got, 2000, true);
  CHECK(strstr(response, "HTTP/1.1 200") != NULL);
  femu_conn_t *shared = NULL;
  for (size_t i = 0; i < FEMU_SERVER_MAX_CONNS; i++) {
    if (srv.conns[i].active && srv.conns[i].proto == FEMU_CONN_PROTO_HTTP1) shared = &srv.conns[i];
  }
  CHECK(shared != NULL);
  CHECK(femu_server_conn_write_limit(shared) == FEMU_STORAGE_SHARED_BODY_BYTES + 262144U);
  const char firestore[] = "GET /v1/projects/demo-wc/databases/(default)/documents/items/missing HTTP/1.1\r\n"
                           "Host: 127.0.0.1\r\nAuthorization: Bearer owner\r\n\r\n";
  m7_send_all(&srv, fd, firestore, sizeof(firestore) - 1U);
  response[0] = '\0';
  got = 0U;
  fswc_live_read(&srv, fd, response, sizeof(response), &got, 2000, true);
  CHECK(strstr(response, "HTTP/1.1 404") != NULL);
  CHECK(shared->active && femu_server_conn_write_limit(shared) == FEMU_STORAGE_SHARED_BODY_BYTES + 262144U);
  close(fd);
  femu_server_destroy(&srv);
}

static FEMU_TEST_NOINLINE void test_fs_webchannel_server_live(void) {
  static char resp[16384];
  femu_profile_t profile;
  femu_server_t srv;
  fswc_server_open(&srv, &profile, false);
  char req[1024];
  size_t got = 0U;
  /* With an `Origin`, the answer names it and varies on it; without one it is `*` and does not vary. */
  snprintf(req, sizeof(req),
           "POST %s&RID=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://localhost:5173\r\n"
           "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 7\r\n\r\ncount=0",
           FSWC_PATH);
  int fd = fswc_live_send(&srv, req);
  fswc_live_read(&srv, fd, resp, sizeof(resp), &got, 2000, true);
  close(fd);
  CHECK(fswc_live_status(resp) == 200U);
  CHECK(strcasestr(resp, "Access-Control-Allow-Origin: http://localhost:5173\r\n") != NULL);
  CHECK(strcasestr(resp, "Vary: Origin\r\n") != NULL);
  const char *hdr = strcasestr(resp, "X-HTTP-Session-Id: ");
  CHECK(hdr != NULL);
  char sid[40];
  size_t sl = 0U;
  while (sl < 39U && hdr[19 + sl] != '\r') {
    sid[sl] = hdr[19 + sl];
    sl++;
  }
  sid[sl] = '\0';
  CHECK(sl == 32U);
  snprintf(req, sizeof(req),
           "POST %s&RID=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/x-www-form-urlencoded\r\n"
           "Content-Length: 7\r\n\r\ncount=0",
           FSWC_PATH);
  got = 0U;
  fd = fswc_live_send(&srv, req);
  fswc_live_read(&srv, fd, resp, sizeof(resp), &got, 2000, true);
  close(fd);
  CHECK(fswc_live_status(resp) == 200U && strcasestr(resp, "Access-Control-Allow-Origin: *\r\n") != NULL);
  CHECK(strcasestr(resp, "Vary:") == NULL);

  /* A back channel with nothing to send is held: no answer, and no request behind it on the connection is read. */
  snprintf(req, sizeof(req),
           "GET %s&RID=rpc&SID=%s&AID=0&TYPE=xmlhttp&CI=1&TO=60000 HTTP/1.1\r\nHost: 127.0.0.1\r\n"
           "Origin: http://localhost:5173\r\n\r\n",
           FSWC_PATH, sid);
  int back = fswc_live_send(&srv, req);
  size_t back_got = 0U;
  fswc_live_hold(&srv, 0U);
  fswc_live_read(&srv, back, resp, sizeof(resp), &back_got, 50, false);
  CHECK(back_got == 0U);
  /* The empty Write handshake fails because it omits the database. */
  snprintf(req, sizeof(req),
           "POST %s&RID=2&SID=%s&AID=0 HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://localhost:5173\r\n"
           "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 34\r\n\r\n"
           "count=1&ofs=0&req0___data__=%%7B%%7D",
           FSWC_PATH, sid);
  got = 0U;
  static char fwd[4096];
  fd = fswc_live_send(&srv, req);
  fswc_live_read(&srv, fd, fwd, sizeof(fwd), &got, 2000, true);
  close(fd);
  CHECK(fswc_live_status(fwd) == 200U);
  fswc_live_read(&srv, back, resp, sizeof(resp), &back_got, 2000, true);
  CHECK(fswc_live_status(resp) == 200U && strstr(fswc_live_body(resp), "the first Write request must name the database") != NULL);
  CHECK(strcasestr(resp, "Access-Control-Allow-Origin: http://localhost:5173\r\n") != NULL);
  /* The connection was resumed: the next request on it is answered (this one, without the session's origin, as an
   * unknown session). */
  snprintf(req, sizeof(req),
           "GET %s&RID=rpc&SID=%s&AID=1&TYPE=xmlhttp&CI=1 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", FSWC_PATH, sid);
  back_got = 0U;
  resp[0] = '\0';
  m7_send_all(&srv, back, req, strlen(req));
  fswc_live_read(&srv, back, resp, sizeof(resp), &back_got, 2000, true);
  CHECK(fswc_live_status(resp) == 400U && strcmp(fswc_live_body(resp), "Error: Unknown SID") == 0);
  close(back);
  femu_server_destroy(&srv);

  /* Strict waits to observe the received body size even when Content-Length declares a byte past the drain cap. */
  fswc_server_open(&srv, &profile, true);
  static const char *const k_declared[] = {"67108864", "67108866"};
  for (size_t i = 0U; i < 2U; i++) {
    snprintf(req, sizeof(req),
             "POST %s&RID=1&SID=nosuch&AID=0 HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://localhost:5173\r\n"
             "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: %s\r\n\r\ncount=0",
             FSWC_PATH, k_declared[i]);
    got = 0U;
    resp[0] = '\0';
    fd = fswc_live_send(&srv, req);
    uint64_t target = (uint64_t)FEMU_WC_MAX_FORM_DRAIN_BYTES + i;
    fswc_live_hold(&srv, target - sizeof("count=0") + 1U);
    fswc_live_read(&srv, fd, resp, sizeof(resp), &got, 20, false);
    CHECK(got == 0U);
    size_t pending = 0U;
    for (size_t slot = 0U; slot < srv.max_conns; slot++) {
      const femu_conn_t *c = &srv.conns[slot];
      if (c->active && c->wc_discard_remaining == target - sizeof("count=0") + 1U) pending++;
    }
    CHECK(pending == 1U);
    if (i != 0U) {
      fswc_live_post_body(&srv, fd, (size_t)target - sizeof("count=0") + 1U, resp, sizeof(resp));
      CHECK(fswc_live_status(resp) == 400U && strcmp(fswc_live_body(resp), femu_wc_strict_unknown_session_body) == 0);
    } else {
      close(fd);
      (void)femu_server_step(&srv, 1);
    }
  }
  /* The drain counts the body bytes that came with the head, and only those: a body one byte over the bound is
   * answered after its last byte, not 10 bytes before it. */
  {
    const size_t declared = FEMU_WC_MAX_FORM_BYTES_STRICT + 1U;
    snprintf(req, sizeof(req),
             "POST %s&RID=1&SID=nosuch&AID=0 HTTP/1.1\r\nHost: 127.0.0.1\r\n"
             "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: %zu\r\n\r\n",
             FSWC_PATH, declared);
    fd = m7_connect_loopback(srv.bound_firestore_port);
#ifdef SO_NOSIGPIPE
    int one = 1;
    CHECK(setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, (socklen_t)sizeof(one)) == 0);
#endif
    size_t head_len = strlen(req);
    char *all = malloc(head_len + declared);
    CHECK(all != NULL);
    memcpy(all, req, head_len);
    memset(all + head_len, 'a', declared);
    size_t total = head_len + declared;
    size_t sent = 0U;
    got = 0U;
    resp[0] = '\0';
    for (int spin = 0; spin < 400000 && sent < total - 10U; spin++) {
      (void)femu_server_step(&srv, 0);
      ssize_t w = send(fd, all + sent, total - 10U - sent, FSWC_SEND_FLAGS);
      if (w > 0) sent += (size_t)w;
      ssize_t r = read(fd, resp + got, sizeof(resp) - 1U - got);
      if (r > 0) {
        got += (size_t)r;
        resp[got] = '\0';
      }
    }
    CHECK(sent == total - 10U);
    fswc_live_read(&srv, fd, resp, sizeof(resp), &got, 200, false);
    CHECK(got == 0U);
    m7_send_all(&srv, fd, all + sent, 10U);
    fswc_live_read(&srv, fd, resp, sizeof(resp), &got, 2000, true);
    CHECK(fswc_live_status(resp) == 400U && strcmp(fswc_live_body(resp), femu_wc_strict_unknown_session_body) == 0);
    free(all);
    close(fd);
  }
  femu_server_destroy(&srv);
}

/* Compare the interim reply and session lifetime on completion, timeout, and closure. */
static FEMU_TEST_NOINLINE void test_fs_webchannel_body_refusal_pict(void) {
  FILE *table = fopen("verification/pict/fs-webchannel-body-refusal.tsv", "r");
  CHECK(table != NULL);
  char row[128];
  CHECK(fgets(row, sizeof(row), table) != NULL && strcmp(row, "Profile\tExpect\tOutcome\n") == 0);
  size_t rows = 0U;
  while (fgets(row, sizeof(row), table) != NULL) {
    char profile_name[12], expect_name[4], outcome[10];
    CHECK(sscanf(row, "%11s\t%3s\t%9s", profile_name, expect_name, outcome) == 3);
    bool strict = strcmp(profile_name, "strict") == 0;
    bool expect = strcmp(expect_name, "yes") == 0;
    bool complete = strcmp(outcome, "complete") == 0;
    bool timeout = strcmp(outcome, "timeout") == 0;
    bool eof = strcmp(outcome, "eof") == 0;
    bool reset = strcmp(outcome, "reset") == 0;
    CHECK(strict || strcmp(profile_name, "emulator") == 0);
    CHECK(expect || strcmp(expect_name, "no") == 0);
    CHECK(complete || timeout || eof || reset);

    femu_server_t srv;
    femu_profile_t profile;
    fswc_server_open(&srv, &profile, strict);
    char req[1024], resp[4096];
    snprintf(req, sizeof(req),
             "POST %s&RID=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://localhost:5173\r\n"
             "Content-Length: 7\r\n\r\ncount=0", FSWC_PATH);
    int fd = fswc_live_send(&srv, req);
    size_t got = 0U;
    fswc_live_read(&srv, fd, resp, sizeof(resp), &got, 2000, true);
    CHECK(got > 0U && fswc_live_status(resp) == 200U);
    const char *hdr = strcasestr(resp, "X-HTTP-Session-Id: ");
    char sid[33];
    CHECK(hdr != NULL && sscanf(hdr, "X-HTTP-Session-Id: %32s", sid) == 1 && strlen(sid) == 32U);
    close(fd);

    size_t declared = (strict ? FEMU_WC_MAX_FORM_BYTES_STRICT : FEMU_WC_MAX_FORM_BYTES_EMULATOR) + 1U;
    snprintf(req, sizeof(req),
             "POST %s&RID=2&SID=%s&AID=0 HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://localhost:5173\r\n"
             "Content-Length: %zu\r\n%s\r\n", FSWC_PATH, sid, declared, expect ? "Expect: 100-continue\r\n" : "");
    fd = fswc_live_send(&srv, req);
    got = 0U;
    fswc_live_hold(&srv, declared);
    if (expect) {
      fswc_live_continue(&srv, fd, resp, sizeof(resp), &got);
    } else {
      fswc_live_read(&srv, fd, resp, sizeof(resp), &got, 20, false);
      CHECK(got == 0U);
    }
    femu_conn_t *pending = NULL;
    for (size_t i = 0U; i < srv.max_conns; i++) {
      if (srv.conns[i].active && srv.conns[i].wc_discard_remaining == declared) {
        CHECK(pending == NULL);
        pending = &srv.conns[i];
      }
    }
    CHECK(pending != NULL && pending->wc_discard_deadline_ms > 0U);
    int wait = femu_fs_webchannel_poll_timeout(&srv, -1);
    CHECK(wait >= 0 && wait <= 30000);

    /* A second connection can use the session while this request still reads its body. */
    snprintf(req, sizeof(req),
             "POST %s&RID=3&SID=%s&AID=0 HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://localhost:5173\r\n"
             "Content-Length: 7\r\n\r\ncount=0", FSWC_PATH, sid);
    size_t other = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, strlen(req),
                                     (uint8_t *)resp, sizeof(resp));
    CHECK(other > 0U && fswc_live_status(resp) == 200U);
    if (complete) {
      fswc_live_post_body(&srv, fd, declared, resp, sizeof(resp));
      CHECK(fswc_live_status(resp) == (strict ? 400U : 413U));
      CHECK(strcasestr(resp, "Access-Control-Allow-Origin: http://localhost:5173\r\n") != NULL);
      CHECK(strcmp(fswc_live_body(resp), strict ? femu_wc_strict_unknown_session_body : "") == 0);
    } else if (timeout) {
      pending->wc_discard_deadline_ms = 1U;
      CHECK(femu_fs_webchannel_poll_timeout(&srv, -1) == 0);
      got = 0U;
      fswc_live_read(&srv, fd, resp, sizeof(resp), &got, 2000, true);
      CHECK(got > 0U && fswc_live_status(resp) == 408U);
      CHECK(strcasestr(resp, "Access-Control-Allow-Origin: http://localhost:5173\r\n") != NULL);
      CHECK(strcmp(fswc_live_body(resp), "{\"error\":{\"code\":408,\"message\":\"request body was not received within "
                                        "the deadline\",\"status\":\"DEADLINE_EXCEEDED\"}}") == 0);
      close(fd);
    } else {
      if (reset) {
        struct linger abortive = {1, 0};
        CHECK(setsockopt(fd, SOL_SOCKET, SO_LINGER, &abortive, (socklen_t)sizeof(abortive)) == 0);
      }
      close(fd);
      (void)femu_server_step(&srv, 0);
    }
    other = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, strlen(req),
                             (uint8_t *)resp, sizeof(resp));
    CHECK(other > 0U && fswc_live_status(resp) == (strict && complete ? 400U : 200U));
    CHECK(femu_fs_webchannel_poll_timeout(&srv, -1) == -1);
    femu_server_destroy(&srv);
    rows++;
  }
  CHECK(feof(table));
  CHECK(fclose(table) == 0);
  CHECK(rows >= 6U);
}


/* The REST body limit is applied to received bytes, not merely a declared length. */
static FEMU_TEST_NOINLINE void test_fs_http_body_refusal_pict(void) {
  FILE *table = fopen("verification/pict/fs-http-body-refusal.tsv", "r");
  CHECK(table != NULL);
  char row[128];
  CHECK(fgets(row, sizeof(row), table) != NULL);
  size_t rows = 0U;
  while (fgets(row, sizeof(row), table) != NULL) {
    char profile_name[12], expect_name[4], arrival[12], outcome[12], size_name[12], route[12];
    CHECK(sscanf(row, "%11s\t%3s\t%11s\t%11s\t%11s\t%11s", profile_name, expect_name, arrival, outcome, size_name, route) == 6);
    bool strict = strcmp(profile_name, "strict") == 0;
    bool expect = strcmp(expect_name, "yes") == 0;
    bool complete = strcmp(outcome, "complete") == 0;
    bool timeout = strcmp(outcome, "timeout") == 0;
    bool early = strcmp(outcome, "early") == 0;
    bool waiting = strcmp(outcome, "waiting") == 0;
    bool commit = strcmp(route, "commit") == 0;
    CHECK(commit || strcmp(route, "query") == 0);
    bool reset = strcmp(outcome, "reset") == 0;
    CHECK(strict || strcmp(profile_name, "emulator") == 0);
    CHECK(expect || strcmp(expect_name, "no") == 0);
    CHECK(complete || timeout || early || waiting || reset || strcmp(outcome, "eof") == 0);
    CHECK(strcmp(arrival, "head") == 0 || strcmp(arrival, "split") == 0 || strcmp(arrival, "coalesced") == 0);
    femu_server_t srv;
    femu_profile_t profile;
    fswc_server_open(&srv, &profile, strict);
    char req[512], resp[4096];
    CHECK(strcmp(size_name, "boundary") == 0 || strcmp(size_name, "large") == 0);
    size_t declared = strcmp(size_name, "large") == 0 ? 16U * 1024U * 1024U + 1U
                                                         : (size_t)FEMU_FIRESTORE_MAX_REQUEST_BYTES + 1U;
    snprintf(req, sizeof(req), "POST /v1/projects/p/databases/(default)/documents:%s HTTP/1.1\r\n"
             "Host: 127.0.0.1\r\nContent-Length: %zu\r\n%s\r\n", commit ? "commit" : "runQuery", declared,
             expect ? "Expect: 100-continue\r\n" : "");
    size_t prefix = strcmp(arrival, "head") == 0 ? 0U : (strcmp(arrival, "split") == 0 ? 1U : 2U);
    if (prefix == 2U) strcat(req, "  ");
    int fd = fswc_live_send(&srv, req);
    size_t got = 0U, refused = commit ? declared : (size_t)FEMU_FIRESTORE_MAX_REQUEST_BYTES + 1U;
    fswc_live_hold(&srv, refused - (prefix == 2U ? prefix : 0U));
    if (expect) {
      fswc_live_continue(&srv, fd, resp, sizeof(resp), &got);
    } else {
      fswc_live_read(&srv, fd, resp, sizeof(resp), &got, 20, false);
      CHECK(got == 0U);
    }
    if (prefix == 1U) {
      m7_send_all(&srv, fd, "  ", prefix);
      fswc_live_hold(&srv, refused - prefix);
    }
    femu_conn_t *pending = NULL;
    for (size_t i = 0U; i < srv.max_conns; i++) {
      if (srv.conns[i].active && srv.conns[i].wc_discard_remaining == refused - prefix) {
        CHECK(pending == NULL);
        pending = &srv.conns[i];
      }
    }
    CHECK(pending != NULL && pending->wc_discard_deadline_ms > 0U);
    if (early || waiting) {
      size_t first = (size_t)FEMU_FIRESTORE_MAX_REQUEST_BYTES + 1U - prefix;
      char *body = malloc(first);
      CHECK(body != NULL);
      memset(body, ' ', first);
      m7_send_all(&srv, fd, body, first);
      free(body);
      got = 0U;
      fswc_live_read(&srv, fd, resp, sizeof(resp), &got, early ? 2000 : 20, false);
      if (early) {
        CHECK(fswc_live_status(resp) == 400U && strstr(fswc_live_body(resp), "11534336") != NULL);
        CHECK(pending->active && pending->wc_discard_responded && pending->wc_discard_remaining > 0U);
      } else {
        CHECK(got == 0U && pending->active && !pending->wc_discard_responded);
      }
      close(fd);
      (void)femu_server_step(&srv, 0);
    } else if (complete) {
      fswc_live_post_body(&srv, fd, declared - prefix, resp, sizeof(resp));
      CHECK(fswc_live_status(resp) == 400U);
      CHECK(strstr(fswc_live_body(resp), "11534336") != NULL);
    } else if (timeout) {
      pending->wc_discard_deadline_ms = 1U;
      got = 0U;
      fswc_live_read(&srv, fd, resp, sizeof(resp), &got, 2000, true);
      CHECK(got > 0U && fswc_live_status(resp) == 408U);
      close(fd);
    } else {
      if (reset) {
        struct linger abortive = {1, 0};
        CHECK(setsockopt(fd, SOL_SOCKET, SO_LINGER, &abortive, (socklen_t)sizeof(abortive)) == 0);
      }
      close(fd);
      (void)femu_server_step(&srv, 0);
    }
    for (int turn = 0; turn < 5000 && pending->active; turn++) (void)femu_server_step(&srv, 1);
    if (pending->active) fprintf(stderr, "HTTP body row still active: %s", row);
    CHECK(!pending->active);
    CHECK(femu_fs_webchannel_poll_timeout(&srv, -1) == -1);
    femu_server_destroy(&srv);
    rows++;
  }
  CHECK(feof(table));
  CHECK(fclose(table) == 0);
  CHECK(rows >= 12U);
}

/* The glue completes a held response inline but dispatches any buffered request from the reactor boundary. */
static FEMU_TEST_NOINLINE void test_fs_webchannel_resume_pict(void) {
  FILE *table = fopen("verification/pict/fs-webchannel-resume.tsv", "r");
  CHECK(table != NULL);
  char row[128];
  CHECK(fgets(row, sizeof(row), table) != NULL && strcmp(row, "Completion\tBuffered\tDisposition\n") == 0);
  size_t rows = 0U;
  while (fgets(row, sizeof(row), table) != NULL) {
    char completion[16], input[16], disposition[8];
    CHECK(sscanf(row, "%15s\t%15s\t%7s", completion, input, disposition) == 3);
    bool replace = strcmp(completion, "replace") == 0;
    bool terminate = strcmp(completion, "terminate") == 0;
    bool readiness = strcmp(input, "readiness") == 0;
    bool missing = strcmp(input, "missing") == 0;
    bool close_pending = strcmp(disposition, "close") == 0;
    CHECK(replace || terminate || strcmp(completion, "forward") == 0);
    CHECK(readiness || missing || strcmp(input, "none") == 0);
    CHECK(close_pending || strcmp(disposition, "keep") == 0);

    static const char kReady[] = "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
    static const char kMissing[] =
        "GET /v1/projects/demo-wc/databases/(default)/documents/c/missing HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
    const char *buffered = readiness ? kReady : missing ? kMissing : "";

    femu_server_t srv;
    femu_profile_t profile;
    fswc_server_open(&srv, &profile, false);
    char req[1024], resp[4096];
    snprintf(req, sizeof(req),
             "POST %s&RID=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 7\r\n\r\ncount=0", FSWC_PATH);
    size_t got = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, strlen(req),
                                   (uint8_t *)resp, sizeof(resp));
    CHECK(got > 0U && fswc_live_status(resp) == 200U);
    const char *hdr = strcasestr(resp, "X-HTTP-Session-Id: ");
    char sid[33];
    CHECK(hdr != NULL && sscanf(hdr, "X-HTTP-Session-Id: %32s", sid) == 1 && strlen(sid) == 32U);

    /* First GET holds its response, the next request belongs to the same HTTP connection. */
    snprintf(req, sizeof(req),
             "GET %s&RID=rpc&SID=%s&AID=0&TYPE=xmlhttp&CI=1&TO=60000 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n%s",
             FSWC_PATH, sid, buffered);
    int back_fd = fswc_live_send(&srv, req);
    got = 0U;
    fswc_live_hold(&srv, 0U);
    fswc_live_read(&srv, back_fd, resp, sizeof(resp), &got, 20, false);
    CHECK(got == 0U);
    femu_conn_t *held = NULL;
    for (size_t i = 0U; i < srv.max_conns; i++) {
      if (srv.conns[i].active && srv.conns[i].paused_webchannel) {
        CHECK(held == NULL);
        held = &srv.conns[i];
      }
    }
    CHECK(held != NULL && held->rlen == strlen(buffered));

    /* Dispatch the ordinary completion from the glue seam so the test can inspect the boundary before stepping. */
    int trigger_fd = fswc_live_send(&srv, kReady);
    got = 0U;
    fswc_live_read(&srv, trigger_fd, resp, sizeof(resp), &got, 2000, true);
    CHECK(got > 0U && fswc_live_status(resp) == 200U);
    femu_conn_t *trigger = NULL;
    for (size_t i = 0U; i < srv.max_conns; i++) {
      if (srv.conns[i].active && &srv.conns[i] != held && srv.conns[i].proto == FEMU_CONN_PROTO_HTTP1) {
        CHECK(trigger == NULL);
        trigger = &srv.conns[i];
      }
    }
    CHECK(trigger != NULL);
    if (replace || terminate) {
      snprintf(req, sizeof(req),
               "GET %s&RID=rpc&SID=%s&AID=0&CI=1&TYPE=%s HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
               FSWC_PATH, sid, replace ? "xmlhttp" : "terminate");
    } else {
      static const char kForm[] = "count=1&ofs=0&req0___data__=%7B%7D";
      snprintf(req, sizeof(req),
               "POST %s&RID=2&SID=%s&AID=0 HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: %zu\r\n\r\n%s",
               FSWC_PATH, sid, sizeof(kForm) - 1U, kForm);
    }
    femu_http1_req_t request;
    CHECK(femu_http1_parse_request(femu_slice_from_cstr(req), 4096U, false, &request) == FEMU_WIRE_OK);
    CHECK(femu_fs_webchannel_serve(&srv, trigger, &request, false));
    CHECK(held->active && !held->paused_webchannel && held->rlen == strlen(buffered));
    CHECK(femu_fs_webchannel_poll_timeout(&srv, -1) == (*buffered ? 0 : -1));
    if (close_pending) {
      uint64_t old_gen = held->gen;
      femu_server_close_conn(&srv, held);
      CHECK(femu_fs_webchannel_poll_timeout(&srv, -1) == -1);
      int reopened[2], reopen_count = 0;
      while (!held->active && reopen_count < 2) {
        int fd = fswc_live_send(&srv, kReady);
        reopened[reopen_count++] = fd;
        got = 0U;
        fswc_live_read(&srv, fd, resp, sizeof(resp), &got, 30, false);
        CHECK(got > 0U && fswc_live_status(resp) == 200U);
        const char *end = strstr(resp, "\r\n\r\n");
        const char *length = strcasestr(resp, "Content-Length: ");
        CHECK(end != NULL && length != NULL && length < end);
        CHECK((size_t)(end + 4 - resp) + strtoul(length + 16, NULL, 10) == got);
      }
      CHECK(held->active && held->gen != old_gen && !held->wc_resume_pending);
      for (int i = 0; i < reopen_count; i++) close(reopened[i]);
    } else {
      got = 0U;
      fswc_live_read(&srv, back_fd, resp, sizeof(resp), &got, 30, false);
      CHECK(got > 0U && fswc_live_status(resp) == 200U);
      const char *end = strstr(resp, "\r\n\r\n");
      const char *length = strcasestr(resp, "Content-Length: ");
      CHECK(end != NULL && length != NULL && length < end);
      size_t first = (size_t)(end + 4 - resp) + strtoul(length + 16, NULL, 10);
      CHECK(first <= got);
      if (*buffered) {
        CHECK(first < got && fswc_live_status(resp + first) == (readiness ? 200U : 404U));
      } else {
        CHECK(first == got);
      }
    }
    close(back_fd);
    close(trigger_fd);
    femu_server_destroy(&srv);
    rows++;
  }
  CHECK(feof(table));
  CHECK(fclose(table) == 0);
  CHECK(rows >= 9U);
}

/* Normal HTTP completion may end a different socket's back channel. Its two buffered requests wait for
 * the next safe reactor boundary, including while Functions is driving only the reentrant pump. */
static void fswc_resume_http(bool reentrant) {
  static const char requests[] =
      "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
      "GET /v1/projects/demo-wc/databases/(default)/documents/c/missing HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
  static const char form[] = "count=1&ofs=0&req0___data__=%7B%7D";
  for (unsigned trigger = 0U; trigger < 3U; trigger++) {
    femu_server_t srv;
    femu_profile_t profile;
    fswc_server_open(&srv, &profile, false);
    char req[1024], resp[4096] = {0}, sid[33];
    int n = snprintf(req, sizeof(req),
                     "POST %s&RID=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 7\r\n\r\ncount=0", FSWC_PATH);
    CHECK(n > 0 && (size_t)n < sizeof(req));
    int open_fd = fswc_live_send(&srv, req);
    size_t got = 0U;
    fswc_live_read(&srv, open_fd, resp, sizeof(resp), &got, 2000, true);
    CHECK(got > 0U && fswc_live_status(resp) == 200U);
    const char *header = strcasestr(resp, "X-HTTP-Session-Id: ");
    CHECK(header != NULL && sscanf(header, "X-HTTP-Session-Id: %32s", sid) == 1 && strlen(sid) == 32U);
    close(open_fd);

    n = snprintf(req, sizeof(req),
                 "GET %s&RID=rpc&SID=%s&AID=0&TYPE=xmlhttp&CI=1&TO=60000 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n%s",
                 FSWC_PATH, sid, requests);
    CHECK(n > 0 && (size_t)n < sizeof(req));
    int back_fd = fswc_live_send(&srv, req);
    femu_conn_t *back = NULL;
    for (unsigned spins = 0U; spins < 100U && back == NULL; spins++) {
      CHECK(femu_server_step(&srv, 1));
      for (size_t i = 0U; i < srv.max_conns; i++) {
        femu_conn_t *candidate = &srv.conns[i];
        if (candidate->active && candidate->paused_webchannel && candidate->rlen == sizeof(requests) - 1U) {
          back = candidate;
          break;
        }
      }
    }
    CHECK(back != NULL);
    uint64_t generation = back->gen;
    if (trigger == 2U) {
      n = snprintf(req, sizeof(req),
                   "POST %s&RID=2&SID=%s&AID=0 HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: %zu\r\n\r\n%s",
                   FSWC_PATH, sid, sizeof(form) - 1U, form);
    } else {
      n = snprintf(req, sizeof(req),
                   "GET %s&RID=rpc&SID=%s&AID=0&CI=1&TYPE=%s HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                   FSWC_PATH, sid, trigger == 0U ? "xmlhttp" : "terminate");
    }
    CHECK(n > 0 && (size_t)n < sizeof(req));
    int trigger_fd;
    if (reentrant) {
      /* After submitting the worker's request, drive only the synchronous-wait pump. */
      trigger_fd = m7_connect_loopback(srv.bound_firestore_port);
      size_t sent = 0U;
      for (unsigned retry = 0U; retry < 100U && sent < (size_t)n; retry++) {
        femu_server_pump_reentrant_once(&srv, 1);
        ssize_t bytes = write(trigger_fd, req + sent, (size_t)n - sent);
        if (bytes > 0) sent += (size_t)bytes;
        else CHECK(bytes < 0 && (errno == ENOTCONN || errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR));
      }
      CHECK(sent == (size_t)n);
    } else {
      trigger_fd = fswc_live_send(&srv, req);
    }
    for (unsigned spins = 0U; spins < 100U && back->paused_webchannel; spins++) {
      if (reentrant) femu_server_pump_reentrant_once(&srv, 1);
      else CHECK(femu_server_step(&srv, 1));
    }
    CHECK(back->active && back->gen == generation && !back->paused_webchannel);
    CHECK(back->rlen == sizeof(requests) - 1U && memcmp(back->rbuf, requests, back->rlen) == 0);
    CHECK(femu_fs_webchannel_poll_timeout(&srv, -1) == 0);
    if (reentrant) {
      back->paused_reentrant = true;
      CHECK(femu_fs_webchannel_poll_timeout(&srv, -1) == -1);
      femu_server_pump_reentrant_once(&srv, 0);
      CHECK(back->wc_resume_pending && back->rlen == sizeof(requests) - 1U);
      back->paused_reentrant = false;
      femu_server_pump_reentrant_once(&srv, 0);
    } else {
      CHECK(femu_server_step(&srv, 0));
    }
    CHECK(back->active && back->gen == generation && back->rlen == 0U);
    CHECK(femu_fs_webchannel_poll_timeout(&srv, -1) == -1);

    got = 0U;
    if (reentrant) {
      for (unsigned i = 0U; i < 120U; i++) {
        ssize_t bytes = read(back_fd, resp + got, sizeof(resp) - 1U - got);
        if (bytes > 0) {
          got += (size_t)bytes;
          resp[got] = '\0';
        } else {
          CHECK(bytes < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR));
        }
        femu_server_pump_reentrant_once(&srv, 1);
      }
    } else {
      fswc_live_read(&srv, back_fd, resp, sizeof(resp), &got, 30, false);
    }
    size_t pos = 0U;
    const uint16_t expected[] = {200U, 200U, 404U};
    for (size_t i = 0U; i < sizeof(expected) / sizeof(expected[0]); i++) {
      CHECK(pos < got && fswc_live_status(resp + pos) == expected[i]);
      const char *head_end = strstr(resp + pos, "\r\n\r\n");
      const char *len = strcasestr(resp + pos, "Content-Length: ");
      CHECK(head_end != NULL && len != NULL && len < head_end);
      size_t body_len = strtoul(len + 16, NULL, 10);
      if (i == 0U && trigger != 2U) CHECK(body_len == 0U);
      pos = (size_t)(head_end + 4 - resp) + body_len;
    }
    CHECK(pos == got);
    close(back_fd);
    close(trigger_fd);
    femu_server_destroy(&srv);
  }
}

static FEMU_TEST_NOINLINE void test_fs_webchannel_resume_public(void) {
  fswc_resume_http(false);
}

static FEMU_TEST_NOINLINE void test_fs_webchannel_resume_reentrant(void) {
  fswc_resume_http(true);
}

static FEMU_TEST_NOINLINE void test_fs_webchannel_reentrant_budget(void) {
  enum { held_count = 66 };
  static const char readiness[] = "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
  femu_server_config_t cfg = {.project_id = "demo-wc", .max_conns = held_count + 4U};
  femu_server_t srv;
  CHECK(femu_server_init(&srv, &cfg));
  char ids[held_count][33];
  int clients[held_count];
  femu_conn_t *held[held_count];
  char req[1024], resp[4096];
  uint64_t last_gen = 0U;
  for (size_t i = 0U; i < held_count; i++) {
    int n = snprintf(req, sizeof(req),
                     "POST %s&RID=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 7\r\n\r\ncount=0", FSWC_PATH);
    CHECK(n > 0 && (size_t)n < sizeof(req));
    size_t got = loopback_exchange(&srv, srv.bound_firestore_port, (const uint8_t *)req, (size_t)n,
                                   (uint8_t *)resp, sizeof(resp));
    CHECK(got > 0U && fswc_live_status(resp) == 200U);
    const char *header = strcasestr(resp, "X-HTTP-Session-Id: ");
    CHECK(header != NULL && sscanf(header, "X-HTTP-Session-Id: %32s", ids[i]) == 1 && strlen(ids[i]) == 32U);
    n = snprintf(req, sizeof(req),
                 "GET %s&SID=%s&RID=rpc&AID=0&CI=1&TO=60000&TYPE=xmlhttp HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n%s",
                 FSWC_PATH, ids[i], readiness);
    CHECK(n > 0 && (size_t)n < sizeof(req));
    clients[i] = fswc_live_send(&srv, req);
    held[i] = NULL;
    for (unsigned spins = 0U; spins < 100U && held[i] == NULL; spins++) {
      CHECK(femu_server_step(&srv, 1));
      for (size_t j = 0U; j < srv.max_conns; j++) {
        femu_conn_t *c = &srv.conns[j];
        if (c->active && c->gen > last_gen && c->paused_webchannel && c->rlen == sizeof(readiness) - 1U) {
          held[i] = c;
          last_gen = c->gen;
          break;
        }
      }
    }
    CHECK(held[i] != NULL);
  }

  int trigger_fd = fswc_live_send(&srv, readiness);
  size_t got = 0U;
  fswc_live_read(&srv, trigger_fd, resp, sizeof(resp), &got, 100, true);
  CHECK(got > 0U && fswc_live_status(resp) == 200U);
  femu_conn_t *trigger = NULL;
  for (size_t i = 0U; i < srv.max_conns; i++) {
    femu_conn_t *c = &srv.conns[i];
    if (c->active && c->gen > last_gen && c->proto == FEMU_CONN_PROTO_HTTP1) trigger = c;
  }
  CHECK(trigger != NULL);
  for (size_t i = 0U; i < held_count; i++) {
    int n = snprintf(req, sizeof(req),
                     "GET %s&SID=%s&RID=rpc&AID=0&CI=1&TYPE=terminate HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                     FSWC_PATH, ids[i]);
    CHECK(n > 0 && (size_t)n < sizeof(req));
    femu_http1_req_t request;
    CHECK(femu_http1_parse_request(femu_slice_from_cstr(req), 4096U, false, &request) == FEMU_WIRE_OK);
    CHECK(femu_fs_webchannel_serve(&srv, trigger, &request, false));
    CHECK(held[i]->active && held[i]->wc_resume_pending);
  }

  held[0]->paused_reentrant = true;
  femu_server_pump_reentrant_once(&srv, 0);
  size_t pending = 0U;
  for (size_t i = 0U; i < held_count; i++) {
    CHECK(held[i]->active);
    pending += held[i]->wc_resume_pending ? 1U : 0U;
  }
  CHECK(pending == 2U && held[0]->wc_resume_pending);
  CHECK(femu_fs_webchannel_poll_timeout(&srv, -1) == 0);
  femu_server_pump_reentrant_once(&srv, 0);
  for (size_t i = 1U; i < held_count; i++) CHECK(!held[i]->wc_resume_pending && held[i]->rlen == 0U);
  CHECK(held[0]->wc_resume_pending && held[0]->rlen == sizeof(readiness) - 1U);
  CHECK(femu_fs_webchannel_poll_timeout(&srv, -1) == -1);
  held[0]->paused_reentrant = false;
  femu_server_pump_reentrant_once(&srv, 0);
  CHECK(!held[0]->wc_resume_pending && held[0]->rlen == 0U);
  for (size_t i = 0U; i < held_count; i++) close(clients[i]);
  close(trigger_fd);
  femu_server_destroy(&srv);
}

#define FSWC_LISTEN_PATH "/google.firestore.v1.Firestore/Listen/channel"
#define FSWC_LISTEN_DB "projects/demo-wc/databases/(default)"
#define FSWC_LISTEN_DOC FSWC_LISTEN_DB "/documents/items/a"

static int fswc_document_poll(femu_server_t *srv, const char *sid, uint64_t aid) {
  char req[512];
  snprintf(req, sizeof(req), "GET " FSWC_LISTEN_PATH "?SID=%s&RID=rpc&AID=%" PRIu64 "&CI=1&TYPE=xmlhttp HTTP/1.1\r\nHost: localhost\r\n\r\n", sid, aid);
  return fswc_live_send(srv, req);
}

static void fswc_document_open(femu_server_t *srv, const char *body, char sid[40]) {
  char req[2048], response[4096];
  size_t got = 0U;
  snprintf(req, sizeof(req), "POST " FSWC_LISTEN_PATH "?database=projects%%2Fdemo-wc%%2Fdatabases%%2F(default)&VER=8&RID=1 HTTP/1.1\r\nHost: localhost\r\nContent-Length: %zu\r\n\r\n%s", strlen(body), body);
  int fd = fswc_live_send(srv, req);
  fswc_live_read(srv, fd, response, sizeof(response), &got, 2000, true);
  close(fd);
  CHECK(fswc_live_status(response) == 200U);
  const char *header = strcasestr(response, "X-HTTP-Session-Id: ");
  CHECK(header != NULL && sscanf(header, "X-HTTP-Session-Id: %39s", sid) == 1);
}

static const femu_json_val_t *fswc_json_get(const femu_json_val_t *v, const char *key) {
  CHECK(v != NULL && v->kind == FEMU_JSON_OBJECT);
  return femu_json_object_get(v, femu_slice_from_cstr(key));
}

static void fswc_json_string_eq(const femu_json_val_t *v, const char *value) {
  if (v == NULL || v->kind != FEMU_JSON_STRING || !femu_slice_eq(v->u.str_val, femu_slice_from_cstr(value))) {
    fprintf(stderr, "Expected WebChannel string %s, got %.*s\n", value,
            v != NULL && v->kind == FEMU_JSON_STRING ? (int)v->u.str_val.len : 0,
            v != NULL && v->kind == FEMU_JSON_STRING ? (const char *)v->u.str_val.ptr : "");
    CHECK(false);
  }
}

static const femu_json_val_t *fswc_document_array(const char *response, femu_arena_t *arena, femu_json_val_t *root) {
  CHECK(fswc_live_status(response) == 200U);
  const char *body = fswc_live_body(response);
  const char *line = strchr(body, '\n');
  CHECK(line != NULL);
  const char *json = line + 1;
  CHECK(strtoull(body, NULL, 10) == strlen(json));
  CHECK(femu_json_parse(femu_slice_from_cstr(json), arena, root) == FEMU_JSON_OK);
  CHECK(root->kind == FEMU_JSON_ARRAY);
  return root->u.array_val.items;
}

static const femu_json_val_t *fswc_document_message(const femu_json_val_t *array, uint64_t aid) {
  CHECK(array->kind == FEMU_JSON_ARRAY && array->u.array_val.count == 2U);
  const femu_json_val_t *items = array->u.array_val.items;
  CHECK(items[0].kind == FEMU_JSON_INT64 && (uint64_t)items[0].u.int64_val == aid);
  CHECK(items[1].kind == FEMU_JSON_ARRAY && items[1].u.array_val.count == 1U);
  return items[1].u.array_val.items;
}

static void fswc_document_target_id(const femu_json_val_t *v, const char *key) {
  const femu_json_val_t *ids = fswc_json_get(v, key);
  CHECK(ids != NULL && ids->kind == FEMU_JSON_ARRAY && ids->u.array_val.count == 1U);
  CHECK(ids->u.array_val.items[0].kind == FEMU_JSON_INT64 && ids->u.array_val.items[0].u.int64_val == 2);
}

static void fswc_document_value(const femu_json_val_t *change, const char *value) {
  fswc_document_target_id(change, "targetIds");
  const femu_json_val_t *doc = fswc_json_get(change, "document");
  fswc_json_string_eq(fswc_json_get(doc, "name"), FSWC_LISTEN_DOC);
  fswc_json_string_eq(fswc_json_get(fswc_json_get(fswc_json_get(doc, "fields"), "n"), "integerValue"), value);
}

static void fswc_document_http(femu_server_t *srv, const char *method, const char *path, const char *body) {
  char req[2048], response[4096];
  size_t got = 0U;
  snprintf(req, sizeof(req), "%s %s HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer owner\r\nContent-Type: application/json\r\nContent-Length: %zu\r\n\r\n%s", method, path, strlen(body), body);
  int fd = fswc_live_send(srv, req);
  fswc_live_read(srv, fd, response, sizeof(response), &got, 2000, true);
  close(fd);
  CHECK(fswc_live_status(response) == 200U);
}

static const char fswc_document_rules[] = "{\"rules\":{\"files\":[{\"name\":\"firestore.rules\",\"content\":\"rules_version = '2'; service cloud.firestore { match /databases/{d}/documents { match /{p=**} { allow get: if true; } } }\"}]}}";

static void fswc_listen_document_case(bool existing, bool deletion, bool held, bool strict) {
  static const char listen[] = "count=1&ofs=0&req0___data__={\"database\":\"" FSWC_LISTEN_DB "\",\"addTarget\":{\"documents\":{\"documents\":[\"" FSWC_LISTEN_DOC "\"]},\"targetId\":2}}";
  femu_profile_t profile;
  femu_server_t srv;
  fswc_server_open(&srv, &profile, strict);
  femu_vclock_init_frozen(&srv.clock, femu_i128_from_sec_nanos(1700000000LL, 123456789U), true);
  fswc_document_http(&srv, "PUT", "/emulator/v1/projects/demo-wc:securityRules", fswc_document_rules);
  if (existing) fswc_document_http(&srv, "PATCH", "/v1/" FSWC_LISTEN_DOC, "{\"fields\":{\"n\":{\"integerValue\":\"1\"}}}");

  char response[16384], sid[40];
  fswc_document_open(&srv, listen, sid);
  int fd = fswc_document_poll(&srv, sid, 0U);
  size_t got = 0U;
  fswc_live_read(&srv, fd, response, sizeof(response), &got, 2000, true);
  close(fd);
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 4096U));
  femu_json_val_t root;
  const femu_json_val_t *items = fswc_document_array(response, &arena, &root);
  size_t initial_count = existing ? 4U : 3U;
  CHECK(root.u.array_val.count == initial_count);
  const femu_json_val_t *add = fswc_json_get(fswc_document_message(items, 1U), "targetChange");
  fswc_json_string_eq(fswc_json_get(add, "targetChangeType"), "ADD");
  fswc_document_target_id(add, "targetIds");
  if (existing) fswc_document_value(fswc_json_get(fswc_document_message(items + 1, 2U), "documentChange"), "1");
  const femu_json_val_t *current = fswc_json_get(fswc_document_message(items + initial_count - 2U, initial_count - 1U), "targetChange");
  fswc_json_string_eq(fswc_json_get(current, "targetChangeType"), "CURRENT");
  fswc_document_target_id(current, "targetIds");
  const femu_json_val_t *boundary = fswc_json_get(fswc_document_message(items + initial_count - 1U, initial_count), "targetChange");
  fswc_json_string_eq(fswc_json_get(boundary, "readTime"), "2023-11-14T22:13:20.123456Z");
  if (strict) CHECK(fswc_json_get(boundary, "targetChangeType") == NULL);
  else fswc_json_string_eq(fswc_json_get(boundary, "targetChangeType"), "NO_CHANGE");

  femu_arena_reset_state(&arena);
  got = 0U;
  if (held) {
    fd = fswc_document_poll(&srv, sid, initial_count);
    fswc_live_hold(&srv, 0U);
    fswc_live_read(&srv, fd, response, sizeof(response), &got, 20, false);
    CHECK(got == 0U);
    size_t waiting = 0U;
    for (size_t i = 0U; i < srv.max_conns; i++) if (srv.conns[i].paused_webchannel) waiting++;
    CHECK(waiting == 1U);
  }
  CHECK(femu_vclock_set(&srv.clock, femu_i128_from_sec_nanos(1700000001LL, 987654321U), false, femu_i128_zero()) == FEMU_CLOCK_OK);
  fswc_document_http(&srv, deletion ? "DELETE" : "PATCH", "/v1/" FSWC_LISTEN_DOC,
                     deletion ? "" : "{\"fields\":{\"n\":{\"integerValue\":\"7\"}}}");
  if (!held) fd = fswc_document_poll(&srv, sid, initial_count);
  fswc_live_read(&srv, fd, response, sizeof(response), &got, 2000, true);
  close(fd);
  items = fswc_document_array(response, &arena, &root);
  CHECK(root.u.array_val.count > 0U);
  const femu_json_val_t *change = fswc_document_message(items, initial_count + 1U);
  if (deletion) {
    const femu_json_val_t *removed = fswc_json_get(change, "documentDelete");
    fswc_json_string_eq(fswc_json_get(removed, "document"), FSWC_LISTEN_DOC);
    fswc_json_string_eq(fswc_json_get(removed, "readTime"), "2023-11-14T22:13:21.987654Z");
    fswc_document_target_id(removed, "removedTargetIds");
  } else {
    const femu_json_val_t *updated = fswc_json_get(change, "documentChange");
    fswc_document_value(updated, "7");
    /* Firestore stores document times at microsecond precision. */
    fswc_json_string_eq(fswc_json_get(fswc_json_get(updated, "document"), "updateTime"), "2023-11-14T22:13:21.987654Z");
  }
  femu_arena_destroy(&arena);
  femu_server_destroy(&srv);
}

static FEMU_TEST_NOINLINE void test_fs_webchannel_listen_document_public(void) {
  FILE *table = fopen("verification/pict/fs-webchannel-document-listen.tsv", "r");
  CHECK(table != NULL);
  char line[256], initial[32], mutation[32], poll[32];
  size_t rows = 0U;
  CHECK(fgets(line, sizeof(line), table) != NULL);
  while (fgets(line, sizeof(line), table) != NULL) {
    CHECK(sscanf(line, "%31s %31s %31s", initial, mutation, poll) == 3);
    CHECK(strcmp(initial, "missing") == 0 || strcmp(initial, "existing") == 0);
    CHECK(strcmp(mutation, "create") == 0 || strcmp(mutation, "update") == 0 || strcmp(mutation, "delete") == 0);
    CHECK(strcmp(poll, "held") == 0 || strcmp(poll, "queued") == 0);
    for (size_t strict = 0U; strict < 2U; strict++)
      fswc_listen_document_case(strcmp(initial, "existing") == 0, strcmp(mutation, "delete") == 0, strcmp(poll, "held") == 0, strict != 0U);
    rows++;
  }
  fclose(table);
  CHECK(rows == 6U);

  /* Exercise both stream constructors against the same Admin catalog, including all pairwise cases. */
  static const char *const modes[] = {"", "\"realtimeUpdatesMode\":\"REALTIME_UPDATES_MODE_ENABLED\"",
                                         "\"realtimeUpdatesMode\":\"REALTIME_UPDATES_MODE_DISABLED\""};
  static const char *const masks[] = {NULL, "updateMask=realtimeUpdatesMode", "updateMask=realtime_updates_mode"};
  for (unsigned profile = 0; profile < 3; ++profile)
  for (unsigned enterprise = 0; enterprise < 2; ++enterprise)
  for (unsigned mode = 0; mode < 3; ++mode)
  for (unsigned operation = 0; operation < 3; ++operation) {
    sf_ctx_t c;
    sf_open(&c, profile ? FEMU_PROFILE_STRICT : FEMU_PROFILE_EMULATOR);
    if (profile == 2) femu_profile_set_production_exact(&c.svc.profile, true);
    femu_slice_t rb;
    char body[512];
    unsigned initial = operation ? 0 : mode;
    unsigned expected = mode ? mode : (enterprise ? 2 : 1);
    snprintf(body, sizeof(body), "{\"locationId\":\"us-central1\",\"type\":\"FIRESTORE_NATIVE\",\"databaseEdition\":\"%s\"%s%s%s}",
             enterprise ? "ENTERPRISE" : "STANDARD", enterprise ? ",\"firestoreDataAccessMode\":\"DATA_ACCESS_MODE_ENABLED\"" : "",
             initial ? "," : "", modes[initial]);
    CHECK(sf2_admin(&c, "POST", SF2_DBS, "databaseId=live", "owner", body, &rb) == 200U);
    CHECK(fsc_has(rb, modes[initial ? initial : (enterprise ? 2 : 1)]));
    if (enterprise) {
      CHECK(fsc_has(rb, "\"firestoreDataAccessMode\":\"DATA_ACCESS_MODE_ENABLED\""));
      CHECK(fsc_has(rb, "\"mongodbCompatibleDataAccessMode\":\"DATA_ACCESS_MODE_DISABLED\""));
    }
    if (operation) {
      snprintf(body, sizeof(body), "{%s}", modes[mode]);
      CHECK(sf2_admin(&c, "PATCH", SF2_DBS "/live", masks[operation], "owner", body, &rb) == 200U);
      CHECK(fsc_has(rb, modes[expected]));
    }
    CHECK(sf2_admin(&c, "GET", SF2_DBS "/live", NULL, "owner", NULL, &rb) == 200U && fsc_has(rb, modes[expected]));
    CHECK(sf2_admin(&c, "GET", SF2_DBS, NULL, "owner", NULL, &rb) == 200U && fsc_has(rb, modes[expected]));
    CHECK(sf2_admin(&c, "GET", SF2_DBS "/(default)", NULL, "owner", NULL, &rb) == 200U && fsc_has(rb, modes[1]));
    uint8_t req[512];
    size_t rn = sf_listen_request_in(req, "projects/p1/databases/live", "projects/p1/databases/live/documents/c/a");
    for (unsigned web = 0; web < 2; ++web) {
      femu_grpc_listen_stream_t *ls = web ? femu_services_wc_listen_stream_create(&c.svc) : femu_services_listen_stream_create(&c.svc);
      uint32_t code = 99U;
      const char *message = NULL;
      uint8_t *frames = NULL;
      size_t length = 0U;
      CHECK(ls && femu_services_listen_stream_step(&c.svc, ls, femu_slice_from_cstr("Bearer owner"), femu_slice_from_bytes(req, rn),
                                                   c.now, &c.arena, &code, &message, &frames, &length));
      if (profile && expected == 2) {
        CHECK(code == FEMU_GRPC_FAILED_PRECONDITION && length == 0U);
        CHECK(message && strcmp(message, "Realtime updates are disabled for this database.") == 0);
      } else {
        CHECK(code == FEMU_GRPC_OK && length > 0U);
      }
      free(frames);
      femu_services_listen_stream_destroy(ls);
    }
    sf_close(&c);
  }
  {
    sf_ctx_t c;
    sf_open(&c, FEMU_PROFILE_STRICT);
    femu_slice_t rb;
    CHECK(sf2_admin(&c, "POST", SF2_DBS, "databaseId=dual", "owner",
                    "{\"locationId\":\"us-central1\",\"type\":\"FIRESTORE_NATIVE\",\"realtimeUpdatesMode\":\"INVALID\"}", &rb) == 400U);
    CHECK(sf2_admin(&c, "POST", SF2_DBS, "databaseId=dual", "owner",
                    "{\"locationId\":\"us-central1\",\"type\":\"FIRESTORE_NATIVE\",\"databaseEdition\":\"ENTERPRISE\","
                    "\"firestoreDataAccessMode\":\"DATA_ACCESS_MODE_ENABLED\",\"mongodbCompatibleDataAccessMode\":\"DATA_ACCESS_MODE_ENABLED\"}", &rb) == 200U);
    CHECK(fsc_has(rb, "\"firestoreDataAccessMode\":\"DATA_ACCESS_MODE_ENABLED\""));
    CHECK(fsc_has(rb, "\"mongodbCompatibleDataAccessMode\":\"DATA_ACCESS_MODE_ENABLED\""));
    CHECK(sf2_admin(&c, "PATCH", SF2_DBS "/dual", "updateMask=realtimeUpdatesMode", "owner", "{\"realtimeUpdatesMode\":42}", &rb) == 400U);
    CHECK(sf2_admin(&c, "PATCH", SF2_DBS "/dual", "updateMask=concurrencyMode", "owner",
                    "{\"realtimeUpdatesMode\":\"REALTIME_UPDATES_MODE_ENABLED\"}", &rb) == 200U && fsc_has(rb, modes[2]));
    sf_close(&c);
  }

  /* The field reads like the other enums of a database: a name, a number or nothing. */
  {
    static const struct {
      const char *json;
      unsigned set; /* 0 unspecified, 1 enabled, 2 disabled, 3 refused */
    } values[] = {{"null", 0}, {"\"REALTIME_UPDATES_MODE_UNSPECIFIED\"", 0}, {"0", 0},
                  {"\"REALTIME_UPDATES_MODE_ENABLED\"", 1}, {"1", 1}, {"1.0", 1}, {"\"REALTIME_UPDATES_MODE_DISABLED\"", 2}, {"2", 2},
                  {"\"ENABLED\"", 3}, {"\"\"", 3}, {"3", 3}, {"-1", 3}, {"1.5", 3}, {"true", 3}, {"{}", 3}, {"[1]", 3}};
    for (unsigned i = 0; i < sizeof(values) / sizeof(values[0]); ++i)
    for (unsigned enterprise = 0; enterprise < 2; ++enterprise) {
      sf_ctx_t c;
      sf_open(&c, FEMU_PROFILE_STRICT);
      femu_slice_t rb;
      char body[512];
      unsigned set = values[i].set, fallback = enterprise ? 2 : 1;
      snprintf(body, sizeof(body), "{\"locationId\":\"us-central1\",\"type\":\"FIRESTORE_NATIVE\",\"databaseEdition\":\"%s\",\"realtimeUpdatesMode\":%s}",
               enterprise ? "ENTERPRISE" : "STANDARD", values[i].json);
      CHECK(sf2_admin(&c, "POST", SF2_DBS, "databaseId=live", "owner", body, &rb) == (set == 3 ? 400U : 200U));
      if (set == 3) {
        CHECK(fsc_has(rb, "Invalid value at 'database.realtime_updates_mode' (type.googleapis.com/google.firestore.admin.v1.Database.RealtimeUpdatesMode), "));
        CHECK(fsc_has(rb, "\"@type\":\"type.googleapis.com/google.rpc.BadRequest\",\"fieldViolations\":[{\"field\":\"database.realtime_updates_mode\""));
        CHECK(sf2_admin(&c, "GET", SF2_DBS "/live", NULL, "owner", NULL, &rb) == 404U);
        snprintf(body, sizeof(body), "{\"locationId\":\"us-central1\",\"type\":\"FIRESTORE_NATIVE\"%s}", enterprise ? ",\"databaseEdition\":\"ENTERPRISE\"" : "");
        CHECK(sf2_admin(&c, "POST", SF2_DBS, "databaseId=live", "owner", body, &rb) == 200U);
      }
      CHECK(fsc_has(rb, modes[set == 0 || set == 3 ? fallback : set]));
      /* Turn the mode over first, so a patch that sets it and one that leaves it show. */
      for (unsigned before = 1; before < 3; ++before)
      for (unsigned mask = 0; mask < 3; ++mask) {
        snprintf(body, sizeof(body), "{%s}", modes[before]);
        CHECK(sf2_admin(&c, "PATCH", SF2_DBS "/live", masks[1], "owner", body, &rb) == 200U && fsc_has(rb, modes[before]));
        snprintf(body, sizeof(body), "{\"realtimeUpdatesMode\":%s}", values[i].json);
        CHECK(sf2_admin(&c, "PATCH", SF2_DBS "/live", masks[mask], "owner", body, &rb) == (set == 3 ? 400U : 200U));
        if (set == 3) CHECK(fsc_has(rb, "\"fieldViolations\":[{\"field\":\"database.realtime_updates_mode\""));
        CHECK(sf2_admin(&c, "GET", SF2_DBS "/live", NULL, "owner", NULL, &rb) == 200U && fsc_has(rb, modes[set == 0 || set == 3 ? before : set]));
      }
      sf_close(&c);
    }

    /* The database's ID and the mask are read before the body, and the older fields before this one. */
    sf_ctx_t c;
    sf_open(&c, FEMU_PROFILE_STRICT);
    femu_slice_t rb;
    CHECK(sf2_admin(&c, "POST", SF2_DBS, "databaseId=A", "owner", "{\"realtimeUpdatesMode\":\"NOPE\"}", &rb) == 400U);
    CHECK(fsc_has(rb, "database_id should be") && !fsc_has(rb, "realtime"));
    CHECK(sf2_admin(&c, "POST", SF2_DBS, "databaseId=live", "owner", "{\"type\":\"NOPE\",\"realtimeUpdatesMode\":\"NOPE\"}", &rb) == 400U);
    CHECK(fsc_has(rb, "'database.type'") && !fsc_has(rb, "realtime"));
    CHECK(sf2_admin(&c, "POST", SF2_DBS, "databaseId=live", "owner", "{\"realtimeUpdatesMode\":\"NOPE\"}", &rb) == 400U);
    CHECK(fsc_has(rb, "'database.realtime_updates_mode'") && !fsc_has(rb, "location_id"));
    CHECK(sf2_admin(&c, "PATCH", SF2_DBS "/(default)", "updateMask=nope", "owner", "{\"realtimeUpdatesMode\":\"NOPE\"}", &rb) == 400U);
    CHECK(fsc_has(rb, "Invalid updateMask") && !fsc_has(rb, "realtime"));
    CHECK(sf2_admin(&c, "PATCH", SF2_DBS "/missing", NULL, "owner", "{\"realtimeUpdatesMode\":\"NOPE\"}", &rb) == 400U);
    CHECK(fsc_has(rb, "'database.realtime_updates_mode'"));
    sf_close(&c);
  }

  /* A toggle leaves an open channel intact but blocks a second channel until re-enabled. */
  {
    static const char request[] = "count=1&ofs=0&req0___data__={\"database\":\"" FSWC_LISTEN_DB "\",\"addTarget\":{\"documents\":{\"documents\":[\"" FSWC_LISTEN_DOC "\"]},\"targetId\":2}}";
    femu_server_t srv;
    femu_profile_t profile;
    fswc_server_open(&srv, &profile, true);
    fswc_document_http(&srv, "PUT", "/emulator/v1/projects/demo-wc:securityRules", fswc_document_rules);
    char active[40], fresh[40], response[16384];
    fswc_document_open(&srv, request, active);
    for (unsigned step = 0; step < 4; ++step) {
      if (step == 1) {
        fswc_document_http(&srv, "PATCH", "/v1/" FSWC_LISTEN_DB "?updateMask=realtimeUpdatesMode",
                           "{\"realtimeUpdatesMode\":\"REALTIME_UPDATES_MODE_DISABLED\"}");
        fswc_document_http(&srv, "PATCH", "/v1/" FSWC_LISTEN_DOC, "{\"fields\":{}}");
      }
      if (step == 3)
        fswc_document_http(&srv, "PATCH", "/v1/" FSWC_LISTEN_DB "?updateMask=realtime_updates_mode",
                           "{\"realtimeUpdatesMode\":\"REALTIME_UPDATES_MODE_ENABLED\"}");
      if (step >= 2) fswc_document_open(&srv, request, fresh);
      int fd = fswc_document_poll(&srv, step < 2 ? active : fresh, step == 1 ? 3U : 0U);
      size_t got = 0U;
      fswc_live_read(&srv, fd, response, sizeof(response), &got, 2000, true);
      close(fd);
      if (step == 2) {
        CHECK(strstr(response, "FAILED_PRECONDITION") && strstr(response, "Realtime updates are disabled for this database."));
        CHECK(!strstr(response, "targetChange"));
      } else if (!strstr(response, step == 1 ? "documentChange" : "CURRENT")) {
        fprintf(stderr, "Unexpected WebChannel response at step %u: %s\n", step, response);
        CHECK(false);
      }
    }
    femu_server_destroy(&srv);
  }
}

static FEMU_TEST_NOINLINE void test_fs_webchannel_listen_appcheck(void) {
  static const char body[] = "count=1&ofs=0&req0___data__={\"database\":\"projects/demo-wc/databases/(default)\",\"addTarget\":{\"documents\":{\"documents\":[\"projects/demo-wc/databases/(default)/documents/items/a\"]},\"targetId\":2}}";
  static const char other_body[] = "count=1&ofs=0&req0___data__={\"database\":\"projects/demo-other/databases/(default)\",\"addTarget\":{\"documents\":{\"documents\":[\"projects/demo-other/databases/(default)/documents/items/a\"]},\"targetId\":2}}";
  static const char config[] = "{\"enabled\":true,\"tokenSigning\":\"instance-rsa\",\"services\":{\"firestore\":\"enforced\"}}";
  FILE *table = fopen("verification/pict/fs-webchannel-appcheck.tsv", "r"); CHECK(table != NULL);
  char line[256], source[32], credential[32], replacement[32], database[32]; size_t rows = 0U;
  CHECK(fgets(line, sizeof(line), table) != NULL);
  while (fgets(line, sizeof(line), table) != NULL) {
    CHECK(sscanf(line, "%31s %31s %31s %31s", source, credential, replacement, database) == 4);
    bool valid = strcmp(credential, "valid") == 0;
    bool cross_project = strcmp(database, "other") == 0;
    CHECK(cross_project || strcmp(database, "same") == 0);
    bool duplicate = strcmp(credential, "duplicate") == 0;
    CHECK(valid || duplicate || strcmp(credential, "invalid") == 0 || strcmp(credential, "missing") == 0);
    CHECK(strcmp(source, "none") == 0 || strcmp(source, "http") == 0 || strcmp(source, "form") == 0 || strcmp(source, "query") == 0);
    femu_server_t srv; femu_profile_t profile; fswc_server_open(&srv, &profile, false);
    char err[256]; CHECK(femu_appcheck_configure(srv.services.appcheck, femu_slice_from_cstr(config), err, sizeof(err)));
    femu_arena_t arena; CHECK(femu_arena_init(&arena, 4096U)); femu_slice_t token;
    CHECK(femu_appcheck_mint_test_token(srv.services.appcheck, femu_slice_from_cstr("demo-wc"), femu_slice_from_cstr("1:1234567890:web:test"), 1700000000LL, 1700010000LL, &arena, &token));
    char req[8192], resp[16384], sid[40], payload[4096], query[4096]; size_t got = 0U;
    const char *presented = (valid || duplicate) ? (const char *)token.ptr : "invalid";
    int presented_len = (valid || duplicate) ? (int)token.len : 7;
    const char *map_body = cross_project ? other_body : body;
    if (strcmp(source, "form") == 0) snprintf(payload, sizeof(payload), "headers=X-Firebase-AppCheck%%3A%%20%.*s%%0D%%0A&%s", presented_len, presented, map_body);
    else snprintf(payload, sizeof(payload), "%s", map_body);
    if (strcmp(source, "query") == 0) snprintf(query, sizeof(query), "&$httpHeaders=X-Firebase-AppCheck%%3A%%20%.*s%%0D%%0A", presented_len, presented);
    else query[0] = '\0';
    bool http_header = strcmp(source, "http") == 0;
    int n = snprintf(req, sizeof(req), "POST /google.firestore.v1.Firestore/Listen/channel?database=projects%%2Fdemo-wc%%2Fdatabases%%2F(default)&VER=8&RID=1%s HTTP/1.1\r\nHost: localhost\r\n%s%.*s%s%sContent-Length: %zu\r\n\r\n%s", query, http_header ? "X-Firebase-AppCheck: " : "", http_header ? presented_len : 0, http_header ? presented : "", http_header ? "\r\n" : "", duplicate ? "X-Firebase-AppCheck: invalid\r\nX-Firebase-AppCheck: invalid\r\n" : "", strlen(payload), payload);
    CHECK(n > 0 && (size_t)n < sizeof(req));
    int fd = fswc_live_send(&srv, req); fswc_live_read(&srv, fd, resp, sizeof(resp), &got, 2000, true); close(fd);
    CHECK(fswc_live_status(resp) == 200U);
    const char *hdr = strcasestr(resp, "X-HTTP-Session-Id: "); CHECK(hdr && sscanf(hdr, "X-HTTP-Session-Id: %39s", sid) == 1);
    snprintf(req, sizeof(req), "GET /google.firestore.v1.Firestore/Listen/channel?SID=%s&RID=rpc&AID=0&CI=1&TYPE=xmlhttp HTTP/1.1\r\nHost: localhost\r\n\r\n", sid);
    fd = fswc_live_send(&srv, req); got = 0U; fswc_live_read(&srv, fd, resp, sizeof(resp), &got, 2000, true); close(fd);
    CHECK(fswc_live_status(resp) == 200U);
    if (valid && !cross_project) {
      CHECK(strstr(resp, "CURRENT") != NULL && strstr(resp, "UNIMPLEMENTED") == NULL);
      if (strcmp(replacement, "none") != 0) {
        bool same = strcmp(replacement, "same") == 0;
        bool other = strcmp(replacement, "different") == 0;
        bool rotated = strcmp(replacement, "rotated") == 0;
        CHECK(same || other || rotated || strcmp(replacement, "invalid") == 0);
        femu_slice_t replacement_token = token;
        if (rotated) femu_appcheck_rotate_epochs(srv.services.appcheck);
        if (other || rotated) CHECK(femu_appcheck_mint_test_token(srv.services.appcheck, femu_slice_from_cstr("demo-wc"), femu_slice_from_cstr(other ? "1:1234567890:web:other" : "1:1234567890:web:test"), 1700000000LL, 1700010000LL, &arena, &replacement_token));
        snprintf(req, sizeof(req), "GET /google.firestore.v1.Firestore/Listen/channel?SID=%s&RID=rpc&AID=%s&CI=1&TYPE=xmlhttp HTTP/1.1\r\nHost: localhost\r\nX-Firebase-AppCheck: %.*s\r\n\r\n",
                 sid, same ? "0" : "999999", (same || other || rotated) ? (int)replacement_token.len : 7,
                 (same || other || rotated) ? (const char *)replacement_token.ptr : "invalid");
        fd = fswc_live_send(&srv, req); got = 0U; fswc_live_read(&srv, fd, resp, sizeof(resp), &got, 2000, true); close(fd);
        CHECK(fswc_live_status(resp) == 200U);
        if (same) CHECK(strstr(resp, "CURRENT") != NULL && strstr(resp, "PERMISSION_DENIED") == NULL);
        else { CHECK(strstr(resp, "PERMISSION_DENIED") != NULL); CHECK(strstr(resp, "targetChange") == NULL && strstr(resp, "documentChange") == NULL); }
      }
    } else {
      CHECK(strstr(resp, "PERMISSION_DENIED") != NULL && strstr(resp, "documentChange") == NULL);
      CHECK(strstr(resp, strcmp(credential, "missing") == 0 ? "App Check token is required" : "App Check token is invalid") != NULL);
    }
    femu_arena_destroy(&arena); femu_server_destroy(&srv); rows++;
  }
  fclose(table); CHECK(rows == 20U);
}

/* A target resumed at a read time, without a token: the client may hold documents changed or deleted since then, so
 * RESET comes before the current ones, as on the gRPC stream. A target that resumes nothing has no RESET. */
static void fswc_listen_read_time_case(bool query, bool existing, bool resumed, bool strict) {
  static const char rules[] = "{\"rules\":{\"files\":[{\"name\":\"firestore.rules\",\"content\":\"rules_version = '2'; service cloud.firestore { match /databases/{d}/documents { match /{p=**} { allow read: if true; } } }\"}]}}";
  femu_profile_t profile;
  femu_server_t srv;
  fswc_server_open(&srv, &profile, strict);
  femu_vclock_init_frozen(&srv.clock, femu_i128_from_sec_nanos(1700000000LL, 123456789U), true);
  fswc_document_http(&srv, "PUT", "/emulator/v1/projects/demo-wc:securityRules", rules);
  fswc_document_http(&srv, "PATCH", "/v1/" FSWC_LISTEN_DOC, "{\"fields\":{\"n\":{\"integerValue\":\"1\"}}}");
  CHECK(femu_vclock_set(&srv.clock, femu_i128_from_sec_nanos(1700000005LL, 0U), false, femu_i128_zero()) == FEMU_CLOCK_OK);
  if (existing) fswc_document_http(&srv, "PATCH", "/v1/" FSWC_LISTEN_DOC, "{\"fields\":{\"n\":{\"integerValue\":\"7\"}}}");
  else fswc_document_http(&srv, "DELETE", "/v1/" FSWC_LISTEN_DOC, "");

  char listen[1024], sid[40], response[16384];
  snprintf(listen, sizeof(listen), "count=1&ofs=0&req0___data__={\"database\":\"" FSWC_LISTEN_DB "\",\"addTarget\":{%s,%s\"targetId\":2}}",
           query ? "\"query\":{\"parent\":\"" FSWC_LISTEN_DB "/documents\",\"structuredQuery\":{\"from\":[{\"collectionId\":\"items\"}]}}"
                 : "\"documents\":{\"documents\":[\"" FSWC_LISTEN_DOC "\"]}",
           resumed ? "\"readTime\":\"2023-11-14T22:13:22Z\"," : "");
  fswc_document_open(&srv, listen, sid);
  int fd = fswc_document_poll(&srv, sid, 0U);
  size_t got = 0U;
  fswc_live_read(&srv, fd, response, sizeof(response), &got, 2000, true);
  close(fd);
  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 4096U));
  femu_json_val_t root;
  const femu_json_val_t *items = fswc_document_array(response, &arena, &root);
  const char *const wanted[] = {"ADD", resumed ? "RESET" : NULL, existing ? "7" : NULL, "CURRENT"};
  uint64_t aid = 0U;
  for (size_t i = 0U; i < sizeof(wanted) / sizeof(wanted[0]); i++) {
    if (wanted[i] == NULL) continue;
    CHECK(aid < root.u.array_val.count);
    const femu_json_val_t *message = fswc_document_message(items + aid, aid + 1U);
    aid++;
    if (i == 2U) {
      fswc_document_value(fswc_json_get(message, "documentChange"), wanted[i]);
      continue;
    }
    const femu_json_val_t *change = fswc_json_get(message, "targetChange");
    fswc_json_string_eq(fswc_json_get(change, "targetChangeType"), wanted[i]);
    fswc_document_target_id(change, "targetIds");
  }
  CHECK(root.u.array_val.count == aid + 1U);
  const femu_json_val_t *boundary = fswc_json_get(fswc_document_message(items + aid, aid + 1U), "targetChange");
  CHECK(fswc_json_get(boundary, "readTime") != NULL && fswc_json_get(boundary, "resumeToken") != NULL);
  femu_arena_destroy(&arena);
  femu_server_destroy(&srv);
}

static FEMU_TEST_NOINLINE void test_fs_webchannel_listen_read_time(void) {
  for (unsigned bits = 0U; bits < 16U; bits++)
    fswc_listen_read_time_case((bits & 1U) != 0U, (bits & 2U) != 0U, (bits & 4U) != 0U, (bits & 8U) != 0U);
}

static FEMU_TEST_NOINLINE void test_fs_webchannel_listen_reset(void) {
  femu_server_t srv;
  femu_profile_t profile;
  fswc_server_open(&srv, &profile, false);
  fswc_document_http(&srv, "PATCH", "/v1/" FSWC_LISTEN_DOC, "{\"fields\":{\"n\":{\"integerValue\":\"991991\"}}}");
  static const char listen[] = "count=1&ofs=0&req0___data__={\"database\":\"" FSWC_LISTEN_DB "\",\"addTarget\":{\"documents\":{\"documents\":[\"" FSWC_LISTEN_DOC "\"]},\"targetId\":2}}";
  char active[40], idle[40];
  fswc_document_open(&srv, listen, active);
  fswc_document_open(&srv, "count=0", idle);

  char req[4096], response[4096];
  int n = snprintf(req, sizeof(req), "POST /v1/sessions/default/reset HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer %s\r\nContent-Length: 2\r\n\r\n{}", srv.control_token);
  CHECK(n > 0 && (size_t)n < sizeof(req));
  size_t length = loopback_exchange(&srv, srv.bound_http_port, (const uint8_t *)req, (size_t)n,
                                   (uint8_t *)response, sizeof(response) - 1U);
  CHECK(length < sizeof(response));
  response[length] = '\0';
  CHECK(fswc_live_status(response) == 200U);

  femu_arena_t arena;
  CHECK(femu_arena_init(&arena, 4096U));
  const char *const sessions[] = {active, idle};
  for (size_t i = 0U; i < sizeof(sessions) / sizeof(sessions[0]); i++) {
    int fd = fswc_document_poll(&srv, sessions[i], 0U);
    size_t got = 0U;
    fswc_live_read(&srv, fd, response, sizeof(response), &got, 2000, true);
    close(fd);
    femu_json_val_t root;
    const femu_json_val_t *items = fswc_document_array(response, &arena, &root);
    CHECK(root.u.array_val.count == 1U);
    const femu_json_val_t *error = fswc_json_get(fswc_document_message(items, 1U), "error");
    fswc_json_string_eq(fswc_json_get(error, "status"), "ABORTED");
    femu_arena_reset_state(&arena);
  }
  femu_arena_destroy(&arena);
  femu_server_destroy(&srv);
}
