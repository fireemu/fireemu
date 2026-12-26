/* Check the actual resource visitors, linked lists and frame callback against bounded ownership and order assertions. */
#define FEMU_SCALAR_SCANS 1
#include <assert.h>
#include <stdint.h>
#include <stdlib.h>

#include "../../native/base/femu_arena.c"
#include "../../native/rtdb/femu_rtdb_rest.c"
#include "../../native/rtdb/femu_rtdb_server.c"

size_t nondet_size(void);
uint8_t nondet_u8(void);
uint64_t nondet_u64(void);
bool nondet_bool(void);

typedef struct {
  size_t used;
  const uint8_t *names[6];
  uint64_t ids[6];
  bool is_stream[6];
} expected_roots_t;

static void check_root(void *ctx, femu_slice_t ns, uint64_t id, size_t count, bool sse) {
  expected_roots_t *expected = ctx;
  assert(expected->used < 6U);
  size_t at = expected->used++;
  assert(ns.ptr == expected->names[at] && ns.len == 1U);
  assert(id == expected->ids[at] && count == 1U);
  assert(sse == expected->is_stream[at]);
}

void proof_rtdb_rest_visitors(void) {
  rtdb_subscription_t streams[2];
  ws_t sockets[2];
  ws_listen_t listens[2][2];
  size_t n = nondet_size(), total = 0U;
  __CPROVER_assume(n <= 2U);
  expected_roots_t expected = {0};
  for (size_t i = 0U; i < n; ++i) {
    streams[i].next = i + 1U < n ? &streams[i + 1U] : NULL;
    streams[i].resource_id = nondet_u64();
    streams[i].ns_len = 1U;
    streams[i].ns[0] = nondet_u8();
    expected.names[total] = streams[i].ns;
    expected.ids[total] = streams[i].resource_id;
    expected.is_stream[total++] = true;
  }
  for (size_t i = 0U; i < 2U; ++i) {
    size_t m = nondet_size();
    __CPROVER_assume(m <= 2U);
    sockets[i].next = i == 0U ? &sockets[1] : NULL;
    sockets[i].name[0] = nondet_u8();
    sockets[i].ns = femu_slice_from_bytes(sockets[i].name, 1U);
    sockets[i].listens = m == 0U ? NULL : &listens[i][0];
    for (size_t j = 0U; j < m; ++j) {
      listens[i][j].next = j + 1U < m ? &listens[i][j + 1U] : NULL;
      listens[i][j].resource_id = nondet_u64();
      expected.names[total] = sockets[i].name;
      expected.ids[total] = listens[i][j].resource_id;
      expected.is_stream[total++] = false;
    }
  }
  femu_rtdb_db_t db = {.sockets = &sockets[0]};
  rtdb_server_t server = {.subscriptions = n ? &streams[0] : NULL, .db = &db};
  femu_rtdb_visit_resources(NULL, check_root, &expected);
  assert(!expected.used);
  femu_rtdb_visit_resources(&server, check_root, &expected);
  assert(expected.used == total);
}

void proof_rtdb_rest_unlink(void) {
  rtdb_subscription_t *sub = calloc(1U, sizeof(*sub));
  ws_listen_t *listen = calloc(1U, sizeof(*listen));
  if (!sub || !listen) {
    free(sub);
    free(listen);
    return;
  }
  rtdb_subscription_t first = {0}, last = {0};
  ws_listen_t start = {0}, end = {0};
  bool prefix = nondet_bool(), suffix = nondet_bool();
  first.next = sub;
  sub->next = suffix ? &last : NULL;
  rtdb_server_t server = {.subscriptions = prefix ? &first : sub};
  remove_subscription(&server, NULL);
  remove_subscription(&server, sub);
  assert(server.subscriptions == (prefix ? &first : (suffix ? &last : NULL)));
  if (prefix) assert(first.next == (suffix ? &last : NULL));
  assert(!last.next);

  start.next = listen;
  listen->next = suffix ? &end : NULL;
  ws_listen_t *head = prefix ? &start : listen;
  ws_remove(prefix ? &start.next : &head);
  assert(head == (prefix ? &start : (suffix ? &end : NULL)));
  if (prefix) assert(start.next == (suffix ? &end : NULL));
  assert(!end.next);
}

typedef struct {
  bool success;
  size_t calls;
  femu_slice_t expected;
} send_result_t;

static bool check_frame(void *ctx, femu_slice_t bytes) {
  send_result_t *result = ctx;
  assert(result->calls == 0U);
  assert(result->expected.ptr == bytes.ptr && result->expected.len == bytes.len);
  ++result->calls;
  return result->success;
}

void proof_rtdb_rest_frame(void) {
  uint8_t payload[4];
  size_t n = nondet_size();
  __CPROVER_assume(n <= sizeof(payload));
  bool failed = nondet_bool();
  send_result_t result = {.success = nondet_bool(), .expected = {payload, n}};
  ws_t ws = {.failed = failed, .send = check_frame, .ctx = &result};
  ws_frame(&ws, payload, n);
  assert(result.calls == (failed ? 0U : 1U));
  assert(ws.failed == (failed || !result.success));
  if (ws.failed) {
    ws_frame(&ws, payload, n);
    assert(result.calls == (failed ? 0U : 1U));
    assert(ws.failed);
  }
}

/* Model the parser contract for the fixed valid claims below. The live SSE tests exercise the parser itself. */
bool femu_rtdb_auth_from_claims(femu_slice_t claims, bool strict, femu_arena_t *arena,
                                const femu_rtdb_json_t **auth, bool *oom, const femu_rtdb_json_t **raw) {
  assert(claims.len != 0U && !strict);
  *auth = nondet_bool() ? femu_arena_alloc(arena, sizeof(**auth)) : NULL;
  if (raw) *raw = *auth;
  *oom = *auth == NULL;
  return !*oom;
}

const femu_rtdb_json_t *femu_rtdb_json_member(const femu_rtdb_json_t *json, const char *key) {
  static const femu_rtdb_json_t exp = {.kind = FEMU_RTDB_JSON_NUMBER, .number.i = 2};
  assert(json && key[0] == 'e' && key[1] == 'x' && key[2] == 'p' && !key[3]);
  return &exp;
}

void proof_rtdb_rest_prepare(void) {
  uint8_t name[FEMU_RTDB_NAMESPACE_MAX_BYTES + 1U];
  size_t n = nondet_size();
  __CPROVER_assume(n <= 4U || n == sizeof(name));
  for (size_t i = 0U; i < 4U; ++i) name[i] = nondet_u8();
  bool user = nondet_bool();
  bool anonymous = !user && nondet_bool();
  bool account = user && nondet_bool();
  bool named = account && nondet_bool();
  femu_rtdb_token_result_t verification = named ? FEMU_RTDB_TOKEN_NAMED_ACCOUNT :
      account ? FEMU_RTDB_TOKEN_ACCOUNT : FEMU_RTDB_TOKEN_VALID;
  static femu_server_t srv;
  rtdb_server_t server = {.srv = &srv};
  static const uint8_t payload[] = "{\"sub\":\"u\",\"iat\":1,\"exp\":2}";
  femu_slice_t claims = user ? femu_slice_from_bytes(payload, sizeof(payload) - 1U) : (femu_slice_t){0};
  rtdb_observation_t obs = {.server = &server, .conn = {.index = 17U, .gen = nondet_u64()}};
  femu_rtdb_path_t path = {0};
  bool ok = rtdb_prepare_stream(&obs, femu_slice_from_bytes(name, n), &path, FEMU_RTDB_FORMAT_PLAIN, NULL, anonymous,
      user ? FEMU_RTDB_ACCESS_USER : anonymous ? FEMU_RTDB_ACCESS_ANONYMOUS : FEMU_RTDB_ACCESS_OWNER, claims, verification);
  assert(ok == (obs.prepared != NULL));
  if (n > FEMU_RTDB_NAMESPACE_MAX_BYTES) assert(!ok);
  if (!ok) return;
  assert(obs.prepared->ns_len == n && !obs.prepared->filter);
  assert(obs.prepared->conn.index == 17U && obs.prepared->conn.gen == obs.conn.gen);
  assert(obs.prepared->anonymous == anonymous);
  assert(obs.prepared->verified_account == account);
  assert(obs.prepared->named_account == named);
  assert((obs.prepared->expiry != NULL) == user);
  for (size_t i = 0U; i < n; ++i) assert(obs.prepared->ns[i] == name[i]);
  assert((obs.prepared->auth != NULL) == user);
  femu_arena_destroy(&obs.prepared->identity);
  free(obs.prepared);
}
