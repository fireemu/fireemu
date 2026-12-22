/* The database reactor serializes polls with REST and WebSocket dispatch. A held HTTP request owns no session. */
#include "femu_rtdb_lp_plan.h"

typedef femu_rtdb_text_t lp_text_t;
typedef struct lp_segment {
  struct lp_segment *next, *child[2];
  uint64_t number, total;
  size_t len;
  uint8_t bytes[];
} lp_segment_t;

typedef struct lp_reply {
  struct lp_reply *next;
  femu_conn_ref_t conn;
} lp_reply_t;

typedef struct lp_session {
  struct lp_session *next;
  rtdb_server_t *server;
  femu_rtdb_ws_t *ws;
  uint64_t id, packet, expected, last, reap;
  char password[11];
  lp_segment_t *pending, *waiting, *tail;
  uint64_t contiguous_end;
  uint32_t bytes, count;
  lp_reply_t *held;
  lp_text_t out;
  size_t messages, message_bytes;
  bool answering, closed;
} lp_session_t;

static const char lp_script[] = "application/javascript; charset=utf-8";
static const char lp_nothing[] = "<!-- -->";

static bool lp_append(lp_text_t *out, const char *s) {
  return femu_rtdb_text_append(out, (const uint8_t *)s, strlen(s));
}

static bool lp_packet(lp_session_t *lp, lp_text_t *body) {
  char prefix[48];
  snprintf(prefix, sizeof(prefix), "pRTLPCB(%llu,[", (unsigned long long)lp->packet);
  if (!lp_append(body, prefix) || !femu_rtdb_text_append(body, lp->out.bytes, lp->out.len) ||
      !lp_append(body, "]);\n")) return false;
  return true;
}

static void lp_commit(lp_session_t *lp) {
  lp->packet++;
  lp->messages = lp->message_bytes = 0;
  femu_rtdb_text_free(&lp->out);
}

/* A reply can synchronously dispatch pipelined input. Detach it before leaving the database operation. */
static void lp_release(lp_session_t *lp, const char *literal) {
  lp_reply_t *reply = lp->held;
  if (!reply) return;
  lp->held = NULL;
  lp_text_t body = {0};
  bool ok = literal ? lp_append(&body, literal) : lp_packet(lp, &body);
  if (ok) ok = femu_product_queue_held(lp->server->srv, reply->conn, lp_script, femu_slice_from_bytes(body.bytes, body.len));
  femu_rtdb_text_free(&body);
  int delivery = lp_delivery(ok, literal != NULL);
  if (delivery < 0) {
    (void)femu_product_close(lp->server->srv, reply->conn);
    free(reply);
    return;
  }
  if (delivery > 0) lp_commit(lp);
  reply->next = lp->server->ready;
  lp->server->ready = reply;
}

static void lp_flush(rtdb_server_t *server) {
  while (server->ready) {
    lp_reply_t *reply = server->ready;
    server->ready = reply->next;
    femu_product_resume_held(server->srv, reply->conn);
    free(reply);
  }
}

#ifdef FEMU_TEST_ALLOC_COUNTERS
bool femu_test_fail_lp_append;
#endif

static bool lp_send(void *ctx, femu_slice_t frame) {
  lp_session_t *lp = ctx;
  if (lp->closed) return false;
  size_t before = lp->out.len;
  bool fail_append = false;
#ifdef FEMU_TEST_ALLOC_COUNTERS
  if (lp->messages && femu_test_fail_lp_append) {
    fail_append = true;
    femu_test_fail_lp_append = false;
  }
#endif
  int plan = lp_send_plan(lp->answering, lp->messages, lp->message_bytes, frame.len);
  if (plan < 0 || (plan > 0 && !lp_append(&lp->out, ",")) ||
      fail_append || !femu_rtdb_text_append(&lp->out, frame.ptr, frame.len)) {
    lp->out.len = before;
    lp->closed = true;
    return false;
  }
  lp->messages++;
  lp->message_bytes += frame.len;
  lp_release(lp, NULL);
  return !lp->closed;
}

/* Each level consumes one low-order bit. Distinct keys diverge within 64 steps. */
static lp_segment_t **lp_slot(lp_session_t *lp, uint64_t number) {
  lp_segment_t **slot = &lp->pending;
  uint64_t bits = number;
  while (*slot) {
    int branch = lp_branch(number, (*slot)->number, bits, &bits);
    if (branch < 0) break;
    slot = &(*slot)->child[branch];
  }
  return slot;
}

/* A descendant leaf shares the entire prefix of the removed node. */
static lp_segment_t *lp_take(lp_segment_t **slot) {
  lp_segment_t *node = *slot;
  lp_segment_t **leaf = slot;
  for (;;) {
    int branch = lp_replacement((*leaf)->child[0] != NULL, (*leaf)->child[1] != NULL);
    if (branch < 0) break;
    leaf = &(*leaf)->child[branch];
  }
  lp_segment_t *replacement = *leaf;
  *leaf = NULL;
  if (leaf != slot) {
    replacement->child[0] = node->child[0];
    replacement->child[1] = node->child[1];
    node->child[0] = node->child[1] = NULL;
    *slot = replacement;
  }
  return node;
}

static void lp_free_segments(lp_segment_t *s) {
  while (s) {
    lp_segment_t *next = s->next;
    free(s);
    s = next;
  }
}

static bool lp_dispose_closed(rtdb_server_t *server) {
  for (lp_session_t **link = &server->polls; *link; link = &(*link)->next) {
    lp_session_t *lp = *link;
    if (!lp->closed && !femu_rtdb_ws_failed(lp->ws)) continue;
    lp->closed = true;
    *link = lp->next;
    lp_release(lp, "");
    rtdb_observation_t obs = {.server = server, .now_ms = now_millis(server->srv)};
    femu_rtdb_rest_observer_t observer = rtdb_observer(&obs);
    femu_rtdb_ws_disconnect(lp->ws, obs.now_ms, &observer);
    while (lp->pending) free(lp_take(&lp->pending));
    lp_free_segments(lp->waiting);
    femu_rtdb_text_free(&lp->out);
    free(lp);
    return true;
  }
  return false;
}

static void lp_close_namespace(rtdb_server_t *server, const femu_slice_t *project) {
  for (lp_session_t *lp = server->polls; lp; lp = lp->next) {
    if (owns_namespace(server, project, femu_rtdb_ws_namespace(lp->ws))) {
      lp_release(lp, lp_nothing);
      lp->closed = true;
    }
  }
}

static void lp_destroy(rtdb_server_t *server) {
  for (lp_session_t *lp = server->polls; lp; lp = lp->next) lp->closed = true;
  rtdb_drain_closed(server);
}

static lp_session_t *lp_holder(rtdb_server_t *server, femu_conn_ref_t conn) {
  for (lp_session_t *lp = server->polls; lp; lp = lp->next) {
    if (lp->held && lp_same_connection(lp->held->conn.index, lp->held->conn.gen, conn.index, conn.gen)) return lp;
  }
  return NULL;
}

static void lp_abandon(rtdb_server_t *server, femu_conn_ref_t conn) {
  lp_session_t *lp = lp_holder(server, conn);
  if (lp) {
    free(lp->held);
    lp->held = NULL;
  }
}

static void lp_expire(femu_server_t *srv, void *ctx, femu_conn_ref_t conn) {
  (void)srv;
  lp_session_t *lp = lp_holder(ctx, conn);
  if (!lp) return;
  lp_release(lp, lp_nothing);
  lp->closed = true;
  rtdb_drain_closed(ctx);
}

static void lp_tick(femu_server_t *srv, void *ctx, uint64_t now) {
  (void)srv;
  rtdb_server_t *server = ctx;
  if (!server || !server->polls) return;
  for (lp_session_t *lp = server->polls; lp; lp = lp->next) {
    if (now < lp->reap) continue;
    lp->reap = lp_next_reap(now, lp->reap);
    if (lp_idle(now, lp->last, lp->held != NULL)) lp->closed = true;
  }
  rtdb_drain_closed(server);
}

/* Decode in place. Padding is optional, but a padded packet must end on a quartet boundary. */
static bool lp_decode(lp_segment_t *message) {
  size_t n, used = 0;
  if (!femu_rtdb_lp_padding(message->bytes, message->len, &n)) return false;
  uint8_t previous = 0;
  for (size_t i = 0; i < n; i++) {
    int digit = femu_rtdb_lp_base64(message->bytes[i]);
    if (digit < 0) return false;
    if (i % 4U != 0U) used = lp_write_byte(message->bytes, used, i, lp_octet(i, previous, (uint8_t)digit));
    previous = (uint8_t)digit;
  }
  message->len = used;
  return !used || femu_utf8_validate(message->bytes, used);
}

static bool lp_insert(lp_session_t *lp, uint64_t number, uint64_t total, femu_slice_t data) {
  uint64_t normalized;
  int plan = lp_segment_plan(number, lp->contiguous_end, total, &normalized);
  if (plan < 0) return true;
  lp_segment_t **slot = lp_slot(lp, number);
  if (*slot) return true;
  if (data.len > UINT32_MAX || !femu_rtdb_lp_fits(lp->bytes, (uint32_t)data.len, lp->count)) return false;
  lp_segment_t *s = malloc(sizeof(*s) + data.len);
  if (!s) return false;
  *s = (lp_segment_t){.number = number, .total = normalized, .len = data.len};
  if (data.len) memcpy(s->bytes, data.ptr, data.len);
  *slot = s;
  lp->count++;
  lp->bytes += (uint32_t)data.len;
  if (plan > 0) return true;
  while (*slot) {
    if (lp->contiguous_end == UINT64_MAX) return false;
    s = lp_take(slot);
    if (lp->tail) lp->tail->next = s;
    else lp->waiting = s;
    lp->tail = s;
    lp->contiguous_end++;
    slot = lp_slot(lp, lp->contiguous_end);
  }
  return true;
}

/* Validate the complete batch before dispatching any message. */
static bool lp_collect(lp_session_t *lp, const femu_rtdb_params_t *params, lp_segment_t **messages) {
  for (size_t i = 0; i < params->count; i++) {
    char key[32];
    femu_slice_t value;
    uint64_t number, total;
    snprintf(key, sizeof(key), "seg%zu", i);
    if (!femu_rtdb_param(params, key, &value) || !femu_rtdb_lp_unsigned(value.ptr, value.len, &number)) break;
    snprintf(key, sizeof(key), "ts%zu", i);
    if (!femu_rtdb_param(params, key, &value) || !femu_rtdb_lp_unsigned(value.ptr, value.len, &total)) break;
    snprintf(key, sizeof(key), "d%zu", i);
    if (!femu_rtdb_param(params, key, &value)) break;
    if (!lp_insert(lp, number, total, value)) return false;
  }
  while (lp->waiting && lp->waiting->number == lp->expected) {
    uint64_t total = lp->waiting->total;
    int batch = lp_batch(lp->expected, lp->contiguous_end, total);
    if (batch < 0) return false;
    if (batch == 0) break;
    size_t bytes = 0;
    lp_segment_t *s = lp->waiting;
    for (uint64_t i = 0; i < total; i++, s = s->next) {
      if (!lp_reserve_segment(sizeof(*s), bytes, s->len, SIZE_MAX)) return false;
      bytes += s->len;
    }
    lp_segment_t *message = malloc(sizeof(*message) + bytes);
    if (!message) return false;
    *message = (lp_segment_t){0};
    *messages = message;
    messages = &message->next;
    for (uint64_t i = 0; i < total; i++) {
      s = lp->waiting;
      lp->waiting = s->next;
      memcpy(message->bytes + message->len, s->bytes, s->len);
      message->len += s->len;
      free(s);
    }
    if (!lp->waiting) lp->tail = NULL;
    lp->bytes -= (uint32_t)bytes;
    lp->count -= (uint32_t)total;
    lp->expected += total;
    if (!lp_decode(message)) return false;
  }
  return true;
}

static bool lp_password(char *password) {
  size_t n = 0;
  while (n < 10) {
    uint8_t random[32];
    if (!femu_crypto_random_bytes(random, sizeof(random))) return false;
    for (size_t i = 0; i < sizeof(random) && n < 10; i++) {
      uint8_t sample = lp_sample(random[i]);
      if (sample) password[n++] = (char)sample;
    }
  }
  password[n] = 0;
  return true;
}

static bool lp_frame(lp_text_t *body, femu_slice_t id, femu_slice_t password) {
  int sign = lp_frame_sign(id.ptr, id.len);
  if (sign < 0) return true;
  if (sign > 0) {
    id.ptr++;
    id.len--;
  }
  uint64_t n;
  int64_t signed_id;
  if (!femu_rtdb_lp_unsigned(id.ptr, id.len, &n) || !lp_frame_number(sign > 0, n, &signed_id)) return true;
  if (!lp_password_ok(password.ptr, password.len)) return true;
  char number[32];
  snprintf(number, sizeof(number), "%lld", (long long)signed_id);
  return lp_append(body, "<html><body><script>\nfunction EnvSendPing(destURL) {\ntry{\nvar xhr=new XMLHttpRequest();\n"
                        "xhr.open(\"GET\", destURL, false);\nxhr.send(null);\n} catch (e) { }\n}\nfunction EnvDisconnect() {\n"
                        "EnvSendPing(\"/.lp?disconn=t&id=") &&
         lp_append(body, number) && lp_append(body, "&pw=") && femu_rtdb_text_append(body, password.ptr, password.len) &&
         lp_append(body, "\");\n}\nif(window.addEventListener)\nwindow.addEventListener('unload',EnvDisconnect,false);\n"
                         "else if(window.attachEvent)\nwindow.attachEvent('onunload',EnvDisconnect);\n</script></body></html>");
}

/* The port delays pipelined input until on_request returns. A failed enqueue closes this connection. */
static bool lp_answer_packet(lp_session_t *lp, femu_conn_ref_t conn, femu_rtdb_response_t *response) {
  lp_text_t *body = &response->body;
  if (!lp_packet(lp, body)) return false;
  bool sent = femu_product_reply(lp->server->srv, conn, 200, "OK", lp_script, NULL, 0,
                                 femu_slice_from_bytes(body->bytes, body->len), true);
  femu_rtdb_response_free(response);
  if (sent) lp_commit(lp);
  return sent;
}

static bool lp_start(rtdb_server_t *server, femu_conn_ref_t conn, const femu_rtdb_params_t *params, femu_slice_t host,
                     femu_rtdb_response_t *response) {
  uint8_t ns[FEMU_RTDB_NAMESPACE_MAX_BYTES];
  size_t len;
  femu_slice_t name = {0}, v, cb;
  bool has_ns = femu_rtdb_param(params, "ns", &name);
  char password[11];
  if (!lp_password(password)) {
    femu_rtdb_rest_error(response, 503, "Service Unavailable");
    return true;
  }
  if (!femu_rtdb_namespace_route(has_ns, name, host.len != 0, host, femu_slice_from_cstr("fake-server"), ns, sizeof(ns), &len)) {
    femu_rtdb_rest_error(response, 403, "Invalid Firebase database name");
    return true;
  }
  lp_text_t *body = &response->body;
  char text[320];
  uint64_t n = 0;
  bool callback = femu_rtdb_param(params, "cb", &cb);
  bool plus = callback && cb.len && cb.ptr[0] == '+';
  bool parsed = callback && cb.len && !plus && femu_rtdb_lp_unsigned(cb.ptr, cb.len, &n);
  if (callback && lp_callback(cb.len == 0U, plus, parsed, n)) {
    unsigned c = (unsigned)n;
    snprintf(text, sizeof(text), "\nfunction pLPCommand(c, a1, a2, a3, a4) {\nparent.window[\"pLPCommand%u\"] && "
             "parent.window[\"pLPCommand%u\"](c, a1, a2, a3, a4);\n}\nfunction pRTLPCB(pN, data) {\n"
             "parent.window[\"pRTLPCB%u\"] && parent.window[\"pRTLPCB%u\"](pN, data);\n}\n         ", c, c, c, c);
    if (!lp_append(body, text)) return false;
  }
  if (!femu_rtdb_param(params, "v", &v) || !path_is(v, "5")) {
    return lp_append(body, "pRTLPCB(0,[{\"t\":\"c\",\"d\":{\"t\":\"s\",\"d\":\"Version error. Please make sure you are using the latest Firebase library\"}}]);\npLPCommand('close');\n");
  }
  lp_session_t *lp = calloc(1, sizeof(*lp));
  if (!lp) return false;
  lp->server = server;
  lp->last = femu_product_now_ms();
  lp->reap = lp_next_reap(lp->last, lp->last);
  memcpy(lp->password, password, sizeof(password));
  lp->ws = femu_rtdb_ws_open(server->db, femu_slice_from_bytes(ns, len), host, now_millis(server->srv), lp_send, lp);
  if (lp->ws && !femu_rtdb_ws_failed(lp->ws)) {
    lp->id = femu_rtdb_ws_for_long_polling(lp->ws);
    snprintf(text, sizeof(text), "pLPCommand('start','%llu','%s');\n", (unsigned long long)lp->id, password);
    if (lp_append(body, text) && lp_answer_packet(lp, conn, response)) {
      lp->next = server->polls;
      server->polls = lp;
      return true;
    }
  }
  femu_rtdb_ws_disconnect(lp->ws, now_millis(server->srv), NULL);
  femu_rtdb_text_free(&lp->out);
  free(lp);
  return response->status == 0;
}

static bool lp_poll(lp_session_t *lp, femu_conn_ref_t conn, const femu_rtdb_params_t *params, femu_rtdb_response_t *response) {
  lp_segment_t *messages = NULL;
  if (!lp_collect(lp, params, &messages)) {
    lp_free_segments(messages);
    lp->closed = true;
    femu_rtdb_rest_error(response, 400, "Bad Request");
    return true;
  }
  lp->last = femu_product_now_ms();
  lp_release(lp, NULL);
  lp->answering = true;
  for (lp_segment_t *m = messages; m && !lp->closed; m = m->next) {
    rtdb_observation_t obs = {.server = lp->server, .conn = conn, .now_ms = now_millis(lp->server->srv)};
    femu_rtdb_rest_observer_t observer = rtdb_observer(&obs);
    if (femu_rtdb_ws_receive(lp->ws, femu_slice_from_bytes(m->bytes, m->len), obs.now_ms, &observer)) lp->closed = true;
  }
  lp->answering = false;
  lp_free_segments(messages);
  int plan = lp_poll_plan(lp->messages, lp->closed);
  if (plan > 0) return lp_answer_packet(lp, conn, response) || response->status == 0;
  if (plan < 0) return lp_append(&response->body, lp_nothing);
  lp_reply_t *reply = calloc(1, sizeof(*reply));
  if (!reply || !femu_product_hold(lp->server->srv, conn, 90000U)) {
    free(reply);
    return false;
  }
  reply->conn = conn;
  lp->held = reply;
  response->status = 0;
  return true;
}

static bool lp_answer(rtdb_server_t *server, femu_conn_ref_t conn, const femu_rtdb_params_t *params, femu_slice_t host,
                      femu_rtdb_response_t *response) {
  response->status = 200;
  response->headers[0].name = "Content-Type";
  response->headers[0].value = lp_script;
  response->header_count = 1;
  if (femu_rtdb_param(params, "start", NULL)) return lp_start(server, conn, params, host, response);
  femu_slice_t id = {0}, password = {0};
  femu_rtdb_param(params, "id", &id);
  bool has_pw = femu_rtdb_param(params, "pw", &password);
  if (femu_rtdb_param(params, "dframe", NULL)) {
    response->headers[0].value = "text/html; charset=utf-8";
    return !has_pw || lp_frame(&response->body, id, password);
  }
  uint64_t client;
  lp_session_t *lp = NULL;
  if (femu_rtdb_lp_unsigned(id.ptr, id.len, &client)) {
    for (lp = server->polls; lp; lp = lp->next) {
      if (!lp->closed && lp->id == client &&
          femu_rtdb_bytes_is(password.ptr, password.len, (const uint8_t *)lp->password, strlen(lp->password))) {
        break;
      }
    }
  }
  int route = lp_route(femu_rtdb_param(params, "disconn", NULL), lp != NULL);
  if (route == 0) {
    if (lp) lp->closed = true;
    return lp_append(&response->body, lp_nothing);
  }
  if (route > 0) return lp_poll(lp, conn, params, response);
  femu_rtdb_json_t value = {.kind = FEMU_RTDB_JSON_STRING, .text = host.ptr, .text_len = host.len};
  return lp_append(&response->body, "pRTLPCB(0,[{\"t\":\"c\",\"d\":{\"t\":\"r\",\"d\":") &&
         femu_rtdb_json_render(&value, FEMU_RTDB_JSON_COMPACT, &response->body) &&
         lp_append(&response->body, "}}]);\npLPCommand('close');\n");
}

static bool lp_request(rtdb_server_t *server, femu_conn_ref_t conn, const femu_http1_req_t *req,
                       femu_rtdb_response_t *response) {
  if (!femu_rtdb_escapes_well_formed(req->target.ptr, req->target.len)) {
    femu_rtdb_rest_error(response, 400, "Bad Request");
    return false;
  }
  femu_arena_t arena;
  femu_slice_t path, host = {0};
  femu_rtdb_params_t params;
  femu_http1_get_header(req, "host", &host);
  bool ok = femu_arena_init_bounded(&arena, 0, FEMU_RTDB_REST_ARENA_MAX_BYTES);
  if (ok) {
    ok = femu_rtdb_split_target(req->target, &arena, &path, &params) && lp_answer(server, conn, &params, host, response);
    femu_arena_destroy(&arena);
  }
  if (!ok) femu_rtdb_rest_error(response, 500, "Internal server error: out of memory");
  return response->status == 0;
}
