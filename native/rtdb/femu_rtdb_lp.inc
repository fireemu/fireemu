/* The database reactor serializes polls with REST and WebSocket dispatch. A held HTTP request owns no session. */
typedef femu_rtdb_text_t lp_text_t;
typedef struct lp_segment {
  struct lp_segment *next;
  uint64_t number, total;
  size_t len;
  uint8_t bytes[];
} lp_segment_t;

typedef struct lp_reply {
  struct lp_reply *next;
  femu_conn_ref_t conn;
  lp_text_t body;
} lp_reply_t;

typedef struct lp_session {
  struct lp_session *next;
  rtdb_server_t *server;
  femu_rtdb_ws_t *ws;
  uint64_t id, packet, expected, last, reap;
  char password[11];
  lp_segment_t *waiting, *tail;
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

static uint64_t lp_now(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000U + (uint64_t)ts.tv_nsec / 1000000U;
}

static bool lp_packet(lp_session_t *lp, lp_text_t *body) {
  char prefix[48];
  snprintf(prefix, sizeof(prefix), "pRTLPCB(%llu,[", (unsigned long long)lp->packet);
  if (!lp_append(body, prefix) || !femu_rtdb_text_append(body, lp->out.bytes, lp->out.len) ||
      !lp_append(body, "]);\n")) return false;
  lp->packet++;
  lp->messages = lp->message_bytes = 0;
  femu_rtdb_text_free(&lp->out);
  return true;
}

/* A reply can synchronously dispatch pipelined input. Detach it before leaving the database operation. */
static void lp_release(lp_session_t *lp, const char *literal) {
  lp_reply_t *reply = lp->held;
  if (!reply) return;
  lp->held = NULL;
  if (!(literal ? lp_append(&reply->body, literal) : lp_packet(lp, &reply->body))) {
    lp->closed = true;
    femu_rtdb_text_free(&reply->body);
  }
  reply->next = lp->server->ready;
  lp->server->ready = reply;
}

static void lp_flush(rtdb_server_t *server) {
  while (server->ready) {
    lp_reply_t *reply = server->ready;
    server->ready = reply->next;
    (void)femu_product_reply(server->srv, reply->conn, 200, "OK", lp_script, NULL, 0,
                             femu_slice_from_bytes(reply->body.bytes, reply->body.len), true);
    femu_rtdb_text_free(&reply->body);
    free(reply);
  }
}

static bool lp_send(void *ctx, femu_slice_t frame) {
  lp_session_t *lp = ctx;
  size_t budget = 64U * 1024U * 1024U;
  if (lp->closed) return false;
  if ((!lp->answering && lp->messages && (lp->messages >= 1024U || frame.len > budget ||
       lp->message_bytes > budget - frame.len)) ||
      (lp->messages && !lp_append(&lp->out, ",")) ||
      !femu_rtdb_text_append(&lp->out, frame.ptr, frame.len)) {
    lp->closed = true;
    return false;
  }
  lp->messages++;
  lp->message_bytes += frame.len;
  lp_release(lp, NULL);
  return !lp->closed;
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
    if (!lp->closed) continue;
    *link = lp->next;
    lp_release(lp, "");
    rtdb_observation_t obs = {.server = server, .now_ms = now_millis(server->srv)};
    femu_rtdb_rest_observer_t observer = rtdb_observer(&obs);
    femu_rtdb_ws_disconnect(lp->ws, obs.now_ms, &observer);
    lp_free_segments(lp->waiting);
    femu_rtdb_text_free(&lp->out);
    free(lp);
    return true;
  }
  return false;
}

static void lp_destroy(rtdb_server_t *server) {
  for (lp_session_t *lp = server->polls; lp; lp = lp->next) lp->closed = true;
  rtdb_drain_closed(server);
}

static lp_session_t *lp_holder(rtdb_server_t *server, femu_conn_ref_t conn) {
  for (lp_session_t *lp = server->polls; lp; lp = lp->next) {
    if (lp->held && lp->held->conn.index == conn.index && lp->held->conn.gen == conn.gen) return lp;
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
    lp->reap += ((now - lp->reap) / 5000U + 1U) * 5000U;
    if (!lp->held && now >= lp->last && now - lp->last >= 100000U) lp->closed = true;
  }
  rtdb_drain_closed(server);
}

static bool lp_unsigned(femu_slice_t s, uint64_t *value) {
  size_t i = s.len && s.ptr[0] == '+' ? 1U : 0U;
  if (i == s.len) return false;
  uint64_t n = 0;
  for (; i < s.len; i++) {
    unsigned digit = (unsigned)s.ptr[i] - '0';
    if (digit > 9 || n > (UINT64_MAX - digit) / 10U) return false;
    n = n * 10U + digit;
  }
  *value = n;
  return true;
}

static int lp_base64(uint8_t c) {
  if (c >= 'A' && c <= 'Z') return c - 'A';
  if (c >= 'a' && c <= 'z') return c - 'a' + 26;
  if (c >= '0' && c <= '9') return c - '0' + 52;
  if (c == '+' || c == '-') return 62;
  if (c == '/' || c == '_') return 63;
  return -1;
}

/* Decode in place. Padding is optional, but a padded packet must end on a quartet boundary. */
static bool lp_decode(lp_segment_t *message) {
  size_t n = message->len, used = 0;
  while (n && (message->bytes[n - 1] == '.' || message->bytes[n - 1] == '=')) n--;
  if (message->len - n > 2 || (n != message->len && message->len % 4) || n % 4 == 1) return false;
  unsigned bits = 0, buffer = 0;
  for (size_t i = 0; i < n; i++) {
    int digit = lp_base64(message->bytes[i]);
    if (digit < 0) return false;
    buffer = (buffer << 6) | (unsigned)digit;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      message->bytes[used++] = (uint8_t)(buffer >> bits);
    }
  }
  message->len = used;
  return !used || femu_utf8_validate(message->bytes, used);
}

static bool lp_insert(lp_session_t *lp, uint64_t number, uint64_t total, femu_slice_t data) {
  if (number < lp->expected) return true;
  lp_segment_t **slot = &lp->waiting;
  if (lp->tail && number > lp->tail->number) slot = &lp->tail->next;
  while (*slot && (*slot)->number < number) slot = &(*slot)->next;
  if (*slot && (*slot)->number == number) return true;
  if (data.len > UINT32_MAX || !femu_rtdb_lp_fits(lp->bytes, (uint32_t)data.len, lp->count)) return false;
  lp_segment_t *s = malloc(sizeof(*s) + data.len);
  if (!s) return false;
  *s = (lp_segment_t){.next = *slot, .number = number, .total = total ? total : 1, .len = data.len};
  if (data.len) memcpy(s->bytes, data.ptr, data.len);
  if (!s->next) lp->tail = s;
  *slot = s;
  lp->count++;
  lp->bytes += (uint32_t)data.len;
  return true;
}

/* Validate the complete batch before dispatching any message. */
static bool lp_collect(lp_session_t *lp, const femu_rtdb_params_t *params, lp_segment_t **messages) {
  for (size_t i = 0; i < params->count; i++) {
    char key[32];
    femu_slice_t value;
    uint64_t number, total;
    snprintf(key, sizeof(key), "seg%zu", i);
    if (!femu_rtdb_param(params, key, &value) || !lp_unsigned(value, &number)) break;
    snprintf(key, sizeof(key), "ts%zu", i);
    if (!femu_rtdb_param(params, key, &value) || !lp_unsigned(value, &total)) break;
    snprintf(key, sizeof(key), "d%zu", i);
    if (!femu_rtdb_param(params, key, &value)) break;
    if (!lp_insert(lp, number, total, value)) return false;
  }
  while (lp->waiting && lp->waiting->number == lp->expected) {
    uint64_t total = lp->waiting->total;
    if (total > UINT64_MAX - lp->expected) return false;
    if (total > lp->count) break;
    size_t bytes = 0;
    lp_segment_t *s = lp->waiting;
    for (uint64_t i = 0; i < total; i++, s = s->next) {
      if (s->number != lp->expected + i) return true;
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

static const char lp_alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

static bool lp_password(char *password) {
  size_t n = 0;
  while (n < 10) {
    uint8_t random[32];
    if (!femu_crypto_random_bytes(random, sizeof(random))) return false;
    for (size_t i = 0; i < sizeof(random) && n < 10; i++) {
      if (random[i] < 248U) password[n++] = lp_alphabet[random[i] % 62U];
    }
  }
  password[n] = 0;
  return true;
}

static bool lp_frame(lp_text_t *body, femu_slice_t id, femu_slice_t password) {
  bool negative = id.len && id.ptr[0] == '-';
  if (negative) {
    id.ptr++;
    id.len--;
    if (id.len && id.ptr[0] == '+') return true;
  }
  uint64_t n;
  if (!lp_unsigned(id, &n) || n > (negative ? 2147483648ULL : 2147483647ULL)) return true;
  for (size_t i = 0; i < password.len; i++) {
    if (!password.ptr[i] || !strchr(lp_alphabet, password.ptr[i])) return true;
  }
  char number[32];
  snprintf(number, sizeof(number), "%lld", negative ? -(long long)n : (long long)n);
  return lp_append(body, "<html><body><script>\nfunction EnvSendPing(destURL) {\ntry{\nvar xhr=new XMLHttpRequest();\n"
                        "xhr.open(\"GET\", destURL, false);\nxhr.send(null);\n} catch (e) { }\n}\nfunction EnvDisconnect() {\n"
                        "EnvSendPing(\"/.lp?disconn=t&id=") &&
         lp_append(body, number) && lp_append(body, "&pw=") && femu_rtdb_text_append(body, password.ptr, password.len) &&
         lp_append(body, "\");\n}\nif(window.addEventListener)\nwindow.addEventListener('unload',EnvDisconnect,false);\n"
                         "else if(window.attachEvent)\nwindow.attachEvent('onunload',EnvDisconnect);\n</script></body></html>");
}

static bool lp_start(rtdb_server_t *server, const femu_rtdb_params_t *params, femu_slice_t host,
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
  if (femu_rtdb_param(params, "cb", &cb) && (!cb.len || (cb.ptr[0] != '+' && lp_unsigned(cb, &n) && n <= INT32_MAX))) {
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
  lp->next = server->polls;
  server->polls = lp;
  lp->server = server;
  lp->last = lp_now();
  lp->reap = lp->last + 5000U;
  memcpy(lp->password, password, sizeof(password));
  lp->ws = femu_rtdb_ws_open(server->db, femu_slice_from_bytes(ns, len), host, now_millis(server->srv), lp_send, lp);
  if (lp->ws) lp->id = femu_rtdb_ws_for_long_polling(lp->ws);
  snprintf(text, sizeof(text), "pLPCommand('start','%llu','%s');\n", (unsigned long long)lp->id, password);
  if (!lp->ws || lp->closed || !lp_append(body, text) || !lp_packet(lp, body)) lp->closed = true;
  return !lp->closed;
}

static bool lp_poll(lp_session_t *lp, femu_conn_ref_t conn, const femu_rtdb_params_t *params, femu_rtdb_response_t *response) {
  lp_segment_t *messages = NULL;
  if (!lp_collect(lp, params, &messages)) {
    lp_free_segments(messages);
    lp->closed = true;
    femu_rtdb_rest_error(response, 400, "Bad Request");
    return true;
  }
  lp->last = lp_now();
  lp_release(lp, NULL);
  lp->answering = true;
  for (lp_segment_t *m = messages; m && !lp->closed; m = m->next) {
    rtdb_observation_t obs = {.server = lp->server, .conn = conn, .now_ms = now_millis(lp->server->srv)};
    femu_rtdb_rest_observer_t observer = rtdb_observer(&obs);
    if (femu_rtdb_ws_receive(lp->ws, femu_slice_from_bytes(m->bytes, m->len), obs.now_ms, &observer)) lp->closed = true;
  }
  lp->answering = false;
  lp_free_segments(messages);
  if (lp->messages) {
    if (lp_packet(lp, &response->body)) return true;
    lp->closed = true;
    return false;
  }
  if (lp->closed) return lp_append(&response->body, lp_nothing);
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
  if (femu_rtdb_param(params, "start", NULL)) return lp_start(server, params, host, response);
  femu_slice_t id = {0}, password = {0};
  femu_rtdb_param(params, "id", &id);
  bool has_pw = femu_rtdb_param(params, "pw", &password);
  if (femu_rtdb_param(params, "dframe", NULL)) {
    response->headers[0].value = "text/html; charset=utf-8";
    return !has_pw || lp_frame(&response->body, id, password);
  }
  uint64_t client;
  lp_session_t *lp = NULL;
  if (lp_unsigned(id, &client)) {
    for (lp = server->polls; lp; lp = lp->next) {
      if (!lp->closed && lp->id == client && path_is(password, lp->password)) break;
    }
  }
  if (femu_rtdb_param(params, "disconn", NULL)) {
    if (lp) lp->closed = true;
    return lp_append(&response->body, lp_nothing);
  }
  if (lp) return lp_poll(lp, conn, params, response);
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
