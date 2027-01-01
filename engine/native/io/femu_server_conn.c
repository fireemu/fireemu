#include "femu_server_internal.h"

#ifndef C2PULSE
/* --- Connection & Stream Lifecycle --- */

static append_res_t buf_reserve_extra(uint8_t **buf,
                                  size_t *len,
                                  size_t *cap,
                                  size_t max_cap,
                                  size_t slen) {
  uint8_t room = flow_room(*len, *cap, slen, max_cap);
  if (room == FLOW_ROOM_LIMIT) return APPEND_LIMIT;
  if (room == FLOW_ROOM_FITS) return APPEND_OK;
  /* At least what is needed, which is at most `max_cap` (buf_projected_cap). */
  size_t ncap = buf_projected_cap(*cap, *len + slen, max_cap);
  uint8_t *nb = (uint8_t *)realloc(*buf, ncap);
  if (nb == NULL) return APPEND_OOM;
  *buf = nb;
  *cap = ncap;
  return APPEND_OK;
}

append_res_t buf_append_ex(uint8_t **buf,
                                  size_t *len,
                                  size_t *cap,
                                  size_t max_cap,
                                  const uint8_t *src,
                                  size_t slen) {
  append_res_t result = buf_reserve_extra(buf, len, cap, max_cap, slen);
  if (result != APPEND_OK || slen == 0U) return result;
  memcpy(*buf + *len, src, slen);
  *len += slen;
  return APPEND_OK;
}

/* --- Requests held by another transaction's locks (`verification/tla/FirestoreTxLocks.tla`) ---
 *
 * A write that touches a document an active read-write transaction holds a lock on is not refused at
 * once: the request is held, without blocking the reactor, and dispatched again after every reactor
 * turn (a release, or the poll interval), until it goes through or its wall-clock wait passes, when
 * the refusal (ABORTED) is sent. A held request whose client goes away drops its wait record. */

/* Starts or continues the wait episode of one request before its dispatch. The services' fields are
 * saved so that a dispatch nested in this one (a re-entrant reactor turn) leaves them as they were. */
tx_wait_saved_t tx_wait_prepare(femu_server_t *srv, uint64_t *owner, uint64_t *deadline_ms,
                                       femu_i128_t *virtual_start) {
  tx_wait_saved_t saved = {srv->services.tx_wait_owner, srv->services.tx_wait_contended, srv->services.fault_retry};
  srv->services.fault_retry = *owner != 0;
  if (*owner == 0ULL) {
    srv->next_tx_wait_owner++;
    if (srv->next_tx_wait_owner == 0ULL) srv->next_tx_wait_owner = 1ULL;
    *owner = srv->next_tx_wait_owner;
    *deadline_ms = tx_wait_now_ms() + (uint64_t)srv->tx_contention_wait_ms;
    *virtual_start = femu_vclock_sample(&srv->clock, os_monotonic_ns());
  }
  srv->services.tx_wait_owner = *owner;
  srv->services.tx_wait_contended = false;
  return saved;
}

/* After the dispatch: `true` when the request is to be held and dispatched again; otherwise its
 * episode ends and its wait record, if any, is dropped. */
/* Whether the virtual clock has run a strict wait that started at `virtual_start` (reference `local.rs`: under the
 * strict profile the wait is over when either clock has run it; the emulator profile counts wall time only). */
static bool tx_wait_virtual_over(femu_server_t *srv, femu_i128_t virtual_start) {
  if (srv->services.profile.kind != FEMU_PROFILE_STRICT) return false;
  femu_i128_t now = femu_vclock_sample(&srv->clock, os_monotonic_ns());
  femu_i128_t wait = femu_i128_from_sec_nanos((int64_t)(srv->tx_contention_wait_ms / 1000U),
                                              (uint32_t)(srv->tx_contention_wait_ms % 1000U) * 1000000U);
  femu_i128_t deadline;
  /* An end past the clock's range is never reached. */
  if (!femu_i128_checked_add(virtual_start, wait, &deadline)) return false;
  return femu_i128_cmp(now, deadline) >= 0;
}

bool tx_wait_settle(femu_server_t *srv, tx_wait_saved_t saved, uint64_t *owner, uint64_t *deadline_ms,
                           femu_i128_t virtual_start) {
  bool contended = srv->services.tx_wait_contended;
  srv->services.fault_retry = saved.retry;
  srv->services.tx_wait_owner = saved.owner;
  srv->services.tx_wait_contended = saved.contended;
  if (contended && tx_wait_now_ms() < *deadline_ms && !tx_wait_virtual_over(srv, virtual_start)) {
    /* Share the reactor wakeup with Write tokens so even an unbounded poll retries on time. */
    srv->next_write_token_deadline_ms = flow_earlier_deadline(srv->next_write_token_deadline_ms, *deadline_ms);
    return true;
  }
  femu_services_tx_wait_cancel(&srv->services, *owner);
  *owner = 0ULL;
  *deadline_ms = 0ULL;
  return false;
}

void h2_stream_release_request_data(femu_server_t *srv, femu_h2_stream_t *st) {
  if (srv != NULL && st->accounted_data_bytes > 0U) {
    srv->inflight_h2_data_bytes = flow_released(srv->inflight_h2_data_bytes, st->accounted_data_bytes);
  }
  st->accounted_data_bytes = 0U;
  free(st->data_buf);
  st->data_buf = NULL;
  st->data_len = 0U;
  st->data_cap = 0U;
}

/* End a stream's product route. Detached first, so the product's `on_end` cannot reach this stream through a reference
 * any more. */
static void h2_stream_end_route(femu_server_t *srv, femu_h2_stream_t *st) {
  const femu_grpc_stream_route_t *route = st->route;
  if (route == NULL) return;
  void *state = st->route_state;
  bool cancelled = !st->bidi_close_after_data;
  st->route = NULL;
  st->route_state = NULL;
  if (route->on_end != NULL) route->on_end(srv, state, cancelled);
}

void h2_stream_free(femu_server_t *srv, femu_h2_stream_t *st) {
  if (st->pending_rest_tx) femu_services_cancel_rest_tx(&srv->services, st->pending_rest_tx);
  h2_stream_end_route(srv, st);
  tx_wait_abandon(srv, &st->paused_tx_lock, &st->tx_wait_owner, &st->tx_wait_deadline_ms);
  h2_stream_release_request_data(srv, st);
  h2_stream_release_resp_wire(srv, st);
  femu_listen_backlog_drop(&st->listen_backlog, srv ? &srv->listen_backlog_bytes : NULL);
  femu_grpc_producer_free(st->response_producer);
  free(st->appcheck.value);
  free(st->auth_hdr_heap);
  free(st->bidi_close_msg);
  if (femu_listen_counted(st->listen_state != NULL, st->bidi_close_after_data)) srv->active_h2_listen_count--;
  femu_services_listen_stream_destroy(st->listen_state);
  femu_services_write_stream_destroy(st->write_state);
  free(st->hdr_buf);
  free(st->rest_hdr_blob);
  free(st->rest_req);
  free(st->rest_resp_hdr);
  memset(st, 0, sizeof(*st));
}

/* The stream slots are allocated at the connection's first stream: an HTTP/1 connection holds none. False when they
 * cannot be (the stream is refused like one past the limit). */
static bool h2_stream_slots_ready(femu_conn_t *c) {
  uint32_t slots = h2_pool_next((uint32_t)c->h2_stream_slots, c->h2_stream_cap);
  if (slots == c->h2_stream_slots) return false;
  femu_h2_stream_t *pool = realloc(c->h2_streams, slots * sizeof(*pool));
  if (!pool) return false;
  /* Listen and Write retain the address of their embedded App Check context. */
  for (size_t i = 0; i < c->h2_stream_slots; ++i) {
    femu_services_grpc_stream_bind_appcheck(pool[i].listen_state, pool[i].write_state, &pool[i].appcheck);
  }
  memset(pool + c->h2_stream_slots, 0, (slots - c->h2_stream_slots) * sizeof(*pool));
  c->h2_streams = pool;
  c->h2_stream_slots = slots;
  return true;
}

femu_h2_stream_t *h2_alloc_stream(femu_conn_t *c, uint32_t sid) {
  size_t i = 0U;
  while (i < c->h2_stream_slots && c->h2_streams[i].active) ++i;
  if (i == c->h2_stream_slots && !h2_stream_slots_ready(c)) return NULL;
  femu_h2_stream_t *st = &c->h2_streams[i];
  st->active = true;
  st->sid = sid;
  st->peer_window = c->h2_peer_init_stream_window;
  st->local_window = H2_RECV_WINDOW;
  return st;
}

static void storage_body_release(femu_server_t *srv, femu_conn_t *c) {
  srv->storage_buffered_body_bytes -= c->storage_body_reservation;
  c->storage_body_reservation = 0U;
}

/* Tell the services, the Functions runtime and the hosted file that the connection is going. */
static void conn_detach_work(femu_server_t *srv, femu_conn_t *c) {
  if (c->pending_world) (void)femu_worlds_delete(srv, (femu_world_ref_t){c->pending_world});
  if (c->pending_rest_tx) {
    femu_services_cancel_rest_tx(&srv->services, c->pending_rest_tx);
    c->pending_rest_tx = 0U;
  }
  femu_fn_runtime_on_client_conn_closed(srv->fn_rt, c);
  if (c->hosting_remaining) {
    femu_fd_close_safe(&c->hosting_fd);
    c->hosting_remaining = 0U;
  }
}

/* Leave the product port and the event loop, and close the socket. */
static void conn_release_socket(femu_server_t *srv, femu_conn_t *c) {
  if (c->product_port != 0U) femu_product_port_on_conn_close(srv, c);
  femu_fs_webchannel_conn_closed(srv, c);
  if (c->fd < 0) return;
  if (c->in_event_loop) femu_event_loop_del(&srv->loop, c->fd);
  c->in_event_loop = false;
  c->registered_ev_mask = 0U;
  femu_fd_close_safe(&c->fd);
}

void conn_close(femu_server_t *srv, femu_conn_t *c) {
  uint8_t action = srv_close_action(c->active, c->paused_reentrant);
  if (!action) return;
  if (action == 1U) {
    c->close_deferred = true;
    return;
  }
  conn_detach_work(srv, c);
  conn_release_socket(srv, c);
  tx_wait_abandon(srv, &c->paused_tx_lock, &c->tx_wait_owner, &c->tx_wait_deadline_ms);
  for (size_t i = 0U; i < c->h2_stream_slots; i++) {
    h2_stream_free(srv, &c->h2_streams[i]);
  }
  free(c->await_idle_projects);
  free(c->h2_streams);
  free(c->h2_discard_hdr_buf);
  free(c->h2_hpack);
  free(c->rbuf);
  free(c->http1_origin.bytes);
  storage_body_release(srv, c);
  free(c->wbuf);
  memset(c, 0, sizeof(*c));
  c->fd = -1;
  while (srv->conn_high_water > 0U && !srv->conns[srv->conn_high_water - 1U].active) {
    srv->conn_high_water--;
  }
}

/* Finish a file, a large response or a world creation reply before taking another request on the connection. */
static bool output_holds_input(const femu_conn_t *c) {
  return c->hosting_remaining || c->large_output || c->pending_world;
}

void femu_server_sync_conn_events(femu_server_t *srv, femu_conn_t *c) {
  if (!srv || !c || !c->active || c->fd < 0) return;
  if (c->close_draining) {
    if (c->in_event_loop && c->registered_ev_mask == FEMU_EV_READ) return;
    uint8_t action = srv_poll_action(FEMU_EV_READ, c->in_event_loop);
    if (action == 2U) {
      if (femu_event_loop_mod(&srv->loop, c->fd, FEMU_EV_READ, c)) c->registered_ev_mask = FEMU_EV_READ;
    } else if (action == 3U && femu_event_loop_add(&srv->loop, c->fd, FEMU_EV_READ, c)) {
      c->in_event_loop = true;
      c->registered_ev_mask = FEMU_EV_READ;
    }
    return;
  }
  bool paused = (output_holds_input(c) || c->deferred_control || c->paused_fn_proxy || c->paused_await_idle || webchannel_input_paused(c));
  uint32_t mask = srv_conn_mask(c->peer_eof, c->close_after_write, paused, c->rlen > 0U, c->wpos < c->wlen);
  if (c->in_event_loop && mask != 0U && mask == c->registered_ev_mask) return;
  uint8_t action = srv_poll_action(mask, c->in_event_loop);
  if (action == 1U) {
    femu_event_loop_del(&srv->loop, c->fd);
    c->in_event_loop = false;
    c->registered_ev_mask = 0U;
  } else if (action == 2U) {
    if (femu_event_loop_mod(&srv->loop, c->fd, mask, c)) c->registered_ev_mask = mask;
  } else if (action == 3U && femu_event_loop_add(&srv->loop, c->fd, mask, c)) {
    c->in_event_loop = true;
    c->registered_ev_mask = mask;
  }
}

#define FEMU_HTTP_CLOSE_DRAIN_MS 500ULL

static void conn_drain_close_step(femu_server_t *srv, femu_conn_t *c) {
  uint8_t scratch[16384];
  uint64_t now_ms = tx_wait_now_ms();
  for (size_t chunks = 0U; chunks < 8U; chunks++) {
    if (!femu_http_close_drain_continue(c->close_drain_bytes, FEMU_HTTP_CLOSE_DRAIN_MAX_BYTES,
                                        now_ms, c->close_drain_deadline_ms, false)) {
      conn_close(srv, c);
      return;
    }
    size_t want = (size_t)femu_http_close_drain_want(c->close_drain_bytes, FEMU_HTTP_CLOSE_DRAIN_MAX_BYTES,
                                                     sizeof(scratch));
#ifdef MSG_DONTWAIT
    ssize_t r = recv(c->fd, scratch, want, MSG_DONTWAIT);
#else
    ssize_t r = read(c->fd, scratch, want);
#endif
    if (r == 0) {
      c->peer_eof = true;
      conn_close(srv, c);
      return;
    }
    if (r < 0) {
      if (errno == EINTR) continue;
      if (errno == EAGAIN || errno == EWOULDBLOCK) return;
      conn_close(srv, c);
      return;
    }
    c->close_drain_bytes += (uint64_t)r;
  }
  if (!femu_http_close_drain_continue(c->close_drain_bytes, FEMU_HTTP_CLOSE_DRAIN_MAX_BYTES,
                                      tx_wait_now_ms(), c->close_drain_deadline_ms, false)) {
    conn_close(srv, c);
  }
}

static void conn_begin_close_drain(femu_server_t *srv, femu_conn_t *c) {
  conn_detach_work(srv, c);
  if (c->product != NULL) {
    femu_product_port_on_conn_close(srv, c);
    c->product = NULL;
  }
  femu_fs_webchannel_conn_closed(srv, c);
  tx_wait_abandon(srv, &c->paused_tx_lock, &c->tx_wait_owner, &c->tx_wait_deadline_ms);
  (void)shutdown(c->fd, SHUT_WR);
  c->close_draining = true;
  c->close_drain_bytes = 0U;
  c->close_drain_deadline_ms = tx_wait_now_ms() + FEMU_HTTP_CLOSE_DRAIN_MS;
  femu_server_sync_conn_events(srv, c);
  if (!c->in_event_loop) {
    conn_close(srv, c);
    return;
  }
  conn_drain_close_step(srv, c);
}

_Static_assert(sizeof(size_t) == sizeof(uint64_t), "the output limit kernels compute in 64 bits");
_Static_assert(FEMU_FN_MAX_RESPONSE_BYTES == 67108864U && FEMU_STORAGE_SHARED_BODY_BYTES == 16777216U,
               "server_write_limit spells these limits out");
size_t femu_server_conn_write_limit(const femu_conn_t *c) {
  return (size_t)server_write_limit(c->is_functions_port, (uint64_t)c->storage_response_cap);
}

static void flush_pending_output(femu_server_t *srv, femu_conn_t *c, bool resume_pipeline, bool bytes_only);

bool femu_server_queue_response(femu_server_t *srv, femu_conn_t *c, femu_slice_t head, femu_slice_t body) {
  if (srv_size_add_overflows(head.len, body.len)) {
    conn_close(srv, c);
    return false;
  }
  size_t len = head.len + body.len;
  if (!c->active || c->close_draining) return false;
  if (len == 0U) return true;
  if (c->wpos == c->wlen) {
    c->wpos = 0U;
    c->wlen = 0U;
#ifndef _WIN32
    /* Direct zero-copy writev fast path: when no output is queued and the response fits within the
     * regular socket buffer budget (not a large_output backpressure transfer), send head+body
     * directly to avoid wbuf copies and EVFILT_WRITE kevent registration/removal on loopback. */
    if (c->proto == FEMU_CONN_PROTO_HTTP1 && head.len > 0U && body.len > 0U && !c->hosting_remaining && !c->large_output && c->fd >= 0 && len <= 65536U) {
      struct iovec iov[2];
      int iovcnt = 0;
      if (head.len > 0U) {
        iov[iovcnt].iov_base = (void *)(uintptr_t)head.ptr;
        iov[iovcnt].iov_len = head.len;
        iovcnt++;
      }
      if (body.len > 0U) {
        iov[iovcnt].iov_base = (void *)(uintptr_t)body.ptr;
        iov[iovcnt].iov_len = body.len;
        iovcnt++;
      }
#ifdef MSG_NOSIGNAL
      struct msghdr msg;
      memset(&msg, 0, sizeof(msg));
      msg.msg_iov = iov;
      msg.msg_iovlen = (size_t)iovcnt;
      ssize_t w = sendmsg(c->fd, &msg, MSG_NOSIGNAL);
#else
      ssize_t w = writev(c->fd, iov, iovcnt);
#endif
      if (w == (ssize_t)len) {
        c->pending_world = 0U;
        c->pending_rest_tx = 0U;
        return true;
      }
      if (w > 0) {
        size_t sent = (size_t)w;
        if (sent >= head.len) {
          size_t bsent = sent - head.len;
          head = femu_slice_from_bytes(NULL, 0U);
          body = femu_slice_from_bytes(body.ptr + bsent, body.len - bsent);
        } else {
          head = femu_slice_from_bytes(head.ptr + sent, head.len - sent);
        }
        len -= sent;
      } else if (w < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
        conn_close(srv, c);
        return false;
      }
    }
#endif
  }
  size_t limit = femu_server_conn_write_limit(c);
  size_t rem = c->wlen - c->wpos;
  /* One answer over a WebSocket is many frames, and its port has bounded what is pending before each of them. */
  size_t frames_limit = femu_product_port_ws_pending_limit(srv, c);
  limit = (size_t)srv_frames_limit(limit, frames_limit, len);
  /* The limit bounds what a client that does not read can pile up, not the size of one answer, which is already in
   * memory. HTTP/2 output is cut into frames before it comes here. */
  bool large = false;
  limit = (size_t)srv_http1_limit(c->proto == FEMU_CONN_PROTO_HTTP1, rem, limit, len, c->storage_response_cap != 0U, c->wcap, &large);
  if (large) c->large_output = true;
  if (srv_queue_compacts(c->wpos, c->wlen, rem, len, limit, c->wcap)) {
    memmove(c->wbuf, c->wbuf + c->wpos, rem);
    c->wlen = rem;
    c->wpos = 0U;
  }
  if (buf_reserve_extra(&c->wbuf, &c->wlen, &c->wcap, limit, len) != APPEND_OK) {
    conn_close(srv, c);
    return false;
  }
  if (head.len) memcpy(c->wbuf + c->wlen, head.ptr, head.len);
  if (body.len) memcpy(c->wbuf + c->wlen + head.len, body.ptr, body.len);
  c->wlen += len;
  /* The input batch drains before returning to the reactor. Only EAGAIN needs write interest. */
  if (c->h2_batching) return true;
  if (c->proto == FEMU_CONN_PROTO_H2C && !rem) {
    /* Notifications outside the input batch cannot reenter the stream producer from this stack. */
    flush_pending_output(srv, c, false, true);
    return c->active && !c->close_deferred;
  }
  femu_server_sync_conn_events(srv, c);
  return true;
}

static ssize_t socket_send_nosigpipe(int fd, const uint8_t *buf, size_t len) {
#ifdef MSG_NOSIGNAL
  return send(fd, buf, len, MSG_NOSIGNAL);
#else
  return write(fd, buf, len);
#endif
}

static void flush_pending_output(femu_server_t *srv, femu_conn_t *c, bool resume_pipeline, bool bytes_only) {
  if (!c->active || c->close_draining) return;
  for (;;) {
    while (c->wpos < c->wlen) {
      ssize_t w = socket_send_nosigpipe(c->fd, c->wbuf + c->wpos, c->wlen - c->wpos);
      uint8_t sent = srv_send_outcome(w < 0, w < 0 && errno == EINTR, w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
      if (sent == 1U) continue;
      if (sent == 2U) {
        femu_server_sync_conn_events(srv, c);
        if (!c->in_event_loop || !(c->registered_ev_mask & FEMU_EV_WRITE)) conn_close(srv, c);
        return;
      }
      if (sent == 3U) {
        conn_close(srv, c);
        return;
      }
      c->last_activity_ms = tx_wait_now_ms();
      c->wpos += (size_t)w;
    }
    c->pending_world = 0U;
    c->pending_rest_tx = 0U;
    c->wpos = 0U;
    c->wlen = 0U;
    if (bytes_only) return;
    if (c->hosting_remaining) {
      size_t chunk = srv_hosting_chunk((uint64_t)c->hosting_remaining, c->wcap);
      ssize_t n = pread(c->hosting_fd, c->wbuf, chunk, (off_t)c->hosting_offset);
      uint8_t got = srv_read_outcome((int64_t)n, n < 0 && errno == EINTR);
      if (got == 1U) continue;
      if (got == 2U) {
        conn_close(srv, c);
        return;
      }
      c->wlen = (size_t)n;
      c->hosting_offset += c->wlen;
      c->hosting_remaining -= c->wlen;
      if (!c->hosting_remaining) femu_fd_close_safe(&c->hosting_fd);
      continue;
    }
    bool large = srv_output_large(c->large_output, c->wcap, femu_server_conn_write_limit(c));
    c->large_output = false;
    if (large) {
      free(c->wbuf);
      c->wbuf = NULL;
      c->wcap = 0U;
    }
    /* A zero-length END_STREAM or trailers need no window credit; flush before peer_eof closes the socket. */
    if (c->proto == FEMU_CONN_PROTO_H2C) {
      bool batching = c->h2_batching;
      c->h2_batching = true;
      flush_all_waiting_h2_streams(srv, c);
      if (!c->active) return;
      c->h2_batching = batching;
      if (c->wpos < c->wlen) continue;
    }
    if (srv_drained_closes(c->close_after_write, c->peer_eof, resume_pipeline, c->deferred_control, c->paused_fn_proxy,
                           c->paused_await_idle)) {
      bool is_http1 = (c->proto == FEMU_CONN_PROTO_HTTP1 || c->is_control || c->is_functions_port) && !c->is_websocket;
      if (femu_http_should_close_drain(c->close_after_write, c->peer_eof, is_http1, c->close_draining, c->fd >= 0)) {
        conn_begin_close_drain(srv, c);
        return;
      }
      conn_close(srv, c);
      return;
    }
    if (c->product != NULL) {
      femu_product_port_on_output_drained(srv, c);
      if (!c->active || c->product == NULL) return;
      if (large) {
        uint64_t generation = c->gen;
        femu_product_port_resume_input(srv, c);
        if (!c->active || c->gen != generation || c->close_draining) return;
        continue;
      }
    }
    break;
  }
  femu_server_sync_conn_events(srv, c);
}

static void drain_http1_buffer(femu_server_t *srv, femu_conn_t *c);

void conn_flush_writes(femu_server_t *srv, femu_conn_t *c) {
  /* EOF ends input, but a file or transaction response can still block dispatch of buffered requests.
   * After each barrier, drain once before honoring EOF. An incomplete tail cannot create a new barrier. */
  for (;;) {
    /* A product port reads its own requests once its output is out. */
    bool resume = !c->product && (output_holds_input(c) || c->pending_rest_tx) && c->rlen && !c->paused_reentrant;
    flush_pending_output(srv, c, resume, false);
    if (!resume || !c->active || output_holds_input(c) || c->pending_rest_tx || c->close_after_write) return;
    uint64_t generation = c->gen;
    drain_http1_buffer(srv, c);
    if (!c->active || c->gen != generation) return;
  }
}

bool femu_server_queue_conn(femu_server_t *srv, femu_conn_t *c, const uint8_t *bytes, size_t len) {
  return conn_queue_write(srv, c, bytes, len);
}

void femu_server_flush_conn(femu_server_t *srv, femu_conn_t *c) {
  if (c->active) conn_flush_writes(srv, c);
}

void femu_server_close_conn(femu_server_t *srv, femu_conn_t *c) {
  conn_close(srv, c);
}

static size_t storage_http_body_cap(const femu_server_t *srv) {
  const femu_profile_t *p = &srv->services.profile;
  return (size_t)femu_storage_object_limit(p) + (size_t)srv_body_overhead((uint64_t)p->storage_max_object_bytes);
}

static bool storage_reserve_body(femu_server_t *srv, femu_conn_t *c, const femu_http1_req_t *req) {
  femu_slice_t length = femu_slice_from_bytes(NULL, 0U);
  /* The wire parser has already validated Content-Length and the per-request cap. */
  bool has_length = femu_http1_get_header(req, "content-length", &length);
  uint64_t wanted = srv_body_wanted(req->body_chunked, (uint64_t)req->chunked_decoded_len, (uint64_t)req->body.len,
                                    has_length, length.ptr, length.len);
  uint64_t target = 0U, add = 0U;
  bool ok = srv_storage_reserve(wanted, (uint64_t)c->storage_body_reservation,
                                srv->services.profile.storage_buffered_body_budget_bytes,
                                (uint64_t)srv->storage_buffered_body_bytes, &target, &add);
  srv->storage_buffered_body_bytes += (size_t)add; /* 0 and the same reservation when nothing changes */
  c->storage_body_reservation = (size_t)target;
  return ok;
}

static void conn_rbuf_compact(femu_conn_t *c) {
  if (c->roff == 0U || c->wc_discard_remaining > 0U) return;
  if (c->rlen > 0U) memmove(c->rbuf, c->rbuf + c->roff, c->rlen);
  c->roff = 0U;
}

/* Advance the read cursor past a consumed request; the drain loop compacts once before returning. */
static void consume_http1_request(femu_conn_t *c, size_t consumed, bool storage) {
  memset(&c->http1_chunk_resume, 0, sizeof(c->http1_chunk_resume));
  c->roff += consumed;
  c->rlen -= consumed;
  if (c->rlen == 0U) c->roff = 0U;
  const size_t retained_cap = 65536U;
  uint32_t action = server_rbuf_after(storage, c->rcap, c->rlen, retained_cap);
  if (action == 0U) return;
  if (action == 1U) {
    free(c->rbuf);
    c->rbuf = NULL;
    c->roff = 0U;
    c->rlen = 0U;
    c->rcap = 0U;
    return;
  }
  conn_rbuf_compact(c);
  uint8_t *smaller = (uint8_t *)realloc(c->rbuf, retained_cap);
  if (smaller == NULL) {
    /* The current response remains queued. Close after it rather than holding an uncharged large buffer. */
    c->close_after_write = true;
    return;
  }
  c->rbuf = smaller;
  c->rcap = retained_cap;
}

static bool is_storage_http1_head(const femu_server_t *srv, const femu_conn_t *c, const uint8_t *buf, size_t len) {
  if (c->is_storage_port) return true;
  return femu_fs_assertion_shared_storage(c->is_control, c->is_functions_port, c->assertion_firestore, srv->services.storage_disabled) &&
         srv_storage_head(buf, len, request_method_end(buf, srv_clamp(len, 16U), 0U));
}

/* Whether a request head names an Auth service, whose bodies have their own limit. The target must be in origin-form. */
static bool is_auth_http1_head(const uint8_t *buf, size_t len) {
  size_t end = request_method_end(buf, srv_clamp(len, 16U), 0U);
  return end < len && buf[end] == ' ' && auth_service_at(buf, len, end + 1U);
}

/* The body limit of the request whose head starts at `buf`. */
static size_t http1_body_limit(const femu_server_t *srv, const femu_conn_t *c, const uint8_t *buf, size_t len, bool storage) {
  _Static_assert(FEMU_FN_MAX_REQUEST_BODY_BYTES == 33554432U && FEMU_AUTH_MAX_BODY_BYTES == 16777216U &&
                     FEMU_CONTROL_MAX_BODY_BYTES == 262144U && FEMU_FIRESTORE_MAX_REQUEST_BYTES == 11534336U &&
                     FEMU_FIRESTORE_ENTERPRISE_MAX_REQUEST_BYTES == 18874368U,
                 "the limits srv_body_limit answers");
  /* Apply the publish limit while receiving the body, before dispatch. */
  if (c->is_control) {
    static const uint8_t put[] = "PUT ", projects[] = "/v1/projects/";
    static const uint8_t client[] = "/remoteConfig", standard[] = "/namespaces/firebase/remoteConfig";
    static const uint8_t server[] = "/namespaces/firebase-server/remoteConfig";
    size_t target, project;
    if (femu_rc_take_at(buf, len, femu_rc_line_start(buf, len), put, sizeof(put) - 1U, &target)) {
      size_t authority = target + femu_rc_authority(buf + target, len - target);
      size_t path = authority == target ? target : femu_rc_segment_end(buf, len, authority);
      if (femu_rc_take_at(buf, len, path, projects, sizeof(projects) - 1U, &project)) {
        size_t tail = femu_rc_segment_end(buf, len, project);
        return femu_rc_body_limit(tail > project &&
            (femu_rc_publish_tail(buf, len, tail, client, sizeof(client) - 1U) ||
             femu_rc_publish_tail(buf, len, tail, standard, sizeof(standard) - 1U) ||
             femu_rc_publish_tail(buf, len, tail, server, sizeof(server) - 1U)));
      }
    }
  }
  return srv_body_limit(c->is_functions_port, !c->is_storage_port && !c->hosting_slot && is_auth_http1_head(buf, len),
                        c->is_control, storage, storage_http_body_cap(srv), srv->services.profile.firestore_enterprise);
}

/* `PUT /internal/setRules`, with or without a query: the one route of the Storage port that replaces the ruleset. */
static bool is_storage_set_rules_head(const uint8_t *buf, size_t len) {
  static const char k_head[] = "PUT /internal/setRules";
  size_t n = sizeof(k_head) - 1U;
  return len > n && memcmp(buf, k_head, n) == 0 && (buf[n] == ' ' || buf[n] == '?');
}

static void queue_http1_continue(femu_server_t *srv, femu_conn_t *c, const femu_http1_req_t *req) {
  if (req->http_minor != 1U || !req->expects_100_continue || c->sent_100_continue) return;
  c->sent_100_continue = true;
  static const uint8_t kContinue[] = "HTTP/1.1 100 Continue\r\n\r\n";
  (void)conn_queue_write(srv, c, kContinue, sizeof(kContinue) - 1U);
}

/* Commit consumes its oversized body before refusing it; other REST routes answer at the limit. */
static bool fs_http_commit_route(femu_server_t *srv, const femu_http1_req_t *req) {
  if (!femu_slice_eq(req->method, femu_slice_from_cstr("POST"))) return false;
  femu_rest_path_t path;
  if (femu_rest_split_and_decode_path(req->path_raw, &srv->scratch_arena, &path) != FEMU_WIRE_OK ||
      path.segment_count != 6U || !femu_slice_eq(path.custom_method, femu_slice_from_cstr("commit"))) return false;
  return femu_slice_eq(path.segments[0], femu_slice_from_cstr("v1")) &&
         femu_slice_eq(path.segments[1], femu_slice_from_cstr("projects")) && path.segments[2].len > 0U &&
         femu_slice_eq(path.segments[3], femu_slice_from_cstr("databases")) && path.segments[4].len > 0U &&
         femu_slice_eq(path.segments[5], femu_slice_from_cstr("documents"));
}

/* DNS-rebinding Host header refusal on HTTP/1 product listeners (reference `fireemu_core_session::host_guard`). */
static void send_host_refusal_http1(femu_server_t *srv, femu_conn_t *c, const femu_http1_req_t *req) {
  size_t host_count = 0U;
  femu_slice_t host_val = femu_slice_from_bytes(NULL, 0U);
  for (size_t i = 0U; i < req->header_count; i++) {
    if (hdr_name_ieq(req->headers[i].name, "host")) {
      host_count++;
      host_val = req->headers[i].value;
    }
  }
  char body[768];
  femu_host_format_refusal_json(host_val.ptr, host_val.len, host_count, body, sizeof(body));
  send_http1_slice(srv, c, 403U, "Forbidden", "application/json; charset=utf-8", NULL, 0U,
                   femu_slice_from_cstr(body), false);
}

/* The App Check exchange and public key endpoints are public even under the control API prefix. */
static bool remote_control_path(femu_slice_t path) {
  if (femu_appcheck_is_route(path)) return project_management_route(path);
  if (femu_bearer_is_jwks_path(path)) return false;
  return (path.len >= 4U && memcmp(path.ptr, "/v1/", 4U) == 0) ||
         (path.len >= 8U && memcmp(path.ptr, "/health/", 8U) == 0) ||
         femu_slice_eq(path, femu_slice_from_cstr("/reset"));
}

femu_wire_err_t femu_server_parse_http1(femu_server_t *srv, femu_conn_t *c, size_t max_body_bytes, femu_http1_req_t *req) {
  femu_slice_t input = femu_slice_from_bytes(c->rbuf + c->roff, c->rlen);
  femu_wire_err_t we = femu_http1_parse_request_resumable(input, max_body_bytes, &srv->host_policy, true,
                                                          &c->http1_origin, &c->http1_chunk_resume, req);
  if (we != FEMU_WIRE_ERR_OOM || c->http1_origin.needed == 0U || c->http1_origin.bytes != NULL) return we;
  /* Allocated once at the head limit, which bounds every origin-form, so the bytes never move while a request parsed
   * from this connection, or a copy of one, still points into them. */
  c->http1_origin.bytes = malloc(FEMU_HTTP1_MAX_HEADER_BYTES);
  if (c->http1_origin.bytes == NULL) return FEMU_WIRE_ERR_OOM;
  c->http1_origin.cap = FEMU_HTTP1_MAX_HEADER_BYTES;
  return femu_http1_parse_request_resumable(input, max_body_bytes, &srv->host_policy, true,
                                            &c->http1_origin, &c->http1_chunk_resume, req);
}

/* HTTP/1 owns the mode for one request. The shared REST router also serves
 * HTTP/2, where each stream captures its mode when HEADERS arrive. */
static void dispatch_firestore_http1(femu_server_t *srv, femu_conn_t *c, const femu_http1_req_t *req) {
  bool listen;
  const femu_http1_req_t *channel = femu_wc_channel_path(req->path_raw, &listen) ? req : NULL;
  uint32_t mode = femu_fs_assertion_request(req->headers, req->header_count, channel, &srv->scratch_arena,
                                             srv->assertion_token, c->assertion_firestore, c->worker_firestore,
                                             srv->services.profile.production_exact);
  if (mode == 2U) {
    femu_http_header_t cors[FEMU_CORS_MAX_HEADERS];
    size_t count = with_cors_headers(cors, request_origin(req));
    send_http1_slice(srv, c, 401U, "Unauthorized", "application/json", cors, count,
                     femu_slice_from_cstr(FEMU_FS_ASSERTION_AUTH_ERROR), req->keep_alive);
    return;
  }
  handle_firestore_http1(srv, c, req, mode == 1U);
}

static void drain_http1_requests(femu_server_t *srv, femu_conn_t *c, uint64_t generation) {
  while (c->active && !c->close_deferred && !c->close_after_write && !c->pending_rest_tx && !output_holds_input(c) && !c->paused_fn_proxy && !c->paused_await_idle &&
         !c->deferred_control && !c->paused_tx_lock && !webchannel_input_paused(c) && c->rlen > 0U) {
    c->cors_reply = false; /* Each request decides its own; a held reply was sent before the next one is read. */
    bool is_st_head = is_storage_http1_head(srv, c, c->rbuf + c->roff, c->rlen);
    size_t max_body = http1_body_limit(srv, c, c->rbuf + c->roff, c->rlen, is_st_head);
    /* The Storage port's rules route is privileged and small: it gets the control port's bound, applied while the
     * body arrives, so a caller cannot make this port buffer a ruleset the size of an object. */
    bool is_st_set_rules = c->is_storage_port && is_storage_set_rules_head(c->rbuf + c->roff, c->rlen);
    if (is_st_set_rules) max_body = FEMU_CONTROL_MAX_BODY_BYTES;
    /* A WebChannel form body has its own bound (`femu_fs_webchannel_server.c`). */
    bool is_wc_head = !c->is_control && !c->is_functions_port && !c->is_storage_port &&
                      femu_fs_webchannel_is_head(c->rbuf + c->roff, c->rlen);
    if (is_wc_head) max_body = femu_fs_webchannel_max_body(srv);
    femu_arena_reset_state(&srv->scratch_arena);
    femu_http1_req_t req;
    femu_wire_err_t we = femu_server_parse_http1(srv, c, max_body, &req);
    c->http1_is_head = (req.method.len == 4U && memcmp(req.method.ptr, "HEAD", 4U) == 0) ||
                       (req.method.len == 0U && c->rlen >= 5U && memcmp(c->rbuf + c->roff, "HEAD ", 5U) == 0);
    /* A page on another site drives no route of this server, preflight included (reference `server.rs`, `serve.rs`
     * `has_forbidden_origin`, `storage_server.rs`): 403 as soon as the header block is in, before any route and before
     * the body (no `100 Continue`, no body limit), as hyper hands the request to the reference's service first. A body
     * already in is consumed and the connection kept; otherwise it is not read and the connection closes after the
     * answer, as hyper does with a body it was not asked to read. The Functions port forwards `Origin` to the user's
     * function like the reference's (`function_origin`), whose CORS is the function's own. */
    femu_slice_t gate_origin = femu_slice_from_bytes(NULL, 0U);
    if (c->remote_peer && c->is_control && req.headers_complete && we != FEMU_WIRE_ERR_HOST_FORBIDDEN &&
        remote_control_path(req.path_raw)) {
      bool whole = we == FEMU_WIRE_OK;
      c->cors_reply = true;
      c->cors_origin_len = 0U;
      static const char refusal[] =
          "{\"error\":\"this route answers loopback peers only: network.allowNonLoopbackHosts exposes the emulators, not the control API, rule loading, data clearing or App Check debug-token management\"}";
      send_http1_slice(srv, c, 403U, "Forbidden", "application/json; charset=utf-8", NULL, 0U,
                       femu_slice_from_cstr(refusal), whole && req.keep_alive);
      if (!c->active) return;
      if (!whole) break;
      c->sent_100_continue = false;
      consume_http1_request(c, req.consumed_bytes, is_st_head);
      continue;
    }
    if (req.headers_complete && !c->is_functions_port && origin_forbidden(&req, &gate_origin, !c->hosting_slot, c->is_storage_port)) {
      bool whole = we == FEMU_WIRE_OK;
      bool management = project_management_route(req.path_raw) && !request_token_matches(srv, &req) &&
                        (femu_slice_eq(req.method, femu_slice_from_cstr("DELETE")) ||
                         femu_slice_eq(req.method, femu_slice_from_cstr("OPTIONS")));
      if (management && !srv->browser_token_warned) {
        srv->browser_token_warned = true;
        femu_diagnostic_line("CONTROL_TOKEN_REQUIRED route=%.*s origin=%.*s. Use a loopback origin and configure "
                             "FIREEMU_CONTROL_TOKEN for privileged routes.",
                             (int)(req.path_raw.len > 256U ? 256U : req.path_raw.len), (const char *)req.path_raw.ptr,
                             (int)(gate_origin.len > 128U ? 128U : gate_origin.len), (const char *)gate_origin.ptr);
      }
      send_http1_slice(srv, c, 403U, "Forbidden", management ? "application/json" : NULL, NULL, 0U,
                       femu_slice_from_cstr(management ? k_browser_token_error : "forbidden origin"), whole && req.keep_alive);
      c->sent_100_continue = false;
      if (!c->active) return;
      if (!whole) break; /* Closing: nothing more is read from this connection. */
      consume_http1_request(c, req.consumed_bytes, is_st_head);
      storage_body_release(srv, c);
      continue;
    }
    /* A function and a Hosting site have front ends of their own. */
    if (srv_target_refused(srv->services.profile.kind == FEMU_PROFILE_STRICT, !c->is_functions_port && !c->hosting_slot,
                           we == FEMU_WIRE_ERR_HOST_FORBIDDEN, req.headers_complete, req.target.len,
                           we == FEMU_WIRE_ERR_HEADER_TOO_LARGE,
                           femu_http1_target_over(c->rbuf + c->roff, srv_clamp(c->rlen, FEMU_HTTP1_MAX_HEADER_BYTES),
                                                  FEMU_GFE_MAX_TARGET_BYTES))) {
      FEMU_TRIAGE_COUNT_IF(&srv->services, request_limits, srv->services.profile.kind == FEMU_PROFILE_STRICT);
      bool whole = we == FEMU_WIRE_OK;
      send_http1_slice(srv, c, 400U, "Bad Request", is_st_head ? "text/plain; charset=utf-8" : FEMU_GFE_HTML_TYPE, NULL, 0U,
                       femu_slice_from_cstr(is_st_head ? "Bad Request" : FEMU_GFE_BAD_REQUEST_HTML), whole && req.keep_alive);
      c->sent_100_continue = false;
      if (!c->active || !whole) break;
      consume_http1_request(c, req.consumed_bytes, is_st_head);
      storage_body_release(srv, c);
      continue;
    }
    if (is_st_head && !is_st_set_rules && req.headers_complete &&
        (we == FEMU_WIRE_OK || we == FEMU_WIRE_NEED_MORE) && !storage_reserve_body(srv, c, &req)) {
      static const femu_http_header_t k_retry[] = {
          {{(const uint8_t *)"Retry-After", 11U}, {(const uint8_t *)"1", 1U}}};
      bool whole = we == FEMU_WIRE_OK;
      send_http1_slice(srv, c, 503U, "Service Unavailable", "text/plain; charset=utf-8", k_retry, 1U,
                       femu_slice_from_cstr("storage upload memory budget exhausted"), whole && req.keep_alive);
      c->sent_100_continue = false;
      if (!c->active || !whole) break;
      consume_http1_request(c, req.consumed_bytes, is_st_head);
      if (!c->close_after_write) storage_body_release(srv, c);
      continue;
    }
    if (we == FEMU_WIRE_OK && req.body_chunked) {
      /* Decode into scratch_arena rather than mutating c->rbuf in place, so a request deferred on a lock wait
       * can be re-parsed intact by resume_deferred_requests. */
      uint8_t *decoded = (uint8_t *)femu_arena_alloc(&srv->scratch_arena, req.body.len > 0U ? req.body.len : 1U);
      if (decoded == NULL) {
        send_http1_json(srv, c, 500U, "Internal Server Error",
                        "{\"error\":{\"code\":500,\"status\":\"INTERNAL\"}}", false);
        c->sent_100_continue = false;
        break;
      }
      size_t body_len = femu_http1_dechunk(req.body, decoded);
      req.body = femu_slice_from_bytes(decoded, body_len);
      req.body_chunked = false;
    }
    if (we == FEMU_WIRE_NEED_MORE) {
      if (c->peer_eof && req.headers_complete)
        send_http1_slice(srv, c, 400U, "Bad Request", NULL, NULL, 0U, femu_slice_from_bytes(NULL, 0U), false);
      else
        queue_http1_continue(srv, c, &req);
      break;
    }
    if (we == FEMU_WIRE_ERR_HOST_FORBIDDEN) {
      send_host_refusal_http1(srv, c, &req);
      break;
    }
    if (we == FEMU_WIRE_ERR_PAYLOAD_TOO_LARGE) {
      uint32_t wc_act = femu_fs_assertion_wc_oversized(
          is_wc_head,
          femu_fs_assertion_request(req.headers, req.header_count,
                                    &(femu_http1_req_t){.query_raw = req.query_raw},
                                    &srv->scratch_arena, srv->assertion_token, c->assertion_firestore,
                                    c->worker_firestore, srv->services.profile.production_exact),
          c->is_control, c->is_functions_port, max_body == FEMU_AUTH_MAX_BODY_BYTES, is_st_set_rules, is_st_head);
      if (wc_act == 1U) {
        if (femu_fs_webchannel_start_discard(srv, c, &req)) queue_http1_continue(srv, c, &req);
      } else if (wc_act == 2U) {
        femu_http_header_t cors[FEMU_CORS_MAX_HEADERS];
        size_t count = with_cors_headers(cors, request_origin(&req));
        send_http1_slice(srv, c, 401U, "Unauthorized", "application/json", cors, count,
                         femu_slice_from_cstr(FEMU_FS_ASSERTION_AUTH_ERROR), false);
      } else if (wc_act >= 3U) {
        FEMU_TRIAGE_COUNT_IF(&srv->services, request_limits, !c->is_control && !c->is_functions_port && srv->services.profile.kind == FEMU_PROFILE_STRICT);
        static const char *const ct413[3] = {"application/json", NULL, "application/json"};
        static const char *const body413[3] = {
            "{\"error\":{\"code\":413,\"status\":\"INVALID_ARGUMENT\"}}",
            "payload too large",
            "{\"error\":{\"code\":413,\"message\":\"Object too large\",\"errors\":[{\"reason\":\"uploadTooLarge\"}]}}"};
        send_http1_slice(srv, c, 413U, "Payload Too Large", ct413[wc_act - 3U], NULL, 0U,
                         femu_slice_from_cstr(body413[wc_act - 3U]), false);
      } else {
        if (femu_fs_http_start_discard(srv, c, &req, fs_http_commit_route(srv, &req)) && !c->wc_discard_responded) queue_http1_continue(srv, c, &req);
      }
      break;
    }
    if (we != FEMU_WIRE_OK) {
      const char *reason;
      uint16_t status = femu_http1_parse_error_status(we, femu_slice_from_bytes(c->rbuf + c->roff, c->rlen), &reason);
      FEMU_TRIAGE_COUNT_IF(&srv->services, request_limits, srv->services.profile.kind == FEMU_PROFILE_STRICT && !c->is_control && !c->is_functions_port &&
          (status == 414U || status == 431U));
      send_http1_slice(srv, c, status, reason, NULL, NULL, 0U, femu_slice_from_bytes(NULL, 0U), false);
      break;
    }

    c->sent_100_continue = false;
    size_t consumed = req.consumed_bytes;
    /* The control port's own routes answer with `with_cors`, deferred replies included (an origin longer than the
     * buffer, which no browser sends, gets no CORS headers). `gate_origin` is the one loopback origin, or empty. */
    bool auth_route = c->is_control && public_auth_route(req.path_raw);
    /* The root can stop a waiting world without touching a paused tenant's data; creates wait until the pump ends.
     * It still passes through the usual control token and origin checks. */
    bool world_delete = c->is_control && srv->nested_pump && srv->world_parent == NULL &&
                        femu_slice_eq(req.method, femu_slice_from_cstr("DELETE")) &&
                        rest_has_prefix(req.path_raw, "/v1/worlds/");
    if (c->is_control && femu_defer_control_request(srv->nested_pump, srv->admission_closed_for_startup,
                                                    (!srv->auth_disabled && auth_route) || world_delete)) {
      c->deferred_control = true;
      femu_server_sync_conn_events(srv, c);
      break;
    }
    femu_rc_reply_t rc;
    bool control_route = c->is_control && !auth_route && !project_management_route(req.path_raw);
    if (control_route && gate_origin.len <= sizeof(c->cors_origin)) {
      if (gate_origin.len > 0U) memcpy(c->cors_origin, gate_origin.ptr, gate_origin.len);
      c->cors_origin_len = gate_origin.len;
      c->cors_reply = true;
    }
    bool scoped = c->assertion_firestore || femu_http1_get_header(&req, "x-fireemu-assertion-token", NULL);
    if (c->hosting_slot) {
      femu_hosting_handle(srv, c, &req);
    } else if (c->is_functions_port) {
      femu_fn_runtime_handle_functions_port_http1(srv->fn_rt, c, &req);
    } else if (c->is_storage_port) {
      handle_storage_port_http1(srv, c, &req);
    } else if (!scoped && is_st_head && femu_storage_request_needs_storage_handler(&srv->services, &req, &srv->scratch_arena)) {
      femu_http1_req_t dispatched_buf;
      const femu_http1_req_t *dispatched = NULL;
      if (prepare_data_request(srv, c, &req, is_shared_gcs_route(&req), &dispatched_buf, &dispatched))
        handle_storage_port_http1(srv, c, dispatched);
    } else if (control_route && femu_slice_eq(req.method, femu_slice_from_cstr("OPTIONS"))) {
      /* A preflight of the control port's own routes is answered before any of them (reference `server.rs`). */
      femu_slice_t origin = request_origin(&req);
      femu_slice_t requested = {0};
      bool has_req_hdrs = false;
      for (size_t i = 0U; i < req.header_count; i++) {
        if (hdr_name_ieq(req.headers[i].name, "access-control-request-headers")) {
          requested = req.headers[i].value;
          has_req_hdrs = true;
          break;
        }
      }
      if (origin.len > 0U && has_req_hdrs && femu_rc_is_client_preflight(srv, &req)) {
        femu_http_header_t h[5];
        size_t hn = 0U;
        h[hn++] = (femu_http_header_t){femu_slice_from_cstr("Access-Control-Allow-Origin"), origin};
        h[hn++] = (femu_http_header_t){femu_slice_from_cstr("Access-Control-Allow-Methods"),
                                       femu_slice_from_cstr("DELETE,GET,HEAD,OPTIONS,PATCH,POST,PUT")};
        h[hn++] = (femu_http_header_t){femu_slice_from_cstr("Access-Control-Allow-Headers"), requested};
        h[hn++] = (femu_http_header_t){femu_slice_from_cstr("Access-Control-Max-Age"), femu_slice_from_cstr("3600")};
        h[hn++] = (femu_http_header_t){femu_slice_from_cstr("Vary"),
                                       femu_slice_from_cstr("origin, referer, x-origin")};
        c->cors_reply = false;
        send_http1_slice(srv, c, 200U, "OK", NULL, h, hn, femu_slice_from_bytes(NULL, 0U), req.keep_alive);
      } else {
        send_cors_preflight(srv, c, &req, false);
      }
    } else if (c->is_control && serve_appcheck_route(srv, c, &req)) {
      /* App Check exchange, JWKS or debug-token management, served before the control API */
    } else if (control_route && femu_rc_dispatch(srv, &req, request_token_matches(srv, &req), false, &rc)) {
      if (rc.stream && rc.status == 200U) {
        char head[512];
        int hn;
        if (c->cors_reply && c->cors_origin_len > 0U && c->cors_origin_len < 256U) {
          hn = snprintf(head, sizeof(head),
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=UTF-8\r\n"
                        "Transfer-Encoding: chunked\r\nCache-Control: no-store\r\n"
                        "Access-Control-Allow-Origin: %.*s\r\nVary: Origin\r\n\r\n",
                        (int)c->cors_origin_len, c->cors_origin);
        } else {
          hn = snprintf(head, sizeof(head),
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=UTF-8\r\n"
                        "Transfer-Encoding: chunked\r\nCache-Control: no-store\r\n\r\n");
        }
        c->cors_reply = false;
        if (hn > 0 && (size_t)hn < sizeof(head) &&
            femu_server_queue_response(srv, c, femu_slice_from_bytes((const uint8_t *)head, (size_t)hn),
                                       femu_slice_from_bytes(NULL, 0U))) {
          c->rc_stream_active = true;
          c->rc_stream_first = true;
          c->rc_stream_sent = rc.stream_sent;
          c->rc_stream_gen = srv->remote_generation;
          femu_server_notify_rc_streams(srv);
        } else {
          conn_close(srv, c);
        }
      } else {
        femu_http_header_t headers[5];
        size_t count;
        if (femu_rc_wire(&srv->scratch_arena, &req, &rc, headers, &count)) {
          send_http1_slice(srv, c, rc.status, rc.reason, rc.type, headers, count, rc.body, req.keep_alive);
        } else {
          send_http1_json(srv, c, 500U, "Internal Server Error", "{\"error\":{\"code\":500,\"status\":\"INTERNAL\"}}", req.keep_alive);
        }
      }
    } else if (control_route) {
      handle_control_http1(srv, c, &req);
    } else if (!scoped && !srv->auth_disabled &&
               (femu_slice_eq(req.path_raw, femu_slice_from_cstr("/emulator/auth/handler")) ||
                femu_slice_eq(req.path_raw, femu_slice_from_cstr("/emulator/auth/iframe")))) {
      uint16_t wst = 500U;
      const char *wreason = "Internal Server Error";
      const char *wct = "application/json; charset=utf-8";
      femu_slice_t wbody = femu_slice_from_bytes(NULL, 0U);
      (void)femu_auth_widget_handle(&srv->services, req.method, req.path_raw, req.query_raw,
                                    &srv->scratch_arena, &wst, &wreason, &wct, &wbody);
      femu_http_header_t wh[FEMU_CORS_MAX_HEADERS + 1U];
      size_t whn = with_cors_headers(wh, request_origin(&req));
      wh[whn++] = (femu_http_header_t){femu_slice_from_cstr("Cache-Control"), femu_slice_from_cstr("no-store")};
      send_http1_slice(srv, c, wst, wreason, wct, wh, whn, wbody, req.keep_alive);
    } else {
      dispatch_firestore_http1(srv, c, &req);
    }
    if (!c->active || c->gen != generation) return;
    if (c->paused_tx_lock) {
      /* Held whole: nothing of the request is consumed, so the next dispatch parses it again. */
      femu_server_sync_conn_events(srv, c);
      break;
    }

    consume_http1_request(c, consumed, is_st_head);
    if (c->rc_stream_active) {
      c->roff = 0U;
      c->rlen = 0U;
    }
    if (!c->close_after_write) storage_body_release(srv, c);
    if (c->paused_fn_proxy || c->paused_await_idle || webchannel_input_paused(c)) {
      femu_server_sync_conn_events(srv, c); /* The deferred reply still carries this request's CORS headers. */
      break;
    }
    c->cors_reply = false; /* Answered: nothing sent before the next request is read (a 413) carries its CORS. */
  }
}

static void drain_http1_buffer(femu_server_t *srv, femu_conn_t *c) {
  if (c->paused_reentrant) return;
  /* A request dispatched below borrows rbuf until the handler returns and its bytes are consumed. */
  uint64_t generation = c->gen;
  c->paused_reentrant = true;
  bool storage = c->storage_body_reservation > 0U || is_storage_http1_head(srv, c, c->rbuf + c->roff, c->rlen);
  drain_http1_requests(srv, c, generation);
  if (c->active && c->gen == generation) {
    c->paused_reentrant = false;
    if (c->close_deferred && srv_close_action(c->active, c->paused_reentrant) == 2U) {
      conn_close(srv, c);
      return;
    }
    if (storage && c->close_after_write) {
      free(c->rbuf);
      c->rbuf = NULL;
      c->roff = 0U;
      c->rlen = 0U;
      c->rcap = 0U;
      storage_body_release(srv, c);
    } else {
      /* Compact once per drain while keeping borrowed rbuf slices intact during oversized-body discard. */
      conn_rbuf_compact(c);
    }
  }
}

void femu_server_resume_conn(femu_server_t *srv, femu_conn_t *c) {
  if (srv == NULL || c == NULL || !c->active) return;
  if (srv->stop_requested) {
    c->close_after_write = true;
    conn_flush_writes(srv, c);
    return;
  }
  femu_server_sync_conn_events(srv, c);
  if (srv_resume_drains(c->paused_fn_proxy, c->paused_await_idle, c->paused_tx_lock, webchannel_input_paused(c),
                        c->close_after_write, c->rlen > 0U)) {
    drain_http1_buffer(srv, c);
  }
  if (srv_resume_flushes(c->active, c->wpos < c->wlen, c->close_after_write, c->peer_eof)) {
    conn_flush_writes(srv, c);
  }
}

void on_conn_readable(femu_server_t *srv, femu_conn_t *c) {
  if (c->close_draining) {
    conn_drain_close_step(srv, c);
    return;
  }
  uint8_t tmp[16384];
  if (c->product_port != 0U) {
    femu_product_port_on_readable(srv, c); /* a product port reads and answers in `femu_product_port.c` */
    return;
  }

  /* Allow one bounded socket read even while `paused_fn_proxy`/`paused_await_idle` when `rlen == 0`
   * so peer `FIN` (`r == 0`) or `RST` (`r < 0`) is detected immediately and disarmed without spinning. */
  for (size_t chunks = 0U;
       chunks < 8U && c->active && !c->close_after_write && !c->peer_eof &&
       !((output_holds_input(c) || c->deferred_control || c->paused_fn_proxy || c->paused_await_idle || webchannel_input_paused(c)) && c->rlen > 0U);
       chunks++) {
    /* Reuse the retained Storage buffer without changing the socket read quantum. */
    bool direct = c->is_storage_port && c->wc_discard_remaining == 0U &&
                  c->roff <= c->rcap && c->rlen <= c->rcap - c->roff &&
                  c->rcap - c->roff - c->rlen >= sizeof(tmp);
    ssize_t r = read(c->fd, direct ? c->rbuf + c->roff + c->rlen : tmp, sizeof(tmp));
    if (r > 0) {
      c->received_input = true;
      c->last_activity_ms = tx_wait_now_ms();
    }
    if (r < 0) {
      if (errno == EINTR) continue;
      if (errno == EAGAIN || errno == EWOULDBLOCK) break;
      /* Rust classifies a failed body frame as an oversized form, even if the client has gone away. */
      if (c->wc_discard_remaining > 0U) femu_fs_webchannel_discarded(srv, c);
      if (c->active) conn_close(srv, c);
      return;
    }
    if (r == 0) {
      c->peer_eof = true;
      if (c->wc_discard_remaining > 0U) femu_fs_webchannel_discarded(srv, c);
      if (c->rc_stream_active) {
        c->rc_stream_active = false;
        conn_close(srv, c);
        return;
      }
      break;
    }
    if (c->rc_stream_active) {
      /* Discard any unexpected pipelined bytes so EV_READ stays armed for client disconnect detection. */
      continue;
    }
    if (c->wc_discard_remaining > 0U) {
      /* The rest of an over-bound WebChannel body: read and dropped, then refused (the answer closes the connection,
       * so nothing after the body is read). */
      uint64_t take = femu_http_drain_take(c->wc_discard_remaining, (uint64_t)r);
      c->wc_discard_ambiguous = c->wc_discard_ambiguous ||
                                (!c->wc_discard_rest && !c->wc_discard_listen &&
                                 femu_fs_assertion_form(tmp, take, c->wc_discard_key_start) < take);
      c->wc_discard_key_start = tmp[take - 1U] == '&';
      c->wc_discard_remaining -= take;
      if (c->wc_discard_remaining == 0U) {
        femu_fs_webchannel_discarded(srv, c);
        if (!c->active) return;
        uint64_t extra = (uint64_t)r - take;
        if (c->wc_discard_remaining > 0U && extra > 0U) {
          uint64_t tail = femu_http_drain_take(c->wc_discard_remaining, extra);
          c->wc_discard_remaining -= tail;
          if (c->wc_discard_remaining == 0U) femu_fs_webchannel_discarded(srv, c);
        }
      }
      if (!c->active) return;
      continue;
    }
    bool is_st_head = c->rlen > 0U ? is_storage_http1_head(srv, c, c->rbuf + c->roff, c->rlen)
                                   : is_storage_http1_head(srv, c, tmp, (size_t)r);
    size_t body_limit = c->rlen > 0U ? http1_body_limit(srv, c, c->rbuf + c->roff, c->rlen, is_st_head)
                                     : http1_body_limit(srv, c, tmp, (size_t)r, is_st_head);
    size_t max_buf = body_limit + FEMU_HTTP1_MAX_HEADER_BYTES + 1024U;
    if (!c->is_control && !c->is_functions_port && !c->is_storage_port &&
        (c->rlen > 0U ? femu_fs_webchannel_is_head(c->rbuf + c->roff, c->rlen)
                      : femu_fs_webchannel_is_head(tmp, (size_t)r))) {
      max_buf = femu_fs_webchannel_max_body(srv) + FEMU_HTTP1_MAX_HEADER_BYTES + 1024U;
    }
    append_res_t ar;
    if (direct) {
      ar = c->rlen <= max_buf && (size_t)r <= max_buf - c->rlen ? APPEND_OK : APPEND_LIMIT;
      if (ar == APPEND_OK) c->rlen += (size_t)r;
    } else {
      uint32_t act = server_rbuf_append_action(c->roff, c->rlen, c->rcap, max_buf, (size_t)r);
      if (act == 0U) {
        ar = APPEND_LIMIT;
      } else if (act == 1U) {
        memcpy(c->rbuf + c->roff + c->rlen, tmp, (size_t)r);
        c->rlen += (size_t)r;
        ar = APPEND_OK;
      } else {
        conn_rbuf_compact(c);
        if (act == 2U) {
          memcpy(c->rbuf + c->rlen, tmp, (size_t)r);
          c->rlen += (size_t)r;
          ar = APPEND_OK;
        } else {
          ar = buf_append_ex(&c->rbuf, &c->rlen, &c->rcap, max_buf, tmp, (size_t)r);
        }
      }
    }
    if (ar != APPEND_OK && c->paused_tx_lock) {
      /* A held request cannot be answered out of turn: a client that floods it is dropped. */
      conn_close(srv, c);
      return;
    }
    if (ar != APPEND_OK) {
      if (ar == APPEND_LIMIT &&
          (c->proto == FEMU_CONN_PROTO_HTTP1 || c->is_control || c->is_functions_port)) {
        femu_arena_reset_state(&srv->scratch_arena);
        FEMU_TRIAGE_COUNT_IF(&srv->services, request_limits, !c->is_control && !c->is_functions_port && srv->services.profile.kind == FEMU_PROFILE_STRICT);
        if (c->is_control || c->is_functions_port || body_limit == FEMU_AUTH_MAX_BODY_BYTES) {
          send_http1_json(srv, c, 413U, "Payload Too Large",
                          "{\"error\":{\"code\":413,\"status\":\"INVALID_ARGUMENT\"}}", false);
        } else if (is_st_head) {
          send_http1_json(srv, c, 413U, "Payload Too Large",
                          "{\"error\":{\"code\":413,\"message\":\"Object too large\",\"errors\":[{\"reason\":\"uploadTooLarge\"}]}}",
                          false);
        } else {
          send_http1_json(srv, c, 400U, "Bad Request",
                          "{\"error\":{\"code\":400,\"message\":\"Request payload size exceeds the limit: 11534336 bytes.\",\"status\":\"INVALID_ARGUMENT\"}}",
                          false);
        }
        if (c->active) conn_flush_writes(srv, c);
      } else {
        conn_close(srv, c);
      }
      return;
    }

    if (c->proto == FEMU_CONN_PROTO_NEED_MORE) {
      if (c->is_control || c->is_functions_port) {
        c->proto = FEMU_CONN_PROTO_HTTP1;
      } else {
        c->proto = femu_wire_sniff_connection_proto(femu_slice_from_bytes(c->rbuf + c->roff, c->rlen));
        if (c->proto == FEMU_CONN_PROTO_INVALID) {
          conn_close(srv, c);
          return;
        }
      }
    }
    if (output_holds_input(c) || c->paused_fn_proxy || c->paused_await_idle || c->paused_tx_lock || webchannel_input_paused(c)) {
      break;
    }
    if (c->proto == FEMU_CONN_PROTO_HTTP1) {
      drain_http1_buffer(srv, c);
    } else if (c->proto == FEMU_CONN_PROTO_H2C) {
      femu_server_process_h2c(srv, c);
    }
    /* Level-triggered reactor: a short read means the kernel receive buffer is already drained. */
    if ((size_t)r < sizeof(tmp)) break;
  }

  if (!c->active || c->close_draining) return;

  if (c->paused_tx_lock) {
    /* A held request keeps reading so that its client going away is seen at once: the request is
     * then abandoned and its wait record dropped. */
    if (c->peer_eof) {
      conn_close(srv, c);
      return;
    }
    femu_server_sync_conn_events(srv, c);
    return;
  }

  if (c->deferred_control || c->paused_fn_proxy || c->paused_await_idle) {
    femu_server_sync_conn_events(srv, c);
    if (c->wpos < c->wlen) {
      conn_flush_writes(srv, c);
    }
    return;
  }
  if (webchannel_input_paused(c)) {
    /* Closing releases a held back channel or discards its pending resume. */
    if (c->peer_eof) {
      conn_close(srv, c);
      return;
    }
    femu_server_sync_conn_events(srv, c);
    return;
  }

  if (c->rlen > 0U) {
    if (c->proto == FEMU_CONN_PROTO_NEED_MORE) {
      if (c->peer_eof) {
        conn_close(srv, c);
        return;
      }
    } else if (c->proto == FEMU_CONN_PROTO_H2C) {
      femu_server_process_h2c(srv, c);
      return;
    } else {
      drain_http1_buffer(srv, c);
    }
  }

  if (c->active && (c->wpos < c->wlen || c->close_after_write || c->peer_eof)) {
    conn_flush_writes(srv, c);
  }
}
#endif /* !C2PULSE */
