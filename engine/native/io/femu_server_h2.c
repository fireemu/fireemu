#include "femu_server_internal.h"

#ifndef C2PULSE
static const femu_server_grpc_unary_route_fn_t k_grpc_unary_routes[] = {
    femu_fs_admin_grpc_route, /* femu_fs_admin_grpc.c */
    NULL,
};

size_t femu_server_grpc_unary_route_count(void) {
  size_t n = 0U;
  while (k_grpc_unary_routes[n] != NULL) n++;
  return n;
}

femu_server_grpc_unary_route_fn_t femu_server_grpc_unary_route_at(size_t index) {
  return index < femu_server_grpc_unary_route_count() ? k_grpc_unary_routes[index] : NULL;
}

/* --- Multiplexed `h2c` (Prior-Knowledge HTTP/2 + Multi-Stream HPACK + gRPC Unary) --- */

static void send_h2_window_update(femu_server_t *srv, femu_conn_t *c, uint32_t sid, uint32_t inc);

static void send_h2_settings(femu_server_t *srv, femu_conn_t *c, bool ack) {
  if (ack) {
    uint8_t frame[9];
    femu_h2_write_frame_header(frame, 0U, FEMU_H2_FRAME_SETTINGS, FEMU_H2_FLAG_ACK, 0U);
    (void)conn_queue_write(srv, c, frame, sizeof(frame));
    return;
  }
  /* Advertise `SETTINGS_MAX_CONCURRENT_STREAMS (0x03)`: the connection's limit (FEMU_H2_MAX_CONCURRENT_STREAMS
   * unless configured) */
  uint8_t frame[21];
  femu_h2_write_frame_header(frame, 12U, FEMU_H2_FRAME_SETTINGS, 0U, 0U);
  frame[9] = 0x00U;
  frame[10] = 0x03U;
  uint32_t mcs = c->h2_stream_cap;
  frame[11] = (uint8_t)((mcs >> 24U) & 0xFFU);
  frame[12] = (uint8_t)((mcs >> 16U) & 0xFFU);
  frame[13] = (uint8_t)((mcs >> 8U) & 0xFFU);
  frame[14] = (uint8_t)(mcs & 0xFFU);
  frame[15] = 0U;
  frame[16] = 4U; /* SETTINGS_INITIAL_WINDOW_SIZE */
  for (unsigned i = 0; i < 4; ++i) frame[17 + i] = (uint8_t)(H2_RECV_WINDOW >> (24 - 8 * i));
  if (conn_queue_write(srv, c, frame, sizeof(frame))) {
    send_h2_window_update(srv, c, 0U, H2_RECV_WINDOW - H2_DEFAULT_WINDOW_SIZE);
  }
}

static void send_h2_ping_ack(femu_server_t *srv, femu_conn_t *c, const uint8_t opaque[8]) {
  uint8_t frame[17];
  femu_h2_write_frame_header(frame, 8U, FEMU_H2_FRAME_PING, FEMU_H2_FLAG_ACK, 0U);
  memcpy(frame + 9U, opaque, 8U);
  (void)conn_queue_write(srv, c, frame, sizeof(frame));
}

static void send_h2_window_update(femu_server_t *srv, femu_conn_t *c, uint32_t sid, uint32_t inc) {
  if (inc == 0U || inc > 2147483647U) return;
  uint8_t frame[13];
  femu_h2_write_frame_header(frame, 4U, FEMU_H2_FRAME_WINDOW_UPDATE, 0U, sid);
  frame[9] = (uint8_t)((inc >> 24U) & 0x7FU);
  frame[10] = (uint8_t)((inc >> 16U) & 0xFFU);
  frame[11] = (uint8_t)((inc >> 8U) & 0xFFU);
  frame[12] = (uint8_t)(inc & 0xFFU);
  (void)conn_queue_write(srv, c, frame, sizeof(frame));
}

static void send_h2_rst_stream(femu_server_t *srv, femu_conn_t *c, uint32_t sid, uint32_t err_code) {
  uint8_t frame[13];
  femu_h2_write_frame_header(frame, 4U, FEMU_H2_FRAME_RST_STREAM, 0U, sid);
  frame[9] = (uint8_t)((err_code >> 24U) & 0xFFU);
  frame[10] = (uint8_t)((err_code >> 16U) & 0xFFU);
  frame[11] = (uint8_t)((err_code >> 8U) & 0xFFU);
  frame[12] = (uint8_t)(err_code & 0xFFU);
  (void)conn_queue_write(srv, c, frame, sizeof(frame));
}

static void send_h2_goaway(femu_server_t *srv, femu_conn_t *c, uint32_t err_code) {
  uint8_t frame[17];
  femu_h2_write_frame_header(frame, 8U, FEMU_H2_FRAME_GOAWAY, 0U, 0U);
  uint32_t last = c->h2_last_client_sid;
  frame[9] = (uint8_t)((last >> 24U) & 0x7FU);
  frame[10] = (uint8_t)((last >> 16U) & 0xFFU);
  frame[11] = (uint8_t)((last >> 8U) & 0xFFU);
  frame[12] = (uint8_t)(last & 0xFFU);
  frame[13] = (uint8_t)((err_code >> 24U) & 0xFFU);
  frame[14] = (uint8_t)((err_code >> 16U) & 0xFFU);
  frame[15] = (uint8_t)((err_code >> 8U) & 0xFFU);
  frame[16] = (uint8_t)(err_code & 0xFFU);
  c->h2_closing = true;
  c->close_after_write = true;
  (void)conn_queue_write(srv, c, frame, sizeof(frame));
  conn_flush_writes(srv, c);
}

/* Whether the shared transport budget covers a frame. */
static bool h2_frame_fits(const femu_server_t *srv, size_t capacity) {
  return capacity <= 16U * 1024U * 1024U && femu_stream_initial_fits(srv->inflight_h2_data_bytes, capacity, FEMU_SERVER_MAX_H2_DATA_BYTES);
}

/* The stream owns the frame. Stream cleanup returns its transport budget. A finished answer over the budget is sent
 * all the same: it is already in memory, and refusing it would lose a large read. It is not counted, so it does not
 * make the server refuse the request bodies of other streams. A client that opens streams and reads none makes the
 * server hold each answer, as the reference does; only the stream and connection limits bound that. */
static void h2_stream_adopt_answer(femu_server_t *srv, femu_h2_stream_t *st, uint8_t *frame, size_t len, size_t capacity) {
  st->resp_wire = frame;
  st->resp_wire_len = len;
  st->resp_wire_cap = capacity;
  st->accounted_resp_bytes = h2_frame_fits(srv, capacity) ? capacity : 0U;
  srv->inflight_h2_data_bytes += st->accounted_resp_bytes;
}

/* The stream owns the frame on success. A listener's output is held to the budget: it goes to its backlog instead. */
static bool h2_stream_adopt_frame(femu_server_t *srv, femu_h2_stream_t *st, uint8_t *frame, size_t len, size_t capacity) {
  if (!h2_frame_fits(srv, capacity)) return false;
  st->resp_wire = frame;
  st->resp_wire_len = len;
  st->resp_wire_cap = st->accounted_resp_bytes = capacity;
  srv->inflight_h2_data_bytes += capacity;
  return true;
}

static size_t grpc_appcheck_denial_header(const femu_h2_stream_t *st, uint32_t status, femu_http_header_t *header) {
  if (status != FEMU_GRPC_PERMISSION_DENIED || !st->appcheck.denial_reason) return 0U;
  *header = (femu_http_header_t){femu_slice_from_cstr("fireemu-code"), femu_slice_from_cstr(st->appcheck.denial_reason)};
  return 1U;
}

static bool refresh_listen_stream(femu_server_t *srv, femu_conn_t *c, femu_h2_stream_t *st, femu_i128_t now);

/* Emit flow-controlled gRPC response (`HEADERS` + chunked `DATA` + optional `TRAILERS`), splitting
 * `DATA` across `min(peer_conn_window, stream_peer_window, peer_max_frame_size)` so small windows
 * never deadlock, and keeping bidirectional (`Listen` / `Write`) streams open until closed! */
static void try_flush_h2_stream_response(femu_server_t *srv, femu_conn_t *c, femu_h2_stream_t *st) {
  if (srv_h2_flush_action(c->active, st->active, st->resp_waiting_window, st->bidi_abort_due) != 2U) return;
  if (!st->resp_headers_sent) {
    if (st->is_rest) {
      uint8_t *hdr = st->rest_resp_hdr;
      size_t hdr_len = st->rest_resp_hdr_len;
      st->rest_resp_hdr = NULL;
      st->rest_resp_hdr_len = 0U;
      bool queued = hdr != NULL && conn_queue_write(srv, c, hdr, hdr_len);
      free(hdr);
      if (!queued) {
        conn_close(srv, c);
        return;
      }
      st->resp_headers_sent = true;
      if (st->rest_resp_end_stream_on_headers) {
        h2_stream_free(srv, st);
        return;
      }
    } else {
      femu_arena_reset_state(&srv->scratch_arena);
      femu_http_header_t warn_hdrs[FEMU_FS_MAX_OBSERVED_LIMIT_WARNINGS];
      size_t warn_cnt = 0U;
      size_t observed = srv_clamp(st->fs_limit_warning_count, FEMU_FS_MAX_OBSERVED_LIMIT_WARNINGS);
      for (size_t wi = 0U; wi < observed; wi++) {
        const char *wval = NULL;
        switch (st->fs_limit_warnings[wi]) {
          case FEMU_FS_LIMIT_WARN_NOT_IN: wval = "FS_LIMIT_OBSERVED:FS-QUERY-LIMIT-NOT-IN-VALUES"; break;
          case FEMU_FS_LIMIT_WARN_ARRAY_COMBO: wval = "FS_LIMIT_OBSERVED:FS-QUERY-LIMIT-ARRAY-CONTAINS-COMBINATION"; break;
          case FEMU_FS_LIMIT_WARN_INEQUALITY_FIELDS: wval = "FS_LIMIT_OBSERVED:FS-QUERY-LIMIT-INEQUALITY-FIELDS"; break;
          case FEMU_FS_LIMIT_WARN_COMPONENTS: wval = "FS_LIMIT_OBSERVED:FS-QUERY-LIMIT-COMPONENTS"; break;
          default: break;
        }
        if (wval != NULL) {
          warn_hdrs[warn_cnt++] = (femu_http_header_t){femu_slice_from_cstr("fireemu-warning"), femu_slice_from_cstr(wval)};
        }
      }
      femu_slice_t hframe;
      if (!femu_grpc_encode_response_headers_with_metadata(&srv->scratch_arena, st->sid, warn_hdrs, warn_cnt, &hframe) ||
          !conn_queue_write(srv, c, hframe.ptr, hframe.len)) {
        conn_close(srv, c);
        return;
      }
      st->resp_headers_sent = true;
    }
  }

  const size_t wbudget = 15U * 1024U * 1024U;
  if (st->listen_backlog && !st->resp_wire) {
    if (!femu_h2_can_pull(st->peer_window, c->h2_peer_conn_window, c->wlen - c->wpos, wbudget)) return;
    uint8_t *block = NULL;
    size_t len = 0U;
    size_t available = FEMU_SERVER_MAX_H2_DATA_BYTES - srv->inflight_h2_data_bytes;
    if (!femu_listen_backlog_take(&st->listen_backlog, &srv->listen_backlog_bytes, available, &block, &len) ||
        (block && !h2_stream_adopt_frame(srv, st, block, len, len))) {
      free(block);
      uint32_t sid = st->sid;
      h2_stream_free(srv, st);
      send_h2_rst_stream(srv, c, sid, FEMU_H2_INTERNAL_ERROR);
      return;
    }
  }
  if (st->listen_backlog && !st->resp_wire) return;
  uint32_t producer_status = FEMU_GRPC_OK;
  const char *producer_error = NULL;
  if (st->response_producer != NULL && st->resp_wire == NULL &&
      !femu_grpc_producer_done(st->response_producer)) {
    if (!femu_h2_can_pull(st->peer_window, c->h2_peer_conn_window, c->wlen - c->wpos, wbudget)) return;
    uint8_t *frame = NULL;
    size_t len = 0U, capacity = 0U;
    if (!femu_grpc_producer_next(st->response_producer, &frame, &len, &capacity)) {
      producer_status = FEMU_GRPC_INTERNAL;
      producer_error = "Out of memory";
      free(frame);
    } else {
      h2_stream_adopt_answer(srv, st, frame, len, capacity);
    }
  }
  while (st->resp_wire_pos < st->resp_wire_len) {
    uint64_t size = 0U;
    uint8_t next = flow_next_data(c->h2_peer_conn_window, st->peer_window, st->resp_wire_len - st->resp_wire_pos,
                                  c->h2_peer_max_frame_size, c->wlen - c->wpos, wbudget, &size);
    /* Output stops before `c->wbuf` hits its 16 MiB cap, which leaves 1 MiB for control frames and the headers and
     * trailers of sibling streams. `conn_flush_writes` resumes once the socket drains it. */
    if (next == FLOW_WAIT_SOCKET) femu_server_sync_conn_events(srv, c);
    if (next != FLOW_SEND) return;
    size_t chunk = (size_t)size;
    uint8_t header[9];
    uint8_t flags = (st->is_rest && !st->assertion_firestore && st->resp_wire_pos + chunk == st->resp_wire_len) ? FEMU_H2_FLAG_END_STREAM : 0U;
    femu_h2_write_frame_header(header, (uint32_t)chunk, FEMU_H2_FRAME_DATA, flags, st->sid);
    if (!conn_queue_write(srv, c, header, 9U) ||
        !conn_queue_write(srv, c, st->resp_wire + st->resp_wire_pos, chunk)) {
      return; /* `conn_queue_write` already closed `c` */
    }
    if (!st->is_rest) {
      st->resp_frame_rem =
          flow_message_left(st->resp_wire, st->resp_wire_len, st->resp_wire_pos, st->resp_frame_rem, chunk);
      if (st->write_state != NULL) st->write_responded = true;
    }
    c->h2_peer_conn_window -= (int64_t)chunk;
    st->peer_window -= (int64_t)chunk;
    st->resp_wire_pos += chunk;
  }

  /* Release `resp_wire` heap buffer & global budget immediately once drained so open idle
   * `Listen`/`Write` streams retain zero response buffer capacity! */
  h2_stream_release_resp_wire(srv, st);

  /* A pipeline's first gRPC message also carries a transaction token. Until all
   * its DATA chunks have been queued, stream teardown must still cancel it. */
  st->pending_rest_tx = 0U;
  /* Keep an assertion stream cancellable while its payload is in the socket queue.
   * Its success marker (empty REST DATA or gRPC trailers) follows the drain. */
  if (st->assertion_firestore && !st->is_bidi && !producer_error && c->wpos < c->wlen) return;
  if (st->is_rest) {
    bool finish = st->assertion_firestore;
    uint32_t sid = st->sid;
    h2_stream_free(srv, st);
    if (finish) {
      uint8_t end[9];
      femu_h2_write_frame_header(end, 0U, FEMU_H2_FRAME_DATA, FEMU_H2_FLAG_END_STREAM, sid);
      (void)conn_queue_write(srv, c, end, sizeof(end));
    }
    return;
  }

  /* A socket drain or WINDOW_UPDATE resumes this stream after other ready streams can run. */
  if (st->listen_backlog) return;
  if (st->listen_refresh_due) {
    /* Clear the bit before queuing data. The queue can flush immediately on the same stack. */
    st->listen_refresh_due = false;
    if (!st->bidi_close_after_data &&
        refresh_listen_stream(srv, c, st, femu_vclock_sample(&srv->clock, os_monotonic_ns()))) return;
  }
  if (st->response_producer != NULL && producer_error == NULL &&
      !femu_grpc_producer_done(st->response_producer)) return;

  if (st->is_bidi && !st->bidi_close_after_data) {
    st->resp_waiting_window = false;
    return;
  }

  uint32_t t_status = st->is_bidi ? st->bidi_close_status : producer_status;
  femu_slice_t t_msg = (st->is_bidi && st->bidi_close_msg != NULL)
                           ? femu_slice_from_cstr(st->bidi_close_msg)
                           : femu_slice_from_bytes(NULL, 0U);
  femu_arena_reset_state(&srv->scratch_arena);
  if (producer_error != NULL) t_msg = femu_slice_from_cstr(producer_error);
  femu_slice_t tframe;
  femu_http_header_t header;
  size_t count = grpc_appcheck_denial_header(st, t_status, &header);
  bool production = srv->services.profile.kind == FEMU_PROFILE_STRICT || srv->services.profile.enforce_limits;
  bool empty_write = t_status == FEMU_GRPC_INVALID_ARGUMENT && st->write_state != NULL &&
                     femu_services_write_terminal(st->write_state) == FEMU_WRITE_TERMINAL_EMPTY_OPERATION;
  bool transaction_too_big = t_status == FEMU_GRPC_INVALID_ARGUMENT &&
                             femu_slice_eq(t_msg, femu_slice_from_cstr("Transaction too big. Decrease transaction size."));
  if (femu_write_attach_terminal(production, st->write_responded, t_status == FEMU_GRPC_OK, empty_write, transaction_too_big)) {
    header = (femu_http_header_t){femu_slice_from_cstr("content-disposition"), femu_slice_from_cstr("attachment")};
    count = 1U;
  } else if (!production && empty_write) {
    header = (femu_http_header_t){femu_slice_from_cstr("fireemu-reason"), femu_slice_from_cstr("FS_GW_DECODE")};
    count = 1U;
  }
  if (!femu_grpc_encode_response_trailers_with_metadata(&srv->scratch_arena, st->sid, t_status, t_msg, &header, count, &tframe) ||
      !conn_queue_write(srv, c, tframe.ptr, tframe.len)) {
    conn_close(srv, c);
    return;
  }
  h2_stream_free(srv, st);
}

void flush_all_waiting_h2_streams(femu_server_t *srv, femu_conn_t *c) {
  uint32_t i = c->h2_flush_cursor;
  for (size_t left = c->h2_stream_slots; left && c->active; --left) {
    femu_h2_stream_t *st = &c->h2_streams[i];
    i = h2_next_slot(i, (uint32_t)c->h2_stream_slots);
    if (st->active && st->resp_waiting_window) {
      int64_t before = c->h2_peer_conn_window;
      try_flush_h2_stream_response(srv, c, st);
      if (c->active && c->h2_peer_conn_window < before) c->h2_flush_cursor = i;
    }
  }
}

static void send_trailers_only_and_close_stream(femu_server_t *srv,
                                                femu_conn_t *c,
                                                femu_h2_stream_t *st,
                                                uint32_t grpc_status,
                                                const char *msg) {
  if (st->resp_headers_sent) {
    if (femu_listen_counted(st->listen_state != NULL, st->bidi_close_after_data)) srv->active_h2_listen_count--;
    st->bidi_close_after_data = true;
    st->bidi_close_status = grpc_status;
    char *copy = msg && *msg ? strndup(msg, 1023U) : NULL;
    if (msg && *msg && !copy) {
      conn_close(srv, c);
      return;
    }
    free(st->bidi_close_msg);
    st->bidi_close_msg = copy;
    st->is_bidi = true;
    st->resp_waiting_window = true;
    try_flush_h2_stream_response(srv, c, st);
    return;
  }
  /* `msg` may live in the scratch arena (a service's text such as `Document "<name>" not found.`): the reset below
     discards it, and the percent-encoding would then overwrite the bytes it is still reading. Keep a copy. */
  char *msg_copy = NULL;
  size_t msg_len = msg != NULL ? strlen(msg) : 0U;
  if (msg_len > 16000U) {
    msg_len = 16000U;
    while (msg_len && ((uint8_t)msg[msg_len] & 0xc0U) == 0x80U) --msg_len;
  }
  if (msg_len > 0U) {
    msg_copy = (char *)malloc(msg_len);
    if (msg_copy == NULL) {
      conn_close(srv, c);
      return;
    }
    memcpy(msg_copy, msg, msg_len);
  }
  femu_http_header_t headers[2];
  size_t header_count = grpc_appcheck_denial_header(st, grpc_status, headers);
  if (srv->unary_details.len) {
    headers[header_count++] = (femu_http_header_t){femu_slice_from_cstr("grpc-status-details-bin"), srv->unary_details};
    srv->unary_details = (femu_slice_t){0};
  }
  if (header_count == 0U) header_count = femu_services_grpc_error_headers(st->path, grpc_status, msg, headers);
  femu_arena_reset_state(&srv->scratch_arena);
  femu_slice_t frames;
  femu_slice_t message = femu_slice_from_bytes((const uint8_t *)msg_copy, msg_len);
  bool production_scope = srv_grpc_production_scope(c->product_port != 0U, srv->services.profile.kind == FEMU_PROFILE_STRICT,
                                                    srv->services.profile.enforce_limits);
  /* Commit streaming refusals before reporting the status so the SDK does not retry them. */
  bool split = production_scope || !strcmp(st->path, "/google.firestore.v1.Firestore/ExecutePipeline");
  bool (*encode)(femu_arena_t *, uint32_t, uint32_t, femu_slice_t, const femu_http_header_t *, size_t, femu_slice_t *) =
      split ? femu_grpc_encode_response_trailers_with_metadata : femu_grpc_encode_unary_refusal;
  bool sent = encode(&srv->scratch_arena, st->sid, grpc_status, message, headers, header_count, &frames);
  if (!sent && header_count) {
    femu_arena_reset_state(&srv->scratch_arena);
    sent = encode(&srv->scratch_arena, st->sid, grpc_status, message, NULL, 0U, &frames);
  }
  /* Percent encoding can expand each byte to three. Keep a complete UTF-8 prefix even in that case. */
  if (!sent && message.len > 16000U / 3U) {
    femu_arena_reset_state(&srv->scratch_arena);
    message.len = 16000U / 3U;
    while (message.len && (message.ptr[message.len] & 0xc0U) == 0x80U) --message.len;
    sent = encode(&srv->scratch_arena, st->sid, grpc_status, message, NULL, 0U, &frames);
  }
  if (sent && split) {
    femu_slice_t initial;
    sent = femu_grpc_encode_response_headers(&srv->scratch_arena, st->sid, &initial) &&
           conn_queue_write(srv, c, initial.ptr, initial.len);
  }
  if (sent) sent = conn_queue_write(srv, c, frames.ptr, frames.len);
  free(msg_copy);
  if (!sent) {
    conn_close(srv, c);
    return;
  }
  h2_stream_free(srv, st);
}

static FILE *listen_temporary_file(void) {
  FILE *file = tmpfile();
  if (file && fcntl(fileno(file), F_SETFD, FD_CLOEXEC) < 0) {
    fclose(file);
    return NULL;
  }
  return file;
}

typedef struct {
  femu_server_t *server;
  femu_h2_stream_t *stream;
} listen_output_t;

static bool append_listen_output(void *ctx, const uint8_t *data, size_t len) {
  listen_output_t *output = (listen_output_t *)ctx;
  return femu_listen_backlog_put(&output->stream->listen_backlog, &output->server->listen_backlog_bytes,
                                 data, len, listen_temporary_file);
}

/* Puts a framed answer behind the output the stream still holds. False when it does not fit. */
static bool append_stream_output(femu_server_t *srv, femu_h2_stream_t *st, const uint8_t *framed, size_t len) {
  size_t rest = st->resp_wire_len - st->resp_wire_pos;
  if (st->resp_wire_pos > 0U) {
    if (rest > 0U) memmove(st->resp_wire, st->resp_wire + st->resp_wire_pos, rest);
    st->resp_wire_len = rest;
    st->resp_wire_pos = 0U;
  }
  if (len == 0U) return true;
  if (flow_room(rest, st->resp_wire_cap, len, FEMU_LISTEN_BLOCK_BYTES) == FLOW_ROOM_LIMIT) return false;
  size_t cap = buf_projected_cap(st->resp_wire_cap, rest + len, FEMU_LISTEN_BLOCK_BYTES);
  if (!flow_may_grow(cap, st->accounted_resp_bytes, srv->inflight_h2_data_bytes, FEMU_SERVER_MAX_H2_DATA_BYTES) ||
      buf_append_ex(&st->resp_wire, &st->resp_wire_len, &st->resp_wire_cap, FEMU_LISTEN_BLOCK_BYTES, framed, len) !=
          APPEND_OK) return false;
  srv->inflight_h2_data_bytes += flow_released(st->resp_wire_cap, st->accounted_resp_bytes);
  st->accounted_resp_bytes = st->resp_wire_cap;
  return true;
}

/* Queues a framed answer, which it owns, and sends what the peer's windows take. A stream whose answer has no room is
 * reset. */
static void queue_framed_grpc_or_wait_window(femu_server_t *srv,
                                             femu_conn_t *c,
                                             femu_h2_stream_t *st,
                                             uint8_t *framed_heap,
                                             size_t framed_len) {
  uint8_t place = flow_output_place(st->listen_backlog != NULL, st->listen_state != NULL,
                                    st->resp_wire_len - st->resp_wire_pos, framed_len, FEMU_LISTEN_BLOCK_BYTES,
                                    srv->inflight_h2_data_bytes, FEMU_SERVER_MAX_H2_DATA_BYTES, st->resp_wire != NULL,
                                    st->is_bidi);
  bool queued = true, adopted = place == FLOW_PUT_ANSWER;
  if (place == FLOW_PUT_ANSWER) {
    h2_stream_adopt_answer(srv, st, framed_heap, framed_len, framed_len);
  } else if (place == FLOW_PUT_FRAME) {
    queued = adopted = h2_stream_adopt_frame(srv, st, framed_heap, framed_len, framed_len);
  } else if (place == FLOW_PUT_APPEND) {
    queued = append_stream_output(srv, st, framed_heap, framed_len);
  } else {
    listen_output_t output = {srv, st};
    queued = framed_len == 0U || append_listen_output(&output, framed_heap, framed_len);
  }
  if (!adopted) free(framed_heap);
  if (!queued) {
    uint32_t sid = st->sid;
    h2_stream_free(srv, st);
    send_h2_rst_stream(srv, c, sid, FEMU_H2_FLOW_CONTROL_ERROR);
    return;
  }
  st->resp_waiting_window = true;
  try_flush_h2_stream_response(srv, c, st);
}

void close_bidi_stream_with_status(femu_server_t *srv,
                                          femu_conn_t *c,
                                          femu_h2_stream_t *st,
                                          uint32_t grpc_status,
                                          const char *msg) {
  if (st->bidi_abort_due) {
    st->bidi_abort_due = false;
    /* Preserve exact gRPC Length-Prefixed-Message boundary even across `memmove` compactions:
     * - `resp_frame_rem == 0` means no message is partially emitted on the wire -> release
     *   `resp_wire` immediately so `ABORTED` trailers flush even when peer window is 0!
     * - `resp_frame_rem > 0` means `resp_frame_rem` bytes remain of an already-started gRPC
     *   message -> drop all subsequent unsent messages (`resp_wire_len = pos + resp_frame_rem`)
     *   so `try_flush_h2_stream_response` completes that frame and then sends `ABORTED`! */
    if (st->resp_wire != NULL) {
      if (srv_abort_drops_output(st->resp_frame_rem, st->resp_wire_len, st->resp_wire_pos)) {
        h2_stream_release_resp_wire(srv, st);
      } else {
        st->resp_wire_len = st->resp_wire_pos + st->resp_frame_rem;
      }
    }
    femu_listen_backlog_drop(&st->listen_backlog, &srv->listen_backlog_bytes);
  }
  /* A stream that ends (a reset of the session included) while a write of it is held drops it. */
  tx_wait_abandon(srv, &st->paused_tx_lock, &st->tx_wait_owner, &st->tx_wait_deadline_ms);
  if (femu_listen_counted(st->listen_state != NULL, st->bidi_close_after_data)) srv->active_h2_listen_count--;
  st->bidi_close_after_data = true;
  st->bidi_close_status = grpc_status;
  char *copy = msg && *msg ? strndup(msg, 1023U) : NULL;
  if (msg && *msg && !copy) {
    conn_close(srv, c);
    return;
  }
  free(st->bidi_close_msg);
  st->bidi_close_msg = copy;
  st->resp_waiting_window = true;
  try_flush_h2_stream_response(srv, c, st);
}

void abort_active_h2_bidi_streams(femu_server_t *srv, const femu_conn_t *exclude_flush,
                                         const femu_slice_t *project, const femu_slice_t *database,
                                         bool assertion_only) {
  femu_fs_webchannel_abort(srv, project, database, assertion_only);
  for (size_t ci = 0U; ci < srv->conn_high_water; ci++) {
    femu_conn_t *oc = &srv->conns[ci];
    /* A product's streams are its own: the session reset is Firestore's. */
    if (!srv_firestore_h2(oc->active, oc->proto == FEMU_CONN_PROTO_H2C, oc->product_port != 0U)) continue;
    bool touched = false;
    for (size_t si = 0U; si < oc->h2_stream_slots && oc->active; si++) {
      femu_h2_stream_t *ost = &oc->h2_streams[si];
      /* Assertion Write owns no database state. Check its generation on the next message. */
      if (ost->active && ost->assertion_firestore && ost->is_bidi && !ost->bidi_is_listen && !ost->route) continue;
      if (femu_fs_assertion_cancel(ost->active, ost->assertion_firestore, ost->resp_waiting_window,
                                   ost->assertion_generation, srv->assertion_generation)) {
        uint32_t sid = ost->sid;
        h2_stream_free(srv, ost);
        send_h2_rst_stream(srv, oc, sid, FEMU_H2_CANCEL);
        touched = true;
      } else if ((!assertion_only || ost->assertion_firestore) &&
                 srv_bidi_abortable(ost->active, ost->is_bidi, ost->bidi_close_after_data)) {
        if (project && !femu_services_stream_matches_database(ost->listen_state, ost->write_state, *project, *database)) continue;
        ost->bidi_abort_due = true;
        if (oc->paused_reentrant) continue;
        close_bidi_stream_with_status(srv, oc, ost, FEMU_GRPC_ABORTED, "the session was reset");
        touched = true;
      }
    }
    if (touched && oc->active && oc != exclude_flush) {
      conn_flush_writes(srv, oc);
    }
  }
}

static bool refresh_listen_stream(femu_server_t *srv, femu_conn_t *c, femu_h2_stream_t *st, femu_i128_t now) {
  femu_arena_reset_state(&srv->scratch_arena);
  uint32_t status = FEMU_GRPC_OK;
  const char *message = "";
  uint8_t *framed = NULL;
  size_t len = 0U;
  listen_output_t output = {srv, st};
  const femu_listen_sink_t sink = {&output, append_listen_output};
  if (!femu_services_listen_stream_sync_to(&srv->services, st->listen_state, now, &srv->scratch_arena,
                                          &status, &message, &framed, &len, &sink)) return false;
  if (close_dropped_request(srv, c)) return true;
  uint8_t output_step = srv_listen_output(status == FEMU_GRPC_OK, len);
  if (output_step == 1U) {
    free(framed);
    close_bidi_stream_with_status(srv, c, st, status, message);
  } else if (output_step == 2U) {
    queue_framed_grpc_or_wait_window(srv, c, st, framed, len);
  } else {
    free(framed);
    return false;
  }
  return true;
}

/* An inbound Listen command can publish a global boundary. Queue any earlier changes before
 * that boundary, or before a clean half-close fixes the last version the client may see. */
bool settle_listen_refresh(femu_server_t *srv, femu_conn_t *c, femu_h2_stream_t *st) {
  if (!st->listen_refresh_due) return true;
  st->listen_refresh_due = false;
  (void)refresh_listen_stream(srv, c, st, femu_vclock_sample(&srv->clock, os_monotonic_ns()));
  return c->active && st->active && !st->bidi_close_after_data;
}

size_t expire_h2_listen_streams(femu_server_t *srv, bool force_all, femu_i128_t now,
                                       const femu_conn_t *exclude_flush) {
  if (srv == NULL || srv->conns == NULL) return 0U;
  if (!force_all && !srv->services.profile.listen_stream_lifetime_one_hour) return 0U;
  size_t expired = 0U;
  size_t limit = srv->conn_high_water < srv->max_conns ? srv->conn_high_water : srv->max_conns;
  for (size_t ci = 0U; ci < limit; ci++) {
    femu_conn_t *oc = &srv->conns[ci];
    if (!srv_live_h2(oc->active, oc->proto == FEMU_CONN_PROTO_H2C)) continue;
    bool touched = false;
    for (size_t si = 0U; si < oc->h2_stream_slots && oc->active; si++) {
      femu_h2_stream_t *ost = &oc->h2_streams[si];
      if (!srv_listen_expirable(ost->active, ost->is_bidi, ost->bidi_is_listen, ost->bidi_close_after_data,
                                ost->listen_state != NULL)) {
        continue;
      }
      bool due = force_all ? femu_services_listen_stream_is_end_user(ost->listen_state)
                           : femu_services_listen_stream_deadline_reached(&srv->services, ost->listen_state, now);
      if (!due || ost->listen_expire_due) continue;
      if (oc->paused_reentrant) {
        ost->listen_expire_due = true;
        expired++;
        continue;
      }
      close_bidi_stream_with_status(srv, oc, ost, FEMU_GRPC_INTERNAL, "the stream reached its one-hour lifetime");
      expired++;
      touched = true;
    }
    if (touched && oc->active && oc != exclude_flush) {
      conn_flush_writes(srv, oc);
    }
  }
  return expired;
}

void notify_active_h2_listen_streams(femu_server_t *srv, const femu_conn_t *exclude_flush) {
  femu_i128_t now = femu_vclock_sample(&srv->clock, os_monotonic_ns());
  femu_fs_webchannel_notify(srv, now);
  if (!srv->active_h2_listen_count) return;
  for (size_t ci = 0U; ci < srv->conn_high_water; ci++) {
    femu_conn_t *oc = &srv->conns[ci];
    if (!srv_live_h2(oc->active, oc->proto == FEMU_CONN_PROTO_H2C)) continue;
    bool touched = false;
    for (size_t si = 0U; si < oc->h2_stream_slots && oc->active; si++) {
      femu_h2_stream_t *ost = &oc->h2_streams[si];
      if (!srv_listen_expirable(ost->active, ost->is_bidi, ost->bidi_is_listen, ost->bidi_close_after_data,
                                ost->listen_state != NULL)) {
        continue;
      }
      if (oc->paused_reentrant || femu_listen_defer_refresh(ost->resp_wire_pos, ost->resp_wire_len, ost->listen_backlog != NULL)) {
        ost->listen_refresh_due = true;
      } else if (refresh_listen_stream(srv, oc, ost, now)) {
        touched = true;
      }
    }
    if (touched && oc->active && oc != exclude_flush) {
      conn_flush_writes(srv, oc);
    }
  }
}

/* --- gRPC stream routes: the product's side --- */

static femu_h2_stream_t *routed_stream_at(const femu_server_t *srv, femu_grpc_stream_ref_t ref, femu_conn_t **out_c) {
  if (srv == NULL || srv->conns == NULL || ref.conn_index >= srv->max_conns || ref.conn_gen == 0ULL) return NULL;
  femu_conn_t *c = &srv->conns[ref.conn_index];
  if (!c->active || c->gen != ref.conn_gen || c->proto != FEMU_CONN_PROTO_H2C) return NULL;
  femu_h2_stream_t *st = h2_find_stream(c, ref.sid);
  if (st == NULL || st->route == NULL || st->bidi_close_after_data) return NULL;
  *out_c = c;
  return st;
}

bool femu_server_grpc_stream_send(femu_server_t *srv, femu_grpc_stream_ref_t ref, femu_slice_t pb_msg) {
  femu_conn_t *c = NULL;
  femu_h2_stream_t *st = routed_stream_at(srv, ref, &c);
  if (st == NULL || pb_msg.len > FEMU_FIRESTORE_MAX_REQUEST_BYTES) return false;
  uint8_t *framed = (uint8_t *)malloc(5U + pb_msg.len);
  if (framed == NULL) return false;
  femu_grpc_write_frame_header(framed, 0U, (uint32_t)pb_msg.len);
  if (pb_msg.len > 0U) memcpy(framed + 5U, pb_msg.ptr, pb_msg.len);
  queue_framed_grpc_or_wait_window(srv, c, st, framed, 5U + pb_msg.len);
  if (c->active) conn_flush_writes(srv, c);
  /* Either call can close the connection, which ends the route and frees its state: `st` is stale here, look again. */
  return routed_stream_at(srv, ref, &c) != NULL;
}

bool femu_server_grpc_stream_close(femu_server_t *srv, femu_grpc_stream_ref_t ref, uint32_t status, const char *message) {
  femu_conn_t *c = NULL;
  femu_h2_stream_t *st = routed_stream_at(srv, ref, &c);
  if (st == NULL) return false;
  close_bidi_stream_with_status(srv, c, st, status, message);
  if (c->active) conn_flush_writes(srv, c);
  return true;
}

size_t femu_server_grpc_stream_pending_bytes(const femu_server_t *srv, femu_grpc_stream_ref_t ref) {
  femu_conn_t *c = NULL;
  femu_h2_stream_t *st = routed_stream_at(srv, ref, &c);
  if (st == NULL) return 0U;
  return (st->resp_wire_len - st->resp_wire_pos) + (c->wlen - c->wpos);
}

void femu_server_grpc_stream_notify(femu_server_t *srv, const femu_grpc_stream_route_t *route) {
  if (srv == NULL || route == NULL || route->on_notify == NULL) return;
  for (size_t ci = 0U; ci < srv->conn_high_water; ci++) {
    femu_conn_t *oc = &srv->conns[ci];
    if (!srv_product_h2(oc->active, oc->proto == FEMU_CONN_PROTO_H2C, oc->product_port != 0U)) continue;
    for (size_t si = 0U; si < oc->h2_stream_slots && oc->active; si++) {
      femu_h2_stream_t *ost = &oc->h2_streams[si];
      if (!srv_stream_notified(ost->active, ost->route == route, ost->bidi_close_after_data)) continue;
      femu_grpc_stream_ref_t ref = {(uint32_t)ci, oc->gen, ost->sid};
      route->on_notify(srv, ref, ost->route_state);
    }
  }
}

static bool is_valid_grpc_content_type(const char *ct, size_t len) {
  if (len < 16U || memcmp(ct, "application/grpc", 16U) != 0) {
    return false;
  }
  return grpc_content_type_rest_ok(len, len > 16U ? (uint8_t)ct[16] : 0U);
}

/* The stream-level refusals of what a bidi stream received (an exhausted buffer, an oversized
 * payload, a `content-length` mismatch). `true` once the stream has been closed. */
static bool bidi_stream_input_refused(femu_server_t *srv, femu_conn_t *c, femu_h2_stream_t *st) {
  if (st->data_oom) {
    close_bidi_stream_with_status(srv, c, st, FEMU_GRPC_RESOURCE_EXHAUSTED, "resource exhausted");
    return true;
  }
  if (st->data_overflow) {
    FEMU_TRIAGE_COUNT_IF(&srv->services, request_limits, srv->services.profile.kind == FEMU_PROFILE_STRICT);
    close_bidi_stream_with_status(
        srv, c, st, FEMU_GRPC_INVALID_ARGUMENT,
        "Request payload size exceeds the limit: 11534336 bytes.");
    return true;
  }
  if (st->end_stream_seen && st->has_content_length &&
      st->total_data_seen != st->expected_content_length) {
    uint32_t sid = st->sid;
    h2_stream_free(srv, st);
    send_h2_rst_stream(srv, c, sid, FEMU_H2_PROTOCOL_ERROR);
    return true;
  }
  return false;
}

/* The status and text a stream or a unary call ends with when `femu_grpc_decode` refuses its message. */
static const char *grpc_decode_refusal(femu_wire_err_t e, uint32_t *code) {
  static const char *const details[] = {
      "malformed gRPC message frame", "gRPC decompression limit exceeded",
      "Request payload size exceeds the limit: 11534336 bytes.",
      "protocol error: received message with compressed-flag but no grpc-encoding was specified",
      "out of memory while decompressing a gRPC message", "Unsupported grpc-encoding"};
  bool oom = e == FEMU_WIRE_ERR_OOM;
  *code = grpc_decode_status(e == FEMU_WIRE_ERR_INFLATED_LIMIT, oom, e == FEMU_WIRE_ERR_ENCODING,
                             e == FEMU_WIRE_ERR_PAYLOAD_TOO_LARGE);
  return details[grpc_error_detail(*code, oom, e == FEMU_WIRE_ERR_GRPC_COMPRESSED_UNIMPL)];
}

/* Handles the complete gRPC messages a bidi stream has received, in order. A `Write` message whose
 * writes another transaction's locks hold is held (reference `streams.rs` write_stream awaits
 * `retry_on_contention_async` before it reads the next message): it stays at the head of
 * `data_buf`, unconsumed, with every message behind it, and the stream is dispatched again by
 * `retry_tx_lock_waiters` until the write goes through or its wait passes (the stream then ends
 * ABORTED). While held, the stream takes no input: what arrives is buffered, its receive window is
 * not replenished, and a half-close is acted on only once the held write is answered. */
void process_bidi_stream_data(femu_server_t *srv, femu_conn_t *c, femu_h2_stream_t *st, bool buffered_input) {
  st->write_check_after_input = false;
  if (!c->active || !st->active || st->bidi_close_after_data || st->paused_tx_lock) return;
  if (st->bidi_abort_due) {
    close_bidi_stream_with_status(srv, c, st, FEMU_GRPC_ABORTED, "Firestore state was cleared.");
    return;
  }
  /* A held write being dispatched again is answered before anything that arrived behind it. */
  const bool resuming_held = st->tx_wait_owner != 0ULL;
  if (!resuming_held && bidi_stream_input_refused(srv, c, st)) return;

  while (c->active && st->active && !st->bidi_close_after_data) {
    femu_slice_t input = femu_slice_from_bytes(st->data_buf, st->data_len);
    femu_slice_t pb_msg = {0};
    size_t frame_total = 0U;
    uint32_t declared;
    /* Only a whole message lets a pending Listen refresh go out before it. A refused one ends the stream at once. */
    femu_wire_err_t ge = femu_grpc_frame(input, st->grpc_encoding_kind, &declared);
    if (ge == FEMU_WIRE_NEED_MORE) break; /* Wait for remaining bytes of this gRPC message */
    if (ge == FEMU_WIRE_OK) {
      if (!settle_listen_refresh(srv, c, st)) return;
      femu_arena_reset_state(&srv->scratch_arena);
      ge = femu_grpc_decode(input, st->grpc_encoding_kind, &srv->scratch_arena, &pb_msg, &frame_total);
    }
    if (ge != FEMU_WIRE_OK) {
      uint32_t code;
      const char *detail = grpc_decode_refusal(ge, &code);
      if (code == FEMU_GRPC_INVALID_ARGUMENT)
        FEMU_TRIAGE_COUNT_IF(&srv->services, request_limits, srv->services.profile.kind == FEMU_PROFILE_STRICT);
      close_bidi_stream_with_status(srv, c, st, code, detail);
      return;
    }
    uint32_t mlen = (uint32_t)pb_msg.len;
    femu_slice_t auth_hdr = H2_AUTH_SLICE(st);

    femu_i128_t now = femu_vclock_sample(&srv->clock, os_monotonic_ns());
    uint32_t gstatus = FEMU_GRPC_INTERNAL;
    const char *gmsg = "Internal error";
    uint8_t *framed = NULL;
    size_t framed_len = 0U;
    bool mutated = false;

    if (st->route != NULL) {
      /* A product's stream: the route answers through its reference, now or later. */
      uint32_t sid = st->sid;
      femu_grpc_stream_ref_t ref = {(uint32_t)(c - srv->conns), c->gen, sid};
      if (st->route->on_message != NULL) st->route->on_message(srv, ref, st->route_state, pb_msg);
      if (!c->active || !st->active || st->sid != sid) return;
      gstatus = FEMU_GRPC_OK;
    } else if (st->bidi_is_listen) {
      listen_output_t output = {srv, st};
      const femu_listen_sink_t sink = {&output, append_listen_output};
      (void)femu_services_listen_stream_step_to(&srv->services,
                                             st->listen_state,
                                             auth_hdr,
                                             pb_msg,
                                             now,
                                             &srv->scratch_arena,
                                             &gstatus,
                                             &gmsg,
                                             &framed,
                                             &framed_len, &sink);
    } else if (st->assertion_firestore) {
      /* Never open a store-backed Write stream. Only inspect top-level WriteRequest fields. */
      if (st->assertion_generation != srv->assertion_generation) {
        close_bidi_stream_with_status(srv, c, st, FEMU_GRPC_UNAUTHENTICATED, "Expired Firestore assertion token");
        return;
      }
      uint8_t *request = (uint8_t *)(uintptr_t)pb_msg.ptr;
      uint32_t pos = 0U, field = 0U;
      bool decoded = true;
      while (!st->assertion_write_handshaken && pos < mlen) {
        uint32_t payload;
        uint8_t wire;
        decoded = femu_pb_tag(request, mlen, pos, mlen, &field, &wire, &payload) == 0U;
        if (!decoded || field == 3U) break;
        decoded = femu_pb_skip(request, mlen, wire, payload, mlen, &pos) == 0U;
        if (!decoded) break;
      }
      if (!femu_fs_assertion_handshake(st->assertion_write_handshaken, decoded, field == 3U)) {
        FEMU_TRIAGE_COUNT_IF(&srv->services, assertion_port_write, true);
        close_bidi_stream_with_status(srv, c, st, FEMU_GRPC_FAILED_PRECONDITION, FEMU_FS_ASSERTION_ERROR);
        return;
      }
      static const uint8_t response[] = "\x0a\x0c" "assertion-ro" "\x12\x01\x0a";
      framed_len = 5U + sizeof(response) - 1U;
      framed = malloc(framed_len);
      if (!framed) {
        close_bidi_stream_with_status(srv, c, st, FEMU_GRPC_INTERNAL, "Out of memory");
        return;
      }
      femu_grpc_write_frame_header(framed, 0U, (uint32_t)(sizeof(response) - 1U));
      memcpy(framed + 5U, response, sizeof(response) - 1U);
      st->assertion_write_handshaken = true;
      gstatus = FEMU_GRPC_OK;
    } else {
      tx_wait_saved_t tx_saved = tx_wait_prepare(srv, &st->tx_wait_owner, &st->tx_wait_deadline_ms, &st->tx_wait_virtual_start);
      bool previous_worker = srv->services.worker_firestore;
      bool previous_assertion = srv->services.assertion_firestore;
      srv->services.worker_firestore = c->worker_firestore;
      srv->services.assertion_firestore = st->assertion_firestore;
      (void)femu_services_write_stream_step(&srv->services,
                                            st->write_state,
                                            auth_hdr,
                                            pb_msg,
                                            now,
                                            &srv->scratch_arena,
                                            &gstatus,
                                            &gmsg,
                                            &framed,
                                            &framed_len,
                                            &mutated);
      srv->services.worker_firestore = previous_worker;
      srv->services.assertion_firestore = previous_assertion;
      if (tx_wait_settle(srv, tx_saved, &st->tx_wait_owner, &st->tx_wait_deadline_ms, st->tx_wait_virtual_start)) {
        /* Held: a contended step changes neither the store nor the stream's tokens, so the message
         * stays in `data_buf` and is stepped again (`retry_tx_lock_waiters`). */
        free(framed);
        st->paused_tx_lock = true;
        return;
      }
      femu_write_terminal_t terminal = femu_services_write_terminal(st->write_state);
      bool last_request = st->data_len == frame_total;
      if (terminal != FEMU_WRITE_TERMINAL_ORDINARY && last_request && st->end_stream_seen) {
        st->write_token_deadline_ms = 0U;
        close_bidi_stream_with_status(srv, c, st, FEMU_GRPC_OK, "");
        return;
      }
      /* Rust polls inbound once for an empty operation. Decode frames already in this read
         before deciding whether its following item is the end, without waiting for more bytes. */
      if (femu_write_poll_buffered_end(terminal == FEMU_WRITE_TERMINAL_EMPTY_OPERATION, last_request, buffered_input)) {
        st->write_check_after_input = true;
        return;
      }
      if (terminal == FEMU_WRITE_TERMINAL_FIRST_TOKEN) {
        uint64_t clock_ms = tx_wait_now_ms();
        if (st->write_token_deadline_ms == 0U) st->write_token_deadline_ms = clock_ms + 100U;
        if (femu_write_wait_for_end(true, last_request, st->end_stream_seen, clock_ms, st->write_token_deadline_ms)) {
          srv->next_write_token_deadline_ms =
              flow_earlier_deadline(srv->next_write_token_deadline_ms, st->write_token_deadline_ms);
          return;
        }
      }
      st->write_token_deadline_ms = 0U;
    }

    if (close_dropped_request(srv, c)) return;
    /* Release consumed request bytes & shrink oversized trailing heap capacity so global
     * `inflight_h2_data_bytes` always equals actual allocated `sum(st->data_cap)`! */
    size_t rem = st->data_len - frame_total;
    size_t kept = flow_kept_capacity(st->data_cap, rem);
    if (rem > 0U) {
      memmove(st->data_buf, st->data_buf + frame_total, rem);
      st->data_len = rem;
      uint8_t *sb = kept < st->data_cap ? (uint8_t *)realloc(st->data_buf, kept) : NULL;
      if (sb != NULL) {
        srv->inflight_h2_data_bytes = flow_released(srv->inflight_h2_data_bytes, st->data_cap - kept);
        st->data_buf = sb;
        st->data_cap = kept;
        st->accounted_data_bytes = kept;
      }
    } else {
      free(st->data_buf);
      st->data_buf = NULL;
      st->data_len = 0U;
      st->data_cap = 0U;
      srv->inflight_h2_data_bytes = flow_released(srv->inflight_h2_data_bytes, st->accounted_data_bytes);
      st->accounted_data_bytes = 0U;
    }

    if (gstatus != FEMU_GRPC_OK) {
      free(framed);
      close_bidi_stream_with_status(srv, c, st, gstatus, gmsg);
      return;
    }
    if (framed_len > 0U) {
      queue_framed_grpc_or_wait_window(srv, c, st, framed, framed_len);
    } else {
      free(framed);
    }
    if (mutated && c->active) {
      notify_active_h2_listen_streams(srv, c);
    }
  }
  /* An answer or a notification above may have closed the connection, which frees its streams. */
  if (!c->active || !st->active) return;

  if (resuming_held && !st->bidi_close_after_data && bidi_stream_input_refused(srv, c, st)) return;
  uint8_t end = flow_input_end(!st->bidi_close_after_data, st->end_stream_seen, st->data_len,
                               st->route != NULL && st->route->on_half_close != NULL, st->route_half_closed);
  if (end == FLOW_END_TRUNCATED) {
    close_bidi_stream_with_status(srv, c, st, FEMU_GRPC_INTERNAL, "truncated gRPC message frame");
  } else if (end == FLOW_END_TELL_ROUTE) {
    /* The product may go on sending after the client half-closed; it ends the stream itself. */
    st->route_half_closed = true;
    femu_grpc_stream_ref_t ref = {(uint32_t)(c - srv->conns), c->gen, st->sid};
    st->route->on_half_close(srv, ref, st->route_state);
  } else if (end == FLOW_END_CLOSE && settle_listen_refresh(srv, c, st)) {
    close_bidi_stream_with_status(srv, c, st, FEMU_GRPC_OK, "");
  }
}

/* The HEADERS frames of a REST answer and a copy of its body (NULL when empty); false when either cannot be made. */
static bool encode_rest_answer(const femu_conn_t *c, const femu_h2_stream_t *st, uint16_t status, const char *content_type,
                               const femu_http_header_t *extra_headers, size_t extra_count, femu_slice_t body,
                               bool suppress_body, uint8_t **hdr_frames, size_t *hdr_frames_len, uint8_t **body_copy) {
  if (!femu_h2_encode_rest_headers_frames(st->sid, status, content_type, extra_headers, extra_count,
                                          body.len, c->h2_peer_max_frame_size, hdr_frames, hdr_frames_len)) {
    return false;
  }
  if (body.len == 0U || suppress_body) return true;
  *body_copy = (uint8_t *)malloc(body.len);
  if (*body_copy == NULL) {
    free(*hdr_frames);
    *hdr_frames = NULL;
    return false;
  }
  memcpy(*body_copy, body.ptr, body.len);
  return true;
}

void queue_h2_rest_response(femu_server_t *srv,
                                   femu_conn_t *c,
                                   femu_h2_stream_t *st,
                                   uint16_t status,
                                   const char *content_type,
                                   const femu_http_header_t *extra_headers,
                                   size_t extra_count,
                                   femu_slice_t body) {
  c->h2_active_rest_stream = NULL;
  if (!c->active || !st->active) return;

  /* Encode response HEADERS and copy body BEFORE freeing request buffers, because `extra_headers`
   * may borrow slices from `st->rest_hdr_blob` (e.g., echoed `Origin` or CORS requested headers). */
  bool is_head = st->rest_req != NULL &&
                 srv_bytes_eq(st->rest_req->method.ptr, st->rest_req->method.len, (const uint8_t *)"HEAD", 4U);
  uint8_t *hdr_frames = NULL;
  size_t hdr_frames_len = 0U;
  uint8_t *body_copy = NULL;
  if (!encode_rest_answer(c, st, status, content_type, extra_headers, extra_count, body, is_head, &hdr_frames,
                          &hdr_frames_len, &body_copy)) {
    uint32_t sid = st->sid;
    h2_stream_free(srv, st);
    send_h2_rst_stream(srv, c, sid, FEMU_H2_INTERNAL_ERROR);
    return;
  }

  /* Release request input storage and transport budget before adopting response payload. */
  h2_stream_release_request_data(srv, st);
  free(st->rest_hdr_blob);
  st->rest_hdr_blob = NULL;
  st->rest_hdr_blob_len = 0U;
  free(st->rest_req);
  st->rest_req = NULL;

  if (is_head && hdr_frames_len >= 9U) hdr_frames[4] |= 0x01U;
  if (body.len > 0U && !is_head) h2_stream_adopt_answer(srv, st, body_copy, body.len, body.len);
  free(st->rest_resp_hdr);
  st->rest_resp_hdr = hdr_frames;
  st->rest_resp_hdr_len = hdr_frames_len;
  st->rest_resp_end_stream_on_headers = (body.len == 0U || is_head);
  st->resp_waiting_window = true;
  try_flush_h2_stream_response(srv, c, st);
}

/* The body limit of an HTTP/2 REST request: Auth has its own. */
static size_t h2_rest_body_limit(const femu_server_t *srv, const femu_http1_req_t *req) {
  bool auth = req != NULL && auth_service_at(req->path_raw.ptr, req->path_raw.len, 0U);
  return srv_body_limit(false, auth, false, false, 0U, srv != NULL && srv->services.profile.firestore_enterprise);
}

void dispatch_h2_rest(femu_server_t *srv, femu_conn_t *c, femu_h2_stream_t *st) {
  /* DATA or trailers may finish the request while an early rejection waits for response credit. */
  if (st->resp_waiting_window) return;
  femu_arena_reset_state(&srv->scratch_arena);
  /* RFC 9113 section 8.1.1: if `content-length` header was sent, DATA payload sum MUST match exactly. */
  uint8_t refusal = srv_h2_rest_refusal(st->has_content_length, st->total_data_seen, st->expected_content_length,
                                        st->rest_req != NULL, st->data_oom, st->data_overflow);
  if (refusal == 1U || refusal == 2U) {
    uint32_t sid = st->sid;
    h2_stream_free(srv, st);
    send_h2_rst_stream(srv, c, sid, refusal == 1U ? FEMU_H2_PROTOCOL_ERROR : FEMU_H2_INTERNAL_ERROR);
    return;
  }
  if (refusal == 3U) {
    femu_http_header_t cors[FEMU_CORS_MAX_HEADERS + 1U];
    size_t cn = with_cors_headers(cors, request_origin(st->rest_req));
    cors[cn].name = femu_slice_from_cstr("Access-Control-Expose-Headers");
    cors[cn++].value = femu_slice_from_cstr(kDataPortExposedHeaders);
    queue_h2_rest_response(
        srv, c, st, 503U, "application/json", cors, cn,
        femu_slice_from_cstr("{\"error\":{\"code\":503,\"message\":\"too many concurrent Firestore REST requests\",\"status\":\"RESOURCE_EXHAUSTED\"}}"));
    return;
  }
  if (refusal == 4U) {
    FEMU_TRIAGE_COUNT_IF(&srv->services, request_limits, !c->is_control && !c->is_functions_port && srv->services.profile.kind == FEMU_PROFILE_STRICT);
    femu_http_header_t cors[FEMU_CORS_MAX_HEADERS + 1U];
    size_t cn = with_cors_headers(cors, request_origin(st->rest_req));
    cors[cn].name = femu_slice_from_cstr("Access-Control-Expose-Headers");
    cors[cn++].value = femu_slice_from_cstr(kDataPortExposedHeaders);
    if (h2_rest_body_limit(srv, st->rest_req) == FEMU_AUTH_MAX_BODY_BYTES) {
      queue_h2_rest_response(srv, c, st, 413U, "application/json", cors, cn,
                             femu_slice_from_cstr("{\"error\":{\"code\":413,\"status\":\"INVALID_ARGUMENT\"}}"));
      return;
    }
    queue_h2_rest_response(
        srv, c, st, 400U, "application/json", cors, cn,
        femu_slice_from_cstr("{\"error\":{\"code\":400,\"message\":\"Request payload size exceeds the limit: 11534336 bytes.\",\"status\":\"INVALID_ARGUMENT\"}}"));
    return;
  }
  if (srv_target_refused(srv->services.profile.kind == FEMU_PROFILE_STRICT, true, false, true, st->rest_req->target.len,
                         false, false)) {
    FEMU_TRIAGE_COUNT_IF(&srv->services, request_limits, srv->services.profile.kind == FEMU_PROFILE_STRICT);
    bool storage = !srv->services.storage_disabled && srv_storage_target(st->rest_req->target.ptr, st->rest_req->target.len, 0U);
    queue_h2_rest_response(srv, c, st, 400U, storage ? "text/plain; charset=utf-8" : FEMU_GFE_HTML_TYPE, NULL, 0U,
                           femu_slice_from_cstr(storage ? "Bad Request" : FEMU_GFE_BAD_REQUEST_HTML));
    return;
  }
  /* Parity with reference `serve.rs`: HTTP/2 skips the DNS-rebinding Host guard. */
  (void)femu_host_guard_admits(true, NULL, 0U, false);

  if (st->assertion_firestore && st->assertion_generation != srv->assertion_generation) {
    femu_http_header_t cors[FEMU_CORS_MAX_HEADERS];
    size_t count = with_cors_headers(cors, request_origin(st->rest_req));
    queue_h2_rest_response(srv, c, st, 401U, "application/json", cors, count, femu_slice_from_cstr(FEMU_FS_ASSERTION_AUTH_ERROR));
    return;
  }
  st->rest_req->body = femu_slice_from_bytes(st->data_buf, st->data_len);
  c->h2_active_rest_stream = st;
  bool scoped = st->assertion_firestore || femu_http1_get_header(st->rest_req, "x-fireemu-assertion-token", NULL);
  if (!scoped && !srv->services.storage_disabled &&
      femu_storage_request_needs_storage_handler(&srv->services, st->rest_req, &srv->scratch_arena)) {
    femu_http1_req_t dispatched_buf;
    const femu_http1_req_t *dispatched = NULL;
    if (prepare_data_request(srv, c, st->rest_req, is_shared_gcs_route(st->rest_req), &dispatched_buf, &dispatched))
      handle_storage_port_http1(srv, c, dispatched);
  } else {
    handle_firestore_http1(srv, c, st->rest_req, st->assertion_firestore);
  }
  if (c->active) c->h2_active_rest_stream = NULL;
}

/* Sends the result of a unary method. `framed` is owned. */
static void answer_grpc_unary(femu_server_t *srv, femu_conn_t *c, femu_h2_stream_t *st, uint32_t status,
                              const char *message, uint8_t *framed, size_t framed_len, bool mutated) {
  if (status != FEMU_GRPC_OK) {
    free(framed);
    send_trailers_only_and_close_stream(srv, c, st, status, message);
  } else {
    queue_framed_grpc_or_wait_window(srv, c, st, framed, framed_len);
  }
  /* DML can publish rows before a later error. The response may have freed st or closed c. */
  if (mutated) notify_active_h2_listen_streams(srv, c->active ? c : NULL);
}

void dispatch_grpc_unary(femu_server_t *srv, femu_conn_t *c, femu_h2_stream_t *st) {
  if (st->assertion_firestore && st->assertion_generation != srv->assertion_generation) {
    send_trailers_only_and_close_stream(srv, c, st, FEMU_GRPC_UNAUTHENTICATED, "Expired Firestore assertion token");
    return;
  }
  femu_arena_reset_state(&srv->scratch_arena);
  /* RFC 9113 section 8.1.1: if `content-length` header was sent, DATA payload sum MUST match exactly */
  uint8_t method = srv_method_code((const uint8_t *)st->method, st->method_len);
  uint8_t refusal = srv_grpc_unary_refusal(st->data_oom, st->data_overflow, st->has_content_length, st->total_data_seen,
                                           st->expected_content_length, method,
                                           method == SRV_POST && is_valid_grpc_content_type(st->content_type, st->content_type_len));
  if (refusal == 1U) {
    send_trailers_only_and_close_stream(srv, c, st, FEMU_GRPC_RESOURCE_EXHAUSTED, "resource exhausted");
    return;
  }
  if (refusal == 2U) {
    FEMU_TRIAGE_COUNT_IF(&srv->services, request_limits, srv->services.profile.kind == FEMU_PROFILE_STRICT);
    send_trailers_only_and_close_stream(
        srv, c, st, FEMU_GRPC_INVALID_ARGUMENT,
        "Request payload size exceeds the limit: 11534336 bytes.");
    return;
  }
  if (refusal == 3U) {
    /* Free first: a RST_STREAM that does not fit the output queue closes the connection and frees `h2_streams`. */
    uint32_t sid = st->sid;
    h2_stream_free(srv, st);
    send_h2_rst_stream(srv, c, sid, FEMU_H2_PROTOCOL_ERROR);
    return;
  }
  if (refusal == 4U) {
    send_trailers_only_and_close_stream(srv, c, st, FEMU_GRPC_UNIMPLEMENTED, "gRPC requires :method POST");
    return;
  }
  if (refusal == 5U) {
    send_trailers_only_and_close_stream(srv, c, st, FEMU_GRPC_INTERNAL, "invalid content-type");
    return;
  }

  femu_slice_t grpc_in = femu_slice_from_bytes(st->data_buf, st->data_len);
  femu_slice_t pb_msg;
  size_t consumed = 0U;
  femu_wire_err_t ge = femu_grpc_decode(grpc_in, st->grpc_encoding_kind, &srv->scratch_arena, &pb_msg, &consumed);
  if (ge == FEMU_WIRE_ERR_INFLATED_LIMIT || ge == FEMU_WIRE_ERR_OOM || ge == FEMU_WIRE_ERR_ENCODING) {
    uint32_t code;
    const char *detail = grpc_decode_refusal(ge, &code);
    send_trailers_only_and_close_stream(srv, c, st, code, detail);
    return;
  }
  uint8_t frame = srv_grpc_frame_refusal(ge == FEMU_WIRE_ERR_GRPC_COMPRESSED_UNIMPL, ge == FEMU_WIRE_ERR_PAYLOAD_TOO_LARGE,
                                         ge == FEMU_WIRE_OK, consumed == grpc_in.len);
  if (frame == 1U) {
    send_trailers_only_and_close_stream(
        srv, c, st, FEMU_GRPC_INTERNAL, "protocol error: received message with compressed-flag but no grpc-encoding was specified");
    return;
  }
  if (frame == 2U) {
    FEMU_TRIAGE_COUNT_IF(&srv->services, request_limits, srv->services.profile.kind == FEMU_PROFILE_STRICT);
    send_trailers_only_and_close_stream(
        srv, c, st, FEMU_GRPC_INVALID_ARGUMENT,
        "Request payload size exceeds the limit: 11534336 bytes.");
    return;
  }
  if (frame == 3U) {
    send_trailers_only_and_close_stream(
        srv, c, st, FEMU_GRPC_INTERNAL, "malformed gRPC message frame");
    return;
  }

  femu_slice_t path = femu_slice_from_bytes((const uint8_t *)st->path, st->path_len);
  femu_slice_t auth_hdr = H2_AUTH_SLICE(st);
  femu_i128_t now = femu_vclock_sample(&srv->clock, os_monotonic_ns());
  uint32_t gstatus = FEMU_GRPC_UNIMPLEMENTED;
  const char *gmsg = "";
  uint8_t *framed = NULL;
  size_t framed_len = 0U;
  bool mutated = false;
  if (st->appcheck.operation && !st->appcheck.decided) {
    femu_slice_t project = femu_firestore_grpc_appcheck_project(st->appcheck.operation, pb_msg);
    if (!femu_services_grpc_admit_appcheck(&srv->services, &st->appcheck, auth_hdr, project, now,
                                          &srv->scratch_arena, &gstatus, &gmsg)) {
      send_trailers_only_and_close_stream(srv, c, st, gstatus, gmsg);
      return;
    }
  }
  if (c->product_port != 0U) {
    /* A product port's unary methods are the product's alone: none reaches Firestore's. */
    femu_server_grpc_unary_route_fn_t fn = srv->product_ops[c->product_port - 1U]->grpc_unary;
    if (fn == NULL || !fn(srv, path, auth_hdr, pb_msg, now, &gstatus, &gmsg, &framed, &framed_len, &mutated)) {
      send_trailers_only_and_close_stream(srv, c, st, FEMU_GRPC_UNIMPLEMENTED, "");
    } else {
      answer_grpc_unary(srv, c, st, gstatus, gmsg, framed, framed_len, false);
      srv->unary_details = (femu_slice_t){0};
    }
    return;
  }
  for (size_t i = 0U; i < femu_server_grpc_unary_route_count(); i++) {
    if (!k_grpc_unary_routes[i](srv, path, auth_hdr, pb_msg, now, &gstatus, &gmsg, &framed, &framed_len, &mutated)) {
      continue;
    }
    answer_grpc_unary(srv, c, st, gstatus, gmsg, framed, framed_len, mutated);
    return;
  }
  tx_wait_saved_t tx_saved = tx_wait_prepare(srv, &st->tx_wait_owner, &st->tx_wait_deadline_ms, &st->tx_wait_virtual_start);
  srv->services.observed_limit_warning_count = 0U;
  bool previous_worker = srv->services.worker_firestore;
  bool previous_assertion = srv->services.assertion_firestore;
  srv->services.worker_firestore = c->worker_firestore;
  srv->services.assertion_firestore = st->assertion_firestore;
  uint64_t *previous_handoff = srv->services.rest_handoff;
  srv->services.rest_handoff = &st->pending_rest_tx;
  bool handled = femu_services_dispatch_grpc_streaming(&srv->services,
                                                    path,
                                                    auth_hdr,
                                                    pb_msg,
                                                    now,
                                                    &srv->scratch_arena,
                                                    &gstatus,
                                                    &gmsg,
                                                    &framed,
                                                    &framed_len,
                                                    &mutated,
                                                    &st->response_producer);
  srv->services.rest_handoff = previous_handoff;
  srv->services.worker_firestore = previous_worker;
  srv->services.assertion_firestore = previous_assertion;
  if (tx_wait_settle(srv, tx_saved, &st->tx_wait_owner, &st->tx_wait_deadline_ms, st->tx_wait_virtual_start)) {
    /* Held: the stream keeps its request and is dispatched again (`retry_tx_lock_waiters`). */
    free(framed);
    st->paused_tx_lock = true;
    return;
  }
  if (close_dropped_request(srv, c)) {
    free(framed);
    if (mutated) notify_active_h2_listen_streams(srv, NULL);
    return;
  }
  if (!handled) {
    send_trailers_only_and_close_stream(srv, c, st, FEMU_GRPC_UNIMPLEMENTED, "");
    return;
  }
  /* Sent with the response headers, so only with an answer that is OK. */
  st->fs_limit_warning_count = srv->services.observed_limit_warning_count;
  memcpy(st->fs_limit_warnings, srv->services.observed_limit_warnings, st->fs_limit_warning_count);
  answer_grpc_unary(srv, c, st, gstatus, gmsg, framed, framed_len, mutated);
}

/* The HPACK decoder borrows scratch storage. Preserve one token until the first request
 * resolves the project. Duplicate fields are malformed independently of their contents. */
static bool capture_grpc_appcheck(femu_h2_stream_t *st, const femu_h2_req_headers_t *hdrs) {
  char *auth = st->auth_hdr_inline;
  if (h2_auth_storage(hdrs->authorization.len) == 1U) {
    auth = st->auth_hdr_heap = malloc(hdrs->authorization.len + 1U);
    if (!auth) return false;
  }
  if (hdrs->authorization.len) memcpy(auth, hdrs->authorization.ptr, hdrs->authorization.len);
  auth[hdrs->authorization.len] = '\0';
  st->auth_hdr_len = hdrs->authorization.len;
  femu_grpc_appcheck_context_t *context = &st->appcheck;
  if (!context->operation) return true;
  femu_slice_t value = femu_slice_from_cstr("");
  for (size_t i = 0U; i < hdrs->extra_count; i++) {
    if (!hdr_name_ieq(hdrs->extras[i].name, "x-firebase-appcheck")) continue;
    if (++context->value_count == 2U) return true;
    value = hdrs->extras[i].value;
  }
  if (!srv_token_len_ok(value.len, FEMU_APPCHECK_MAX_TOKEN_BYTES)) return true;
  context->value = malloc(value.len);
  if (!context->value) return false;
  memcpy(context->value, value.ptr, value.len);
  context->value_len = value.len;
  return true;
}

/* Ends a stream with an HTTP status and a short body, which is left out when a flow-control window does not admit it. */
static void end_h2_stream_with_status(femu_server_t *srv, femu_conn_t *c, femu_h2_stream_t *st, uint16_t status,
                                      femu_slice_t body) {
  if (c->h2_peer_conn_window < (int64_t)body.len || st->peer_window < (int64_t)body.len) {
    body = femu_slice_from_bytes(NULL, 0U);
  }
  femu_arena_reset_state(&srv->scratch_arena);
  femu_slice_t frames;
  if (!femu_h2_encode_status_response(&srv->scratch_arena, st->sid, status, body, &frames) ||
      !conn_queue_write(srv, c, frames.ptr, frames.len)) {
    conn_close(srv, c);
    return;
  }
  c->h2_peer_conn_window -= (int64_t)body.len;
  h2_stream_free(srv, st);
}

/* The `Origin` gate of an HTTP/2 request (reference `serve.rs` `has_forbidden_origin`, ahead of gRPC): refused with HTTP
 * 403 and the body `forbidden origin` (sent only when both flow-control windows admit it), and the stream ends there.
 * Returns false when the request may go on. */
static bool refuse_h2_forbidden_origin(femu_server_t *srv, femu_conn_t *c, femu_h2_stream_t *st,
                                       const femu_h2_req_headers_t *hdrs) {
  if (hdrs->origin_count == 0U || (hdrs->origin_count == 1U && femu_origin_is_loopback(hdrs->origin))) return false;
  end_h2_stream_with_status(srv, c, st, 403U, femu_slice_from_cstr("forbidden origin"));
  return true;
}

static bool complete_h2_stream_headers(femu_server_t *srv, femu_conn_t *c, femu_h2_stream_t *st) {
  femu_arena_reset_state(&srv->scratch_arena);
  if (st->trailers_mode) {
    femu_wire_err_t te = femu_hpack_decode_request_trailers(
        femu_slice_from_bytes(st->hdr_buf, st->hdr_len), c->h2_hpack, &srv->scratch_arena);
    if (te == FEMU_WIRE_ERR_HPACK) {
      send_h2_goaway(srv, c, FEMU_H2_COMPRESSION_ERROR);
      return false;
    }
    if (te != FEMU_WIRE_OK) {
      uint32_t sid = st->sid;
      h2_stream_free(srv, st);
      send_h2_rst_stream(srv, c, sid, FEMU_H2_PROTOCOL_ERROR);
      return c->active;
    }
    free(st->hdr_buf);
    st->hdr_buf = NULL;
    st->hdr_len = 0U;
    st->hdr_cap = 0U;
    st->end_stream_seen = true;
    if (st->is_bidi) {
      process_bidi_stream_data(srv, c, st, false);
    } else if (st->is_rest) {
      dispatch_h2_rest(srv, c, st);
    } else {
      dispatch_grpc_unary(srv, c, st);
    }
    return c->active;
  }

  femu_h2_req_headers_t hdrs;
  femu_wire_err_t he = femu_hpack_decode_request_headers_ex(
      femu_slice_from_bytes(st->hdr_buf, st->hdr_len), c->h2_hpack, &srv->scratch_arena, &hdrs);
  if (he == FEMU_WIRE_ERR_HPACK) {
    send_h2_goaway(srv, c, FEMU_H2_COMPRESSION_ERROR);
    return false;
  }
  if (he == FEMU_WIRE_ERR_HEADER_TOO_LARGE) {
    /* More fields than a request may carry (RFC 9110 section 15.5.32, RFC 6585 section 5): none is dropped in silence. */
    FEMU_TRIAGE_COUNT_IF(&srv->services, request_limits, srv->services.profile.kind == FEMU_PROFILE_STRICT);
    end_h2_stream_with_status(srv, c, st, 431U, femu_slice_from_cstr("too many header fields"));
    return c->active;
  }
  if (he != FEMU_WIRE_OK) {
    /* Semantic HTTP/2 header error (`RFC 9113 section 8.1.1`): `c->h2_hpack` already processed the full
     * block, so reset ONLY this stream and preserve concurrent RPCs on the connection! */
    uint32_t sid = st->sid;
    h2_stream_free(srv, st);
    send_h2_rst_stream(srv, c, sid, FEMU_H2_PROTOCOL_ERROR);
    return c->active;
  }
  if (refuse_h2_forbidden_origin(srv, c, st, &hdrs)) return c->active;

  bool grpc = is_valid_grpc_content_type((const char *)hdrs.content_type.ptr, hdrs.content_type.len);
  uint32_t mode = 0U;
  if (c->product_port == 0U) {
    mode = femu_fs_assertion_request(hdrs.extras, hdrs.extra_count, NULL, &srv->scratch_arena,
                                     srv->assertion_token, c->assertion_firestore, c->worker_firestore,
                                     srv->services.profile.production_exact);
    if (mode == 2U && grpc) {
      send_trailers_only_and_close_stream(srv, c, st, FEMU_GRPC_UNAUTHENTICATED, "Invalid Firestore assertion token");
      return c->active;
    }
    st->assertion_firestore = mode == 1U;
    st->assertion_generation = srv->assertion_generation;
  }

  /* Firestore port (`product_port == 0`): non-gRPC HTTP/2 requests are served by the REST router,
   * matching reference `fireemu-adapter-grpc/src/serve.rs`. */
  if (c->product_port == 0U && !grpc) {
    if (!femu_h2_build_rest_request(&hdrs, &st->rest_hdr_blob, &st->rest_hdr_blob_len, &st->rest_req)) {
      uint32_t sid = st->sid;
      h2_stream_free(srv, st);
      send_h2_rst_stream(srv, c, sid, FEMU_H2_INTERNAL_ERROR);
      return c->active;
    }
    st->is_rest = true;
    st->has_content_length = hdrs.has_content_length;
    st->expected_content_length = hdrs.content_length;
    free(st->hdr_buf);
    st->hdr_buf = NULL;
    st->hdr_len = 0U;
    st->hdr_cap = 0U;
    st->headers_done = true;
    if (mode == 2U) {
      femu_http_header_t cors[FEMU_CORS_MAX_HEADERS];
      size_t count = with_cors_headers(cors, request_origin(st->rest_req));
      queue_h2_rest_response(srv, c, st, 401U, "application/json", cors, count, femu_slice_from_cstr(FEMU_FS_ASSERTION_AUTH_ERROR));
    } else if (st->end_stream_seen) {
      dispatch_h2_rest(srv, c, st);
    }
    return c->active;
  }
  /* Reject unary mutations before dispatch. Write has a rejection-only handshake. */
  bool is_listen = false, is_write = false;
  bool firestore_bidi = femu_services_grpc_classify_bidi(hdrs.path, &is_listen, &is_write);
  if (!femu_fs_assertion_route(st->assertion_firestore, FEMU_FS_ASSERTION_GRPC(hdrs.path) != 0U, firestore_bidi)) {
    FEMU_TRIAGE_COUNT_IF(&srv->services, assertion_port_write, true);
    send_trailers_only_and_close_stream(srv, c, st, FEMU_GRPC_FAILED_PRECONDITION, FEMU_FS_ASSERTION_ERROR);
    return c->active;
  }
  if (hdrs.method.len >= sizeof(st->method) || hdrs.path.len >= sizeof(st->path) ||
      hdrs.content_type.len >= sizeof(st->content_type) ||
      h2_auth_storage(hdrs.authorization.len) == 2U) {
    FEMU_TRIAGE_COUNT_IF(&srv->services, request_limits, srv->services.profile.kind == FEMU_PROFILE_STRICT);
    send_trailers_only_and_close_stream(srv, c, st, FEMU_GRPC_INVALID_ARGUMENT, "Header too long");
    return c->active;
  }
  /* tonic rejects unsupported encodings before consuming the first DATA frame. */
  st->grpc_encoding_kind = FEMU_ENCODING_MISSING;
  if (grpc && (hdrs.grpc_encoding.ptr || hdrs.grpc_encoding_count > 1U)) {
    femu_grpc_status_t raw, status;
    char encoding[sizeof(status.message)];
    femu_slice_t value = hdrs.grpc_encoding;
    static const char *const refusals[] = {NULL, "Duplicate grpc-encoding headers", "Unsupported grpc-encoding"};
    const char *refused = refusals[grpc_encoding_refusal(hdrs.grpc_encoding_count,
                                                         femu_grpc_encoding_valid(value.ptr, value.len, sizeof(encoding)))];
    if (refused) {
      send_trailers_only_and_close_stream(srv, c, st, FEMU_GRPC_UNIMPLEMENTED, refused);
      return c->active;
    }
    memcpy(encoding, value.ptr, value.len);
    encoding[value.len] = '\0';
    bool gzip = false;
#ifndef FEMU_NO_ZLIB
    gzip = !strcmp(encoding, "gzip");
#endif
    st->grpc_encoding_kind = grpc_encoding_kind(true, !strcmp(encoding, "identity"), gzip);
    if (st->grpc_encoding_kind == FEMU_ENCODING_UNKNOWN) {
      femu_grpc_diag_t diag = femu_grpc_diagnose((femu_slice_t){0}, encoding, false);
      bool rendered = femu_grpc_render(diag, &raw, &status);
      send_trailers_only_and_close_stream(srv, c, st, rendered ? status.code : FEMU_GRPC_UNIMPLEMENTED,
                                          rendered ? status.message : "Unsupported grpc-encoding");
      return c->active;
    }
  }
  memcpy(st->method, hdrs.method.ptr, hdrs.method.len);
  st->method[hdrs.method.len] = '\0';
  st->method_len = hdrs.method.len;

  memcpy(st->path, hdrs.path.ptr, hdrs.path.len);
  st->path[hdrs.path.len] = '\0';
  st->path_len = hdrs.path.len;

  if (hdrs.content_type.len > 0U) {
    memcpy(st->content_type, hdrs.content_type.ptr, hdrs.content_type.len);
  }
  st->content_type[hdrs.content_type.len] = '\0';
  st->content_type_len = hdrs.content_type.len;

  st->has_content_length = hdrs.has_content_length;
  st->expected_content_length = hdrs.content_length;
  if (c->product_port == 0U &&
      femu_appcheck_service_mode(srv->services.appcheck, FEMU_APPCHECK_SVC_FIRESTORE) != FEMU_APPCHECK_MODE_OFF) {
    st->appcheck.operation = femu_firestore_grpc_appcheck_operation(
        femu_slice_from_bytes((const uint8_t *)st->path, st->path_len));
  }
  if (!capture_grpc_appcheck(st, &hdrs)) {
    send_trailers_only_and_close_stream(srv, c, st, FEMU_GRPC_INTERNAL, "Out of memory");
    return c->active;
  }

  free(st->hdr_buf);
  st->hdr_buf = NULL;
  st->hdr_len = 0U;
  st->hdr_cap = 0U;
  st->headers_done = true;

  const femu_grpc_stream_route_t *route =
      femu_product_port_stream_route(srv, c, femu_slice_from_bytes((const uint8_t *)st->path, st->path_len));
  bool fs_stream = c->product_port == 0U && firestore_bidi;
  if (route != NULL || fs_stream) {
    if (st->method_len != 4U || memcmp(st->method, "POST", 4U) != 0) {
      send_trailers_only_and_close_stream(srv, c, st, FEMU_GRPC_UNIMPLEMENTED, "gRPC requires :method POST");
      return c->active;
    }
    if (!is_valid_grpc_content_type(st->content_type, st->content_type_len)) {
      send_trailers_only_and_close_stream(srv, c, st, FEMU_GRPC_INTERNAL, "invalid content-type");
      return c->active;
    }
  }
  if (route != NULL) {
    uint32_t ostatus = FEMU_GRPC_INTERNAL;
    const char *omsg = "Internal error";
    void *state = NULL;
    femu_grpc_stream_ref_t ref = {(uint32_t)(c - srv->conns), c->gen, st->sid};
    if (route->on_open == NULL ||
        !route->on_open(srv, ref, H2_AUTH_SLICE(st), &state,
                        &ostatus, &omsg)) {
      send_trailers_only_and_close_stream(srv, c, st, ostatus, omsg);
      return c->active;
    }
    st->is_bidi = true;
    st->route = route;
    st->route_state = state;
    st->resp_waiting_window = true;
    try_flush_h2_stream_response(srv, c, st);
    if (c->active && st->active && st->end_stream_seen) process_bidi_stream_data(srv, c, st, false);
    return c->active;
  }

  if (fs_stream) {
    st->is_bidi = true;
    st->bidi_is_listen = is_listen;
    if (is_listen) {
      st->listen_state = femu_services_listen_stream_create_scoped(
          &srv->services, false, st->assertion_firestore, c->worker_firestore);
      if (st->listen_state == NULL) {
        send_trailers_only_and_close_stream(srv, c, st, FEMU_GRPC_INTERNAL, "Out of memory");
        return c->active;
      }
      femu_arena_reset_state(&srv->scratch_arena);
      srv->active_h2_listen_count++;
      femu_services_listen_stream_open(&srv->services, st->listen_state,
                                       H2_AUTH_SLICE(st),
                                       femu_slice_from_cstr(srv->project_id),
                                       femu_vclock_sample(&srv->clock, os_monotonic_ns()), &srv->scratch_arena);
    } else if (!st->assertion_firestore) {
      st->write_state = femu_services_write_stream_create(&srv->services);
      if (st->write_state == NULL) {
        send_trailers_only_and_close_stream(srv, c, st, FEMU_GRPC_INTERNAL, "Out of memory");
        return c->active;
      }
    }
    femu_services_grpc_stream_bind_appcheck(st->listen_state, st->write_state, &st->appcheck);
    /* Send initial HTTP/2 response `HEADERS` (`:status 200`, `content-type: application/grpc`) */
    st->resp_waiting_window = true;
    try_flush_h2_stream_response(srv, c, st);
    if (c->active && st->active && st->end_stream_seen) {
      process_bidi_stream_data(srv, c, st, false);
    }
    return c->active;
  }

  if (st->end_stream_seen) {
    dispatch_grpc_unary(srv, c, st);
  }
  return c->active;
}

void replenish_h2_recv_windows(femu_server_t *srv, femu_conn_t *c, bool resume) {
  if (!c->active || c->h2_closing) return;
  if (h2_credit_due(c->h2_conn_consumed_pending)) {
    uint32_t inc = c->h2_conn_consumed_pending;
    c->h2_conn_consumed_pending = 0U;
    c->h2_local_conn_window += (int64_t)inc;
    send_h2_window_update(srv, c, 0U, inc);
  }
  for (size_t i = 0U; i < c->h2_stream_slots && c->active; i++) {
    femu_h2_stream_t *st = &c->h2_streams[i];
    /* A stream whose write is held takes no more input until it is answered (flow control holds the
     * client back, as the reference's unread inbound stream does). */
    if ((resume || h2_credit_due(st->consumed_pending)) &&
        srv_stream_replenishes(st->active, st->end_stream_seen, st->paused_tx_lock, st->consumed_pending)) {
      uint32_t sinc = st->consumed_pending;
      st->consumed_pending = 0U;
      st->local_window += (int64_t)sinc;
      send_h2_window_update(srv, c, st->sid, sinc);
    }
  }
}

static bool h2_ignore_field(void *ctx, femu_slice_t name, femu_slice_t val) {
  (void)ctx;
  (void)name;
  (void)val;
  return true;
}

/* Runs the buffered discarded block through HPACK and resets `sid`; false when the block broke HPACK (GOAWAY sent).
 * Only the table update matters: the fields are not kept, and a block that is not a valid request or trailer section
 * still resets just the stream. */
static bool h2_finish_discarded_block(femu_server_t *srv, femu_conn_t *c, uint32_t sid, uint32_t rst_err) {
  femu_arena_reset_state(&srv->scratch_arena);
  bool rejected = false;
  femu_wire_err_t de = femu_hpack_decode_fields(femu_slice_from_bytes(c->h2_discard_hdr_buf, c->h2_discard_hdr_len),
                                                c->h2_hpack, &srv->scratch_arena, false, h2_ignore_field, NULL,
                                                &rejected);
  c->h2_discard_hdr_len = 0U;
  if (de == FEMU_WIRE_ERR_HPACK) {
    send_h2_goaway(srv, c, FEMU_H2_COMPRESSION_ERROR);
    return false;
  }
  send_h2_rst_stream(srv, c, sid, rst_err);
  return true;
}

/* Minimal processing of a field block the server will not act on (RFC 9113 5.1): the block still goes through HPACK
 * so the connection's table stays in step with the client, even across CONTINUATION frames, and then only stream
 * `sid` is reset with `rst_err`. False when the connection is going away (the block broke HPACK). */
static bool h2_discard_field_block(femu_server_t *srv, femu_conn_t *c, uint32_t sid, uint8_t flags, const uint8_t *block,
                                   size_t len, uint32_t rst_err) {
  /* h2_finish_discarded_block leaves the buffer empty, and a connection error ends the connection */
  if (buf_append_ex(&c->h2_discard_hdr_buf, &c->h2_discard_hdr_len, &c->h2_discard_hdr_cap,
                    FEMU_HTTP1_MAX_HEADER_BYTES, block, len) != APPEND_OK) {
    send_h2_goaway(srv, c, FEMU_H2_COMPRESSION_ERROR);
    return false;
  }
  if ((flags & FEMU_H2_FLAG_END_HEADERS) == 0U) {
    c->h2_continuation_sid = sid;
    c->h2_discard_continuation = true;
    c->h2_discard_rst_err = rst_err;
    return true;
  }
  return h2_finish_discarded_block(srv, c, sid, rst_err);
}

/* `FEMU_H2_CLIENT_SID_GAPS` ranges of client stream ids the client skipped (never opened) are remembered, so a HEADERS
 * frame that tries to open one of them late is told from one on a stream that has closed. */
_Static_assert(FEMU_H2_CLIENT_SID_GAPS == 8U, "h2_gap_next steps a ring of 8 records");
static void h2_note_skipped_sids(femu_conn_t *c, uint32_t new_sid) {
  uint32_t lo = h2_gap_low(c->h2_last_client_sid);
  if (new_sid <= lo) return;
  c->h2_sid_gaps[c->h2_sid_gap_next].lo = lo;
  c->h2_sid_gaps[c->h2_sid_gap_next].hi = new_sid - 2U;
  c->h2_sid_gap_next = h2_gap_next(c->h2_sid_gap_next);
  if (c->h2_sid_gap_count < FEMU_H2_CLIENT_SID_GAPS) c->h2_sid_gap_count++;
}

static bool h2_sid_never_opened(const femu_conn_t *c, uint32_t sid) {
  for (uint8_t i = 0U; i < c->h2_sid_gap_count; i++) {
    if (h2_sid_in_gap(sid, c->h2_sid_gaps[i].lo, c->h2_sid_gaps[i].hi)) return true;
  }
  return false;
}

/* The stream a HEADERS or PRIORITY frame's priority fields make `sid` depend on (the exclusive bit dropped). */
static uint32_t h2_priority_dependency(const uint8_t *fields) {
  return h2_priority_stream(fields[0], fields[1], fields[2], fields[3]);
}

static void process_h2c_buffer(femu_server_t *srv, femu_conn_t *c) {
  size_t off = 0U;
  bool check_writes_after_input = false;
  if (!c->h2_preface_done) {
    if (c->rlen < 24U) {
      if (c->peer_eof) conn_close(srv, c);
      return;
    }
    if (!femu_wire_is_h2_preface24(c->rbuf + c->roff, c->rlen)) {
      conn_close(srv, c);
      return;
    }
    c->h2_hpack = (femu_hpack_table_t *)malloc(sizeof(femu_hpack_table_t));
    if (c->h2_hpack == NULL) {
      conn_close(srv, c);
      return;
    }
    femu_hpack_table_init(c->h2_hpack, FEMU_HPACK_DEFAULT_MAX_TABLE_BYTES);
    c->h2_peer_max_frame_size = 16384U;
    c->h2_peer_conn_window = H2_DEFAULT_WINDOW_SIZE;
    c->h2_peer_init_stream_window = H2_DEFAULT_WINDOW_SIZE;
    c->h2_local_conn_window = H2_RECV_WINDOW;
    c->h2_conn_consumed_pending = 0U;
    c->h2_preface_done = true;
    off = 24U;
    send_h2_settings(srv, c, false);
    if (!c->active) return;
  }

  while (c->active && !c->close_deferred && !c->h2_closing && c->rlen - off >= 9U) {
    femu_h2_frame_hdr_t fh;
    if (femu_h2_parse_frame_header(femu_slice_from_bytes(c->rbuf + c->roff + off, c->rlen - off), &fh) !=
        FEMU_WIRE_OK) {
      break;
    }
    if (fh.length > 16384U) {
      send_h2_goaway(srv, c, FEMU_H2_FRAME_SIZE_ERROR);
      return;
    }
    if (c->rlen - off - 9U < (size_t)fh.length) {
      break;
    }
    const uint8_t *payload = c->rbuf + c->roff + off + 9U;
    off += 9U + (size_t)fh.length;

    /* RFC 9113 section 3.4: client's first frame after the 24-byte preface MUST be non-ACK `SETTINGS` */
    if (!c->h2_client_settings_seen) {
      if (fh.type != FEMU_H2_FRAME_SETTINGS || (fh.flags & FEMU_H2_FLAG_ACK) != 0U ||
          fh.stream_id != 0U) {
        send_h2_goaway(srv, c, FEMU_H2_PROTOCOL_ERROR);
        return;
      }
      c->h2_client_settings_seen = true;
    }

    if (c->h2_continuation_sid != 0U &&
        (fh.type != FEMU_H2_FRAME_CONTINUATION || fh.stream_id != c->h2_continuation_sid)) {
      send_h2_goaway(srv, c, FEMU_H2_PROTOCOL_ERROR);
      return;
    }

    if (fh.type == FEMU_H2_FRAME_SETTINGS) {
      if (fh.stream_id != 0U) {
        send_h2_goaway(srv, c, FEMU_H2_PROTOCOL_ERROR);
        return;
      }
      if ((fh.flags & FEMU_H2_FLAG_ACK) != 0U) {
        if (fh.length != 0U) {
          send_h2_goaway(srv, c, FEMU_H2_FRAME_SIZE_ERROR);
          return;
        }
      } else {
        if ((fh.length % 6U) != 0U) {
          send_h2_goaway(srv, c, FEMU_H2_FRAME_SIZE_ERROR);
          return;
        }
        bool need_flush_waiting = false;
        for (uint32_t sp = 0U; sp < fh.length; sp += 6U) {
          uint16_t sid_opt = (uint16_t)(((uint16_t)payload[sp] << 8U) | payload[sp + 1U]);
          uint32_t sval = (((uint32_t)payload[sp + 2U]) << 24U) |
                          (((uint32_t)payload[sp + 3U]) << 16U) |
                          (((uint32_t)payload[sp + 4U]) << 8U) | ((uint32_t)payload[sp + 5U]);
          if (sid_opt == 0x02U && sval > 1U) {
            send_h2_goaway(srv, c, FEMU_H2_PROTOCOL_ERROR);
            return;
          }
          if (sid_opt == 0x04U) {
            if (sval > (uint32_t)H2_MAX_WINDOW_SIZE) {
              send_h2_goaway(srv, c, FEMU_H2_FLOW_CONTROL_ERROR);
              return;
            }
            int64_t delta = (int64_t)sval - c->h2_peer_init_stream_window;
            c->h2_peer_init_stream_window = (int64_t)sval;
            for (size_t k = 0U; k < c->h2_stream_slots; k++) {
              if (c->h2_streams[k].active) {
                if (delta > 0LL && c->h2_streams[k].peer_window > H2_MAX_WINDOW_SIZE - delta) {
                  send_h2_goaway(srv, c, FEMU_H2_FLOW_CONTROL_ERROR);
                  return;
                }
                c->h2_streams[k].peer_window += delta;
              }
            }
            if (delta > 0LL) need_flush_waiting = true;
          } else if (sid_opt == 0x05U) {
            if (sval < 16384U || sval > 16777215U) {
              send_h2_goaway(srv, c, FEMU_H2_PROTOCOL_ERROR);
              return;
            }
            c->h2_peer_max_frame_size = sval > 65536U ? 65536U : sval;
          }
        }
        /* Queue SETTINGS ACK and flush waiting streams AFTER finishing `payload` reads so an OOM /
         * queue-limit `conn_close` inside `flush_all_waiting_h2_streams` can never UAF `c->rbuf`! */
        if (c->active) send_h2_settings(srv, c, true);
        if (need_flush_waiting && c->active) flush_all_waiting_h2_streams(srv, c);
        if (!c->active) return;
      }
    } else if (fh.type == FEMU_H2_FRAME_PING) {
      if (fh.stream_id != 0U || fh.length != 8U) {
        send_h2_goaway(srv, c, fh.stream_id != 0U ? FEMU_H2_PROTOCOL_ERROR : FEMU_H2_FRAME_SIZE_ERROR);
        return;
      }
      if ((fh.flags & FEMU_H2_FLAG_ACK) == 0U) {
        send_h2_ping_ack(srv, c, payload);
      }
    } else if (fh.type == FEMU_H2_FRAME_WINDOW_UPDATE) {
      if (fh.length != 4U) {
        send_h2_goaway(srv, c, FEMU_H2_FRAME_SIZE_ERROR);
        return;
      }
      uint32_t inc = (((uint32_t)(payload[0] & 0x7FU)) << 24U) | (((uint32_t)payload[1]) << 16U) |
                     (((uint32_t)payload[2]) << 8U) | ((uint32_t)payload[3]);
      if (inc == 0U) {
        if (fh.stream_id == 0U) {
          send_h2_goaway(srv, c, FEMU_H2_PROTOCOL_ERROR);
          return;
        }
        femu_h2_stream_t *st = h2_find_stream(c, fh.stream_id);
        if (st != NULL) h2_stream_free(srv, st);
        send_h2_rst_stream(srv, c, fh.stream_id, FEMU_H2_PROTOCOL_ERROR);
        continue;
      }
      if (fh.stream_id == 0U) {
        if (c->h2_peer_conn_window > H2_MAX_WINDOW_SIZE - (int64_t)inc) {
          send_h2_goaway(srv, c, FEMU_H2_FLOW_CONTROL_ERROR);
          return;
        }
        c->h2_peer_conn_window += (int64_t)inc;
        flush_all_waiting_h2_streams(srv, c);
      } else {
        if (fh.stream_id > c->h2_last_client_sid) {
          send_h2_goaway(srv, c, FEMU_H2_PROTOCOL_ERROR);
          return;
        }
        femu_h2_stream_t *st = h2_find_stream(c, fh.stream_id);
        if (st != NULL) {
          if (st->peer_window > H2_MAX_WINDOW_SIZE - (int64_t)inc) {
            /* Free first: sending can close the connection and free `h2_streams`. */
            uint32_t sid = st->sid;
            h2_stream_free(srv, st);
            send_h2_rst_stream(srv, c, sid, FEMU_H2_FLOW_CONTROL_ERROR);
          } else {
            st->peer_window += (int64_t)inc;
            try_flush_h2_stream_response(srv, c, st);
          }
        }
      }
    } else if (fh.type == FEMU_H2_FRAME_RST_STREAM) {
      if (fh.stream_id == 0U || fh.length != 4U || fh.stream_id > c->h2_last_client_sid) {
        send_h2_goaway(srv, c,
                       (fh.stream_id == 0U || fh.stream_id > c->h2_last_client_sid)
                           ? FEMU_H2_PROTOCOL_ERROR
                           : FEMU_H2_FRAME_SIZE_ERROR);
        return;
      }
      femu_h2_stream_t *st = h2_find_stream(c, fh.stream_id);
      if (st != NULL) {
        h2_stream_free(srv, st);
      }
    } else if (fh.type == FEMU_H2_FRAME_HEADERS) {
      if (fh.stream_id == 0U || (fh.stream_id & 1U) == 0U) {
        send_h2_goaway(srv, c, FEMU_H2_PROTOCOL_ERROR);
        return;
      }
      size_t p_off = 0U;
      size_t p_len = (size_t)fh.length;
      if ((fh.flags & FEMU_H2_FLAG_PADDED) != 0U) {
        if (p_len < 1U || payload[0] >= p_len) {
          send_h2_goaway(srv, c, FEMU_H2_PROTOCOL_ERROR);
          return;
        }
        p_len -= (size_t)payload[0] + 1U;
        p_off += 1U;
      }
      bool self_dependent = false;
      if ((fh.flags & FEMU_H2_FLAG_PRIORITY) != 0U) {
        if (p_len < 5U) {
          send_h2_goaway(srv, c, FEMU_H2_FRAME_SIZE_ERROR);
          return;
        }
        /* RFC 9113 5.3.1: a stream cannot depend on itself (a stream error) */
        self_dependent = h2_priority_dependency(payload + p_off) == fh.stream_id;
        p_off += 5U;
        p_len -= 5U;
      }

      if (fh.stream_id <= c->h2_last_client_sid) {
        /* RFC 9113 5.1.1: a stream id the client skipped can no longer be opened (a connection error) */
        if (h2_sid_never_opened(c, fh.stream_id)) {
          send_h2_goaway(srv, c, FEMU_H2_PROTOCOL_ERROR);
          return;
        }
        femu_h2_stream_t *existing = h2_find_stream(c, fh.stream_id);
        if (existing == NULL || !existing->headers_done || existing->end_stream_seen) {
          /* A closed stream receiving late `HEADERS` (RFC 9113 5.1 lets this be a stream error): synchronize HPACK
           * and reset only this stream, so sibling RPCs survive */
          if (existing != NULL) {
            h2_stream_free(srv, existing);
          }
          if (!h2_discard_field_block(srv, c, fh.stream_id, fh.flags, payload + p_off, p_len,
                                      FEMU_H2_STREAM_CLOSED)) {
            return;
          }
          continue;
        }
        if ((fh.flags & FEMU_H2_FLAG_END_STREAM) == 0U || self_dependent) {
          /* Trailers missing `END_STREAM` (`RFC 9113 section 8.1`) or depending on their own stream: synchronize HPACK and
           * reset the stream */
          h2_stream_free(srv, existing);
          if (!h2_discard_field_block(srv, c, fh.stream_id, fh.flags, payload + p_off, p_len,
                                      FEMU_H2_PROTOCOL_ERROR)) {
            return;
          }
          continue;
        }
        existing->trailers_mode = true;
        existing->end_stream_seen = true;
        if (buf_append_ex(&existing->hdr_buf, &existing->hdr_len, &existing->hdr_cap,
                          FEMU_HTTP1_MAX_HEADER_BYTES, payload + p_off, p_len) != APPEND_OK) {
          send_h2_goaway(srv, c, FEMU_H2_COMPRESSION_ERROR);
          return;
        }
        if ((fh.flags & FEMU_H2_FLAG_END_HEADERS) == 0U) {
          c->h2_continuation_sid = fh.stream_id;
        } else if (!complete_h2_stream_headers(srv, c, existing)) {
          return;
        }
        continue;
      }

      h2_note_skipped_sids(c, fh.stream_id);
      c->h2_last_client_sid = fh.stream_id;
      femu_h2_stream_t *st = self_dependent ? NULL : h2_alloc_stream(c, fh.stream_id);
      if (st == NULL) {
        /* A request depending on its own stream, or one past the concurrency limit: the block still goes through
         * HPACK (even split across `CONTINUATION`), so active sibling RPCs are never killed (`RFC 9113 section 4.3`) */
        if (!h2_discard_field_block(srv, c, fh.stream_id, fh.flags, payload + p_off, p_len,
                                    self_dependent ? FEMU_H2_PROTOCOL_ERROR : FEMU_H2_REFUSED_STREAM)) {
          return;
        }
        continue;
      }

      st->end_stream_seen = ((fh.flags & FEMU_H2_FLAG_END_STREAM) != 0U);
      if (buf_append_ex(&st->hdr_buf, &st->hdr_len, &st->hdr_cap, FEMU_HTTP1_MAX_HEADER_BYTES,
                        payload + p_off, p_len) != APPEND_OK) {
        send_h2_goaway(srv, c, FEMU_H2_COMPRESSION_ERROR);
        return;
      }
      if ((fh.flags & FEMU_H2_FLAG_END_HEADERS) == 0U) {
        c->h2_continuation_sid = fh.stream_id;
      } else {
        if (!complete_h2_stream_headers(srv, c, st)) {
          return;
        }
      }
    } else if (fh.type == FEMU_H2_FRAME_CONTINUATION) {
      if (c->h2_continuation_sid != fh.stream_id) {
        send_h2_goaway(srv, c, FEMU_H2_PROTOCOL_ERROR);
        return;
      }
      if (c->h2_discard_continuation) {
        if (buf_append_ex(&c->h2_discard_hdr_buf, &c->h2_discard_hdr_len, &c->h2_discard_hdr_cap,
                          FEMU_HTTP1_MAX_HEADER_BYTES, payload, (size_t)fh.length) != APPEND_OK) {
          send_h2_goaway(srv, c, FEMU_H2_COMPRESSION_ERROR);
          return;
        }
        if ((fh.flags & FEMU_H2_FLAG_END_HEADERS) != 0U) {
          c->h2_continuation_sid = 0U;
          c->h2_discard_continuation = false;
          if (!h2_finish_discarded_block(srv, c, fh.stream_id, c->h2_discard_rst_err)) {
            return;
          }
        }
        continue;
      }
      femu_h2_stream_t *st = h2_find_stream(c, fh.stream_id);
      if (st == NULL ||
          buf_append_ex(&st->hdr_buf, &st->hdr_len, &st->hdr_cap, FEMU_HTTP1_MAX_HEADER_BYTES,
                        payload, (size_t)fh.length) != APPEND_OK) {
        send_h2_goaway(srv, c, FEMU_H2_COMPRESSION_ERROR);
        return;
      }
      if ((fh.flags & FEMU_H2_FLAG_END_HEADERS) != 0U) {
        c->h2_continuation_sid = 0U;
        if (!complete_h2_stream_headers(srv, c, st)) {
          return;
        }
      }
    } else if (fh.type == FEMU_H2_FRAME_DATA) {
      if (fh.stream_id == 0U || fh.stream_id > c->h2_last_client_sid) {
        send_h2_goaway(srv, c, FEMU_H2_PROTOCOL_ERROR);
        return;
      }
      /* Enforce connection receive window BEFORE stream lookup (`RFC 9113 section 6.9`) */
      if ((int64_t)fh.length > c->h2_local_conn_window) {
        send_h2_goaway(srv, c, FEMU_H2_FLOW_CONTROL_ERROR);
        return;
      }
      c->h2_local_conn_window -= (int64_t)fh.length;
      c->h2_conn_consumed_pending += fh.length;

      femu_h2_stream_t *st = h2_find_stream(c, fh.stream_id);
      if (st == NULL || !st->headers_done || st->end_stream_seen) {
        /* Stream-scoped `STREAM_CLOSED` error: preserve sibling concurrent RPCs on this connection! */
        if (st != NULL) {
          h2_stream_free(srv, st);
        }
        send_h2_rst_stream(srv, c, fh.stream_id, FEMU_H2_STREAM_CLOSED);
        continue;
      }
      if ((int64_t)fh.length > st->local_window) {
        h2_stream_free(srv, st);
        send_h2_rst_stream(srv, c, fh.stream_id, FEMU_H2_FLOW_CONTROL_ERROR);
        continue;
      }
      st->local_window -= (int64_t)fh.length;
      st->consumed_pending += fh.length;

      size_t d_off = 0U;
      size_t d_len = (size_t)fh.length;
      if ((fh.flags & FEMU_H2_FLAG_PADDED) != 0U) {
        if (d_len < 1U || payload[0] >= d_len) {
          send_h2_goaway(srv, c, FEMU_H2_PROTOCOL_ERROR);
          return;
        }
        d_len -= (size_t)payload[0] + 1U;
        d_off += 1U;
      }
      st->total_data_seen += (uint64_t)d_len;
      if (!(st->is_rest && st->resp_waiting_window) && !st->data_overflow && !st->data_oom && d_len > 0U) {
        size_t stream_buf_lim = st->is_bidi ? (2U * FEMU_FIRESTORE_MAX_REQUEST_BYTES + 64U)
                                            : (st->is_rest ? h2_rest_body_limit(srv, st->rest_req)
                                                           : (FEMU_FIRESTORE_MAX_REQUEST_BYTES + 16U));
        if (d_len > stream_buf_lim || st->data_len > stream_buf_lim - d_len) {
          st->data_overflow = true;
          if (st->is_rest) h2_stream_release_request_data(srv, st);
        } else {
          size_t ncap = buf_projected_cap(st->data_cap, st->data_len + d_len, stream_buf_lim);
          size_t delta_cap = ncap > st->accounted_data_bytes ? (ncap - st->accounted_data_bytes) : 0U;
          if (delta_cap > FEMU_SERVER_MAX_H2_DATA_BYTES - srv->inflight_h2_data_bytes) {
            st->data_oom = true;
            if (st->is_rest) h2_stream_release_request_data(srv, st);
          } else {
            append_res_t ar = buf_append_ex(&st->data_buf,
                                            &st->data_len,
                                            &st->data_cap,
                                            stream_buf_lim,
                                            payload + d_off,
                                            d_len);
            if (ar == APPEND_OK) {
              size_t actual_delta =
                  st->data_cap > st->accounted_data_bytes ? (st->data_cap - st->accounted_data_bytes) : 0U;
              st->accounted_data_bytes = st->data_cap;
              srv->inflight_h2_data_bytes += actual_delta;
            } else if (ar == APPEND_LIMIT) {
              st->data_overflow = true;
              if (st->is_rest) h2_stream_release_request_data(srv, st);
            } else {
              st->data_oom = true;
              if (st->is_rest) h2_stream_release_request_data(srv, st);
            }
          }
        }
      }
      if ((fh.flags & FEMU_H2_FLAG_END_STREAM) != 0U) {
        st->end_stream_seen = true;
      }
      if (st->is_bidi) {
        process_bidi_stream_data(srv, c, st, c->rlen - off >= 9U);
        if (c->active && st->active && st->write_check_after_input) check_writes_after_input = true;
      } else if (st->is_rest && st->data_overflow && !st->end_stream_seen &&
                 st->total_data_seen > 32U * 1024U * 1024U) {
        /* Cap overflow draining at 32 MiB (reference `MAX_COMMIT_REJECTION_DRAIN_BYTES`). */
        dispatch_h2_rest(srv, c, st);
      } else if (st->end_stream_seen) {
        if (st->is_rest) {
          dispatch_h2_rest(srv, c, st);
        } else {
          dispatch_grpc_unary(srv, c, st);
        }
      }
    } else if (fh.type == FEMU_H2_FRAME_PUSH_PROMISE) {
      send_h2_goaway(srv, c, FEMU_H2_PROTOCOL_ERROR);
      return;
    } else if (fh.type == FEMU_H2_FRAME_PRIORITY) {
      /* RFC 9113 6.3: PRIORITY always names a stream, in any state; it changes no stream's state here, but a
       * malformed one or one making a stream depend on itself (5.3.1) resets that stream */
      if (fh.stream_id == 0U) {
        send_h2_goaway(srv, c, FEMU_H2_PROTOCOL_ERROR);
        return;
      }
      uint32_t rst = 0U;
      if (fh.length != 5U) {
        rst = FEMU_H2_FRAME_SIZE_ERROR;
      } else if (h2_priority_dependency(payload) == fh.stream_id) {
        rst = FEMU_H2_PROTOCOL_ERROR;
      }
      if (rst != 0U) {
        femu_h2_stream_t *st = h2_find_stream(c, fh.stream_id);
        if (st != NULL) h2_stream_free(srv, st);
        send_h2_rst_stream(srv, c, fh.stream_id, rst);
      }
    } else if (fh.type == FEMU_H2_FRAME_GOAWAY) {
      /* RFC 9113 6.8: GOAWAY applies to the connection, and carries at least the last stream id and a code */
      if (fh.stream_id != 0U) {
        send_h2_goaway(srv, c, FEMU_H2_PROTOCOL_ERROR);
        return;
      }
      if (fh.length < 8U) {
        send_h2_goaway(srv, c, FEMU_H2_FRAME_SIZE_ERROR);
        return;
      }
    }
  }

  if (check_writes_after_input && !c->h2_closing) {
    for (size_t i = 0U; c->active && i < c->h2_stream_slots; i++) {
      femu_h2_stream_t *st = &c->h2_streams[i];
      if (st->active && st->write_check_after_input) process_bidi_stream_data(srv, c, st, false);
    }
  }
  if (c->active && (off > 0U || c->roff > 0U)) {
    size_t rem = c->rlen - off;
    c->roff += off;
    c->rlen = rem;
    if (rem == 0U) {
      c->roff = 0U;
    } else if (c->roff > 0U) {
      memmove(c->rbuf, c->rbuf + c->roff, rem);
      c->roff = 0U;
    }
  }
  if (c->active) {
    replenish_h2_recv_windows(srv, c, false);
  }
  if (c->active) {
    conn_flush_writes(srv, c);
  }
}

void femu_server_process_h2c(femu_server_t *srv, femu_conn_t *c) {
  if (!c->active || c->h2_batching) return;
  c->h2_batching = true;
  process_h2c_buffer(srv, c);
  c->h2_batching = false;
  if (c->active && c->wpos < c->wlen) {
    femu_server_sync_conn_events(srv, c);
    if (!c->in_event_loop || !(c->registered_ev_mask & FEMU_EV_WRITE)) conn_close(srv, c);
  }
}

#endif /* !C2PULSE */
